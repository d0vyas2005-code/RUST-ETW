//! Windows Event Log ingestion for audit-only detections.
//!
//! This is deliberately read-only. It subscribes to a small set of indexed
//! Event Log channels with native EvtSubscribe, renders XML on a dedicated
//! consumer thread, and sends evidence and correlation findings through the
//! same non-blocking pipeline used by ETW. The collector never clears logs or
//! performs response actions.

use crate::{config::EventLogConfig, event::Event, pipeline::Pipeline};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
};

#[cfg(windows)]
static EVENTLOG_SUBSCRIPTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static EVENTLOG_SUBSCRIPTION_ERRORS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static EVENTLOG_DELIVERED: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static EVENTLOG_RENDER_ERRORS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static EVENTLOG_BOOKMARKS: AtomicU64 = AtomicU64::new(0);

pub fn health() -> serde_json::Value {
    #[cfg(windows)]
    return serde_json::json!({
        "subscriptions": EVENTLOG_SUBSCRIPTIONS.load(Ordering::Relaxed),
        "subscription_errors": EVENTLOG_SUBSCRIPTION_ERRORS.load(Ordering::Relaxed),
        "delivered": EVENTLOG_DELIVERED.load(Ordering::Relaxed),
        "render_errors": EVENTLOG_RENDER_ERRORS.load(Ordering::Relaxed),
        "bookmark_updates": EVENTLOG_BOOKMARKS.load(Ordering::Relaxed),
    });
    #[cfg(not(windows))]
    serde_json::json!({"subscriptions": 0, "subscription_errors": 0, "delivered": 0, "render_errors": 0, "bookmark_updates": 0})
}

#[cfg(windows)]
use windows::{
    Win32::System::EventLog::{
        EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EvtClose, EvtCreateBookmark, EvtRender,
        EvtRenderBookmark, EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver,
        EvtSubscribeStartAfterBookmark, EvtSubscribeToFutureEvents, EvtUpdateBookmark,
    },
    core::PCWSTR,
};

#[derive(Clone, Copy)]
struct ChannelSpec {
    name: &'static str,
    provider: &'static str,
    query: &'static str,
}

const CHANNELS: &[ChannelSpec] = &[
    ChannelSpec {
        name: "Application",
        provider: "Application Error/WER",
        query: "*[System[(EventID=1000 or EventID=1001 or EventID=1002 or EventID=1026 or EventID=33)]]",
    },
    ChannelSpec {
        name: "Security",
        provider: "Microsoft-Windows-Security-Auditing",
        query: "*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4688 or EventID=4697 or EventID=4719 or EventID=4720 or EventID=4740 or EventID=4771 or EventID=4776 or EventID=1102)]]",
    },
    ChannelSpec {
        name: "System",
        provider: "System/Service Control Manager",
        query: "*[System[(EventID=7 or EventID=41 or EventID=51 or EventID=55 or EventID=57 or EventID=98 or EventID=129 or EventID=153 or EventID=157 or EventID=6008 or EventID=7000 or EventID=7001 or EventID=7031 or EventID=7034 or EventID=7045)]]",
    },
    ChannelSpec {
        name: "Microsoft-Windows-PowerShell/Operational",
        provider: "Microsoft-Windows-PowerShell",
        query: "*[System[(EventID=400 or EventID=403 or EventID=4103 or EventID=4104 or EventID=4105 or EventID=4106)]]",
    },
    ChannelSpec {
        name: "Microsoft-Windows-WMI-Activity/Operational",
        provider: "Microsoft-Windows-WMI-Activity",
        query: "*[System[(EventID=5857 or EventID=5858 or EventID=5860 or EventID=5861)]]",
    },
    ChannelSpec {
        name: "Microsoft-Windows-TaskScheduler/Operational",
        provider: "Microsoft-Windows-TaskScheduler",
        query: "*[System[(EventID=106 or EventID=140 or EventID=141 or EventID=200 or EventID=201)]]",
    },
    ChannelSpec {
        name: "Microsoft-Windows-Windows Defender/Operational",
        provider: "Microsoft-Windows-Windows Defender",
        query: "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=5013)]]",
    },
];

#[derive(Default)]
struct RawEvent {
    id: u32,
    record_id: u64,
    system_time: String,
    fields: HashMap<String, String>,
}

#[cfg(windows)]
pub fn start(pipeline: Arc<Pipeline>, config: EventLogConfig) {
    if !config.enabled {
        return;
    }
    thread::spawn(move || run(pipeline, config));
}

#[cfg(not(windows))]
pub fn start(_pipeline: Arc<Pipeline>, _config: EventLogConfig) {}

#[cfg(windows)]
struct SubscriptionMessage {
    channel: String,
    xml: String,
    bookmark_xml: Option<String>,
}

#[cfg(windows)]
struct SubscriptionContext {
    channel: String,
    sender: mpsc::Sender<SubscriptionMessage>,
    bookmark: EVT_HANDLE,
}

#[cfg(windows)]
unsafe extern "system" fn event_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const std::ffi::c_void,
    event: EVT_HANDLE,
) -> u32 {
    if action == EvtSubscribeActionDeliver {
        EVENTLOG_DELIVERED.fetch_add(1, Ordering::Relaxed);
        if let Some(context) = unsafe { user_context.cast::<SubscriptionContext>().as_ref() } {
            // Event handles supplied to EvtSubscribe callbacks must not be
            // retained after the callback returns. Render while valid, then
            // transfer only owned XML to the consumer thread.
            if let Ok(xml) = render_event(event) {
                if unsafe { EvtUpdateBookmark(context.bookmark, event).is_ok() } {
                    EVENTLOG_BOOKMARKS.fetch_add(1, Ordering::Relaxed);
                }
                let bookmark_xml = render_bookmark(context.bookmark).ok();
                let _ = context.sender.send(SubscriptionMessage {
                    channel: context.channel.clone(),
                    xml,
                    bookmark_xml,
                });
            } else {
                EVENTLOG_RENDER_ERRORS.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if action.0 == 0 {
        EVENTLOG_SUBSCRIPTION_ERRORS.fetch_add(1, Ordering::Relaxed);
        if let Some(context) = unsafe { user_context.cast::<SubscriptionContext>().as_ref() } {
            let _ = context.sender.send(SubscriptionMessage {
                channel: context.channel.clone(),
                xml: String::new(),
                bookmark_xml: None,
            });
        }
    }
    0
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn run(pipeline: Arc<Pipeline>, config: EventLogConfig) {
    let (sender, receiver) = mpsc::channel::<SubscriptionMessage>();
    let mut subscriptions = Vec::new();
    let mut contexts: Vec<Box<SubscriptionContext>> = Vec::new();
    let _ = fs::create_dir_all(&config.bookmark_dir);

    for channel in CHANNELS {
        match subscribe(channel, &config.bookmark_dir, sender.clone(), &mut contexts) {
            Ok(subscription) => {
                EVENTLOG_SUBSCRIPTIONS.fetch_add(1, Ordering::Relaxed);
                subscriptions.push(subscription)
            }
            Err(error) => {
                EVENTLOG_SUBSCRIPTION_ERRORS.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(channel = channel.name, %error, "native Event Log subscription unavailable")
            }
        }
    }
    if subscriptions.is_empty() {
        tracing::error!("VAJRA could not subscribe to any Windows Event Log channel");
        return;
    }
    tracing::info!(
        subscriptions = subscriptions.len(),
        "VAJRA native EvtSubscribe audit collector started"
    );

    let mut crashes = HashMap::<String, Vec<u64>>::new();
    let mut brute_force = HashMap::<String, Vec<u64>>::new();
    while let Ok(message) = receiver.recv() {
        if message.xml.is_empty() {
            for subscription in subscriptions.drain(..) {
                unsafe {
                    let _ = EvtClose(subscription);
                }
            }
            for context in contexts.drain(..) {
                unsafe {
                    let _ = EvtClose(context.bookmark);
                }
            }
            thread::sleep(std::time::Duration::from_secs(1));
            for channel in CHANNELS {
                match subscribe(channel, &config.bookmark_dir, sender.clone(), &mut contexts) {
                    Ok(subscription) => {
                        EVENTLOG_SUBSCRIPTIONS.fetch_add(1, Ordering::Relaxed);
                        subscriptions.push(subscription);
                    }
                    Err(error) => {
                        EVENTLOG_SUBSCRIPTION_ERRORS.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(channel = channel.name, %error, "unable to recreate Event Log subscription");
                    }
                }
            }
            continue;
        }
        let Some(channel) = CHANNELS
            .iter()
            .find(|candidate| candidate.name == message.channel)
        else {
            continue;
        };
        match parse_xml(message.xml.as_bytes()) {
            Ok(records) => {
                for record in records {
                    let event = normalize(channel, &record);
                    let _ = pipeline.try_submit(event.clone());
                    correlate(
                        &record,
                        &event,
                        event.timestamp_ms,
                        &mut crashes,
                        &mut brute_force,
                        config.threshold,
                        &pipeline,
                    );
                }
                persist_bookmark(
                    &config.bookmark_dir,
                    channel.name,
                    message.bookmark_xml.as_deref(),
                );
            }
            Err(error) => {
                tracing::debug!(channel = channel.name, %error, "unable to render Event Log record")
            }
        }
    }
    for subscription in subscriptions {
        unsafe {
            let _ = EvtClose(subscription);
        }
    }
    for context in contexts {
        unsafe {
            let _ = EvtClose(context.bookmark);
        }
    }
}

#[cfg(windows)]
fn subscribe(
    channel: &ChannelSpec,
    bookmark_dir: &Path,
    sender: mpsc::Sender<SubscriptionMessage>,
    contexts: &mut Vec<Box<SubscriptionContext>>,
) -> anyhow::Result<EVT_HANDLE> {
    let bookmark_path = bookmark_dir.join(format!("{}.xml", channel.name.replace('/', "_")));
    let bookmark_xml = fs::read_to_string(&bookmark_path).ok();
    let bookmark_wide = bookmark_xml.as_deref().map(wide);
    let bookmark = unsafe {
        EvtCreateBookmark(
            bookmark_wide
                .as_ref()
                .map_or(PCWSTR::null(), |value| PCWSTR(value.as_ptr())),
        )?
    };
    let context = Box::new(SubscriptionContext {
        channel: channel.name.to_owned(),
        sender,
        bookmark,
    });
    let context_ptr = (&*context as *const SubscriptionContext).cast::<std::ffi::c_void>();
    let channel_wide = wide(channel.name);
    let query_wide = wide(channel.query);
    let (flags, subscription_bookmark) = if bookmark_xml.is_some() {
        (EvtSubscribeStartAfterBookmark, Some(bookmark))
    } else {
        (EvtSubscribeToFutureEvents, None)
    };
    let subscription = unsafe {
        EvtSubscribe(
            None,
            None,
            PCWSTR(channel_wide.as_ptr()),
            PCWSTR(query_wide.as_ptr()),
            subscription_bookmark,
            Some(context_ptr),
            Some(event_callback),
            flags.0,
        )?
    };
    contexts.push(context);
    Ok(subscription)
}

#[cfg(windows)]
fn render_event(event: EVT_HANDLE) -> anyhow::Result<String> {
    render_handle(None, event, EvtRenderEventXml.0)
}

#[cfg(windows)]
fn render_bookmark(bookmark: EVT_HANDLE) -> anyhow::Result<String> {
    render_handle(None, bookmark, EvtRenderBookmark.0)
}

#[cfg(windows)]
fn render_handle(
    context: Option<EVT_HANDLE>,
    handle: EVT_HANDLE,
    flags: u32,
) -> anyhow::Result<String> {
    let mut used = 0u32;
    let mut properties = 0u32;
    let _ = unsafe { EvtRender(context, handle, flags, 0, None, &mut used, &mut properties) };
    if used == 0 {
        anyhow::bail!("EvtRender returned an empty buffer");
    }
    let mut buffer = vec![0u16; (used as usize / 2) + 1];
    unsafe {
        EvtRender(
            context,
            handle,
            flags,
            (buffer.len() * 2) as u32,
            Some(buffer.as_mut_ptr().cast()),
            &mut used,
            &mut properties,
        )?;
    }
    let end = buffer
        .iter()
        .position(|value| *value == 0)
        .unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(&buffer[..end]))
}

#[cfg(windows)]
fn persist_bookmark(dir: &Path, channel: &str, xml: Option<&str>) {
    let Some(xml) = xml else { return };
    let path = dir.join(format!("{}.xml", channel.replace('/', "_")));
    let temporary = path.with_extension("xml.tmp");
    if fs::write(&temporary, xml).is_ok() {
        let _ = fs::rename(temporary, path);
    }
}

#[cfg(windows)]
fn parse_xml(bytes: &[u8]) -> anyhow::Result<Vec<RawEvent>> {
    use quick_xml::{Reader, events::Event as XmlEvent};
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut records = Vec::new();
    let mut current: Option<RawEvent> = None;
    let mut element = String::new();
    let mut data_name = String::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            XmlEvent::Start(tag) => {
                let name = String::from_utf8_lossy(tag.name().as_ref()).to_string();
                if name == "Event" {
                    current = Some(RawEvent::default());
                } else if name == "EventID" || name == "EventRecordID" {
                    element = name;
                } else if name == "Data" {
                    data_name = tag
                        .attributes()
                        .flatten()
                        .find_map(|attr| {
                            (attr.key.as_ref() == b"Name")
                                .then(|| attr.unescape_value().ok().map(|value| value.into_owned()))
                                .flatten()
                        })
                        .unwrap_or_default();
                    element.clear();
                } else if name == "TimeCreated" {
                    if let Some(record) = current.as_mut() {
                        for attr in tag.attributes().flatten() {
                            if attr.key.as_ref() == b"SystemTime" {
                                record.system_time = attr.unescape_value()?.into_owned();
                            }
                        }
                    }
                }
            }
            XmlEvent::Text(text) => {
                let value = text.unescape()?.into_owned();
                if let Some(record) = current.as_mut() {
                    if element == "EventID" {
                        record.id = value.parse().unwrap_or(0);
                    } else if element == "EventRecordID" {
                        record.record_id = value.parse().unwrap_or(0);
                    } else if !data_name.is_empty() {
                        record.fields.insert(data_name.clone(), value);
                    }
                }
            }
            XmlEvent::End(tag) => {
                let name = tag.name().as_ref().to_vec();
                if name.as_slice() == b"Event" {
                    if let Some(record) = current.take() {
                        if record.id != 0 {
                            records.push(record);
                        }
                    }
                } else if name.as_slice() == b"Data" {
                    data_name.clear();
                } else if name.as_slice() == b"EventID" || name.as_slice() == b"EventRecordID" {
                    element.clear();
                }
            }
            XmlEvent::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(records)
}

#[cfg(windows)]
fn normalize(channel: &ChannelSpec, raw: &RawEvent) -> Event {
    let process = first_field(
        &raw.fields,
        &[
            "ApplicationName",
            "AppName",
            "ProcessName",
            "NewProcessName",
            "ProviderName",
        ],
    );
    let pid = first_field(&raw.fields, &["ProcessId", "NewProcessId"])
        .and_then(|value| u32::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let mut event = Event::now(0, pid, event_name(raw.id), "eventlog");
    event.source = "eventlog".to_owned();
    event.provider = channel.provider.to_owned();
    event.event_id = raw.id;
    event.process = process.unwrap_or_default();
    event.params = serde_json::to_value(&raw.fields).unwrap_or_else(|_| serde_json::json!({}));
    event.metadata = serde_json::json!({"channel": channel.name, "event_id": raw.id, "record_id": raw.record_id});
    event
}

#[cfg(windows)]
fn correlate(
    raw: &RawEvent,
    event: &Event,
    now: u64,
    crashes: &mut HashMap<String, Vec<u64>>,
    brute_force: &mut HashMap<String, Vec<u64>>,
    threshold: usize,
    pipeline: &Pipeline,
) {
    if matches!(raw.id, 1000 | 1001 | 1002 | 1026) {
        let app = first_field(
            &raw.fields,
            &["AppName", "ApplicationName", "PackageFullName"],
        )
        .unwrap_or_else(|| "unknown-app".to_owned());
        let module = first_field(
            &raw.fields,
            &["FaultingModuleName", "FaultingApplicationPath"],
        )
        .unwrap_or_default();
        let key = format!("{app}|{module}");
        let values = crashes.entry(key.clone()).or_default();
        values.retain(|timestamp| now.saturating_sub(*timestamp) <= 600_000);
        values.push(now);
        if values.len() == threshold.max(2) {
            emit_detection(
                "RepeatedApplicationCrash",
                "high",
                &format!("{app} crashed {} times in 10 minutes", values.len()),
                event,
                pipeline,
            );
        }
    }
    if raw.id == 4625 {
        let source = first_field(&raw.fields, &["IpAddress", "WorkstationName"])
            .unwrap_or_else(|| "unknown-source".to_owned());
        let user = first_field(&raw.fields, &["TargetUserName", "AccountName"])
            .unwrap_or_else(|| "unknown-user".to_owned());
        let key = format!("{source}|{user}");
        let values = brute_force.entry(key).or_default();
        values.retain(|timestamp| now.saturating_sub(*timestamp) <= 300_000);
        values.push(now);
        if values.len() == threshold.max(3) {
            emit_detection(
                "BruteForceDetected",
                "high",
                &format!("Repeated authentication failures from {source} for {user}"),
                event,
                pipeline,
            );
        }
    }
    if matches!(raw.id, 1102 | 4719 | 4697 | 7045 | 5007 | 5013 | 4104) {
        let name = match raw.id {
            1102 => "SecurityLogCleared",
            4719 => "AuditPolicyChanged",
            4697 | 7045 => "ServiceInstalled",
            5007 | 5013 => "DefenderConfigurationChanged",
            4104 => "PowerShellScriptBlock",
            _ => "WindowsSecurityEvent",
        };
        emit_detection(
            name,
            "high",
            "Important Windows audit event",
            event,
            pipeline,
        );
    }
}

#[cfg(windows)]
fn emit_detection(
    name: &str,
    severity: &str,
    description: &str,
    evidence: &Event,
    pipeline: &Pipeline,
) {
    let mut detection = Event::now(0, evidence.pid, name, "detection");
    detection.source = "eventlog-correlator".to_owned();
    detection.provider = evidence.provider.clone();
    detection.process = evidence.process.clone();
    detection.params =
        serde_json::json!({"evidence_event_id": evidence.event_id, "description": description});
    detection.metadata = serde_json::json!({"rule.name": name, "detection.severity": severity, "detection.description": description});
    let _ = pipeline.try_submit(detection);
}

#[cfg(windows)]
fn first_field(fields: &HashMap<String, String>, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| fields.get(*name).filter(|value| !value.is_empty()).cloned())
}

#[cfg(windows)]
fn event_name(id: u32) -> String {
    match id {
        1000 => "ApplicationError",
        1001 => "WindowsErrorReporting",
        1002 => "ApplicationHang",
        1026 => "DotNetUnhandledException",
        4625 => "LogonFailure",
        4740 => "AccountLockout",
        1102 => "SecurityLogCleared",
        4719 => "AuditPolicyChanged",
        4688 => "ProcessCreated",
        4697 | 7045 => "ServiceInstalled",
        4104 => "PowerShellScriptBlock",
        _ => "WindowsEvent",
    }
    .to_owned()
}

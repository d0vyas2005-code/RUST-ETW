//! Native Windows ETW collectors.
//!
//! The callbacks only decode a small set of fields and try to enqueue a flat
//! event. They never perform database, YARA, HTTP, or blocking work.

use crate::{event::Event, pipeline::Pipeline};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(windows)]
use ferrisetw::{
    EventRecord,
    parser::Parser,
    provider::{Provider, kernel_providers},
    schema_locator::SchemaLocator,
    trace::{KernelTrace, UserTrace},
};

#[cfg(windows)]
use std::thread;

#[cfg(windows)]
static PROCESS_NAMES: OnceLock<Mutex<HashMap<u32, String>>> = OnceLock::new();
#[cfg(windows)]
static ETW_STARTS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static ETW_ERRORS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static ETW_RETRIES: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
pub const STATUS: &str = "native ferrisetw ETW collectors configured; Administrator required";
#[cfg(not(windows))]
pub const STATUS: &str = "unsupported platform";

pub fn health() -> serde_json::Value {
    #[cfg(windows)]
    return serde_json::json!({
        "start_attempts": ETW_STARTS.load(Ordering::Relaxed),
        "errors": ETW_ERRORS.load(Ordering::Relaxed),
        "retries": ETW_RETRIES.load(Ordering::Relaxed),
    });
    #[cfg(not(windows))]
    serde_json::json!({"start_attempts": 0, "errors": 0, "retries": 0})
}

#[cfg(windows)]
fn session_name(prefix: &str, attempt: u64) -> String {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{prefix}-{}-{stamp}-{attempt}", std::process::id())
}

pub fn start(pipeline: Arc<Pipeline>) {
    #[cfg(windows)]
    start_windows(pipeline);
    #[cfg(not(windows))]
    let _ = pipeline;
}

#[cfg(windows)]
fn start_windows(pipeline: Arc<Pipeline>) {
    refresh_process_inventory();
    thread::spawn(|| {
        loop {
            thread::sleep(std::time::Duration::from_secs(30));
            refresh_process_inventory();
        }
    });
    let kernel_source = pipeline.clone();
    thread::spawn(move || {
        let mut attempt = 0u64;
        loop {
            attempt += 1;
            let process_pipeline = kernel_source.clone();
            let file_pipeline = kernel_source.clone();
            let network_pipeline = kernel_source.clone();
            let image_pipeline = kernel_source.clone();
            let process = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
                .add_callback(move |record, schema| {
                    process_callback(record, schema, &process_pipeline)
                })
                .build();
            let file = Provider::kernel(&kernel_providers::FILE_IO_PROVIDER)
                .add_callback(move |record, schema| file_callback(record, schema, &file_pipeline))
                .build();
            let network = Provider::kernel(&kernel_providers::TCP_IP_PROVIDER)
                .add_callback(move |record, schema| {
                    network_callback(record, schema, &network_pipeline)
                })
                .build();
            let image = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER)
                .add_callback(move |record, schema| image_callback(record, schema, &image_pipeline))
                .build();
            ETW_STARTS.fetch_add(1, Ordering::Relaxed);
            match KernelTrace::new()
                .named(session_name("VAJRA-Kernel", attempt))
                .enable(process)
                .enable(file)
                .enable(network)
                .enable(image)
                .start_and_process()
            {
                Ok(_trace) => {
                    tracing::info!("VAJRA native Kernel ETW trace started");
                    loop {
                        thread::park();
                    }
                }
                Err(error) => {
                    ETW_ERRORS.fetch_add(1, Ordering::Relaxed);
                    ETW_RETRIES.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(
                        ?error,
                        "unable to start VAJRA Kernel ETW trace; retrying in 30 seconds"
                    );
                    thread::sleep(std::time::Duration::from_secs(30));
                }
            }
        }
    });

    let http_pipeline = pipeline.clone();
    thread::spawn(move || start_http_trace(http_pipeline));

    let dns_source = pipeline.clone();
    thread::spawn(move || {
        let mut attempt = 0u64;
        loop {
            attempt += 1;
            let dns_pipeline = dns_source.clone();
            // DNS payload schemas vary by Windows build, so fields are parsed opportunistically.
            let dns = Provider::by_guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d")
                .add_callback(move |record, schema| dns_callback(record, schema, &dns_pipeline))
                .build();
            ETW_STARTS.fetch_add(1, Ordering::Relaxed);
            match UserTrace::new()
                .named(session_name("VAJRA-DNS", attempt))
                .enable(dns)
                .start_and_process()
            {
                Ok(_trace) => {
                    tracing::info!("VAJRA native DNS ETW trace started");
                    loop {
                        thread::park();
                    }
                }
                Err(error) => {
                    ETW_ERRORS.fetch_add(1, Ordering::Relaxed);
                    ETW_RETRIES.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(
                        ?error,
                        "unable to start VAJRA DNS ETW trace; retrying in 30 seconds"
                    );
                    thread::sleep(std::time::Duration::from_secs(30));
                }
            }
        }
    });
}

#[cfg(windows)]
fn start_http_trace(pipeline: Arc<Pipeline>) {
    let mut attempt = 0u64;
    loop {
        attempt += 1;
        let wininet_pipeline = pipeline.clone();
        let wininet = Provider::by_guid("432a16ec-822e-406b-a411-cbcd0cd72ca9")
            .add_callback(move |record, schema| {
                http_callback(
                    record,
                    schema,
                    &wininet_pipeline,
                    "Microsoft-Windows-WinINet",
                )
            })
            .build();
        let winhttp_pipeline = pipeline.clone();
        let winhttp = Provider::by_guid("7d44233d-ed32-4e94-b130-d680f489375a")
            .add_callback(move |record, schema| {
                http_callback(
                    record,
                    schema,
                    &winhttp_pipeline,
                    "Microsoft-Windows-WinHttp",
                )
            })
            .build();
        let webio_pipeline = pipeline.clone();
        let webio = Provider::by_guid("50b3e73e-9370-461d-bb9f-26f32d6988d4")
            .add_callback(move |record, schema| {
                http_callback(record, schema, &webio_pipeline, "Microsoft-Windows-WebIO")
            })
            .build();
        ETW_STARTS.fetch_add(1, Ordering::Relaxed);
        match UserTrace::new()
            .named(session_name("VAJRA-HTTP", attempt))
            .enable(wininet)
            .enable(winhttp)
            .enable(webio)
            .start_and_process()
        {
            Ok(_trace) => {
                tracing::info!("VAJRA native WinINet/WinHTTP/WebIO ETW trace started");
                loop {
                    thread::park();
                }
            }
            Err(error) => {
                ETW_ERRORS.fetch_add(1, Ordering::Relaxed);
                ETW_RETRIES.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    ?error,
                    "unable to start VAJRA HTTP ETW trace; retrying in 30 seconds"
                );
                thread::sleep(std::time::Duration::from_secs(30));
            }
        }
    }
}

#[cfg(windows)]
fn http_callback(
    record: &EventRecord,
    locator: &SchemaLocator,
    pipeline: &Pipeline,
    provider: &str,
) {
    let Some(schema) = locator.event_schema(record).ok() else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let url = ["Url", "URL", "RequestUrl", "Uri", "UriString"]
        .iter()
        .find_map(|name| parse_string(&parser, name))
        .unwrap_or_default();
    if url.is_empty() {
        return;
    }
    let process = PROCESS_NAMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|names| names.get(&record.process_id()).cloned())
        .unwrap_or_default();
    let method = ["Method", "HttpMethod", "Verb"]
        .iter()
        .find_map(|name| parse_string(&parser, name))
        .unwrap_or_default();
    let headers = ["Headers", "RequestHeaders"]
        .iter()
        .find_map(|name| parse_string(&parser, name))
        .unwrap_or_default();
    let mut event = Event::now(0, record.process_id(), "HttpRequest", "net");
    event.source = "etw".to_owned();
    event.provider = provider.to_owned();
    event.event_id = record.event_id() as u32;
    event.process = process;
    event.params = serde_json::json!({"url": url, "method": method, "headers": headers, "url_source": "http-stack"});
    let _ = pipeline.try_submit(event);
}

#[cfg(windows)]
fn image_callback(record: &EventRecord, locator: &SchemaLocator, pipeline: &Pipeline) {
    let Some(schema) = locator.event_schema(record).ok() else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let path = parse_string(&parser, "FileName").unwrap_or_default();
    if path.is_empty() {
        return;
    }
    let pid = parse_u32(&parser, "ProcessID")
        .or_else(|| parse_u32(&parser, "ProcessId"))
        .unwrap_or(record.process_id());
    let process = PROCESS_NAMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|names| names.get(&pid).cloned())
        .unwrap_or_default();
    let mut event = Event::now(0, pid, "ModuleLoaded", "process");
    event.source = "etw".to_owned();
    event.provider = "Microsoft-Windows-Kernel-Image".to_owned();
    event.event_id = record.event_id() as u32;
    event.process = process;
    event.params = serde_json::json!({"image": path});
    let _ = pipeline.try_submit(event);
}

#[cfg(windows)]
fn refresh_process_inventory() {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return;
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut names = HashMap::new();
    unsafe {
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|value| *value == 0)
                    .unwrap_or(entry.szExeFile.len());
                names.insert(
                    entry.th32ProcessID,
                    String::from_utf16_lossy(&entry.szExeFile[..end]),
                );
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    if let Ok(mut current) = PROCESS_NAMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        *current = names;
    }
}

#[cfg(windows)]
pub fn process_inventory() -> Vec<serde_json::Value> {
    PROCESS_NAMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map(|names| {
            names
                .iter()
                .map(|(pid, image)| serde_json::json!({"pid": pid, "image": image}))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(not(windows))]
pub fn process_inventory() -> Vec<serde_json::Value> {
    Vec::new()
}

#[cfg(windows)]
fn process_callback(record: &EventRecord, locator: &SchemaLocator, pipeline: &Pipeline) {
    // Kernel process provider start/stop events are commonly IDs 1 and 2.
    if !matches!(record.event_id(), 1 | 2) {
        return;
    }
    let Some(schema) = locator.event_schema(record).ok() else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let pid = parse_u32(&parser, "ProcessID").unwrap_or(record.process_id());
    let parent = parse_u32(&parser, "ParentProcessID").unwrap_or(0);
    let image = parse_string(&parser, "ImageName").unwrap_or_default();
    let command_line = parse_string(&parser, "CommandLine").unwrap_or_default();
    let name = if record.event_id() == 1 {
        "ProcessCreated"
    } else {
        "ProcessTerminated"
    };
    if let Ok(mut names) = PROCESS_NAMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        if record.event_id() == 1 && !image.is_empty() {
            names.insert(pid, image.clone());
        } else if record.event_id() == 2 {
            names.remove(&pid);
        }
    }
    let mut event = Event::now(0, pid, name, "process");
    event.source = "etw".to_owned();
    event.provider = "Microsoft-Windows-Kernel-Process".to_owned();
    event.event_id = record.event_id() as u32;
    event.process = image.clone();
    event.params =
        serde_json::json!({"image": image, "parent_pid": parent, "command_line": command_line});
    let _ = pipeline.try_submit(event);
}

#[cfg(windows)]
fn file_callback(record: &EventRecord, locator: &SchemaLocator, pipeline: &Pipeline) {
    let Some(schema) = locator.event_schema(record).ok() else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let path = parse_string(&parser, "FileName")
        .or_else(|| parse_string(&parser, "FilePath"))
        .unwrap_or_default();
    if path.is_empty() {
        return;
    }
    let name = match record.event_id() {
        10 => "FileCreate",
        11 => "FileCleanup",
        12 => "FileClose",
        13 => "FileRead",
        14 => "FileWrite",
        _ => "FileIO",
    };
    let mut event = Event::now(0, record.process_id(), name, "file");
    event.source = "etw".to_owned();
    event.provider = "Microsoft-Windows-Kernel-File".to_owned();
    event.event_id = record.event_id() as u32;
    event.params = serde_json::json!({"file_path": path});
    let _ = pipeline.try_submit(event);
}

#[cfg(windows)]
fn network_callback(record: &EventRecord, locator: &SchemaLocator, pipeline: &Pipeline) {
    let Some(schema) = locator.event_schema(record).ok() else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let remote_ip = parse_string(&parser, "daddr")
        .or_else(|| parse_string(&parser, "DestinationAddress"))
        .unwrap_or_default();
    let remote_port = parse_u32(&parser, "dport")
        .or_else(|| parse_u32(&parser, "DestinationPort"))
        .unwrap_or(0);
    let local_ip = parse_string(&parser, "saddr")
        .or_else(|| parse_string(&parser, "SourceAddress"))
        .unwrap_or_default();
    if remote_ip.is_empty() && remote_port == 0 {
        return;
    }
    let mut event = Event::now(0, record.process_id(), "NetworkConnection", "net");
    event.source = "etw".to_owned();
    event.provider = "Microsoft-Windows-Kernel-Network".to_owned();
    event.event_id = record.event_id() as u32;
    event.params = serde_json::json!({"remote_ip": remote_ip, "remote_port": remote_port, "local_ip": local_ip, "protocol": "tcp"});
    let _ = pipeline.try_submit(event);
}

#[cfg(windows)]
fn dns_callback(record: &EventRecord, locator: &SchemaLocator, pipeline: &Pipeline) {
    let Some(schema) = locator.event_schema(record).ok() else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let domain = parse_string(&parser, "QueryName").unwrap_or_default();
    if domain.is_empty() {
        return;
    }
    let results = parse_string(&parser, "QueryResults").unwrap_or_default();
    let mut event = Event::now(0, record.process_id(), "DnsQuery", "net");
    event.source = "etw".to_owned();
    event.provider = "Microsoft-Windows-DNS-Client".to_owned();
    event.event_id = record.event_id() as u32;
    event.params = serde_json::json!({"domain": domain, "results": results, "url_source": "dns"});
    let _ = pipeline.try_submit(event);
}

#[cfg(windows)]
fn parse_string(parser: &Parser<'_, '_>, name: &str) -> Option<String> {
    parser.try_parse::<String>(name).ok()
}

#[cfg(windows)]
fn parse_u32(parser: &Parser<'_, '_>, name: &str) -> Option<u32> {
    parser.try_parse::<u32>(name).ok()
}

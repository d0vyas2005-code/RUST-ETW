//! Asynchronous Rust-native YARA-X scanning.
//!
//! Scanning is deliberately downstream of telemetry ingestion. ETW and Event
//! Log callbacks only enqueue a path; worker threads perform file I/O and
//! matching, then return an audit event to the normal pipeline.

use crate::event::Event;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
};
use yara_x::{Compiler, Rules, Scanner};

#[derive(Clone, Debug, serde::Deserialize)]
pub struct YaraConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_rule_dir", rename = "rule-dir")]
    pub rule_dir: PathBuf,
    #[serde(default = "default_workers")]
    pub workers: usize,
    #[serde(default = "default_max_file_bytes", rename = "max-file-bytes")]
    pub max_file_bytes: u64,
}

fn default_enabled() -> bool {
    true
}
fn default_rule_dir() -> PathBuf {
    PathBuf::from("rules/yara")
}
fn default_workers() -> usize {
    2
}
fn default_max_file_bytes() -> u64 {
    64 * 1024 * 1024
}

impl Default for YaraConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            rule_dir: default_rule_dir(),
            workers: default_workers(),
            max_file_bytes: default_max_file_bytes(),
        }
    }
}

struct Job {
    pid: u32,
    process: String,
    path: PathBuf,
}

#[derive(Debug)]
pub struct YaraMatch {
    pub pid: u32,
    pub process: String,
    pub path: PathBuf,
    pub rules: Vec<String>,
}

pub struct YaraEngine {
    jobs: mpsc::SyncSender<Job>,
    seen: Mutex<HashSet<PathBuf>>,
    pub rule_count: usize,
}

impl YaraEngine {
    pub fn start(
        config: YaraConfig,
    ) -> anyhow::Result<(Option<Arc<Self>>, mpsc::Receiver<YaraMatch>)> {
        let results = mpsc::channel();
        if !config.enabled {
            return Ok((None, results.1));
        }
        let rule_dir = config.rule_dir.clone();
        let compiler_thread = thread::Builder::new()
            .name("vajra-yara-compiler".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || compile_rules(&rule_dir))
            .map_err(|error| anyhow::anyhow!("unable to start YARA compiler: {error}"))?;
        let rules = Arc::new(
            compiler_thread
                .join()
                .map_err(|_| anyhow::anyhow!("YARA compiler thread panicked"))??,
        );
        let (jobs, receiver) = mpsc::sync_channel::<Job>(1024);
        let receiver = Arc::new(Mutex::new(receiver));
        let workers = config.workers.clamp(1, 8);
        let result_sender = results.0;
        for _ in 0..workers {
            let receiver = receiver.clone();
            let rules = rules.clone();
            let result_sender = result_sender.clone();
            let max_file_bytes = config.max_file_bytes;
            thread::spawn(move || {
                loop {
                    let job = match receiver.lock().ok().and_then(|rx| rx.recv().ok()) {
                        Some(job) => job,
                        None => return,
                    };
                    if let Some(found) = scan_job(&rules, &job, max_file_bytes) {
                        let _ = result_sender.send(found);
                    }
                }
            });
        }
        drop(result_sender);
        let engine = Arc::new(Self {
            jobs,
            seen: Mutex::new(HashSet::new()),
            rule_count: rules.iter().count(),
        });
        Ok((Some(engine), results.1))
    }

    pub fn submit(&self, event: &Event) {
        if !matches!(
            event.name.as_str(),
            "ProcessCreated" | "ModuleLoaded" | "FileCreate" | "FileIO"
        ) {
            return;
        }
        let path = event
            .params
            .get("image")
            .and_then(|value| value.as_str())
            .or_else(|| {
                event
                    .params
                    .get("file_path")
                    .and_then(|value| value.as_str())
            })
            .map(PathBuf::from);
        let Some(path) = path else { return };
        if !is_scan_candidate(&path) {
            return;
        }
        if let Ok(mut seen) = self.seen.lock() {
            if seen.len() > 8192 {
                seen.clear();
            }
            if !seen.insert(path.clone()) {
                return;
            }
        }
        let _ = self.jobs.try_send(Job {
            pid: event.pid,
            process: event.process.clone(),
            path,
        });
    }
}

pub fn start_dispatcher(
    receiver: mpsc::Receiver<YaraMatch>,
    pipeline: Arc<crate::pipeline::Pipeline>,
) {
    thread::spawn(move || {
        while let Ok(result) = receiver.recv() {
            let names = result.rules.clone();
            let mut event = Event::now(0, result.pid, "YaraMatch", "detection");
            event.source = "yara-x".to_owned();
            event.provider = "yara-x".to_owned();
            event.process = result.process;
            event.params = serde_json::json!({
                "path": result.path,
                "matches": names,
            });
            event.metadata = serde_json::json!({
                "yara.matches": result.rules,
                "rule.name": "YaraMatch",
                "detection.severity": "high",
            });
            let _ = pipeline.try_submit(event);
        }
    });
}

fn compile_rules(dir: &Path) -> anyhow::Result<Rules> {
    let mut files = Vec::new();
    collect_rule_files(dir, &mut files)?;
    if files.is_empty() {
        anyhow::bail!("no .yar/.yara files found in {}", dir.display());
    }
    let mut compiler = Compiler::new();
    for path in files {
        let source = fs::read_to_string(&path)?;
        compiler
            .add_source(source.as_str())
            .map_err(|error| anyhow::anyhow!("{}: {error}", path.display()))?;
    }
    Ok(compiler.build())
}

fn collect_rule_files(dir: &Path, output: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rule_files(&path, output)?;
        } else if matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("yar" | "yara")
        ) {
            output.push(path);
        }
    }
    output.sort();
    Ok(())
}

fn is_scan_candidate(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|value| value.to_str())
            .map(|value| value.to_ascii_lowercase())
            .as_deref(),
        Some("exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "com" | "ps1" | "vbs" | "js")
    )
}

fn scan_job(rules: &Rules, job: &Job, max_file_bytes: u64) -> Option<YaraMatch> {
    let metadata = fs::metadata(&job.path).ok()?;
    if !metadata.is_file() || metadata.len() > max_file_bytes {
        return None;
    }
    let mut scanner = Scanner::new(rules);
    let results = scanner.scan_file(&job.path).ok()?;
    let rules = results
        .matching_rules()
        .map(|rule| rule.identifier().to_owned())
        .collect::<Vec<_>>();
    (!rules.is_empty()).then(|| YaraMatch {
        pid: job.pid,
        process: job.process.clone(),
        path: job.path.clone(),
        rules,
    })
}

use crate::{behavior::BehaviorConfig, yara::YaraConfig};
use serde::Deserialize;
use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub dashboard: DashboardConfig,
    #[serde(default)]
    pub eventlog: EventLogConfig,
    #[serde(default)]
    pub yara: YaraConfig,
    #[serde(default)]
    pub behavior: BehaviorConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EventLogConfig {
    #[serde(default = "default_eventlog_enabled")]
    pub enabled: bool,
    #[allow(dead_code)]
    #[serde(default = "default_eventlog_poll_ms", rename = "poll-interval-ms")]
    pub poll_interval_ms: u64,
    #[allow(dead_code)]
    #[serde(default = "default_eventlog_max_events", rename = "max-events")]
    pub max_events: u32,
    #[serde(default = "default_eventlog_threshold")]
    pub threshold: usize,
    #[serde(default = "default_eventlog_bookmark_dir", rename = "bookmark-dir")]
    pub bookmark_dir: PathBuf,
}

fn default_eventlog_enabled() -> bool {
    true
}
fn default_eventlog_poll_ms() -> u64 {
    2000
}
fn default_eventlog_max_events() -> u32 {
    128
}
fn default_eventlog_threshold() -> usize {
    5
}
fn default_eventlog_bookmark_dir() -> PathBuf {
    PathBuf::from("vajra-eventlog-bookmarks")
}

impl Default for EventLogConfig {
    fn default() -> Self {
        Self {
            enabled: default_eventlog_enabled(),
            poll_interval_ms: default_eventlog_poll_ms(),
            max_events: default_eventlog_max_events(),
            threshold: default_eventlog_threshold(),
            bookmark_dir: default_eventlog_bookmark_dir(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DashboardConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_static_dir", rename = "static-dir")]
    pub static_dir: PathBuf,
    #[serde(default = "default_db", rename = "db-path")]
    pub db_path: PathBuf,
    #[serde(default = "default_channel", rename = "persist-channel-size")]
    pub persist_channel_size: usize,
}

fn default_bind() -> String {
    "127.0.0.1".to_owned()
}
fn default_port() -> u16 {
    9091
}
fn default_static_dir() -> PathBuf {
    PathBuf::from("dashboard")
}
fn default_db() -> PathBuf {
    PathBuf::from("vajra-rust-events.db")
}
fn default_channel() -> usize {
    65_536
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            port: default_port(),
            static_dir: default_static_dir(),
            db_path: default_db(),
            persist_channel_size: default_channel(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dashboard: DashboardConfig::default(),
            eventlog: EventLogConfig::default(),
            yara: YaraConfig::default(),
            behavior: BehaviorConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path)?;
        let mut cfg: Self = serde_yaml::from_str(&text)?;
        // Resolve all Rust-owned relative paths beside the YAML profile. This
        // makes launching from a service, a shortcut, or another working
        // directory behave identically.
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if cfg.dashboard.db_path.is_relative() {
            cfg.dashboard.db_path = base.join(&cfg.dashboard.db_path);
        }
        if cfg.dashboard.static_dir.is_relative() {
            cfg.dashboard.static_dir = base.join(&cfg.dashboard.static_dir);
        }
        if cfg.eventlog.bookmark_dir.is_relative() {
            cfg.eventlog.bookmark_dir = base.join(&cfg.eventlog.bookmark_dir);
        }
        if cfg.yara.rule_dir.is_relative() {
            cfg.yara.rule_dir = base.join(&cfg.yara.rule_dir);
        }
        if cfg.behavior.rule_dir.is_relative() {
            cfg.behavior.rule_dir = base.join(&cfg.behavior.rule_dir);
        }
        let ip: IpAddr = cfg.dashboard.bind.parse()?;
        if !ip.is_loopback() {
            anyhow::bail!("Rust migration sensor currently permits loopback dashboard binds only");
        }
        Ok(cfg)
    }
}

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Stable, bounded event shape shared with the future VAJRA Rust API.
/// Keep this deliberately flat: expensive process trees and raw ETW payloads
/// remain out of the hot path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    #[serde(rename = "timestamp")]
    pub timestamp_ms: u64,
    pub pid: u32,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub event_id: u32,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

impl Event {
    pub fn now(seq: u64, pid: u32, name: impl Into<String>, category: impl Into<String>) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Self {
            seq,
            timestamp_ms,
            pid,
            source: "fixture".to_owned(),
            provider: String::new(),
            event_id: 0,
            name: name.into(),
            category: category.into(),
            process: String::new(),
            params: serde_json::json!({}),
            metadata: serde_json::json!({}),
        }
    }
}

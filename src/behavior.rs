//! Small YAML-driven stateful behavior correlator.
//! It is intentionally audit-only: matches produce evidence events only.

use crate::event::Event;
use serde::Deserialize;
use std::{collections::HashMap, fs, path::Path, sync::Mutex};

#[derive(Clone, Debug, Deserialize)]
pub struct BehaviorConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_rule_dir", rename = "rule-dir")]
    pub rule_dir: std::path::PathBuf,
}
fn default_enabled() -> bool {
    true
}
fn default_rule_dir() -> std::path::PathBuf {
    "rules/behavior".into()
}
impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rule_dir: default_rule_dir(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct RuleDefinition {
    id: String,
    name: String,
    #[serde(default = "default_timeframe")]
    timeframe_seconds: u64,
    conditions: Vec<ConditionDefinition>,
}
fn default_timeframe() -> u64 {
    60
}

#[derive(Clone, Debug, Deserialize)]
struct ConditionDefinition {
    sequence: Vec<SequenceStep>,
}

#[derive(Clone, Debug, Deserialize)]
struct SequenceStep {
    event_type: String,
    #[serde(default = "default_threshold")]
    threshold: usize,
    #[serde(default)]
    image_ends_with: Option<String>,
}
fn default_threshold() -> usize {
    1
}

#[derive(Default)]
struct RuleState {
    first_events: HashMap<String, Vec<u64>>,
}

pub struct BehaviorEngine {
    rules: Vec<RuleDefinition>,
    state: Mutex<HashMap<String, RuleState>>,
}

impl BehaviorEngine {
    pub fn load(config: &BehaviorConfig) -> anyhow::Result<Option<Self>> {
        if !config.enabled || !config.rule_dir.exists() {
            return Ok(None);
        }
        let mut rules = Vec::new();
        for entry in fs::read_dir(&config.rule_dir)? {
            let path = entry?.path();
            if matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("yaml" | "yml")
            ) {
                let source = fs::read_to_string(&path)?;
                let mut loaded: Vec<RuleDefinition> = match serde_yaml::from_str(&source) {
                    Ok(list) => list,
                    Err(_) => vec![
                        serde_yaml::from_str(&source)
                            .map_err(|error| anyhow::anyhow!("{}: {error}", path.display()))?,
                    ],
                };
                rules.append(&mut loaded);
            }
        }
        Ok((!rules.is_empty()).then(|| Self {
            rules,
            state: Mutex::new(HashMap::new()),
        }))
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn evaluate(&self, event: &Event) -> Vec<Event> {
        if event.category == "detection" {
            return Vec::new();
        }
        let mut detections = Vec::new();
        let Ok(mut state) = self.state.lock() else {
            return detections;
        };
        for rule in &self.rules {
            for (condition_index, condition) in rule.conditions.iter().enumerate() {
                if condition.sequence.len() < 2 {
                    continue;
                }
                let state_key = format!("{}:{}", rule.id, condition_index);
                let rule_state = state.entry(state_key).or_default();
                let key = correlation_key(event);
                let now = event.timestamp_ms;
                let window = rule.timeframe_seconds.saturating_mul(1000);
                let first = &condition.sequence[0];
                let second = &condition.sequence[1];
                let second_matches = event_matches(event, second);
                // Authentication events often have no useful process PID,
                // while the later process event does. Permit correlation over
                // the rule's recent state when the normalized identity key
                // changes, while still preferring an exact key match.
                let prior_any = second_matches
                    .then(|| {
                        rule_state
                            .first_events
                            .values()
                            .map(|values| {
                                values
                                    .iter()
                                    .filter(|timestamp| now.saturating_sub(**timestamp) <= window)
                                    .count()
                            })
                            .max()
                            .unwrap_or(0)
                    })
                    .unwrap_or(0);
                let times = rule_state.first_events.entry(key.clone()).or_default();
                times.retain(|timestamp| now.saturating_sub(*timestamp) <= window);
                if event_matches(event, first) {
                    times.push(now);
                } else if second_matches
                    && (times.len() >= first.threshold.max(1)
                        || prior_any >= first.threshold.max(1))
                {
                    let mut detection = Event::now(0, event.pid, rule.name.clone(), "detection");
                    detection.source = "behavior-engine".to_owned();
                    detection.provider = "yaml-behavior-rule".to_owned();
                    detection.process = event.process.clone();
                    detection.params = serde_json::json!({
                        "rule_id": rule.id,
                        "evidence_event": event.name,
                        "correlation_key": key,
                        "timeframe_seconds": rule.timeframe_seconds,
                    });
                    detection.metadata = serde_json::json!({
                        "rule.name": rule.name,
                        "rule.id": rule.id,
                        "detection.severity": "high",
                    });
                    detections.push(detection);
                    times.clear();
                }
            }
        }
        detections
    }
}

fn correlation_key(event: &Event) -> String {
    event
        .params
        .get("TargetUserName")
        .and_then(|value| value.as_str())
        .or_else(|| {
            event
                .params
                .get("AccountName")
                .and_then(|value| value.as_str())
        })
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("pid:{}", event.pid))
}

fn event_matches(event: &Event, step: &SequenceStep) -> bool {
    let type_matches = match step.event_type.as_str() {
        "Security_4625" => event.event_id == 4625 || event.name == "LogonFailure",
        "Process_Creation" => matches!(event.name.as_str(), "ProcessCreated" | "ProcessCreation"),
        other => event.name == other || event.provider.contains(other),
    };
    if !type_matches {
        return false;
    }
    step.image_ends_with
        .as_ref()
        .map(|suffix| {
            event
                .process
                .to_ascii_lowercase()
                .ends_with(&suffix.to_ascii_lowercase())
                || event
                    .params
                    .get("image")
                    .and_then(|value| value.as_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .ends_with(&suffix.to_ascii_lowercase())
                || event
                    .params
                    .get("NewProcessName")
                    .and_then(|value| value.as_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .ends_with(&suffix.to_ascii_lowercase())
        })
        .unwrap_or(true)
}

#[allow(dead_code)]
fn _rule_dir_is_path(_: &Path) {}

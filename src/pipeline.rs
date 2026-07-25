use crate::{behavior::BehaviorEngine, event::Event, yara::YaraEngine};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::mpsc;

/// The only ingestion boundary ETW/YARA adapters may use. `try_submit` never
/// blocks the Windows ETW callback; saturation is observable by the caller and
/// will later be exposed as a drop counter in /api/stats.
pub struct Pipeline {
    next_seq: AtomicU64,
    sender: mpsc::Sender<Event>,
    behavior: Option<Arc<BehaviorEngine>>,
    yara: Option<Arc<YaraEngine>>,
    submitted: AtomicU64,
    dropped: AtomicU64,
}

impl Pipeline {
    pub fn new(
        sender: mpsc::Sender<Event>,
        behavior: Option<Arc<BehaviorEngine>>,
        yara: Option<Arc<YaraEngine>>,
    ) -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            sender,
            behavior,
            yara,
            submitted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn try_submit(&self, mut event: Event) -> Result<(), mpsc::error::TrySendError<Event>> {
        if event.seq == 0 {
            event.seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(yara) = &self.yara {
            yara.submit(&event);
        }
        let behavior_events = self
            .behavior
            .as_ref()
            .map(|engine| engine.evaluate(&event))
            .unwrap_or_default();
        let result = self.sender.try_send(event);
        if result.is_ok() {
            self.submitted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        for mut detection in behavior_events {
            if detection.seq == 0 {
                detection.seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            }
            if self.sender.try_send(detection).is_ok() {
                self.submitted.fetch_add(1, Ordering::Relaxed);
            } else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        result
    }

    pub fn counters(&self) -> (u64, u64) {
        (
            self.submitted.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        )
    }
}

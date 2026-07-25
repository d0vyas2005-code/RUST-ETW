use crate::event::Event;
use rusqlite::{Connection, params};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{broadcast, mpsc};

#[derive(Clone, Debug, Default)]
pub struct StoreSummary {
    pub total: u64,
    pub by_category: std::collections::BTreeMap<String, u64>,
}

#[derive(Clone)]
pub struct Store {
    path: Arc<PathBuf>,
    live: broadcast::Sender<Event>,
}

fn select_database_path(path: PathBuf) -> anyhow::Result<PathBuf> {
    if !path.exists() {
        return Ok(path);
    }
    let connection = Connection::open(&path)?;
    let mut statement = connection.prepare("PRAGMA table_info(events)")?;
    let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
    let mut has_timestamp = false;
    let mut has_source = false;
    let mut has_events_table = false;
    for column in columns {
        let column = column?;
        has_events_table = true;
        if column == "timestamp_ms" {
            has_timestamp = true;
        }
        if column == "source" {
            has_source = true;
        }
    }
    if has_events_table && !(has_timestamp && has_source) {
        let fallback = path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("vajra-rust-events-v2.db");
        tracing::warn!(original = %path.display(), fallback = %fallback.display(),
            "database belongs to a different Vajra schema; using a separate Rust database");
        return Ok(fallback);
    }
    Ok(path)
}

impl Store {
    pub fn open(
        path: PathBuf,
        channel_capacity: usize,
    ) -> anyhow::Result<(Self, mpsc::Sender<Event>)> {
        let path = select_database_path(path)?;
        let connection = Connection::open(&path)?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS events (
              seq INTEGER PRIMARY KEY, timestamp_ms INTEGER NOT NULL, pid INTEGER NOT NULL,
              source TEXT NOT NULL, provider TEXT NOT NULL, event_id INTEGER NOT NULL,
              name TEXT NOT NULL, category TEXT NOT NULL, process TEXT NOT NULL,
              params TEXT NOT NULL, metadata TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_timestamp_idx ON events(timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS events_category_idx ON events(category, timestamp_ms DESC);",
        )?;
        drop(connection);

        let (live, _) = broadcast::channel(1024);
        let (tx, mut rx) = mpsc::channel::<Event>(channel_capacity.clamp(64, 65_536));
        let writer_path = path.clone();
        let writer_live = live.clone();
        tokio::task::spawn_blocking(move || {
            let Ok(db) = Connection::open(writer_path) else {
                return;
            };
            while let Some(event) = rx.blocking_recv() {
                let params =
                    serde_json::to_string(&event.params).unwrap_or_else(|_| "{}".to_owned());
                let metadata =
                    serde_json::to_string(&event.metadata).unwrap_or_else(|_| "{}".to_owned());
                if db.execute("INSERT OR REPLACE INTO events (seq,timestamp_ms,pid,source,provider,event_id,name,category,process,params,metadata) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    params![event.seq as i64, event.timestamp_ms as i64, event.pid, event.source, event.provider, event.event_id, event.name, event.category, event.process, params, metadata]).is_ok() {
                    let _ = writer_live.send(event);
                }
            }
        });
        Ok((
            Self {
                path: Arc::new(path),
                live,
            },
            tx,
        ))
    }

    pub fn summary(&self) -> anyhow::Result<StoreSummary> {
        let db = Connection::open(self.path.as_ref())?;
        let total = db.query_row("SELECT COUNT(*) FROM events", [], |row| {
            row.get::<_, i64>(0)
        })?;
        let mut by_category = std::collections::BTreeMap::new();
        let mut statement =
            db.prepare("SELECT category, COUNT(*) FROM events GROUP BY category")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (category, count) = row?;
            by_category.insert(category, count.max(0) as u64);
        }
        Ok(StoreSummary {
            total: total.max(0) as u64,
            by_category,
        })
    }

    pub fn recent(
        &self,
        limit: u32,
        offset: u32,
        category: Option<&str>,
    ) -> anyhow::Result<Vec<Event>> {
        let db = Connection::open(self.path.as_ref())?;
        let mut events = Vec::new();
        let sql = if category.is_some() {
            "SELECT seq,timestamp_ms,pid,source,provider,event_id,name,category,process,params,metadata FROM events WHERE category=?1 ORDER BY seq DESC LIMIT ?2 OFFSET ?3"
        } else {
            "SELECT seq,timestamp_ms,pid,source,provider,event_id,name,category,process,params,metadata FROM events ORDER BY seq DESC LIMIT ?1 OFFSET ?2"
        };
        let mut statement = db.prepare(sql)?;
        let mut rows = if let Some(category) = category {
            statement.query(params![category, limit.min(1000), offset])?
        } else {
            statement.query(params![limit.min(1000), offset])?
        };
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let timestamp_ms: i64 = row.get(1)?;
            let pid: i64 = row.get(2)?;
            events.push(Event {
                seq: seq.max(0) as u64,
                timestamp_ms: timestamp_ms.max(0) as u64,
                pid: pid.max(0) as u32,
                source: row.get(3)?,
                provider: row.get(4)?,
                event_id: row.get::<_, i64>(5)?.max(0) as u32,
                name: row.get(6)?,
                category: row.get(7)?,
                process: row.get(8)?,
                params: serde_json::from_str::<serde_json::Value>(&row.get::<_, String>(9)?)
                    .unwrap_or_default(),
                metadata: serde_json::from_str::<serde_json::Value>(&row.get::<_, String>(10)?)
                    .unwrap_or_default(),
            });
        }
        Ok(events)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.live.subscribe()
    }
}

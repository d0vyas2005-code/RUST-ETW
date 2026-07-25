use crate::{metrics::SystemMetrics, store::Store};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{StatusCode, Uri, header::CONTENT_TYPE},
    response::{
        IntoResponse, Response,
        sse::{Event as SseEvent, KeepAlive, Sse},
    },
    routing::get,
};
use include_dir::{Dir, include_dir};
use serde::Deserialize;
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio_stream::{StreamExt, wrappers::BroadcastStream};
static DASHBOARD: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/dashboard");

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub pipeline: Arc<crate::pipeline::Pipeline>,
    pub system: Arc<tokio::sync::RwLock<SystemMetrics>>,
    pub eventlog_enabled: bool,
    pub yara_enabled: bool,
    pub yara_rule_count: usize,
    pub behavior_enabled: bool,
    pub behavior_rule_count: usize,
}

#[derive(Deserialize)]
struct EventQuery {
    limit: Option<u32>,
    offset: Option<u32>,
    category: Option<String>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/events", get(events))
        .route("/api/alerts", get(alerts))
        .route("/api/processes", get(processes))
        .route("/api/stats/timeseries", get(timeseries))
        .route("/api/detections", get(detections))
        .route("/api/response/status", get(response_status))
        .route("/api/response/audit", get(response_audit))
        .route("/api/stream", get(stream))
        .route("/api/stats", get(stats))
        .route("/static/{*path}", get(static_asset))
        .fallback(get(fallback_asset))
        .with_state(state)
}

async fn index() -> Response {
    dashboard_file("index.html").unwrap_or_else(|| {
        (StatusCode::NOT_FOUND, "Embedded VAJRA dashboard is missing").into_response()
    })
}

async fn static_asset(Path(path): Path<String>) -> Response {
    dashboard_file(&path).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn fallback_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    dashboard_file(path).unwrap_or_else(|| {
        dashboard_file("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
    })
}

fn dashboard_file(path: &str) -> Option<Response> {
    let path = path.trim_start_matches('/');
    let file = DASHBOARD.get_file(path)?;
    let content_type = match path.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .body(Body::from(file.contents().to_vec()))
        .ok()
}

async fn events(
    State(state): State<AppState>,
    Query(query): Query<EventQuery>,
) -> Json<Vec<crate::event::Event>> {
    let store = state.store.clone();
    let rows = tokio::task::spawn_blocking(move || {
        store
            .recent(
                query.limit.unwrap_or(200),
                query.offset.unwrap_or(0),
                query.category.as_deref(),
            )
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    Json(rows)
}

async fn alerts(
    State(state): State<AppState>,
    Query(query): Query<EventQuery>,
) -> Json<Vec<crate::event::Event>> {
    let rows = tokio::task::spawn_blocking(move || {
        state
            .store
            .recent(query.limit.unwrap_or(200), query.offset.unwrap_or(0), None)
            .unwrap_or_default()
            .into_iter()
            .filter(|event| {
                event.metadata.get("yara.matches").is_some()
                    || event.metadata.get("rule.name").is_some()
            })
            .collect()
    })
    .await
    .unwrap_or_default();
    Json(rows)
}

async fn processes() -> Json<Vec<serde_json::Value>> {
    Json(crate::etw::process_inventory())
}

async fn timeseries(State(state): State<AppState>) -> Json<Vec<serde_json::Value>> {
    let system = state.system.read().await;
    Json(vec![serde_json::json!({
        "timestamp": system.sampled_at_ms,
        "cpu_used_percent": system.cpu_used_percent,
        "ram_used_percent": system.ram_used_percent,
        "disk_used_percent": system.disks.first().map(|disk| disk.used_percent),
    })])
}

async fn detections(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "yara_engine": {"available": state.yara_enabled, "enabled": state.yara_enabled, "rule_count": state.yara_rule_count},
        "yara": {"rules": []},
        "behavior_engine": {"available": state.behavior_enabled, "enabled": state.behavior_enabled, "rule_count": state.behavior_rule_count},
        "families": {}
    }))
}

async fn response_status() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({"enabled": false, "actions": {}, "confirmation": "CONFIRM RESPONSE", "isolated": false}),
    )
}

async fn response_audit() -> Json<Vec<serde_json::Value>> {
    Json(Vec::new())
}

async fn stats(State(state): State<AppState>) -> Json<serde_json::Value> {
    let system = state.system.read().await.clone();
    let store = state.store.clone();
    let summary = tokio::task::spawn_blocking(move || store.summary().unwrap_or_default())
        .await
        .unwrap_or_default();
    let primary_disk = system.disks.first().map(|disk| {
        (
            disk.path.clone(),
            disk.used_percent,
            disk.total_bytes,
            disk.available_bytes,
        )
    });
    let detection_count = summary.by_category.get("detection").copied().unwrap_or(0);
    let (pipeline_submitted, pipeline_dropped) = state.pipeline.counters();
    Json(serde_json::json!({
        "sensor": "vajra-rust",
        "name": "VAJRA",
        "total": summary.total,
        "alerts": detection_count,
        "yara_matches": 0,
        "rule_matches": detection_count,
        "pipeline_submitted": pipeline_submitted,
        "pipeline_dropped": pipeline_dropped,
        "by_category": summary.by_category,
        "collector": crate::etw::STATUS,
        "protection_mode": "audit-only",
        "etw_status": crate::etw::STATUS,
        "etw_health": crate::etw::health(),
        "yara_status": if state.yara_enabled { "yara-x active" } else { "disabled or no rules" },
        "yara_rule_count": state.yara_rule_count,
        "behavior_status": if state.behavior_enabled { "yaml behavior engine active" } else { "disabled or no rules" },
        "behavior_rule_count": state.behavior_rule_count,
        "eventlog_status": if state.eventlog_enabled { "native EvtSubscribe" } else { "disabled" },
        "eventlog_health": crate::eventlog::health(),
        "host_name": system.host_name,
        "cpu_used_percent": system.cpu_used_percent,
        "ram_used_percent": system.ram_used_percent,
        "ram_total_bytes": system.ram_total_bytes,
        "ram_available_bytes": system.ram_available_bytes,
        "disk_count": system.disk_count,
        "disk_path": primary_disk.as_ref().map(|disk| &disk.0),
        "disk_used_percent": primary_disk.as_ref().map(|disk| disk.1),
        "disk_total_bytes": primary_disk.as_ref().map(|disk| disk.2),
        "disk_available_bytes": primary_disk.as_ref().map(|disk| disk.3),
        "disks": system.disks,
        "metrics_sampled_at_ms": system.sampled_at_ms,
        "metrics_error": system.error,
    }))
}

async fn stream(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<SseEvent, Infallible>>> {
    let events = BroadcastStream::new(state.store.subscribe()).filter_map(|item| match item {
        Ok(event) => serde_json::to_string(&event)
            .ok()
            .map(|json| Ok(SseEvent::default().data(json))),
        Err(_) => None,
    });
    Sse::new(events).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

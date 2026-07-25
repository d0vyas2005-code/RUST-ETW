mod api;
mod behavior;
mod config;
mod etw;
mod event;
mod eventlog;
mod metrics;
mod pipeline;
mod store;
mod yara;

use clap::Parser;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "vajra-sensor",
    about = "VAJRA Rust EDR (audit-only, staged telemetry platform)"
)]
struct Args {
    /// Reuses the VAJRA YAML profile; unknown Go-only settings are ignored.
    #[arg(long, default_value = "../vajra.yml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("vajra_sensor=info".parse()?))
        .init();
    let args = Args::parse();
    let cfg = config::Config::load(&args.config)?;
    let (store, writer) = store::Store::open(
        cfg.dashboard.db_path.clone(),
        cfg.dashboard.persist_channel_size,
    )?;
    let behavior_engine = match behavior::BehaviorEngine::load(&cfg.behavior) {
        Ok(engine) => engine.map(Arc::new),
        Err(error) => {
            tracing::warn!(%error, "behavior rules could not be loaded");
            None
        }
    };
    let (yara_engine, yara_results) = match yara::YaraEngine::start(cfg.yara.clone()) {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(%error, "YARA rules could not be loaded; scanner disabled");
            (None, std::sync::mpsc::channel().1)
        }
    };
    let yara_rule_count = yara_engine
        .as_ref()
        .map(|engine| engine.rule_count)
        .unwrap_or(0);
    let behavior_rule_count = behavior_engine
        .as_ref()
        .map(|engine| engine.rule_count())
        .unwrap_or(0);
    let pipeline = Arc::new(pipeline::Pipeline::new(
        writer,
        behavior_engine,
        yara_engine,
    ));
    yara::start_dispatcher(yara_results, pipeline.clone());
    etw::start(pipeline.clone());
    eventlog::start(pipeline.clone(), cfg.eventlog.clone());
    let system = Arc::new(RwLock::new(metrics::SystemMetrics::default()));
    metrics::start_monitor(system.clone());
    let address = format!("{}:{}", cfg.dashboard.bind, cfg.dashboard.port);
    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!(%address, etw = etw::STATUS, "VAJRA Rust EDR started in audit-only mode");
    axum::serve(
        listener,
        api::router(api::AppState {
            store: Arc::new(store),
            pipeline: pipeline.clone(),
            system,
            eventlog_enabled: cfg.eventlog.enabled,
            yara_enabled: yara_rule_count > 0,
            yara_rule_count,
            behavior_enabled: behavior_rule_count > 0,
            behavior_rule_count,
        }),
    )
    .await?;
    Ok(())
}

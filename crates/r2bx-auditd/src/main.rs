mod anomaly;
mod auth;
mod clickhouse;
mod config;
mod ingest;
mod regular;
mod replay;
mod risk;
mod rowbinary;
mod server;
mod wal;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::anomaly::AnomalyDetector;
use crate::auth::AuthGuard;
use crate::clickhouse::ClickHouseClient;
use crate::config::AuditdConfig;
use crate::ingest::{run_anomaly_sink, run_batch_writer, run_wal_replayer, Metrics};
use crate::server::{build_router, AppState};
use crate::wal::DiskWal;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub const VERSION: &str = match option_env!("R2BX_VERSION") {
    Some(v) => v,
    None => concat!("v", env!("CARGO_PKG_VERSION")),
};

#[derive(Parser)]
#[command(
    name = "r2bx-auditd",
    version = VERSION,
    about = "R2bX High-Throughput Access Audit Log Gateway, Anomaly Engine & Forensic UI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the audit log ingest gateway and forensic web console
    Serve {
        #[arg(short = 'c', long = "config", default_value = "/etc/r2bx-auditd/auditd.json")]
        config: PathBuf,
    },
    /// Validate auditd.json syntax and required fields
    Check {
        #[arg(short = 'c', long = "config", default_value = "/etc/r2bx-auditd/auditd.json")]
        config: PathBuf,
    },
    /// Initialize ClickHouse database, tables, indexes, and materialized views
    InitSchema {
        #[arg(short = 'c', long = "config", default_value = "/etc/r2bx-auditd/auditd.json")]
        config: PathBuf,
    },
    /// Evaluate historical access rows offline, without sending alerts or changing the database
    Replay(replay::Options),
    /// Show version
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,hyper=warn,h2=warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!("r2bx-auditd {VERSION}");
            Ok(())
        }
        Commands::Check { config } => {
            let cfg = AuditdConfig::load(&config)?;
            println!(
                "OK: listen={} clickhouse={}/{} wal={} web={}",
                cfg.listen, cfg.clickhouse.url, cfg.clickhouse.database, cfg.wal.dir, cfg.web.enable
            );
            Ok(())
        }
        Commands::InitSchema { config } => {
            let cfg = AuditdConfig::load(&config)?;
            let http = build_http_client(cfg.clickhouse.query_timeout_sec)?;
            let ch = ClickHouseClient::new(http, cfg.clickhouse);
            ch.init_schema().await
        }
        Commands::Replay(options) => replay::run(options),
        Commands::Serve { config } => run_serve(config).await,
    }
}

fn build_http_client(timeout_sec: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_sec.clamp(5, 300)))
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .context("build HTTP client")
}

async fn run_serve(config_path: PathBuf) -> Result<()> {
    let cfg = AuditdConfig::load(&config_path)?;
    let http = build_http_client(cfg.clickhouse.query_timeout_sec)?;
    let ch = ClickHouseClient::new(http.clone(), cfg.clickhouse.clone());

    if cfg.clickhouse.auto_init_schema {
        if let Err(e) = ch.init_schema().await {
            warn!("auto init ClickHouse schema deferred (will retry via WAL): {e:#}");
        }
    }

    let wal = Arc::new(DiskWal::open(&cfg.wal.dir, cfg.wal.max_bytes)?);
    let metrics = Arc::new(Metrics::default());

    let (batch_tx, batch_rx) = mpsc::channel(256);
    let (anom_tx, anom_rx) = mpsc::channel(512);
    let anomaly = AnomalyDetector::new(cfg.anomaly.clone(), anom_tx);

    let writer_handle = tokio::spawn(run_batch_writer(
        http.clone(),
        cfg.clickhouse.clone(),
        batch_rx,
        wal.clone(),
        metrics.clone(),
    ));
    tokio::spawn(run_wal_replayer(
        http.clone(),
        cfg.clickhouse.clone(),
        wal.clone(),
        metrics.clone(),
    ));
    tokio::spawn(run_anomaly_sink(
        http.clone(),
        cfg.clickhouse.clone(),
        cfg.anomaly.clone(),
        anom_rx,
    ));

    let listen_addr = cfg.listen.clone();
    let state = Arc::new(AppState {
        accepted: Default::default(),
        regular: Default::default(),
        auth: AuthGuard::from_config(&cfg),
        ch,
        cfg,
        batch_tx,
        anomaly,
        metrics,
    });
    let app = build_router(state.clone());

    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    info!(version = VERSION, listen = %listen_addr, "r2bx-auditd started");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve HTTP")?;

    // Drop batch_tx so the batch writer flushes remaining in-memory rows (or spills to WAL).
    drop(state);
    let _ = tokio::time::timeout(Duration::from_secs(5), writer_handle).await;
    info!("r2bx-auditd shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = term.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

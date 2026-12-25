mod controller;
mod legacy;
mod machine;
mod status_linux;
mod terminal;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use r2bx_common::config::{normalize_supported_node_type, Conf, MachineConfig, NodeConfig};
use r2bx_core::Engine;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub const VERSION: &str = match option_env!("R2BX_VERSION") {
    Some(v) => v,
    None => concat!("v", env!("CARGO_PKG_VERSION")),
};

#[derive(Parser)]
#[command(
    name = "R2bX",
    version = VERSION,
    about = "R2bX Ultra-Low-Overhead Rust Proxy Node Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start R2bX server
    Server {
        #[arg(short = 'c', long = "config", default_value = "/etc/R2bX/config.json")]
        config: PathBuf,
        /// Watch config file for changes and hot-reload automatically
        #[arg(short = 'w', long = "watch", default_value_t = true, action = clap::ArgAction::Set)]
        watch: bool,
    },
    /// Validate config.json syntax and node/machine definitions without starting
    Check {
        #[arg(short = 'c', long = "config", default_value = "/etc/R2bX/config.json")]
        config: PathBuf,
    },
    /// Show R2bX version
    Version,
    /// Manage machine mode config
    Machine {
        #[command(subcommand)]
        action: MachineAction,
    },
    /// Generate X25519 key pair for REALITY
    X25519,
}

#[derive(Subcommand)]
enum MachineAction {
    /// Add or update a panel machine entry in config.json
    Set {
        #[arg(short = 'c', long = "config", default_value = "/etc/R2bX/config.json")]
        config: PathBuf,
        #[arg(long = "panel")]
        panel: String,
        #[arg(long = "machine-id")]
        machine_id: i64,
        #[arg(long = "token", env = "R2BX_MACHINE_TOKEN", default_value = "")]
        token: String,
        /// Deprecated compatibility flag (ignored)
        #[arg(long = "core", default_value = "")]
        _core: String,
    },
    /// Remove a panel machine entry from config.json
    Remove {
        #[arg(short = 'c', long = "config", default_value = "/etc/R2bX/config.json")]
        config: PathBuf,
        #[arg(long = "panel")]
        panel: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!("R2bX {VERSION} (rust)");
            Ok(())
        }
        Commands::Check { config } => check_config(&config),
        Commands::X25519 => generate_x25519(),
        Commands::Machine { action } => match action {
            MachineAction::Set {
                config,
                panel,
                machine_id,
                token,
                ..
            } => {
                let effective_token = if token.is_empty() {
                    std::env::var("V2BX_MACHINE_TOKEN").unwrap_or_default()
                } else {
                    token
                };
                machine_set(&config, &panel, machine_id, &effective_token)
            }
            MachineAction::Remove { config, panel } => machine_remove(&config, &panel),
        },
        Commands::Server { config, watch } => run_server(&config, watch).await,
    }
}

fn check_config(config_path: &Path) -> Result<()> {
    let conf = Conf::load_from_path(config_path)?;
    if let Some(al) = &conf.access_log
        && al.enable
    {
        if al.endpoints.is_empty() {
            bail!("AccessLog.Enable is true but AccessLog.Endpoints is empty");
        }
        for ep in &al.endpoints {
            let parsed = reqwest::Url::parse(ep.trim())
                .with_context(|| format!("invalid AccessLog endpoint {ep:?}"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                bail!("AccessLog endpoint must use http:// or https://: {ep:?}");
            }
        }
        if al.token.trim().is_empty() {
            bail!("AccessLog.Enable is true but AccessLog.Token is empty");
        }
    }
    let machines = conf.enabled_machines();
    if !machines.is_empty() {
        for m in &machines {
            if m.api_host.trim().is_empty() || m.token.trim().is_empty() || m.machine_id <= 0 {
                bail!("invalid machine entry in {}", config_path.display());
            }
        }
        println!(
            "OK: machine mode ({} panel{}) - {}",
            machines.len(),
            if machines.len() > 1 { "s" } else { "" },
            config_path.display()
        );
        return Ok(());
    }
    if conf.nodes.is_empty() {
        bail!("no Nodes or Machine configured in {}", config_path.display());
    }
    for (idx, n) in conf.nodes.iter().enumerate() {
        if n.api.api_host.trim().is_empty() || n.api.node_id <= 0 {
            bail!("node #{idx}: missing ApiHost or invalid NodeID");
        }
        if normalize_supported_node_type(&n.api.node_type).is_none() {
            bail!(
                "node #{idx} (id={}): unsupported NodeType {:?} (supported: anytls, hysteria2, vless)",
                n.api.node_id,
                n.api.node_type
            );
        }
    }
    println!(
        "OK: standalone mode ({} node{}) - {}",
        conf.nodes.len(),
        if conf.nodes.len() > 1 { "s" } else { "" },
        config_path.display()
    );
    Ok(())
}

fn init_logging(level: &str) {
    let rust_level = match level.trim().to_ascii_lowercase().as_str() {
        "debug" | "trace" => "debug",
        "info" => "info",
        "error" | "none" | "panic" | "fatal" => "error",
        _ => "warn",
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{rust_level},h2=error,hyper=error,rustls=error")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

struct RunningRuntime {
    machines: HashMap<String, (String, machine::MachineManager)>,
    nodes: HashMap<String, (String, controller::NodeController)>,
    /// Standalone nodes whose start failed (panel unreachable at boot, port
    /// briefly busy, ...): retried periodically instead of staying down until
    /// someone edits the config or sends SIGHUP.
    failed: Vec<(String, String, NodeConfig)>,
}

impl RunningRuntime {
    fn new() -> Self {
        Self {
            machines: HashMap::new(),
            nodes: HashMap::new(),
            failed: Vec::new(),
        }
    }

    fn has_failed(&self) -> bool {
        !self.failed.is_empty()
    }

    async fn retry_failed(&mut self, engine: &Arc<Engine>) {
        for (tag, sig, nc) in std::mem::take(&mut self.failed) {
            if self.nodes.contains_key(&tag) {
                continue;
            }
            match controller::NodeController::start(nc.clone(), 0, engine.clone(), None).await {
                Ok(ctrl) => {
                    info!(%tag, "Standalone node started on retry");
                    self.nodes.insert(tag, (sig, ctrl));
                }
                Err(e) => {
                    warn!(%tag, "Standalone node still failing to start, will retry: {e:#}");
                    self.failed.push((tag, sig, nc));
                }
            }
        }
    }

    /// Apply `conf` via minimal diff: unchanged panels and nodes stay online with zero interruption,
    /// and if `trigger_sync_unchanged` is true (SIGHUP), unchanged ones immediately pull latest config.
    async fn apply(
        &mut self,
        conf: Conf,
        engine: &Arc<Engine>,
        trigger_sync_unchanged: bool,
    ) -> Result<()> {
        // Rebuilt below from the new config.
        self.failed.clear();
        r2bx_common::config::set_allow_custom_dns(conf.allow_custom_dns);
        r2bx_common::auditlog::set_global_config(conf.access_log.as_ref());
        let machines = conf.enabled_machines();
        if !machines.is_empty() {
            if !conf.nodes.is_empty() {
                warn!("Machine mode enabled, Nodes in config are ignored");
            }
            // Stop any standalone nodes if switching into machine mode.
            for (_, (_, ctrl)) in self.nodes.drain() {
                ctrl.close().await;
            }

            let mut desired: HashMap<String, (String, MachineConfig)> = HashMap::new();
            for mc in machines {
                let key = mc.panel_key();
                let sig = serde_json::to_string(&mc).unwrap_or_default();
                desired.insert(key, (sig, mc));
            }

            let to_stop: Vec<String> = self
                .machines
                .iter()
                .filter(|(k, (sig, _))| {
                    desired.get(*k).map(|(s, _)| s != sig).unwrap_or(true)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in to_stop {
                if let Some((_, mgr)) = self.machines.remove(&k) {
                    info!(panel = %k, "Stopping removed/changed machine manager");
                    mgr.close().await;
                }
            }

            if trigger_sync_unchanged {
                for (_, mgr) in self.machines.values() {
                    mgr.trigger_sync();
                }
            }

            for (k, (sig, mc)) in desired {
                if self.machines.contains_key(&k) {
                    continue;
                }
                match machine::MachineManager::start(mc, engine.clone(), VERSION.to_string()) {
                    Ok(mgr) => {
                        self.machines.insert(k, (sig, mgr));
                    }
                    Err(e) => error!(panel = %k, "Start machine manager failed: {e:#}"),
                }
            }
            return Ok(());
        }

        if conf.nodes.is_empty() {
            bail!("no Nodes or Machine configured");
        }

        // Stop any machine managers if switching into standalone mode.
        for (_, (_, mgr)) in self.machines.drain() {
            mgr.close().await;
        }

        let mut desired: HashMap<String, (String, NodeConfig)> = HashMap::new();
        for nc in conf.nodes {
            let tag = format!("[{}]-{}:{}", nc.api.api_host, nc.api.node_type, nc.api.node_id);
            let sig = serde_json::to_string(&nc).unwrap_or_default();
            desired.insert(tag, (sig, nc));
        }

        let to_stop: Vec<String> = self
            .nodes
            .iter()
            .filter(|(tag, (sig, _))| desired.get(*tag).map(|(s, _)| s != sig).unwrap_or(true))
            .map(|(tag, _)| tag.clone())
            .collect();
        for tag in to_stop {
            if let Some((_, ctrl)) = self.nodes.remove(&tag) {
                info!(%tag, "Stopping removed/changed standalone node");
                ctrl.close().await;
            }
        }

        if trigger_sync_unchanged {
            for (_, ctrl) in self.nodes.values() {
                ctrl.trigger_sync();
            }
        }

        for (tag, (sig, nc)) in desired {
            if self.nodes.contains_key(&tag) {
                continue;
            }
            match controller::NodeController::start(nc.clone(), 0, engine.clone(), None).await {
                Ok(ctrl) => {
                    self.nodes.insert(tag, (sig, ctrl));
                }
                Err(e) => {
                    error!(%tag, "Failed to start standalone node, will retry: {e:#}");
                    self.failed.push((tag, sig, nc));
                }
            }
        }
        Ok(())
    }

    /// Close everything in parallel: each node does a bounded final traffic flush,
    /// and doing them one after another could exceed systemd's stop timeout.
    async fn close_all(mut self) {
        let mut closing = Vec::new();
        for (_, (_, mgr)) in self.machines.drain() {
            closing.push(tokio::spawn(mgr.close()));
        }
        for (_, (_, ctrl)) in self.nodes.drain() {
            closing.push(tokio::spawn(ctrl.close()));
        }
        for h in closing {
            let _ = h.await;
        }
        r2bx_common::auditlog::shutdown_all();
        // Brief window for background audit uploaders to flush final batches.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    hash: [u8; 32],
}

fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let bytes = fs::read(path).ok()?;
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    Some(FileStamp {
        mtime: meta.modified().ok(),
        len: meta.len(),
        hash,
    })
}

fn file_meta_changed(path: &Path, prev: &Option<FileStamp>) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    match prev {
        Some(p) => p.len != meta.len() || p.mtime != meta.modified().ok(),
        None => true,
    }
}

async fn run_server(config_path: &PathBuf, watch: bool) -> Result<()> {
    let conf = Conf::load_from_path(config_path)?;
    init_logging(&conf.log.level);

    info!(version = VERSION, engine = "rust", watch, "Starting R2bX");
    let engine = Engine::new();
    let mut runtime = RunningRuntime::new();
    // Only once R2bX itself came up: if it can't, the installer can still bring
    // V2bX back. Ports V2bX held are picked up by the 30s listener retry.
    let legacy_conf = conf.clone();
    runtime.apply(conf, &engine, false).await?;
    legacy::remove_replaced_v2bx(&legacy_conf).await;

    let mut last_stamp = read_file_stamp(config_path);
    let mut watch_tick = tokio::time::interval(Duration::from_secs(2));
    watch_tick.tick().await;
    let mut retry_tick = tokio::time::interval(Duration::from_secs(30));
    retry_tick.tick().await;

    #[cfg(unix)]
    let (mut sigterm, mut sighup) = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::terminate()).ok(),
            signal(SignalKind::hangup()).ok(),
        )
    };

    loop {
        #[cfg(unix)]
        let event = tokio::select! {
            _ = tokio::signal::ctrl_c() => LoopEvent::Shutdown,
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => LoopEvent::Shutdown,
            _ = async {
                if let Some(s) = sighup.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => LoopEvent::Reload { force_sync: true },
            _ = retry_tick.tick(), if runtime.has_failed() => LoopEvent::RetryFailed,
            _ = watch_tick.tick(), if watch => {
                if file_meta_changed(config_path, &last_stamp) {
                    if let Some(new_stamp) = read_file_stamp(config_path) {
                        if last_stamp.as_ref().map(|s| s.hash != new_stamp.hash).unwrap_or(true) {
                            last_stamp = Some(new_stamp);
                            LoopEvent::Reload { force_sync: false }
                        } else {
                            last_stamp = Some(new_stamp);
                            LoopEvent::Continue
                        }
                    } else {
                        LoopEvent::Continue
                    }
                } else {
                    LoopEvent::Continue
                }
            }
        };

        #[cfg(not(unix))]
        let event = tokio::select! {
            _ = tokio::signal::ctrl_c() => LoopEvent::Shutdown,
            _ = retry_tick.tick(), if runtime.has_failed() => LoopEvent::RetryFailed,
            _ = watch_tick.tick(), if watch => {
                if file_meta_changed(config_path, &last_stamp) {
                    if let Some(new_stamp) = read_file_stamp(config_path) {
                        if last_stamp.as_ref().map(|s| s.hash != new_stamp.hash).unwrap_or(true) {
                            last_stamp = Some(new_stamp);
                            LoopEvent::Reload { force_sync: false }
                        } else {
                            last_stamp = Some(new_stamp);
                            LoopEvent::Continue
                        }
                    } else {
                        LoopEvent::Continue
                    }
                } else {
                    LoopEvent::Continue
                }
            }
        };

        match event {
            LoopEvent::Continue => {}
            LoopEvent::RetryFailed => runtime.retry_failed(&engine).await,
            LoopEvent::Shutdown => {
                info!("Shutdown signal received, flushing traffic and stopping R2bX");
                break;
            }
            LoopEvent::Reload { force_sync } => {
                info!(
                    config = %config_path.display(),
                    force_sync,
                    "Reloading R2bX configuration (zero-downtime diff)"
                );
                match Conf::load_from_path(config_path) {
                    Ok(new_conf) => {
                        if let Err(e) = runtime.apply(new_conf, &engine, force_sync).await {
                            error!("Reload config rejected (keeping existing nodes alive): {e:#}");
                        } else {
                            last_stamp = read_file_stamp(config_path);
                            info!("R2bX hot-reload completed");
                        }
                    }
                    Err(e) => {
                        error!(
                            "Failed to parse {} during reload (keeping existing nodes alive): {e:#}",
                            config_path.display()
                        );
                    }
                }
            }
        }
    }

    runtime.close_all().await;
    engine.close_all().await;
    Ok(())
}

enum LoopEvent {
    Continue,
    RetryFailed,
    Reload { force_sync: bool },
    Shutdown,
}

fn machine_set(path: &PathBuf, panel: &str, machine_id: i64, token: &str) -> Result<()> {
    let panel = panel.trim().trim_end_matches('/').to_string();
    if panel.is_empty() || token.is_empty() || machine_id <= 0 {
        bail!("invalid panel, machine-id, or token");
    }

    let mut conf = if path.exists() {
        Conf::load_from_path(path).unwrap_or_default()
    } else {
        Conf {
            log: r2bx_common::config::LogConfig {
                level: "error".to_string(),
                output: String::new(),
            },
            ..Conf::default()
        }
    };

    let target_key = panel.to_ascii_lowercase();
    let entry = MachineConfig {
        api_host: panel,
        api_send_ip: String::new(),
        machine_id,
        token: token.to_string(),
        core: String::new(),
        timeout: 30,
        node_defaults: None,
        cert_prefix: String::new(),
    };

    let status = if let Some(ref mut primary) = conf.machine {
        if primary.panel_key() == target_key {
            primary.machine_id = entry.machine_id;
            primary.token = entry.token;
            "MACHINE_updated"
        } else if let Some(existing) = conf
            .machines
            .iter_mut()
            .find(|m| m.panel_key() == target_key)
        {
            existing.machine_id = entry.machine_id;
            existing.token = entry.token;
            "MACHINE_updated"
        } else {
            conf.machines.push(entry);
            "MACHINE_added"
        }
    } else {
        conf.machine = Some(entry);
        "MACHINE_created"
    };

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&conf)?;
    write_config_atomic(path, &json)?;
    println!("{status}");
    Ok(())
}

/// Atomic write (temp file + rename) so a live config watcher never observes a
/// half-written file. The temp file is created 0600: the config holds panel
/// tokens, and a plain `fs::write` (0644 under the usual umask) renamed over it
/// left them readable by every local user.
fn write_config_atomic(path: &Path, json: &str) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp).with_context(|| format!("write {}", tmp.display()))?;
    f.write_all(json.as_bytes())
        .and_then(|_| f.sync_all())
        .with_context(|| format!("write {}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn machine_remove(path: &PathBuf, panel: &str) -> Result<()> {
    let target_key = panel.trim().trim_end_matches('/').to_ascii_lowercase();
    if target_key.is_empty() {
        bail!("invalid panel url");
    }
    let mut conf = Conf::load_from_path(path)?;
    let mut removed = false;
    if conf
        .machine
        .as_ref()
        .map(|m| m.panel_key() == target_key)
        .unwrap_or(false)
    {
        conf.machine = if conf.machines.is_empty() {
            None
        } else {
            Some(conf.machines.remove(0))
        };
        removed = true;
    } else {
        let before = conf.machines.len();
        conf.machines.retain(|m| m.panel_key() != target_key);
        if conf.machines.len() < before {
            removed = true;
        }
    }
    if !removed {
        bail!("panel {} not found in {}", panel, path.display());
    }
    let json = serde_json::to_string_pretty(&conf)?;
    write_config_atomic(path, &json)?;
    println!("MACHINE_removed {panel}");
    Ok(())
}

fn generate_x25519() -> Result<()> {
    use aws_lc_rs::agreement::{PrivateKey, X25519};
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};

    let rng = SystemRandom::new();
    let mut priv_bytes = [0u8; 32];
    rng.fill(&mut priv_bytes)
        .map_err(|_| anyhow::anyhow!("random fill failed"))?;
    priv_bytes[0] &= 248;
    priv_bytes[31] &= 127;
    priv_bytes[31] |= 64;

    let priv_key = PrivateKey::from_private_key(&X25519, &priv_bytes)
        .map_err(|_| anyhow::anyhow!("construct x25519 private key failed"))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("compute public key failed"))?;

    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(priv_bytes);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_key.as_ref());
    println!("Private key: {priv_b64}");
    println!("Public key: {pub_b64}");
    Ok(())
}

mod controller;
mod machine;
mod status_linux;

use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use r2bx_common::config::{Conf, MachineConfig};
use r2bx_core::Engine;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub const VERSION: &str = match option_env!("R2BX_VERSION") {
    Some(v) => v,
    None => concat!("v", env!("CARGO_PKG_VERSION")),
};

#[derive(Parser)]
#[command(name = "R2bX", version = VERSION, about = "R2bX Ultra-Low-Overhead Rust Proxy Node Engine")]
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
        Commands::X25519 => {
            generate_x25519()
        }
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
        Commands::Server { config } => run_server(&config).await,
    }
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

async fn run_server(config_path: &PathBuf) -> Result<()> {
    let conf = Conf::load_from_path(config_path)?;
    init_logging(&conf.log.level);

    info!(version = VERSION, engine = "rust", "Starting R2bX");
    let engine = Engine::new();

    let machines = conf.enabled_machines();
    if !machines.is_empty() {
        if !conf.nodes.is_empty() {
            warn!("Machine mode enabled, Nodes in config are ignored");
        }
        let mut managers = Vec::with_capacity(machines.len());
        for mc in machines {
            let mgr = machine::MachineManager::start(mc, engine.clone(), VERSION.to_string())?;
            managers.push(mgr);
        }
        wait_shutdown().await;
        for mgr in managers {
            mgr.close().await;
        }
        engine.close_all();
        return Ok(());
    }

    if conf.nodes.is_empty() {
        bail!("no Nodes or Machine configured in {}", config_path.display());
    }

    let mut controllers = Vec::with_capacity(conf.nodes.len());
    for nc in conf.nodes {
        match controller::NodeController::start(nc, 0, engine.clone(), None).await {
            Ok(ctrl) => controllers.push(ctrl),
            Err(e) => error!("Failed to start node: {e:#}"),
        }
    }

    wait_shutdown().await;
    for ctrl in controllers {
        ctrl.close().await;
    }
    engine.close_all();
    Ok(())
}

async fn wait_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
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
    info!("Shutdown signal received, stopping R2bX");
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
    fs::write(path, json).with_context(|| format!("write {}", path.display()))?;
    println!("{status}");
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
    fs::write(path, json).with_context(|| format!("write {}", path.display()))?;
    println!("MACHINE_removed {panel}");
    Ok(())
}

fn generate_x25519() -> Result<()> {
    use aws_lc_rs::agreement::{PrivateKey, X25519};
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};

    // Generate 32 random bytes, clamp per RFC 7748, and derive public key via X25519.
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

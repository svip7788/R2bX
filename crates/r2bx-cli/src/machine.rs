use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use r2bx_common::cancel::Cancel;
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use r2bx_common::config::{normalize_supported_node_type, MachineConfig};
use r2bx_core::Engine;
use r2bx_panel::machine::{MachineClient, MachineNode, V2bXStatus};
use r2bx_common::{auditlog, livelog};
use r2bx_panel::ws::{spawn_ws_client_with, DirectHandler, WSEvent, WSHandle};

use crate::controller::NodeController;
use crate::status_linux::StatusCollector;
use crate::terminal::{Terminals, REASON_SHUTDOWN};

const DEFAULT_PULL_SECS: u64 = 60;
const WS_PULL_SECS: u64 = 300;
const STATUS_INTERVAL_SECS: u64 = 60;
const MAX_CMD_OUTPUT: usize = 64 * 1024;
const DEFAULT_REPO: &str = "svip7788/R2bX";
const SCRIPT_PATH: &str = "/usr/bin/R2bX";
const BBR_SCRIPT: &str = include_str!("../../../scripts/bbr.sh");
const GITHUB_MIRRORS: &[&str] = &[
    "https://github.com/",
    "https://edgeone.gh-proxy.com/https://github.com/",
    "https://gh.idayer.com/https://github.com/",
    "https://ghfile.geekertao.top/https://github.com/",
    "https://gh-proxy.com/https://github.com/",
    "https://gh.llkk.cc/https://github.com/",
    "https://ghfast.top/https://github.com/",
    "https://ghproxy.net/https://github.com/",
];
const RELAXED_MIRRORS: &[&str] = &[
    "https://github.com/",
    "https://gh-proxy.com/https://github.com/",
    "https://ghfast.top/https://github.com/",
];

const PROBE_BYTES: usize = 1 << 20; // 1 MiB
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const SPEED_WINDOW: Duration = Duration::from_secs(15);
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

static OP_BUSY: AtomicBool = AtomicBool::new(false);

struct RunningNode {
    key: String,
    ctrl: NodeController,
}

pub struct MachineManager {
    shutdown: Arc<Cancel>,
    reload: Arc<Notify>,
    task: JoinHandle<()>,
}

#[derive(Deserialize)]
struct MachineCommand {
    id: String,
    action: String,
    #[serde(default)]
    params: Value,
}

impl MachineManager {
    pub fn start(cfg: MachineConfig, engine: Arc<Engine>, version: String) -> Result<Self> {
        let client = Arc::new(MachineClient::new(&cfg)?);
        let shutdown = Arc::new(Cancel::new());
        let reload = Arc::new(Notify::new());
        let sd = shutdown.clone();
        let rl = reload.clone();

        let task = tokio::spawn(async move {
            run_machine_loop(cfg, client, engine, version, sd, rl).await;
        });

        Ok(Self {
            shutdown,
            reload,
            task,
        })
    }

    /// Trigger an immediate non-disruptive sync of node list & node configs.
    pub fn trigger_sync(&self) {
        self.reload.notify_one();
    }

    pub async fn close(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

async fn run_machine_loop(
    cfg: MachineConfig,
    client: Arc<MachineClient>,
    engine: Arc<Engine>,
    version: String,
    shutdown: Arc<Cancel>,
    reload: Arc<Notify>,
) {
    info!(machine_id = cfg.machine_id, panel = %cfg.api_host, "Machine mode started");

    // Web terminal and live-view events are handled right in the socket's read
    // loop (they must not wait behind node syncs), and replies go back on the
    // socket the request came from.
    let terms = Terminals::new();
    let direct: DirectHandler = {
        let terms = terms.clone();
        let prefix = livelog::tag_prefix(&cfg.api_host);
        Arc::new(move |ws: &WSHandle, evt: &WSEvent| {
            terms.handle(ws, evt) || handle_live(ws, &prefix, evt)
        })
    };

    // 1. Attempt machine-level WS connection
    let (mut ws_handle, mut ws_rx) = try_connect_ws(&cfg, &client, &direct).await;

    let mut running: HashMap<i64, RunningNode> = HashMap::new();
    let mut pull_secs = DEFAULT_PULL_SECS;

    // Initial node sync — use fast exponential backoff if boot-time network is not ready yet.
    let mut consecutive_sync_err: u32 = if sync_nodes(
        &cfg,
        &client,
        &engine,
        ws_handle.as_ref(),
        None,
        &mut running,
        &mut pull_secs,
    )
    .await
    {
        0
    } else {
        1
    };

    let mut status_collector = StatusCollector::new();
    // Initial status report after 5s (lets net speed delta sample cleanly, matching Go version).
    let status_start = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut status_tick =
        tokio::time::interval_at(status_start, Duration::from_secs(STATUS_INTERVAL_SECS));

    let init_pull_wait = if consecutive_sync_err > 0 {
        3
    } else if ws_handle.as_ref().map(|w| w.is_connected()).unwrap_or(false) {
        WS_PULL_SECS
    } else {
        pull_secs
    };
    let mut pull_tick = tokio::time::interval(Duration::from_secs(init_pull_wait));
    pull_tick.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = reload.notified() => {
                info!(machine_id = cfg.machine_id, "Machine hot-reload requested, syncing nodes and configs");
                if sync_nodes(&cfg, &client, &engine, ws_handle.as_ref(), None, &mut running, &mut pull_secs).await {
                    consecutive_sync_err = 0;
                }
                for rn in running.values() {
                    rn.ctrl.trigger_sync();
                }
            }
            _ = status_tick.tick() => {
                let mut status = status_collector.collect();
                status.v2bx = V2bXStatus {
                    status: "active".to_string(),
                    version: read_installed_version(&version),
                    core: V2bXStatus::CORE,
                };
                if let Err(e) = client.report_status(&status).await {
                    warn!("Report machine status failed: {e}");
                }
            }
            _ = pull_tick.tick() => {
                if ws_handle.is_none() {
                    let (h, rx) = try_connect_ws(&cfg, &client, &direct).await;
                    if let Some(ws) = h.as_ref() {
                        for rn in running.values() {
                            rn.ctrl.attach_machine_ws(ws);
                        }
                    }
                    ws_handle = h;
                    ws_rx = rx;
                }
                let ok = sync_nodes(&cfg, &client, &engine, ws_handle.as_ref(), None, &mut running, &mut pull_secs).await;
                if ok {
                    consecutive_sync_err = 0;
                } else {
                    consecutive_sync_err = consecutive_sync_err.saturating_add(1);
                }
                let ws_online = ws_handle.as_ref().map(|w| w.is_connected()).unwrap_or(false);
                let next_secs = if consecutive_sync_err > 0 {
                    // 3s -> 6s -> 12s -> 24s -> capped at pull_secs
                    (3u64 << (consecutive_sync_err - 1).min(4)).min(pull_secs)
                } else if ws_online {
                    WS_PULL_SECS
                } else {
                    pull_secs
                };
                pull_tick = tokio::time::interval(Duration::from_secs(next_secs));
                pull_tick.tick().await;
            }
            Some(evt) = async {
                match ws_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                handle_machine_ws_event(
                    &cfg,
                    &client,
                    &engine,
                    &version,
                    ws_handle.as_ref(),
                    &reload,
                    &mut running,
                    &mut pull_secs,
                    evt,
                ).await;
            }
        }
    }

    terms.close_all(REASON_SHUTDOWN).await;
    if let Some(ws) = ws_handle {
        ws.close();
    }
    // Close (and final-flush) all nodes concurrently so shutdown time doesn't grow
    // with the node count and stays under systemd's stop timeout.
    let closing: Vec<_> = running
        .drain()
        .map(|(_, rn)| tokio::spawn(rn.ctrl.close()))
        .collect();
    for h in closing {
        let _ = h.await;
    }
    auditlog::clear_site_config(&cfg.api_host);
}

async fn try_connect_ws(
    cfg: &MachineConfig,
    client: &MachineClient,
    direct: &DirectHandler,
) -> (Option<WSHandle>, Option<tokio::sync::mpsc::Receiver<WSEvent>>) {
    match client.handshake().await {
        Ok(hs) if hs.websocket.enabled && !hs.websocket.ws_url.is_empty() => {
            let (h, rx) = spawn_ws_client_with(
                hs.websocket.ws_url,
                cfg.token.clone(),
                cfg.machine_id,
                0,
                Some(direct.clone()),
            );
            (Some(h), Some(rx))
        }
        Ok(_) => (None, None),
        Err(e) => {
            warn!("Machine WS handshake failed (will poll via HTTP): {e}");
            (None, None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_machine_ws_event(
    cfg: &MachineConfig,
    client: &Arc<MachineClient>,
    engine: &Arc<Engine>,
    version: &str,
    ws: Option<&WSHandle>,
    reload: &Arc<Notify>,
    running: &mut HashMap<i64, RunningNode>,
    pull_secs: &mut u64,
    evt: WSEvent,
) {
    match evt.event.as_str() {
        "sync.nodes" | "machine.nodes" => {
            if let Some(al_val) = evt.data.get("access_log") {
                if let Ok(al) = serde_json::from_value::<r2bx_common::config::AccessLogConfig>(al_val.clone()) {
                    auditlog::set_site_config(&cfg.api_host, Some(&al));
                }
            }
            if let Some(nodes_val) = evt.data.get("nodes") {
                if let Ok(nodes) = serde_json::from_value::<Vec<MachineNode>>(nodes_val.clone()) {
                    sync_nodes(cfg, client, engine, ws, Some(nodes), running, pull_secs).await;
                }
            } else {
                sync_nodes(cfg, client, engine, ws, None, running, pull_secs).await;
            }
        }
        "machine.command" => {
            if let Ok(cmd) = serde_json::from_value::<MachineCommand>(evt.data) {
                handle_command(cfg, version, ws, reload, running, cmd).await;
            }
        }
        _ => {
            // Route node-targeted events (supports both `node_id` and `caps=multi` `node_ids`).
            if let Some(ids) = evt.data.get("node_ids").and_then(|v| v.as_array()) {
                for id in ids.iter().filter_map(|x| x.as_i64()) {
                    if let Some(rn) = running.get(&id) {
                        rn.ctrl.push_ws_event(evt.clone());
                    }
                }
            } else if let Some(id) = evt.data.get("node_id").and_then(|v| v.as_i64()) {
                if let Some(rn) = running.get(&id) {
                    rn.ctrl.push_ws_event(evt);
                }
            } else if evt.event == "sync.config" {
                // Reconnect sync.config without node_id: re-sync node list & broadcast to all nodes.
                sync_nodes(cfg, client, engine, ws, None, running, pull_secs).await;
                for rn in running.values() {
                    rn.ctrl.push_ws_event(evt.clone());
                }
            }
        }
    }
}

/// Admin live view (V2bX-pro `machine/live.go`): `machine.live.watch` starts or
/// renews a session for one user, `machine.live.stop` ends it. Only connections
/// on this panel's nodes (tag prefix `[api_host]-`) are reported, on `ws`.
fn handle_live(ws: &WSHandle, prefix: &str, evt: &WSEvent) -> bool {
    if !matches!(evt.event.as_str(), "machine.live.watch" | "machine.live.stop") {
        return false;
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct LiveMsg {
        sid: String,
        uid: i64,
        ttl: i64,
    }
    let Ok(msg) = serde_json::from_value::<LiveMsg>(evt.data.clone()) else {
        return true;
    };
    if msg.sid.is_empty() {
        return true;
    }
    if evt.event == "machine.live.stop" {
        livelog::stop(&msg.sid);
        return true;
    }
    let ws = ws.clone();
    livelog::watch(
        &msg.sid,
        prefix,
        msg.uid,
        Duration::from_secs(msg.ttl.max(0) as u64),
        Arc::new(move |name: &str, data: Value| ws.send_event(name, &data)),
    );
    true
}

fn read_installed_version(fallback: &str) -> String {
    for path in ["/etc/R2bX/.panel_version", "/usr/local/R2bX/.version"] {
        if let Ok(s) = std::fs::read_to_string(path) {
            if let Some(first) = s.lines().next() {
                let v = first.trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    fallback.to_string()
}

async fn handle_command(
    cfg: &MachineConfig,
    version: &str,
    ws: Option<&WSHandle>,
    reload: &Arc<Notify>,
    running: &HashMap<i64, RunningNode>,
    cmd: MachineCommand,
) {
    let Some(ws) = ws.cloned() else { return };
    let cfg = cfg.clone();
    let version = version.to_string();
    let reload = reload.clone();
    let mut ids: Vec<String> = running.keys().map(|id| id.to_string()).collect();
    ids.sort();

    // Execute remote commands in a detached task so long operations (bbr/upgrade) never block WS event loop!
    tokio::spawn(async move {
        let reply = |ok: bool, output: String| {
            ws.send_event(
                "machine.command.result",
                &serde_json::json!({ "id": cmd.id, "ok": ok, "output": truncate_tail(&output) }),
            );
        };

        match cmd.action.as_str() {
            "status" => {
                let mut text = format!(
                    "版本: {}\n机器 ID: {}（{}）\nWebSocket: {}\n内核: rust (R2bX)\n运行节点({}): {}",
                    read_installed_version(&version),
                    cfg.machine_id,
                    cfg.api_host,
                    ws.is_connected(),
                    ids.len(),
                    ids.join(", ")
                );
                let svc_cmd = if Path::new("/run/systemd/system").exists() {
                    "systemctl status R2bX --no-pager -l 2>&1 | sed -n '1,12p'"
                } else {
                    "rc-service R2bX status 2>&1"
                };
                if let Ok(o) = run_shell(svc_cmd, Duration::from_secs(10)).await {
                    if !o.trim().is_empty() {
                        text.push('\n');
                        text.push_str(&o);
                    }
                }
                reply(true, text);
            }
            "logs" => {
                let lines = cmd
                    .params
                    .get("lines")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(200)
                    .clamp(1, 2000);
                let out = tokio::process::Command::new("journalctl")
                    .args([
                        "-u",
                        "R2bX",
                        "--no-pager",
                        "-n",
                        &lines.to_string(),
                        "--output",
                        "cat",
                    ])
                    .output()
                    .await;
                match out {
                    Ok(o) => {
                        let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
                        if text.is_empty() && !o.stderr.is_empty() {
                            text = String::from_utf8_lossy(&o.stderr).into_owned();
                        }
                        reply(o.status.success(), text);
                    }
                    Err(e) => reply(false, format!("读取日志失败: {e}")),
                }
            }
            "bbr" => match run_shell(BBR_SCRIPT, Duration::from_secs(120)).await {
                Ok(out) => reply(true, out),
                Err(e) => reply(false, format!(">>> 失败: {e}")),
            },
            "reload" => {
                reload.notify_one();
                reply(true, "已触发热重载（无需重启进程）".to_string());
            }
            "restart" => {
                if OP_BUSY.swap(true, Ordering::AcqRel) {
                    reply(false, "有升级/重启正在进行".to_string());
                    return;
                }
                reply(true, "R2bX 即将重启".to_string());
                restart_self().await;
            }
            "upgrade" => {
                if OP_BUSY.swap(true, Ordering::AcqRel) {
                    reply(false, "有升级/重启正在进行".to_string());
                    return;
                }
                // The command's `sha256`, `mirror` and `repo` decide what gets executed
                // as root. They are only believed when both the API and the socket
                // they arrived on are TLS; on a plaintext link anyone on the path
                // can forge the command together with a matching hash.
                let trusted = cfg.api_host.trim_start().to_ascii_lowercase().starts_with("https://")
                    && ws.is_secure();
                match run_upgrade(&ws, &cmd.id, &cmd.params, &version, trusted).await {
                    Ok((need_restart, msg)) => {
                        reply(true, msg);
                        if need_restart {
                            restart_self().await;
                        } else {
                            OP_BUSY.store(false, Ordering::Release);
                        }
                    }
                    Err(e) => {
                        OP_BUSY.store(false, Ordering::Release);
                        reply(false, format!(">>> 失败: {e}"));
                    }
                }
            }
            "egress_probe" => {
                let raw = cmd.params.get("outbound").and_then(|v| v.as_str()).unwrap_or("");
                match r2bx_core::egress_probe::probe(raw).await {
                    Ok(r) => reply(true, egress_probe_json(&r).to_string()),
                    Err(e) => reply(false, format!("出口无法识别: {e:#}")),
                }
            }
            other => {
                reply(false, format!("不支持的命令: {other}"));
            }
        }
    });
}

/// Panel side: `IpAddonController::exitProbe`.
fn egress_probe_json(r: &r2bx_core::egress_probe::ProbeReport) -> Value {
    let stage = |s: &r2bx_core::egress_probe::Stage| {
        serde_json::json!({ "ok": s.ok, "ms": s.ms, "error": s.error })
    };
    serde_json::json!({
        "kind": r.kind,
        "server": r.server,
        "proxy": stage(&r.proxy),
        "tunnel": r.tunnel.as_ref().map(stage),
        "exit_ip": r.exit_ip,
        "udp": r.udp.as_ref().map(stage),
    })
}

fn truncate_tail(s: &str) -> String {
    if s.len() <= MAX_CMD_OUTPUT {
        return s.to_string();
    }
    let start = s.len() - MAX_CMD_OUTPUT;
    let slice = &s[s.floor_char_boundary(start)..];
    let trimmed = match slice.find('\n') {
        Some(i) => &slice[i + 1..],
        None => slice,
    };
    format!("...(已截断)\n{trimmed}")
}

async fn run_shell(script: &str, timeout: Duration) -> Result<String> {
    let out = tokio::time::timeout(
        timeout,
        tokio::process::Command::new("sh")
            .args(["-c", script])
            .output(),
    )
    .await
    .map_err(|_| anyhow!("shell command timed out"))??;
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        combined.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    if out.status.success() {
        Ok(combined)
    } else {
        bail!("{combined}")
    }
}

async fn restart_self() {
    tokio::time::sleep(Duration::from_secs(1)).await;
    warn!("Machine command: restarting R2bX");
    if std::env::var_os("INVOCATION_ID").is_none()
        && (Path::new("/sbin/rc-service").exists() || Path::new("/usr/sbin/rc-service").exists())
    {
        if let Ok(mut child) = tokio::process::Command::new("sh")
            .args(["-c", "sleep 1; rc-service R2bX restart >/dev/null 2>&1"])
            .spawn()
        {
            let _ = child.wait().await;
            return;
        }
    }
    // Prefer SIGTERM to self so `wait_shutdown()` performs graceful traffic flush & socket shutdown
    // before systemd `Restart=always` (RestartSec=2) restarts the process.
    #[cfg(unix)]
    unsafe {
        libc::kill(std::process::id() as libc::pid_t, libc::SIGTERM);
    }
    // Fallback only, for a graceful shutdown that hangs. It must outlast the final
    // traffic flush (8 s per node, run concurrently) or that flush is cut short.
    tokio::time::sleep(Duration::from_secs(25)).await;
    std::process::exit(0);
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Fetch expected SHA256 exclusively from official GitHub endpoints (.dgst first, then Releases API).
/// Never trust mirrors for digest verification.
async fn fetch_github_sha256(
    http: &reqwest::Client,
    repo: &str,
    version: &str,
    asset: &str,
) -> Option<String> {
    let dgst_url = format!("https://github.com/{repo}/releases/download/{version}/{asset}.dgst");
    if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(15), http.get(&dgst_url).send()).await {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                for line in body.lines() {
                    let line = line.trim();
                    if let Some(rest) = line
                        .strip_prefix("SHA2-256=")
                        .or_else(|| line.strip_prefix("SHA256="))
                    {
                        let hex = rest.trim().to_ascii_lowercase();
                        if is_sha256_hex(&hex) {
                            return Some(hex);
                        }
                    }
                }
            }
        }
    }

    // Fallback: GitHub Releases API `assets[].digest` ("sha256:<64hex>")
    let api_url = format!("https://api.github.com/repos/{repo}/releases/tags/{version}");
    if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(15), http.get(&api_url).send()).await {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some(assets) = val.get("assets").and_then(|v| v.as_array()) {
                    for a in assets {
                        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if name == asset {
                            if let Some(d) = a
                                .get("digest")
                                .and_then(|v| v.as_str())
                                .and_then(|s| s.strip_prefix("sha256:"))
                            {
                                let hex = d.trim().to_ascii_lowercase();
                                if is_sha256_hex(&hex) {
                                    return Some(hex);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Probe up to 1 MiB from `url` using HTTP Range and return throughput in bytes/sec (0.0 on failure).
async fn probe_mirror_speed(http: &reqwest::Client, url: &str) -> f64 {
    let start = Instant::now();
    let req = http
        .get(url)
        .header("Range", format!("bytes=0-{}", PROBE_BYTES - 1));
    let fut = async {
        let mut resp = req.send().await.ok()?;
        let status = resp.status();
        if status != reqwest::StatusCode::OK && status != reqwest::StatusCode::PARTIAL_CONTENT {
            return None;
        }
        let mut received: usize = 0;
        while received < PROBE_BYTES {
            match resp.chunk().await {
                Ok(Some(chunk)) => received += chunk.len(),
                _ => break,
            }
        }
        Some(received)
    };
    let received = tokio::time::timeout(PROBE_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    if received < 64 * 1024 {
        return 0.0;
    }
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    received as f64 / elapsed
}

/// Concurrently probe all candidate URLs and sort fastest-first (failed ones stay last in original order).
async fn rank_mirrors(http: &reqwest::Client, urls: &[String]) -> Vec<String> {
    let mut handles = Vec::with_capacity(urls.len());
    for (idx, u) in urls.iter().enumerate() {
        let http = http.clone();
        let url = u.clone();
        handles.push(tokio::spawn(async move {
            let speed = probe_mirror_speed(&http, &url).await;
            (idx, url, speed)
        }));
    }
    let mut results = Vec::with_capacity(urls.len());
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }
    results.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    results.into_iter().map(|(_, url, _)| url).collect()
}

/// Stream download directly to disk while computing SHA256 incrementally (zero RAM spike),
/// emitting periodic progress updates and aborting slow mirrors automatically.
/// Release zips are a few MiB; anything near this is not one.
const MAX_DOWNLOAD_BYTES: u64 = 256 << 20;

async fn download_streaming<F>(
    http: &reqwest::Client,
    url: &str,
    dest: &Path,
    max_time: Duration,
    min_speed_bps: u64,
    expected_sha: Option<&str>,
    progress: &F,
) -> Result<()>
where
    F: Fn(String),
{
    let deadline = Instant::now() + max_time;
    let mut resp = tokio::time::timeout(Duration::from_secs(20), http.get(url).send())
        .await
        .map_err(|_| anyhow!("连接超时"))??;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status());
    }
    let total = resp.content_length();
    if total.is_some_and(|t| t > MAX_DOWNLOAD_BYTES) {
        bail!("文件过大（{} MB），已拒绝", total.unwrap_or(0) >> 20);
    }
    let mut file = tokio::fs::File::create(dest).await?;
    let mut hasher = Sha256::new();

    let mut done: u64 = 0;
    let mut window_bytes: u64 = 0;
    let mut window_start = Instant::now();
    let mut last_report = Instant::now();
    let mut slow_windows: u8 = 0;

    loop {
        let now = Instant::now();
        if now >= deadline {
            bail!("超过 {} 秒未下载完成", max_time.as_secs());
        }
        let read_budget = (deadline - now).min(Duration::from_secs(30));
        let chunk_opt = tokio::time::timeout(read_budget, resp.chunk())
            .await
            .map_err(|_| anyhow!("读取超时"))??;
        let Some(chunk) = chunk_opt else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        // A mirror is untrusted until the hash matches; don't let it fill the disk first.
        if done + chunk.len() as u64 > MAX_DOWNLOAD_BYTES {
            bail!("下载内容超过 {} MB，已中止", MAX_DOWNLOAD_BYTES >> 20);
        }
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
        done += chunk.len() as u64;
        window_bytes += chunk.len() as u64;

        let win_elapsed = window_start.elapsed();
        if last_report.elapsed() >= PROGRESS_INTERVAL {
            let speed = window_bytes as f64 / win_elapsed.as_secs_f64().max(0.001);
            if let Some(tot) = total {
                progress(format!(
                    "已下载 {:.1}/{:.1} MB，{:.0} KB/s",
                    done as f64 / 1e6,
                    tot as f64 / 1e6,
                    speed / 1024.0
                ));
            } else {
                progress(format!(
                    "已下载 {:.1} MB，{:.0} KB/s",
                    done as f64 / 1e6,
                    speed / 1024.0
                ));
            }
            last_report = Instant::now();
        }
        if win_elapsed >= SPEED_WINDOW {
            let speed = window_bytes as f64 / win_elapsed.as_secs_f64().max(0.001);
            if min_speed_bps > 0 && speed < min_speed_bps as f64 {
                slow_windows += 1;
                if slow_windows >= 2 {
                    bail!("速度持续低于 {} KB/s", min_speed_bps >> 10);
                }
            } else {
                slow_windows = 0;
            }
            window_bytes = 0;
            window_start = Instant::now();
        }
    }

    file.flush().await?;
    drop(file);

    if done == 0 {
        bail!("下载内容为空");
    }
    if let Some(exp) = expected_sha {
        let actual = hex::encode(hasher.finalize());
        if actual != exp {
            bail!("SHA256 校验失败: {actual}");
        }
    }
    Ok(())
}

/// Sync `/usr/bin/R2bX` management script after upgrading the binary (best-effort,
/// validated with `bash -n`). The script runs as root, so it is taken from the
/// SHA256-verified release zip when bundled; older releases without it fall back
/// to raw.githubusercontent.com only (never an unverifiable third-party mirror).
async fn refresh_management_script<F>(
    http: &reqwest::Client,
    repo: &str,
    version: &str,
    bundled: &Path,
    progress: &F,
) where
    F: Fn(String),
{
    let script_path = Path::new(SCRIPT_PATH);
    if !script_path.exists() {
        return;
    }
    let tmp = PathBuf::from(format!("{SCRIPT_PATH}.new"));
    let mut sources: Vec<Vec<u8>> = Vec::new();
    if let Ok(b) = tokio::fs::read(bundled).await {
        sources.push(b);
    } else {
        let url = format!("https://raw.githubusercontent.com/{repo}/{version}/install/R2bX.sh");
        if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(20), http.get(&url).send()).await
            && resp.status().is_success()
            && let Ok(bytes) = resp.bytes().await
        {
            sources.push(bytes.to_vec());
        }
    }
    for bytes in &sources {
        if bytes.is_empty() || tokio::fs::write(&tmp, bytes).await.is_err() {
            continue;
        }
        let syntax_ok = tokio::process::Command::new("bash")
            .args(["-n", tmp.to_string_lossy().as_ref()])
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false);
        if !syntax_ok {
            let _ = tokio::fs::remove_file(&tmp).await;
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).await;
        }
        if tokio::fs::rename(&tmp, script_path).await.is_ok() {
            progress("管理脚本已同步更新".to_string());
            return;
        }
    }
    let _ = tokio::fs::remove_file(&tmp).await;
}

#[derive(Deserialize, Default)]
struct UpgradeParams {
    #[serde(default)]
    version: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    mirror: String,
    #[serde(default)]
    sha256: HashMap<String, String>,
}

fn release_arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("64"),
        "aarch64" => Ok("arm64-v8a"),
        other => bail!("当前架构不支持自动升级: {other}"),
    }
}

fn is_valid_token(s: &str, allow_slash: bool) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-' | b'+')
                || (allow_slash && b == b'/')
        })
}

async fn run_upgrade(
    ws: &WSHandle,
    cmd_id: &str,
    params_val: &Value,
    fallback_version: &str,
    trusted_channel: bool,
) -> Result<(bool, String)> {
    let p: UpgradeParams = serde_json::from_value(params_val.clone()).unwrap_or_default();
    let version = p.version.trim();
    let repo = if p.repo.trim().is_empty() || !trusted_channel {
        DEFAULT_REPO
    } else {
        p.repo.trim()
    };
    if !is_valid_token(version, false) || version == "latest" {
        bail!("版本号无效: {version:?}");
    }
    if !is_valid_token(repo, true) || !repo.contains('/') {
        bail!("仓库格式无效: {repo:?}");
    }
    let cur = read_installed_version(fallback_version);
    if cur == version {
        return Ok((false, format!(">>> 当前已是 {cur}，无需升级")));
    }

    let progress = |msg: String| {
        ws.send_event(
            "machine.command.progress",
            &serde_json::json!({ "id": cmd_id, "output": format!(">>> {msg}") }),
        );
    };

    let http = reqwest::Client::builder()
        .user_agent("V2bX")
        .connect_timeout(Duration::from_secs(10))
        .build()?;

    let arch = release_arch()?;
    let asset = format!("R2bX-linux-{arch}.zip");
    if !trusted_channel {
        progress(
            "面板连接未使用 HTTPS/WSS：忽略面板下发的校验值、镜像与仓库，仅使用官方仓库和 github.com 的校验值"
                .to_string(),
        );
    }
    let mut expected_sha = p
        .sha256
        .get(&asset)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| trusted_channel && is_sha256_hex(s));
    if expected_sha.is_none() {
        // Bounded as a whole: the per-request timeouts cover connecting, not a
        // response body that stalls, which would leave the upgrade lock held.
        expected_sha = tokio::time::timeout(
            Duration::from_secs(45),
            fetch_github_sha256(&http, repo, version, &asset),
        )
        .await
        .ok()
        .flatten();
    }
    // Fail closed: mirrors (and plain-http) are untrusted, and the new binary is
    // executed as root. The checksum must come from the panel or from github.com.
    let Some(expected_sha) = expected_sha else {
        bail!(
            "未能获取 {asset} 的 SHA256（面板未下发且无法访问 github.com），为安全起见拒绝升级"
        );
    };

    let mirror = p.mirror.trim();
    let panel_url = if trusted_channel
        && (mirror.starts_with("https://") || mirror.starts_with("http://"))
    {
        let base = if mirror.ends_with('/') {
            mirror.to_string()
        } else {
            format!("{mirror}/")
        };
        Some(format!("{base}{asset}"))
    } else {
        None
    };

    let gh_path = format!("{repo}/releases/download/{version}/{asset}");
    let mut candidate_urls = Vec::with_capacity(GITHUB_MIRRORS.len() + 1);
    if let Some(ref pu) = panel_url {
        candidate_urls.push(pu.clone());
    }
    for m in GITHUB_MIRRORS {
        candidate_urls.push(format!("{m}{gh_path}"));
    }

    // Unpredictable name, created exclusively with 0700 so no other local user can
    // pre-create or swap files in it (the extracted binary is executed as root).
    // Staged next to the installed binary rather than in /tmp: the new binary is
    // run once from here as a self-test, which fails when /tmp is mounted noexec
    // (and /tmp is often a small tmpfs).
    let stage_root = {
        let d = exec_dir();
        if d.is_dir() { d } else { std::env::temp_dir() }
    };
    // Leftovers of an upgrade that was killed mid-way (only one runs at a time).
    if let Ok(rd) = std::fs::read_dir(&stage_root) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(".upgrade-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    let stage = stage_root.join(format!(".upgrade-{:016x}", rand::random::<u64>()));
    {
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&stage)?;
    }
    let _stage_guard = TempDirGuard(stage.clone());
    let zip_file = stage.join("R2bX.zip");
    let extract_dir = stage.join("files");

    progress("并发测速下载源...".to_string());
    let ranked = rank_mirrors(&http, &candidate_urls).await;

    let mut downloaded = false;
    for url in &ranked {
        progress(format!("下载: {url}"));
        match download_streaming(
            &http,
            url,
            &zip_file,
            Duration::from_secs(600),
            100 << 10, // 100 KB/s min speed
            Some(expected_sha.as_str()),
            &progress,
        )
        .await
        {
            Ok(()) => {
                downloaded = true;
                break;
            }
            Err(e) => progress(format!("失败: {e}")),
        }
    }

    if !downloaded {
        progress("所有下载源均较慢，放宽限速重试".to_string());
        let mut relaxed = Vec::with_capacity(RELAXED_MIRRORS.len() + 1);
        if let Some(ref pu) = panel_url {
            relaxed.push(pu.clone());
        }
        for m in RELAXED_MIRRORS {
            relaxed.push(format!("{m}{gh_path}"));
        }
        for url in &relaxed {
            progress(format!("下载: {url}"));
            match download_streaming(
                &http,
                url,
                &zip_file,
                Duration::from_secs(1800),
                20 << 10, // 20 KB/s min speed
                Some(expected_sha.as_str()),
                &progress,
            )
            .await
            {
                Ok(()) => {
                    downloaded = true;
                    break;
                }
                Err(e) => progress(format!("失败: {e}")),
            }
        }
    }

    if !downloaded {
        bail!("所有下载源均失败");
    }

    tokio::fs::create_dir_all(&extract_dir).await?;
    let zf = zip_file.clone();
    let ed = extract_dir.clone();
    tokio::task::spawn_blocking(move || extract_zip_native(&zf, &ed))
        .await
        .map_err(|e| anyhow!("解压任务异常: {e}"))??;

    let new_bin = extract_dir.join("R2bX");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&new_bin, std::fs::Permissions::from_mode(0o755)).await?;
    }
    let ver_check = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(&new_bin)
            .arg("version")
            .output(),
    )
    .await
    .map_err(|_| anyhow!("新版本校验超时"))??;
    if !ver_check.status.success() {
        bail!("新版本无法运行");
    }
    progress("新版本校验通过".to_string());

    let exe_dir = exec_dir();
    let exe = exe_dir.join("R2bX");
    let bak = exe_dir.join("R2bX.bak");
    let tmp_new = exe_dir.join("R2bX.new");
    if exe.exists() {
        let _ = tokio::fs::copy(&exe, &bak).await;
    }
    tokio::fs::copy(&new_bin, &tmp_new).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(&tmp_new, std::fs::Permissions::from_mode(0o755)).await;
    }
    tokio::fs::rename(&tmp_new, &exe).await?;
    let _ = tokio::fs::write(exe_dir.join(".version"), format!("{version}\n")).await;
    let _ = tokio::fs::write(Path::new("/etc/R2bX/.panel_version"), format!("{version}\n")).await;

    // Managed file: always refresh, so older installs drop the fixed 32 MiB buffer
    // values that overrode bbr.sh's RAM-sized settings.
    let sysctl_src = extract_dir.join("99-r2bx-performance.conf");
    let sysctl_dst = Path::new("/etc/sysctl.d/99-r2bx-performance.conf");
    if sysctl_src.exists() {
        let _ = tokio::fs::create_dir_all("/etc/sysctl.d").await;
        if tokio::fs::copy(&sysctl_src, sysctl_dst).await.is_ok() {
            // Apply now rather than at the next reboot. Best effort, bounded.
            let apply = tokio::process::Command::new("sysctl")
                .arg("-p")
                .arg(sysctl_dst)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = tokio::time::timeout(Duration::from_secs(10), apply).await;
        }
    }

    progress(format!("已替换 {}（旧版本备份为 R2bX.bak，可用 r2bx rollback 回滚）", exe.display()));
    refresh_management_script(&http, repo, version, &extract_dir.join("R2bX.sh"), &progress).await;
    Ok((true, format!(">>> 升级到 {version} 完成，即将重启")))
}

fn extract_zip_native(zip_path: &Path, dest: &Path) -> Result<()> {
    let file = std::fs::File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| anyhow!("不是有效的 zip 压缩包: {e}"))?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        // `enclosed_name()` prevents ZipSlip path traversal (`../`).
        let Some(rel) = entry.enclosed_name() else {
            bail!("压缩包包含非法路径: {}", entry.name());
        };
        let out_path = dest.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = std::fs::File::create(&out_path)?;
            std::io::copy(&mut entry, &mut out)?;
        }
    }
    Ok(())
}

fn exec_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok().or(Some(p)))
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("/usr/local/R2bX"))
}

/// Returns `true` if sync succeeded (or pushed nodes were applied), `false` if HTTP fetch failed.
async fn sync_nodes(
    cfg: &MachineConfig,
    client: &MachineClient,
    engine: &Arc<Engine>,
    ws: Option<&WSHandle>,
    pushed: Option<Vec<MachineNode>>,
    running: &mut HashMap<i64, RunningNode>,
    pull_secs: &mut u64,
) -> bool {
    let nodes = match pushed {
        Some(n) => n,
        None => match client.fetch_nodes().await {
            Ok(resp) => {
                if resp.base_config.pull_interval > 0 {
                    // Clamped: 1 s would hammer the panel, and a huge value overflows
                    // the timer (a panic aborts the process).
                    *pull_secs = resp.base_config.pull_interval.clamp(10, 86_400);
                }
                auditlog::set_site_config(&cfg.api_host, resp.base_config.access_log.as_ref());
                resp.nodes
            }
            Err(e) => {
                error!("Fetch machine nodes failed: {e}");
                return false;
            }
        },
    };

    let mut desired: HashMap<i64, (String, &'static str, bool)> = HashMap::new();
    for n in nodes {
        let Some(nt) = normalize_supported_node_type(n.effective_type()) else {
            warn!(node_id = n.id, kind = n.effective_type(), "Skipping unsupported node type in Rust engine");
            continue;
        };
        let key = format!("{}|{}|{}", n.id, nt, n.proxy_protocol);
        desired.insert(n.id, (key, nt, n.proxy_protocol));
    }

    // Stop removed or changed nodes
    let to_stop: Vec<i64> = running
        .iter()
        .filter(|(id, rn)| {
            desired
                .get(id)
                .map(|(k, _, _)| k != &rn.key)
                .unwrap_or(true)
        })
        .map(|(&id, _)| id)
        .collect();

    for id in to_stop {
        if let Some(rn) = running.remove(&id) {
            info!(node_id = id, "Stopping removed/changed node");
            rn.ctrl.close().await;
        }
    }

    // Start newly added nodes
    let mut all_started = true;
    for (id, (key, nt, pp)) in desired {
        if running.contains_key(&id) {
            continue;
        }
        let Ok(nc) = cfg.build_node_config(id, nt, pp) else {
            continue;
        };
        match NodeController::start(nc, cfg.machine_id, engine.clone(), ws.cloned()).await {
            Ok(ctrl) => {
                running.insert(id, RunningNode { key, ctrl });
            }
            Err(e) => {
                error!(node_id = id, node_type = nt, "Start machine node failed: {e:#}");
                all_started = false;
            }
        }
    }
    // A node that failed to start counts as a failed sync, so the caller retries
    // on its short backoff instead of waiting a full poll interval (up to 5 min
    // with the WebSocket online).
    all_started
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evt(name: &str, data: Value) -> WSEvent {
        WSEvent {
            event: name.to_string(),
            data,
            timestamp: None,
        }
    }

    #[tokio::test]
    async fn live_watch_reports_on_the_asking_socket_until_stopped() {
        let (ws, mut rx) = WSHandle::detached(64);
        let prefix = livelog::tag_prefix("https://panel.example/");
        let mine = "[https://panel.example]-vless:3";
        let other_panel = "[https://other.example]-vless:3";
        let uid = 900_001;

        assert!(!handle_live(&ws, &prefix, &evt("machine.command", Value::Null)));
        assert!(handle_live(
            &ws,
            &prefix,
            &evt("machine.live.watch", serde_json::json!({"sid": "L1", "uid": uid, "ttl": 60})),
        ));
        assert!(livelog::track(other_panel, uid).is_none());
        assert!(livelog::track(mine, uid + 1).is_none());
        let c = livelog::track(mine, uid).expect("watched");
        c.open("tcp", "example.com".into(), 443, "tls", "direct");
        c.add_up(3);
        drop(c);

        let text = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no batch within 5 s")
            .unwrap();
        let msg: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(msg["event"], "machine.live.event");
        let data = &msg["data"];
        assert_eq!(data["sid"], "L1");
        assert_eq!(data["dropped"], 0);
        let events = data["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["k"], "open");
        assert_eq!(events[0]["node"], 3);
        assert_eq!(events[1]["k"], "close");
        assert_eq!(events[1]["up"], 3);

        assert!(handle_live(&ws, &prefix, &evt("machine.live.stop", serde_json::json!({"sid": "L1"}))));
        assert!(livelog::track(mine, uid).is_none());
    }
}

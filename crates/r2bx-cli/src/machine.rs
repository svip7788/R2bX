use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use r2bx_common::config::{normalize_supported_node_type, MachineConfig};
use r2bx_core::Engine;
use r2bx_panel::machine::{MachineClient, MachineNode, V2bXStatus};
use r2bx_panel::ws::{spawn_ws_client, WSEvent, WSHandle};

use crate::controller::NodeController;
use crate::status_linux::StatusCollector;

const DEFAULT_PULL_SECS: u64 = 60;
const WS_PULL_SECS: u64 = 300;
const STATUS_INTERVAL_SECS: u64 = 60;
const MAX_CMD_OUTPUT: usize = 64 * 1024;
const DEFAULT_REPO: &str = "svip7788/R2bX";
const BBR_SCRIPT: &str = include_str!("../../../scripts/bbr.sh");
const GITHUB_MIRRORS: &[&str] = &[
    "https://github.com/",
    "https://ghfast.top/https://github.com/",
    "https://gh-proxy.com/https://github.com/",
    "https://ghproxy.net/https://github.com/",
];

static OP_BUSY: AtomicBool = AtomicBool::new(false);

struct RunningNode {
    key: String,
    ctrl: NodeController,
}

pub struct MachineManager {
    shutdown: Arc<Notify>,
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
        let shutdown = Arc::new(Notify::new());
        let sd = shutdown.clone();

        let task = tokio::spawn(async move {
            run_machine_loop(cfg, client, engine, version, sd).await;
        });

        Ok(Self { shutdown, task })
    }

    pub async fn close(self) {
        self.shutdown.notify_waiters();
        let _ = self.task.await;
    }
}

async fn run_machine_loop(
    cfg: MachineConfig,
    client: Arc<MachineClient>,
    engine: Arc<Engine>,
    version: String,
    shutdown: Arc<Notify>,
) {
    info!(machine_id = cfg.machine_id, panel = %cfg.api_host, "Machine mode started");

    // 1. Attempt machine-level WS connection
    let (mut ws_handle, mut ws_rx) = try_connect_ws(&cfg, &client).await;

    let mut running: HashMap<i64, RunningNode> = HashMap::new();
    let mut pull_secs = DEFAULT_PULL_SECS;

    // Initial node sync
    sync_nodes(&cfg, &client, &engine, ws_handle.as_ref(), None, &mut running, &mut pull_secs).await;

    let mut status_collector = StatusCollector::new();
    // Initial status report after 5s (lets net speed delta sample cleanly, matching Go version).
    let status_start = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut status_tick = tokio::time::interval_at(status_start, Duration::from_secs(STATUS_INTERVAL_SECS));

    let mut pull_tick = tokio::time::interval(Duration::from_secs(pull_secs));
    pull_tick.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = status_tick.tick() => {
                let mut status = status_collector.collect();
                status.v2bx = V2bXStatus {
                    status: "active".to_string(),
                    version: read_installed_version(&version),
                };
                if let Err(e) = client.report_status(&status).await {
                    warn!("Report machine status failed: {e}");
                }
            }
            _ = pull_tick.tick() => {
                if ws_handle.is_none() {
                    let (h, rx) = try_connect_ws(&cfg, &client).await;
                    ws_handle = h;
                    ws_rx = rx;
                }
                sync_nodes(&cfg, &client, &engine, ws_handle.as_ref(), None, &mut running, &mut pull_secs).await;
                let ws_online = ws_handle.as_ref().map(|w| w.is_connected()).unwrap_or(false);
                let next_secs = if ws_online { WS_PULL_SECS } else { pull_secs };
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
                    &mut running,
                    &mut pull_secs,
                    evt,
                ).await;
            }
        }
    }

    if let Some(ws) = ws_handle {
        ws.close();
    }
    for (_, rn) in running.drain() {
        rn.ctrl.close().await;
    }
}

async fn try_connect_ws(
    cfg: &MachineConfig,
    client: &MachineClient,
) -> (Option<WSHandle>, Option<tokio::sync::mpsc::Receiver<WSEvent>>) {
    match client.handshake().await {
        Ok(hs) if hs.websocket.enabled && !hs.websocket.ws_url.is_empty() => {
            let (h, rx) = spawn_ws_client(
                hs.websocket.ws_url,
                cfg.token.clone(),
                cfg.machine_id,
                0,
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
    running: &mut HashMap<i64, RunningNode>,
    pull_secs: &mut u64,
    evt: WSEvent,
) {
    match evt.event.as_str() {
        "sync.nodes" | "machine.nodes" => {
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
                handle_command(cfg, version, ws, running, cmd).await;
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
    running: &HashMap<i64, RunningNode>,
    cmd: MachineCommand,
) {
    let Some(ws) = ws.cloned() else { return };
    let cfg = cfg.clone();
    let version = version.to_string();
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
                    "版本: {}\n机器 ID: {}（{}）\nWebSocket: {}\n内核: rust\n运行节点({}): {}",
                    read_installed_version(&version),
                    cfg.machine_id,
                    cfg.api_host,
                    ws.is_connected(),
                    ids.len(),
                    ids.join(", ")
                );
                if let Ok(o) = run_shell(
                    "systemctl status R2bX --no-pager -l 2>&1 | sed -n '1,12p'",
                    Duration::from_secs(10),
                )
                .await
                {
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
                match run_upgrade(&ws, &cmd.id, &cmd.params, &version).await {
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
            other => {
                reply(false, format!("不支持的命令: {other}"));
            }
        }
    });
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
    // Prefer SIGTERM to self so `wait_shutdown()` performs graceful node/socket shutdown
    // before systemd `Restart=always` restarts the process.
    #[cfg(unix)]
    unsafe {
        libc::kill(std::process::id() as libc::pid_t, libc::SIGTERM);
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    std::process::exit(0);
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn fetch_github_sha256(
    http: &reqwest::Client,
    repo: &str,
    version: &str,
    asset: &str,
) -> Option<String> {
    let url = format!("https://github.com/{repo}/releases/download/{version}/{asset}.dgst");
    let resp = tokio::time::timeout(Duration::from_secs(15), http.get(&url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    for line in body.lines() {
        let line = line.trim();
        if let Some(rest) = line
            .strip_prefix("SHA2-256=")
            .or_else(|| line.strip_prefix("SHA256="))
        {
            let hex = rest.trim().to_ascii_lowercase();
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hex);
            }
        }
    }
    None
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
) -> Result<(bool, String)> {
    let p: UpgradeParams = serde_json::from_value(params_val.clone()).unwrap_or_default();
    let version = p.version.trim();
    let repo = if p.repo.trim().is_empty() {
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
        .timeout(Duration::from_secs(300))
        .build()?;

    let arch = release_arch()?;
    let asset = format!("R2bX-linux-{arch}.zip");
    let mut expected_sha = p
        .sha256
        .get(&asset)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    if expected_sha.is_none() {
        expected_sha = fetch_github_sha256(&http, repo, version, &asset).await;
    }
    if expected_sha.is_none() {
        progress("未能从 GitHub 获取 SHA256，仅校验压缩包完整性".to_string());
    }

    let mut urls = Vec::new();
    let mirror = p.mirror.trim();
    if mirror.starts_with("https://") || mirror.starts_with("http://") {
        let base = if mirror.ends_with('/') {
            mirror.to_string()
        } else {
            format!("{mirror}/")
        };
        urls.push(format!("{base}{asset}"));
    }
    let gh_path = format!("{repo}/releases/download/{version}/{asset}");
    for m in GITHUB_MIRRORS {
        urls.push(format!("{m}{gh_path}"));
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let stage = std::env::temp_dir().join(format!("r2bx-upgrade-{ts}"));
    tokio::fs::create_dir_all(&stage).await?;
    let _stage_guard = TempDirGuard(stage.clone());
    let zip_file = stage.join("R2bX.zip");
    let extract_dir = stage.join("files");

    let mut downloaded = false;
    for url in &urls {
        progress(format!("下载: {url}"));
        match http.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(bytes) if !bytes.is_empty() => {
                    if let Some(ref exp) = expected_sha {
                        let actual = hex::encode(Sha256::digest(&bytes));
                        if &actual != exp {
                            progress(format!("SHA256 校验失败: {actual}"));
                            continue;
                        }
                    }
                    tokio::fs::write(&zip_file, &bytes).await?;
                    downloaded = true;
                    break;
                }
                Ok(_) => progress("下载内容为空".to_string()),
                Err(e) => progress(format!("读取失败: {e}")),
            },
            Ok(resp) => progress(format!("HTTP {}", resp.status())),
            Err(e) => progress(format!("下载失败: {e}")),
        }
    }
    if !downloaded {
        bail!("所有下载源均失败");
    }

    tokio::fs::create_dir_all(&extract_dir).await?;
    let unzip_out = tokio::process::Command::new("unzip")
        .args([
            "-oq",
            zip_file.to_string_lossy().as_ref(),
            "-d",
            extract_dir.to_string_lossy().as_ref(),
        ])
        .output()
        .await;
    match unzip_out {
        Ok(o) if o.status.success() => {}
        Ok(o) => bail!("解压失败: {}", String::from_utf8_lossy(&o.stderr)),
        Err(e) => bail!("执行 unzip 失败: {e}"),
    }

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

    progress(format!("已替换 {}（旧版本备份为 R2bX.bak）", exe.display()));
    Ok((true, format!(">>> 升级到 {version} 完成，即将重启")))
}

fn exec_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok().or(Some(p)))
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("/usr/local/R2bX"))
}

async fn sync_nodes(
    cfg: &MachineConfig,
    client: &MachineClient,
    engine: &Arc<Engine>,
    ws: Option<&WSHandle>,
    pushed: Option<Vec<MachineNode>>,
    running: &mut HashMap<i64, RunningNode>,
    pull_secs: &mut u64,
) {
    let nodes = match pushed {
        Some(n) => n,
        None => match client.fetch_nodes().await {
            Ok(resp) => {
                if resp.base_config.pull_interval > 0 {
                    *pull_secs = resp.base_config.pull_interval;
                }
                resp.nodes
            }
            Err(e) => {
                error!("Fetch machine nodes failed: {e}");
                return;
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
            }
        }
    }
}

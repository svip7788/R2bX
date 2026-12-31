use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use r2bx_common::config::NodeConfig;
use r2bx_common::limiter::{NodeLimiter, WsDeviceUpdate};
use r2bx_common::types::{NodeInfo, UserInfo, UserTraffic};
use rustc_hash::{FxHashMap, FxHashSet};
use r2bx_core::Engine;
use r2bx_panel::client::{to_fx_map, PanelClient, SpeedAck, SpeedReport, UserListUpdate};
use r2bx_panel::ws::{
    spawn_ws_client, WSDevicesData, WSDevicesDeltaData, WSEvent, WSSpeedLimitData, WSSpeedShareData,
    WSUserDeltaData, WSUsersData, WSHandle,
};

pub struct NodeController {
    pub tag: String,
    engine: Arc<Engine>,
    shutdown: Arc<Cancel>,
    ws_evt_tx: mpsc::Sender<WSEvent>,
    // The machine may acquire its socket after this node starts. That handle
    // and its channels persist across every reconnect of the WS client.
    machine_ws: Arc<OnceLock<WSHandle>>,
    /// Set when an event for this node had to be dropped; the loop then does a
    /// full HTTP resync on its next pull tick.
    resync: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl NodeController {
    pub async fn start(
        mut cfg: NodeConfig,
        machine_id: i64,
        engine: Arc<Engine>,
        shared_ws: Option<WSHandle>,
    ) -> Result<Self> {
        let node_id = cfg.api.node_id;
        let tag = format!("[{}]-{}:{}", cfg.api.api_host, cfg.api.node_type, node_id);
        let mut client = PanelClient::new(&cfg.api, machine_id)?;

        // 1. Fetch initial node info, user list, alive list
        let info = client
            .get_node_info()
            .await
            .context("initial get_node_info")?
            .ok_or_else(|| anyhow::anyhow!("empty initial node info"))?;
        apply_panel_cert_override(&mut cfg, &info);

        let initial_users = match client
            .get_user_list()
            .await
            .context("initial get_user_list")?
        {
            Some(UserListUpdate::Full(u)) => u,
            _ => Vec::new(),
        };

        let limiter = NodeLimiter::new(&cfg.options.limit_config);
        limiter.set_label(&tag);
        // The two fetches above already timed the panel's clock: know the offset
        // before the config's speed snapshot, with its absolute expiries, goes in.
        sync_clock(&tag, &client, &limiter);
        apply_node_policies(&limiter, &info, None, &cfg);

        if let Ok(alive) = client.get_user_alive().await {
            limiter.update_alive_counts(
                to_fx_map(alive.alive),
                alive.device_ipv4_prefix,
                to_fx_map(alive.excess),
            );
        }

        // A controller restart can inherit a table with a failed final flush.
        // Keep its bytes billable, but outside this controller's first sample.
        let mut report = ReportState {
            device_online_min_bytes: (cfg.options.device_online_min_traffic.max(0) as u64) * 1000,
            ..ReportState::default()
        };
        report.observe_policy(&tag, &engine, limiter.dynamic_version());

        // 2. Start inbound in Rust engine
        engine
            .add_node(tag.clone(), &info, &cfg.options, limiter.clone())
            .await?;
        engine.replace_users(&tag, &initial_users)?;

        info!(
            tag = %tag,
            port = info.server_port,
            users = initial_users.len(),
            "Node controller started"
        );

        let shutdown = Arc::new(Cancel::new());
        let resync = Arc::new(AtomicBool::new(false));
        let (ws_evt_tx, ws_evt_rx) = mpsc::channel::<WSEvent>(128);

        // Standalone mode: optionally establish per-node WebSocket
        // A machine token cannot authenticate a standalone node socket. If
        // the machine handshake is late, keep HTTP until attach_machine_ws.
        let own_ws = if machine_id == 0 && shared_ws.is_none() {
            match client.handshake().await {
                Ok(hs) if hs.websocket.enabled && !hs.websocket.ws_url.is_empty() => {
                    let (handle, mut rx) =
                        spawn_ws_client(hs.websocket.ws_url, cfg.api.key.clone(), 0, node_id);
                    let fwd_tx = ws_evt_tx.clone();
                    tokio::spawn(async move {
                        // Backpressure instead of dropping: overflow is then
                        // detected (and counted) in one place, the WS client.
                        while let Some(evt) = rx.recv().await {
                            if fwd_tx.send(evt).await.is_err() {
                                break;
                            }
                        }
                    });
                    Some(handle)
                }
                _ => None,
            }
        } else {
            None
        };

        let machine_ws = Arc::new(OnceLock::new());
        if let Some(ws) = shared_ws {
            machine_ws.get_or_init(|| ws);
        }
        let task = tokio::spawn(run_node_loop(
            tag.clone(),
            cfg,
            client,
            info,
            engine.clone(),
            limiter,
            own_ws,
            machine_ws.clone(),
            ws_evt_rx,
            shutdown.clone(),
            resync.clone(),
            report,
        ));

        Ok(Self {
            tag,
            engine,
            shutdown,
            ws_evt_tx,
            machine_ws,
            resync,
            task,
        })
    }

    pub fn attach_machine_ws(&self, ws: &WSHandle) {
        self.machine_ws.get_or_init(|| ws.clone());
    }

    /// Deliver a machine-level WS event routed to this node.
    pub fn push_ws_event(&self, evt: WSEvent) {
        if self.ws_evt_tx.try_send(evt).is_err() {
            // Queue full: the event is gone. While the WS is up, user deltas are
            // not repaired by HTTP polling, so ask the loop for a full resync.
            self.resync.store(true, Ordering::Release);
        }
    }

    /// Force an immediate config & user sync from panel (e.g. on SIGHUP / remote reload).
    pub fn trigger_sync(&self) {
        self.push_ws_event(WSEvent {
            event: "sync.config".to_string(),
            data: serde_json::Value::Null,
            timestamp: None,
        });
    }

    pub async fn close(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
        self.engine.del_node(&self.tag).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_node_loop(
    tag: String,
    mut cfg: NodeConfig,
    mut client: PanelClient,
    mut cur_info: NodeInfo,
    engine: Arc<Engine>,
    limiter: Arc<NodeLimiter>,
    own_ws: Option<WSHandle>,
    machine_ws: Arc<OnceLock<WSHandle>>,
    mut ws_evt_rx: mpsc::Receiver<WSEvent>,
    shutdown: Arc<Cancel>,
    resync: Arc<AtomicBool>,
    mut report: ReportState,
) {
    // Use the same current socket for reports, overflow detection and recovery.
    let ws_handle = || machine_ws.get().or(own_ws.as_ref());
    let mut seen_ws_overflow = ws_handle().map(|w| w.overflow_count()).unwrap_or(0);
    let mut push_interval = normalize_interval(cur_info.push_interval, 60);
    let mut pull_interval = normalize_interval(cur_info.pull_interval, 60);
    let mut push_tick = make_interval(push_interval);
    let mut pull_tick = make_interval(pull_interval);
    // BT / SSH reports drive the panel's auto-ban; V2bX-pro flushes them every few
    // seconds instead of waiting for the next traffic report.
    let mut violation_tick = make_interval(VIOLATION_FLUSH);

    // Applies a panel-changed interval; called after every path that can replace
    // `cur_info` (WS push and HTTP poll), not only the WS one.
    fn retime(cur: &mut Duration, tick: &mut tokio::time::Interval, new: Duration) {
        if new != *cur {
            *cur = new;
            *tick = make_interval(new);
        }
    }
    // The initial user list was fetched just before this loop started.
    let mut user_sync = UserSync { last_poll: Some(Instant::now()), ..UserSync::default() };
    // Request a full WS `sync.devices` baseline once connected so cross-node
    // IP-deduplicated device limits start immediately instead of falling back to HTTP counts.
    let mut device_sync = DeviceSync { pending: true, ..DeviceSync::default() };
    let min_report_bytes = (cfg.options.min_report_traffic.max(0) as u64) * 1024;

    loop {
        sync_clock(&tag, &client, &limiter);
        report.observe_policy(&tag, &engine, limiter.dynamic_version());
        device_sync.request_if_due(ws_handle(), cfg.api.node_id);
        tokio::select! {
            _ = shutdown.cancelled() => break,
            Some(evt) = ws_evt_rx.recv() => {
                // Drain whatever else is queued and merge runs of user deltas, so a
                // burst (bulk expiry, mass edit) costs one user-table rebuild per
                // run instead of one per event, and the queue doesn't overflow.
                let mut batch = vec![evt];
                while batch.len() < WS_BATCH_MAX {
                    match ws_evt_rx.try_recv() {
                        Ok(e) => batch.push(e),
                        Err(_) => break,
                    }
                }
                for evt in coalesce_user_deltas(batch) {
                    let Some(evt) = device_sync.route(&tag, &limiter, evt) else { continue };
                    handle_ws_event(
                        &tag,
                        &mut cfg,
                        &mut client,
                        &mut cur_info,
                        &engine,
                        &limiter,
                        &resync,
                        &mut user_sync,
                        evt,
                    ).await;
                }
                retime(&mut push_interval, &mut push_tick, normalize_interval(cur_info.push_interval, 60));
                retime(&mut pull_interval, &mut pull_tick, normalize_interval(cur_info.pull_interval, 60));
            }
            _ = violation_tick.tick() => {
                if limiter.has_violations() {
                    let deadline = tokio::time::Instant::now() + VIOLATION_FLUSH;
                    flush_violations(&tag, &client, &limiter, deadline).await;
                }
            }
            _ = push_tick.tick() => {
                // Bounded so a hung panel cannot hold a stop/restart past the service
                // manager's stop timeout.
                report_cycle(
                    &tag,
                    &client,
                    &engine,
                    &limiter,
                    ws_handle(),
                    min_report_bytes,
                    &mut report,
                    tokio::time::Instant::now() + REPORT_DEADLINE,
                    true,
                ).await;
                if std::mem::take(&mut report.refresh_config) {
                    // Recover a missed policy update without resetting unrelated
                    // user and device tables on every node.
                    client.reset_node_cache();
                    pull_tick.reset_immediately();
                }
            }
            _ = pull_tick.tick() => {
                let ws_online = ws_handle().map(|w| w.is_connected()).unwrap_or(false);
                // A WS event was dropped somewhere (queue overflow): the deltas it
                // carried are lost for good, so fall back to one full HTTP sync.
                let ws_overflow = ws_handle().map(|w| w.overflow_count()).unwrap_or(0);
                let force = resync.swap(false, Ordering::AcqRel) | (ws_overflow != seen_ws_overflow);
                seen_ws_overflow = ws_overflow;
                if force {
                    warn!(tag, "WS events were dropped, forcing a full user/config resync");
                    device_sync.pending |= limiter.invalidate_device_revision();
                    client.reset_node_cache();
                    client.reset_user_ver();
                }
                // Always keep HTTP polling alive as fallback (slower when WS is online).
                // Each fetch gives way to shutdown: three sequential panel calls with
                // their own timeouts would otherwise delay the final traffic flush
                // past the stop timeout. (Dropping a GET mid-flight changes nothing.)
                let Some(info_res) = or_shutdown(&shutdown, client.get_node_info()).await else { break };
                match info_res {
                    Ok(Some(new_info)) => {
                        apply_node_update(&tag, &mut cfg, &mut cur_info, new_info, &engine, &limiter, &resync).await;
                        retime(&mut push_interval, &mut push_tick, normalize_interval(cur_info.push_interval, 60));
                        retime(&mut pull_interval, &mut pull_tick, normalize_interval(cur_info.pull_interval, 60));
                    }
                    Ok(None) => {}
                    // E.g. the node was switched to a transport R2bX cannot serve:
                    // it keeps running as before, and says why it ignores the change.
                    Err(e) => warn!(tag, "node config not applied: {e:#}"),
                }
                // The WebSocket is fire-and-forget, and the panel pushes nothing for
                // changes made by bulk SQL (a plan edit applied to all its users), so
                // with it up the list is still polled, just rarely. Without this a
                // lost `remove` let that user through until the next reconnect.
                let due = user_sync.last_poll.is_none_or(|t| t.elapsed() >= WS_FALLBACK_POLL);
                // Keep the HTTP fallback for old panels and stale WS data.
                let alive_due = !ws_online || force || due;
                if !ws_online || force || due {
                    let Some(users_res) = or_shutdown(&shutdown, client.get_user_list()).await else { break };
                    match users_res {
                        Ok(upd) => {
                            user_sync.last_poll = Some(Instant::now());
                            if let Some(upd) = upd {
                                apply_user_list_update(&tag, &mut client, &engine, upd, &mut user_sync);
                            }
                        }
                        Err(e) => {
                            warn!(tag, "Fetch user list failed: {e}");
                            // A forced resync must not be forgotten because one fetch failed.
                            if force {
                                resync.store(true, Ordering::Release);
                            }
                        }
                    }
                }
                if ws_online && limiter.needs_device_refresh() {
                    device_sync.pending = true;
                }
                if alive_due {
                    let Some(alive_res) = or_shutdown(&shutdown, client.get_user_alive()).await else { break };
                    if let Ok(alive) = alive_res {
                        limiter.update_alive_counts(
                            to_fx_map(alive.alive),
                            alive.device_ipv4_prefix,
                            to_fx_map(alive.excess),
                        );
                        log_excess_kicks(&tag, limiter.enforce_excess());
                    }
                }
            }
        }
    }

    // This controller is going away: stop accepting and close every connection
    // first, so nothing keeps relaying (uncounted, never kicked) against a node
    // nobody syncs anymore. Then give relay tasks a moment to finish counting.
    let closed = engine.begin_stop(&tag);
    if closed > 0 {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // Final flush on shutdown/restart/node removal so the last push interval of
    // traffic is not lost. Each panel call is bounded so a dead panel can't stall
    // process exit; traffic that provably never reached the panel is restored (kept
    // in the user table, which the engine hands to the next node with the same tag).
    report_cycle(
        &tag,
        &client,
        &engine,
        &limiter,
        ws_handle(),
        0,
        &mut report,
        tokio::time::Instant::now() + std::time::Duration::from_secs(8),
        false,
    )
    .await;

    if let Some(ws) = own_ws {
        ws.close();
    }
}

const WS_BATCH_MAX: usize = 512;
/// How often queued violation reports are flushed to the panel.
const VIOLATION_FLUSH: Duration = Duration::from_secs(5);
/// The panel handles at most this many violation items per request.
const VIOLATION_BATCH: usize = 200;

/// Per-controller recovery, including machines sharing one socket. Keep no
/// second copy of the device table. A full received in the same batch cancels
/// a queued request and a saturated send queue can retry on the next tick.
#[derive(Default)]
struct DeviceSync {
    pending: bool,
    last_request: Option<Instant>,
}

impl DeviceSync {
    fn route(&mut self, tag: &str, limiter: &NodeLimiter, evt: WSEvent) -> Option<WSEvent> {
        match evt.event.as_str() {
            "sync.devices" | "sync.devices.delta" => {
                self.receive(tag, limiter, evt);
                None
            }
            // The WS client queues this before any frames from a new session.
            // Request a fresh baseline immediately and keep forwarding for config/user refresh.
            "sync.config" if evt.data.is_null() => {
                limiter.invalidate_device_revision();
                self.pending = true;
                Some(evt)
            }
            _ => Some(evt),
        }
    }

    fn receive(&mut self, tag: &str, limiter: &NodeLimiter, evt: WSEvent) {
        let applied = match evt.event.as_str() {
            "sync.devices" => WSDevicesData::decode(evt.data).is_some_and(|d| {
                let update = match d.rev {
                    Some(rev) => WsDeviceUpdate::Full { rev },
                    None => WsDeviceUpdate::Legacy,
                };
                limiter.update_ws_devices(d.users, d.device_ipv4_prefix, d.excess, update)
            }),
            "sync.devices.delta" => WSDevicesDeltaData::decode(evt.data).is_some_and(|d| {
                limiter.update_ws_devices(
                    d.users,
                    d.device_ipv4_prefix,
                    d.excess,
                    WsDeviceUpdate::Delta {
                        base_rev: &d.base_rev,
                        rev: d.rev,
                        removed: &d.removed,
                    },
                )
            }),
            _ => return,
        };
        self.pending = !applied;
        if applied {
            log_excess_kicks(tag, limiter.enforce_excess());
        } else {
            limiter.invalidate_device_revision();
        }
    }

    fn request_if_due(&mut self, ws: Option<&WSHandle>, node_id: i64) {
        const RETRY: Duration = Duration::from_secs(30);
        if self.pending
            && self.last_request.is_none_or(|t| t.elapsed() >= RETRY)
            && ws.is_some_and(|w| w.request_devices(node_id))
        {
            self.pending = false;
            self.last_request = Some(Instant::now());
        }
    }
}

fn log_excess_kicks(tag: &str, kicked: Vec<(i64, usize)>) {
    for (uid, closed) in kicked {
        info!(tag, uid, closed, "Kicked excess device connections");
    }
}

/// Send queued violation reports in panel-sized batches; whatever could not be
/// delivered goes back on the queue for the next flush.
async fn flush_violations(
    tag: &str,
    client: &PanelClient,
    limiter: &NodeLimiter,
    deadline: tokio::time::Instant,
) {
    let mut pending = limiter.drain_violations();
    while !pending.is_empty() {
        let rest = pending.split_off(pending.len().min(VIOLATION_BATCH));
        let res = if tokio::time::Instant::now() >= deadline {
            Err(anyhow::anyhow!("report deadline passed"))
        } else {
            tokio::time::timeout_at(deadline, client.report_violations(&pending))
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("panel report timed out")))
        };
        if let Err(e) = res {
            warn!(tag, "Report violations failed, keeping them for the next cycle: {e}");
            pending.extend(rest);
            limiter.requeue_violations(pending);
            return;
        }
        pending = rest;
    }
}
/// How often the user list is polled while the WebSocket is up.
const WS_FALLBACK_POLL: Duration = Duration::from_secs(300);
/// Slack when comparing a WebSocket push with a polled snapshot's time (request
/// round trip, push delay): within it the push is treated as the newer one.
const WS_GRACE: Duration = Duration::from_secs(5);
/// Initial sample boundary tolerance for the local dynamic speed detector
/// (matches the panel's 25 ms window boundary slack).
const DYN_SLACK: Duration = Duration::from_millis(25);
/// Upper bound for one regular report cycle (all of its panel calls together).
const REPORT_DEADLINE: Duration = Duration::from_secs(15);
/// A proxy rollout can briefly return 404/405/501. Re-probe with a new
/// reporting cycle so a single bad response cannot disable reconciliation forever.
const V2_RETRY: Duration = Duration::from_secs(300);

/// `f`, unless shutdown is requested first.
async fn or_shutdown<T>(shutdown: &Cancel, f: impl std::future::Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => None,
        v = f => Some(v),
    }
}

/// Merge consecutive `sync.user.delta` events with the same effective action
/// (add/update → upsert, remove/delete → remove). Order between different
/// actions and other events is preserved, so the result is equivalent.
fn coalesce_user_deltas(batch: Vec<WSEvent>) -> Vec<WSEvent> {
    fn kind(e: &WSEvent) -> Option<&'static str> {
        if e.event != "sync.user.delta" || !e.data.get("users").is_some_and(|u| u.is_array()) {
            return None;
        }
        match e.data.get("action").and_then(|a| a.as_str()) {
            Some("add" | "update") => Some("update"),
            Some("remove" | "delete") => Some("remove"),
            _ => None,
        }
    }
    let mut out: Vec<WSEvent> = Vec::with_capacity(batch.len());
    for mut e in batch {
        let k = kind(&e);
        if let (Some(k), Some(prev)) = (k, out.last_mut())
            && kind(prev) == Some(k)
            && let (Some(dst), Some(src)) = (
                prev.data.get_mut("users").and_then(|u| u.as_array_mut()),
                e.data.get_mut("users").and_then(|u| u.as_array_mut()),
            )
        {
            dst.append(src);
            prev.data["action"] = serde_json::Value::from(k);
            continue;
        }
        out.push(e);
    }
    out
}

async fn handle_ws_event(
    tag: &str,
    cfg: &mut NodeConfig,
    client: &mut PanelClient,
    cur_info: &mut NodeInfo,
    engine: &Arc<Engine>,
    limiter: &Arc<NodeLimiter>,
    resync: &AtomicBool,
    user_sync: &mut UserSync,
    evt: WSEvent,
) {
    match evt.event.as_str() {
        "sync.config" => {
            if let Some(raw_cfg) = evt.data.get("config") {
                if let Ok(bytes) = serde_json::to_vec(raw_cfg) {
                    if let Ok(new_info) = client.parse_ws_config(&bytes) {
                        apply_node_update(tag, cfg, cur_info, new_info, engine, limiter, resync).await;
                        // The HTTP ETag / body hash still describe the last *polled*
                        // config. If a later push that restores it is lost, the next
                        // poll would answer "unchanged" and this pushed config would
                        // stick; make the next poll apply whatever the panel has.
                        client.reset_node_cache();
                    }
                }
            } else {
                // Empty `sync.config` (e.g. after WS reconnect): pull fresh config + users via HTTP.
                client.reset_node_cache();
                if let Ok(Some(new_info)) = client.get_node_info().await {
                    apply_node_update(tag, cfg, cur_info, new_info, engine, limiter, resync).await;
                }
                if let Ok(Some(upd)) = client.get_user_list().await {
                    apply_user_list_update(tag, client, engine, upd, user_sync);
                }
            }
        }
        "sync.users" => {
            if let Ok(d) = serde_json::from_value::<WSUsersData>(evt.data) {
                client.mark_users_synced();
                user_sync.ws_full(Instant::now());
                let _ = engine.replace_users(tag, &d.users);
            }
        }
        "sync.user.delta" => {
            if let Ok(d) = serde_json::from_value::<WSUserDeltaData>(evt.data) {
                user_sync.ws_delta(d.users.iter().map(|u| u.id), Instant::now());
                match d.action.as_str() {
                    "add" | "update" => {
                        let _ = engine.upsert_users(tag, &d.users);
                    }
                    "remove" | "delete" => {
                        let uids: Vec<i64> = d.users.iter().map(|u| u.id).collect();
                        let _ = engine.remove_uids(tag, &uids);
                    }
                    _ => {}
                }
            }
        }
        "speed.limit" => {
            let applied = match serde_json::from_value::<WSSpeedLimitData>(evt.data) {
                Ok(d) => limiter.apply_speed_batch(d),
                Err(e) => {
                    warn!(tag, "Unreadable speed.limit push from the panel: {e}");
                    false
                }
            };
            if !applied {
                // Includes a push arriving before its matching policy version.
                client.reset_node_cache();
            }
        }
        "speed.share" => {
            if let Ok(d) = serde_json::from_value::<WSSpeedShareData>(evt.data) {
                for u in d.users {
                    let _ = limiter.update_speed_share(u.id, u.divisor, u.ttl);
                }
            }
        }
        _ => {}
    }
}

async fn apply_node_update(
    tag: &str,
    cfg: &mut NodeConfig,
    cur_info: &mut NodeInfo,
    new_info: NodeInfo,
    engine: &Arc<Engine>,
    limiter: &Arc<NodeLimiter>,
    resync: &AtomicBool,
) {
    let mut new_info = new_info;
    // WS `sync.config` carries no `base_config`: keep the intervals from the last
    // config that had them instead of resetting to the 60s default.
    if new_info.push_interval.is_zero() {
        new_info.push_interval = cur_info.push_interval;
    }
    if new_info.pull_interval.is_zero() {
        new_info.pull_interval = cur_info.pull_interval;
    }
    let need_rebuild = cur_info.core_hash != new_info.core_hash;
    apply_panel_cert_override(cfg, &new_info);
    apply_node_policies(limiter, &new_info, Some(cur_info), cfg);

    if need_rebuild {
        info!(tag, "Core node config changed, rebuilding inbound seamlessly");
        if let Err(e) = engine
            .add_node(tag.to_string(), &new_info, &cfg.options, limiter.clone())
            .await
        {
            error!(tag, "Rebuild inbound failed, will retry on the next poll: {e:#}");
            // `cur_info` is left untouched, and the client must forget that it has
            // seen this config: otherwise every later poll answers "unchanged" and
            // the rebuild is never attempted again (e.g. the new port was busy for a
            // moment). Users may also have changed while the inbound was down.
            resync.store(true, Ordering::Release);
            return;
        }
    } else {
        info!(tag, "Hot-reloaded node policies without rebuilding inbound");
    }
    *cur_info = new_info;
}

fn apply_node_policies(
    limiter: &NodeLimiter,
    info: &NodeInfo,
    prev: Option<&NodeInfo>,
    cfg: &NodeConfig,
) {
    if prev.is_none_or(|p| p.rules != info.rules) {
        limiter.update_rules(&info.rules);
    }
    // The panel's setting wins when it sends one; otherwise the local config's.
    let dynamic = info
        .dynamic_speed_limit
        .clone()
        .or_else(|| cfg.options.limit_config.local_dynamic());
    limiter.update_dynamic_config(dynamic);
    if prev.is_none_or(|p| p.user_egress != info.user_egress) {
        limiter.update_egress(info.user_egress.as_ref());
    }
    limiter.update_ip_watch(info.ip_watch.as_ref());
    if let Some(cl) = info.conn_limit {
        limiter.set_conn_limit(cl);
    } else {
        limiter.set_conn_limit(cfg.options.limit_config.conn_limit);
    }
}

fn apply_panel_cert_override(cfg: &mut NodeConfig, info: &NodeInfo) {
    if let Some(pc) = &info.cert_config {
        cfg.options.cert_config.cert_mode = pc.cert_mode.clone();
        if !pc.cert_file.is_empty() {
            cfg.options.cert_config.cert_file = pc.cert_file.clone();
        }
        if !pc.key_file.is_empty() {
            cfg.options.cert_config.key_file = pc.key_file.clone();
        }
        if !pc.cert_domain.is_empty() {
            cfg.options.cert_config.cert_domain = pc.cert_domain.clone();
        }
        cfg.options.cert_config.reject_unknown_sni = pc.reject_unknown_sni;
    }
    let cc = &mut cfg.options.cert_config;
    if cc.cert_mode == "self" && cc.cert_domain.trim().is_empty() {
        cc.cert_domain = info.tls_server_name().to_string();
    }
}

/// `DeviceOnlineMinTraffic`: users that moved some traffic this cycle, but less
/// than `min_bytes`, are left out of the online report (V2bX-pro: background
/// keep-alives of an idle phone should not take a device slot). Users with no
/// traffic at all this cycle are kept, as V2bX-pro does.
fn drop_light_users(online: &mut HashMap<i64, Vec<String>>, traffic: &[UserTraffic], min_bytes: u64) {
    for t in traffic {
        if t.upload.saturating_add(t.download) < min_bytes {
            online.remove(&t.uid);
        }
    }
}

/// What one node's report loop carries from cycle to cycle.
struct ReportState {
    v2_retry_at: Option<Instant>,
    /// Dynamic policy and monotonic boundary of the current traffic sample.
    speed_enabled: bool,
    speed_version: String,
    refresh_config: bool,
    /// Whether the last regular report reconciled speed limits with the panel;
    /// only changes are logged.
    speed_healthy: Option<bool>,
    sample_since: Instant,
    /// Traffic handed back after a report that never reached the panel, per uid,
    /// so the next cycle can tell it apart from fresh traffic.
    restored: HashMap<i64, [u64; 2]>,
    /// The panel still holds a device list from this node that has not been
    /// replaced by an empty one.
    devices_on_panel: bool,
    /// `DeviceOnlineMinTraffic` in bytes: a user whose traffic this cycle is
    /// above zero but below it is not reported online (V2bX-pro semantics).
    device_online_min_bytes: u64,
}

impl Default for ReportState {
    fn default() -> Self {
        Self {
            v2_retry_at: None,
            speed_enabled: false,
            speed_version: String::new(),
            refresh_config: false,
            speed_healthy: None,
            sample_since: Instant::now(),
            restored: HashMap::new(),
            devices_on_panel: false,
            device_online_min_bytes: 0,
        }
    }
}

impl ReportState {
    fn observe_policy(&mut self, tag: &str, engine: &Engine, policy: Option<(bool, String)>) {
        let (enabled, version) = policy.unwrap_or_default();
        if enabled && (!self.speed_enabled || self.speed_version != version) {
            // An old rule (or a MinReportTraffic threshold) may have accumulated
            // bytes before activation. Snapshot only on policy transitions.
            let pending = engine.take_traffic(tag, 0);
            engine.restore_traffic(tag, &pending);
            self.restored = pending.iter().map(|t| (t.uid, [t.upload, t.download])).collect();
            self.sample_since = Instant::now();
        }
        self.speed_enabled = enabled;
        self.speed_version = version;
    }

    // A failed traffic report is only sent again when it provably never reached
    // the panel. The panel does not de-duplicate, and a resend is merged with the
    // next interval's traffic, so retrying a report the panel did book (it was
    // just slow to answer) billed the same bytes again every cycle.
    fn settle_failed(
        &mut self,
        engine: &Engine,
        tag: &str,
        what: &str,
        e: &anyhow::Error,
        traffic: &[UserTraffic],
    ) {
        if safe_to_resend(e) {
            warn!(tag, "{what} not delivered, traffic kept for the next report: {e:#}");
            engine.restore_traffic(tag, traffic);
            for t in traffic {
                let r = self.restored.entry(t.uid).or_insert([0, 0]);
                r[0] = r[0].saturating_add(t.upload);
                r[1] = r[1].saturating_add(t.download);
            }
        } else if traffic.is_empty() {
            warn!(tag, "{what} failed: {e:#}");
        } else {
            let bytes: u64 = traffic
                .iter()
                .map(|t| t.upload.saturating_add(t.download))
                .fold(0, u64::saturating_add);
            warn!(
                tag,
                users = traffic.len(),
                bytes,
                "{what} failed after it was sent; the panel may already have booked it, \
                 so this traffic is not sent again (avoids double billing): {e:#}"
            );
        }
    }

    fn take_replayed(&mut self, traffic: &[UserTraffic]) -> HashMap<i64, [u64; 2]> {
        if self.restored.is_empty() {
            return HashMap::new();
        }
        traffic.iter().filter_map(|t| self.restored.remove(&t.uid).map(|r| (t.uid, r))).collect()
    }

    fn speed_report<'a>(
        &'a self,
        limiter: &NodeLimiter,
        elapsed: Duration,
        replayed: &'a HashMap<i64, [u64; 2]>,
    ) -> Option<SpeedReport<'a>> {
        if self.speed_version.is_empty() {
            return None;
        }
        Some(SpeedReport {
            speed_version: &self.speed_version,
            speed_sample_ms: self.speed_enabled.then(|| elapsed.as_millis().max(1) as u64),
            speed_ack: limiter.speed_checkpoint()
                .filter(|(version, _, _)| self.speed_enabled && *version == self.speed_version)
                .map(|(version, revision, active)| SpeedAck { version, revision, active }),
            speed_replayed: replayed,
        })
    }

    fn apply_speed_response(
        &mut self,
        limiter: &NodeLimiter,
        snapshot: Option<WSSpeedLimitData>,
        ws_connected: bool,
    ) -> bool {
        if self.speed_version.is_empty() {
            // A legacy panel cannot return snapshots. Keep its original WS fallback.
            return ws_connected;
        }
        let Some(batch) = snapshot else {
            // A connected socket cannot compensate for a failed traffic submission.
            return false;
        };
        // An empty delta at our confirmed watermark is a conditional HTTP
        // response. It leaves current policies in place, unlike an empty full.
        if !batch.full && batch.users.is_empty() && self.speed_enabled && batch.revision > 0
            && batch.version == self.speed_version
            && limiter.speed_checkpoint().is_some_and(|(v, r, _)| v == batch.version && r == batch.revision)
        {
            return true;
        }
        if !batch.full || batch.version.is_empty() || (batch.revision == 0 && !batch.users.is_empty()) {
            self.refresh_config = true;
            return false;
        }
        // A changed parent can alter this node's eligibility without changing the
        // site-wide policy version. The panel reserves revision 0 for disabled nodes.
        if batch.version != self.speed_version || self.speed_enabled != (batch.revision > 0) {
            self.refresh_config = true;
            // A newer config may have disabled the rule or exempted a user.
            // Do not start a local penalty under the superseded config.
            return true;
        }
        if !self.speed_enabled {
            return true;
        }
        if !limiter.apply_speed_batch(batch) {
            self.refresh_config = true;
            return false;
        }
        true
    }
}

/// The cycle's deadline had already passed, so the call was never started.
#[derive(Debug)]
struct NotSent;

impl std::fmt::Display for NotSent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "report deadline passed before the request was sent")
    }
}
impl std::error::Error for NotSent {}

/// Whether a failed traffic report may be sent again without billing twice.
fn safe_to_resend(e: &anyhow::Error) -> bool {
    e.is::<NotSent>() || r2bx_panel::client::is_not_delivered(e)
}

/// One report to the panel: traffic, online devices, violations.
///
/// `heartbeat`: post even when there is nothing to report. The panel marks a node
/// online from its `/report` (or user-list) calls; a node on a live WebSocket no
/// longer polls the user list, so without this an idle node showed as offline
/// after 5 minutes and raised the panel's "node down" alert after 30.
#[allow(clippy::too_many_arguments)]
async fn report_cycle(
    tag: &str,
    client: &PanelClient,
    engine: &Arc<Engine>,
    limiter: &Arc<NodeLimiter>,
    ws: Option<&WSHandle>,
    min_report_bytes: u64,
    state: &mut ReportState,
    deadline: tokio::time::Instant,
    heartbeat: bool,
) {
    async fn bounded<T>(
        deadline: tokio::time::Instant,
        f: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        if tokio::time::Instant::now() >= deadline {
            return Err(anyhow::Error::new(NotSent));
        }
        tokio::time::timeout_at(deadline, f)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("panel report timed out")))
    }

    // A user below MinReportTraffic would otherwise be charged several cycles'
    // bytes against one cycle's sample. Bill small deltas promptly while enabled.
    let threshold = if state.speed_enabled { 0 } else { min_report_bytes };
    let now = Instant::now();
    let elapsed = now.duration_since(std::mem::replace(&mut state.sample_since, now));
    let mut traffic = engine.take_traffic(tag, threshold);
    let replayed = state.take_replayed(&traffic);
    let mut online: HashMap<i64, Vec<String>> = limiter.take_online_users();
    if state.device_online_min_bytes > 0 && !online.is_empty() {
        drop_light_users(&mut online, &traffic, state.device_online_min_bytes);
    }
    let online_conns: HashMap<i64, usize> = limiter.snapshot_online_conns();
    if limiter.has_violations() {
        flush_violations(tag, client, limiter, deadline).await;
    }

    // The panel replaces this node's whole device list with each WS report, so
    // when the last user leaves one empty report is needed to clear it; otherwise
    // the departed devices keep counting against device limits until they expire.
    if !online.is_empty() {
        state.devices_on_panel = true;
    }
    if let Some(w) = ws
        && w.is_connected() && state.devices_on_panel
    {
        w.send_device_report(client.node_id, &online);
        state.devices_on_panel = !online.is_empty();
    }

    let idle = traffic.is_empty() && online.is_empty() && online_conns.is_empty();
    let mut snapshot = None;
    if state.v2_retry_at.is_some_and(|at| now >= at) {
        state.v2_retry_at = None;
    }
    if state.v2_retry_at.is_none() && (!idle || heartbeat) {
        let speed = state.speed_report(limiter, elapsed, &replayed);
        let report = client.report_v2_with_speed(&traffic, &online, &online_conns, speed);
        match bounded(deadline, report).await {
            Ok(batch) => snapshot = batch,
            Err(e) if e.is::<r2bx_panel::client::UnsupportedReportError>() => {
                state.v2_retry_at = Some(Instant::now() + V2_RETRY);
            }
            Err(e) => state.settle_failed(engine, tag, "V2 report", &e, &traffic),
        }
    }

    // Only an explicitly unsupported endpoint can send this same report via V1.
    // A failed probe with an ambiguous billing outcome must not fall through.
    if state.v2_retry_at.is_some() {
        if !traffic.is_empty()
            && let Err(e) = bounded(deadline, client.report_user_traffic_v1(&traffic)).await
        {
            state.settle_failed(engine, tag, "V1 traffic report", &e, &traffic);
        }
        if !online.is_empty()
            && let Err(e) = bounded(deadline, client.report_online_users_v1(&online)).await
        {
            warn!(tag, "V1 online users report failed: {e}");
        }
    }

    // This reply was timed too: apply its snapshot with the offset it measured.
    sync_clock(tag, client, limiter);
    let ws_connected = ws.is_some_and(|w| w.is_connected());
    let refreshing = state.refresh_config;
    let healthy = state.apply_speed_response(limiter, snapshot, ws_connected);
    if state.refresh_config && !refreshing {
        info!(tag, "The panel's speed limit reply does not fit this node's policy, fetching the node config again");
    }
    // Not on the final flush, where an idle node sends nothing at all.
    if heartbeat && state.speed_enabled && !state.speed_version.is_empty() {
        match (state.speed_healthy.replace(healthy), healthy) {
            (Some(true) | None, false) => warn!(
                tag,
                "The panel did not reconcile dynamic speed limits; this node detects them by itself until it does"
            ),
            (Some(false), true) => info!(tag, "The panel reconciles dynamic speed limits again"),
            _ => {}
        }
    } else if heartbeat {
        state.speed_healthy = None;
    }
    if state.speed_enabled {
        // Only after accounting (including any restore) can we reuse the buffer.
        // A retry must never feed the same bytes into the local detector twice.
        if !replayed.is_empty() {
            for t in &mut traffic {
                if let Some(prev) = replayed.get(&t.uid) {
                    t.upload = t.upload.saturating_sub(prev[0]);
                    t.download = t.download.saturating_sub(prev[1]);
                }
            }
        }
        limiter.record_local_traffic_sample(&traffic, healthy, elapsed, DYN_SLACK);
    }
}

/// Keeps polled user lists and WebSocket pushes from undoing each other.
///
/// The panel answers a poll from a snapshot that can be half a minute old, while
/// a push describes the user as of now. Applied blindly, a poll landing just
/// after a push put back what the push had changed: a user removed for running
/// out of traffic was re-added, and a reset UUID reverted to the old one, until
/// the next poll.
#[derive(Default)]
struct UserSync {
    /// uid -> when a WebSocket delta last changed it.
    touched: FxHashMap<i64, Instant>,
    /// What a snapshot older than the push said about a touched uid (`None`:
    /// not in the list). It becomes the truth once a later snapshot, newer than
    /// the push, shows no further change for that uid.
    deferred: FxHashMap<i64, Option<UserInfo>>,
    /// When the WebSocket last delivered the whole list.
    ws_full_at: Option<Instant>,
    last_poll: Option<Instant>,
}

enum PolledUsers {
    /// The whole snapshot predates a WebSocket full sync: nothing in it is news.
    Stale,
    Full(Vec<UserInfo>),
    Delta {
        add: Vec<UserInfo>,
        remove: Vec<i64>,
        /// The panel's user count, when the local table should now match it.
        total: Option<usize>,
    },
}

impl UserSync {
    fn ws_delta(&mut self, uids: impl Iterator<Item = i64>, now: Instant) {
        for uid in uids {
            self.touched.insert(uid, now);
        }
    }

    fn ws_full(&mut self, now: Instant) {
        self.touched.clear();
        self.deferred.clear();
        self.ws_full_at = Some(now);
    }

    /// What of a polled update, describing the panel at `snapshot_at`, to apply.
    /// `local` returns the node's current entries for the given uids.
    fn reconcile(
        &mut self,
        upd: UserListUpdate,
        snapshot_at: Instant,
        local: impl FnOnce(&FxHashSet<i64>) -> Vec<UserInfo>,
    ) -> PolledUsers {
        let cutoff = snapshot_at.checked_sub(WS_GRACE).unwrap_or(snapshot_at);
        if self.ws_full_at.is_some_and(|t| t > cutoff) {
            // The next poll's delta starts from this snapshot, so nothing is lost.
            return PolledUsers::Stale;
        }
        self.touched.retain(|_, t| *t > cutoff);
        let recent: FxHashSet<i64> = self.touched.keys().copied().collect();

        match upd {
            UserListUpdate::Full(mut users) => {
                // A full list settles everything except the uids pushed after it.
                self.deferred.clear();
                if !recent.is_empty() {
                    for &uid in &recent {
                        self.deferred.insert(uid, None);
                    }
                    users.retain(|u| match self.deferred.get_mut(&u.id) {
                        Some(slot) => {
                            *slot = Some(u.clone());
                            false
                        }
                        None => true,
                    });
                    users.extend(local(&recent));
                }
                PolledUsers::Full(users)
            }
            UserListUpdate::Delta { mut add, mut remove, total } => {
                if !self.deferred.is_empty() {
                    let mentioned: FxHashSet<i64> =
                        add.iter().map(|u| u.id).chain(remove.iter().copied()).collect();
                    let settled: Vec<i64> = self
                        .deferred
                        .keys()
                        .copied()
                        .filter(|uid| !recent.contains(uid))
                        .collect();
                    for uid in settled {
                        let state = self.deferred.remove(&uid).flatten();
                        if mentioned.contains(&uid) {
                            continue; // this delta carries something newer
                        }
                        match state {
                            Some(info) => add.push(info),
                            None => remove.push(uid),
                        }
                    }
                }
                if !recent.is_empty() {
                    add.retain(|u| {
                        let held = recent.contains(&u.id);
                        if held {
                            self.deferred.insert(u.id, Some(u.clone()));
                        }
                        !held
                    });
                    remove.retain(|uid| {
                        let held = recent.contains(uid);
                        if held {
                            self.deferred.insert(*uid, None);
                        }
                        !held
                    });
                }
                // While pushes newer than the snapshot are in play the two counts
                // legitimately differ.
                let total = (recent.is_empty() && self.deferred.is_empty() && total > 0).then_some(total);
                PolledUsers::Delta { add, remove, total }
            }
        }
    }
}

fn apply_user_list_update(
    tag: &str,
    client: &mut PanelClient,
    engine: &Arc<Engine>,
    upd: UserListUpdate,
    user_sync: &mut UserSync,
) {
    let snapshot_at = client.user_list_at().unwrap_or_else(Instant::now);
    let polled = user_sync.reconcile(upd, snapshot_at, |uids| {
        engine.users_by_uid(tag, uids.iter().copied())
    });
    match polled {
        PolledUsers::Stale => {}
        PolledUsers::Full(users) => {
            let _ = engine.replace_users(tag, &users);
        }
        PolledUsers::Delta { add, remove, total } => {
            if !remove.is_empty() {
                let _ = engine.remove_uids(tag, &remove);
            }
            if !add.is_empty() {
                let _ = engine.upsert_users(tag, &add);
            }
            let have = engine.user_count(tag);
            if let Some(total) = total
                && have != total
            {
                warn!(
                    tag,
                    have,
                    panel_total = total,
                    "User delta count mismatch; forcing full refresh next cycle"
                );
                client.reset_user_ver();
            }
        }
    }
}

/// A clock change worth a warning of its own once a skew has been reported.
const CLOCK_WARN_STEP_SECS: i64 = 30;

/// Hand the limiter the panel-versus-node clock offset the client measured, and
/// say so when it changes: an unsynchronised clock is the operator's to fix.
fn sync_clock(tag: &str, client: &PanelClient, limiter: &NodeLimiter) {
    let offset = client.clock_offset();
    let Some(prev) = limiter.set_clock_offset(offset) else {
        return;
    };
    if offset == 0 {
        info!(tag, "This machine's clock agrees with the panel's again");
    } else if prev == 0 || (offset - prev).abs() >= CLOCK_WARN_STEP_SECS {
        warn!(
            tag,
            "This machine's clock is {} s {} the panel's. Dynamic speed limit times are corrected for it; \
             turn on time synchronisation (chrony / systemd-timesyncd) on this machine",
            offset.abs(),
            if offset < 0 { "ahead of" } else { "behind" },
        );
    } else {
        debug!(tag, offset_secs = offset, "Clock offset to the panel updated");
    }
}

fn make_interval(period: Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

fn normalize_interval(d: Duration, fallback_secs: u64) -> Duration {
    if d.is_zero() {
        Duration::from_secs(fallback_secs)
    } else {
        // Upper bound too: a nonsensical panel value (u64::MAX seconds) overflows
        // the timer's `Instant` arithmetic, and a panic aborts the whole process.
        d.clamp(Duration::from_secs(10), Duration::from_secs(86_400))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_users_are_not_reported_online() {
        let mut online: HashMap<i64, Vec<String>> =
            [(1, vec!["a".into()]), (2, vec!["b".into()]), (3, vec!["c".into()])].into();
        let traffic = [
            UserTraffic { uid: 1, upload: 100, download: 50 },
            UserTraffic { uid: 2, upload: 150_000, download: 100_000 },
        ];
        drop_light_users(&mut online, &traffic, 200_000);
        let mut kept: Vec<_> = online.keys().copied().collect();
        kept.sort();
        assert_eq!(kept, [2, 3]);
    }
    use serde_json::json;

    fn ev(event: &str, data: serde_json::Value) -> WSEvent {
        WSEvent {
            event: event.to_string(),
            data,
            timestamp: None,
        }
    }

    fn speed_node() -> (NodeConfig, NodeInfo, Arc<NodeLimiter>) {
        let cfg: NodeConfig = serde_json::from_value(json!({
            "ApiHost":"http://127.0.0.1:1", "NodeID":1, "NodeType":"vless", "ListenIP":"127.0.0.1"
        })).unwrap();
        let info = r2bx_panel::client::parse_node_info(1, "vless", br#"{
            "server_port":0,
            "dynamic_speed_limit":{
                "enable":true,"global":true,"version":"v","trigger_time":10,"trigger_speed":8,
                "limit_time":60,"limit_speed":1,
                "snapshot":{"version":"v","revision":1,"full":true,"users":[]}
            }
        }"#).unwrap();
        let limiter = NodeLimiter::new(&cfg.options.limit_config);
        apply_node_policies(&limiter, &info, None, &cfg);
        (cfg, info, limiter)
    }

    #[tokio::test]
    async fn report_interval_delays_after_slow_cycle_instead_of_bursting() {
        let mut tick = make_interval(Duration::from_millis(30));
        tick.tick().await;
        // Simulate a slow report blocking past the next scheduled tick.
        tokio::time::sleep(Duration::from_millis(50)).await;
        // First tick fires immediately; the following one must wait a full
        // period rather than bursting a near-zero-ms sample right behind it.
        let t0 = Instant::now();
        tick.tick().await;
        assert!(t0.elapsed() < Duration::from_millis(15));
        tick.tick().await;
        assert!(t0.elapsed() >= Duration::from_millis(25));
    }

    #[tokio::test]
    async fn hot_reload_with_only_speed_snapshot_change_skips_rebuilding_unchanged_rules() {
        let (mut cfg, mut cur_info, limiter) = speed_node();
        assert!(!limiter.allow_bt());
        // Sentinel: if update_rules() runs unnecessarily, allow_bt resets to false.
        limiter.set_allow_bt(true);

        let next_info = r2bx_panel::client::parse_node_info(1, "vless", br#"{
            "server_port":0,
            "dynamic_speed_limit":{
                "enable":true,"global":true,"version":"v","trigger_time":10,"trigger_speed":8,
                "limit_time":60,"limit_speed":1,
                "snapshot":{"version":"v","revision":2,"full":true,"users":[{
                    "id":7,"limit_bps":1000000,"expires_at":2000000000,"revision":2
                }]}
            }
        }"#).unwrap();
        let engine = Engine::new();
        let resync = AtomicBool::new(false);
        apply_node_update("test", &mut cfg, &mut cur_info, next_info, &engine, &limiter, &resync).await;
        assert!(limiter.allow_bt(), "unchanged rules should not be recompiled");
        assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 2, 1)));

        // When rules actually change, update_rules() must run.
        let mut changed_rules = cur_info.clone();
        changed_rules.rules.regexp.push("blocked\\.example".into());
        apply_node_update("test", &mut cfg, &mut cur_info, changed_rules, &engine, &limiter, &resync).await;
        assert!(!limiter.allow_bt());
        assert!(limiter.check_domain_rule("a.blocked.example"));
    }

    #[tokio::test]
    async fn snapshot_repairs_missed_ws_revoke_and_ack_is_sent_only_after_apply() {
        use r2bx_common::limiter::LimitCheck;
        let (mut cfg, mut info, limiter) = speed_node();
        let mut client = PanelClient::new(&cfg.api, 0).unwrap();
        let engine = Engine::new();
        let mut state = ReportState::default();
        state.observe_policy("test", &engine, limiter.dynamic_version());
        let resync = AtomicBool::new(false);
        let LimitCheck::Allowed { bucket: Some(holder), guard: _guard, .. } =
            limiter.check_and_register(7, "192.0.2.7".parse().unwrap(), false)
        else { panic!("connection should be registered") };
        let push = ev("speed.limit", json!({
            "version":"v","revision":2,"users":[{
                "id":7,"limit_bps":1_000_000,
                "expires_at":r2bx_common::ratelimit::now_unix()+60,"revision":2
            }]
        }));
        handle_ws_event(
            "test", &mut cfg, &mut client, &mut info, &engine, &limiter, &resync,
            &mut UserSync::default(), push.clone(),
        ).await;
        assert!(holder.active().is_some());
        assert!(limiter.speed_checkpoint().is_none(), "unconfirmed WS delta needs a full snapshot");
        let mut confirmed = serde_json::from_value::<WSSpeedLimitData>(push.data.clone()).unwrap();
        confirmed.full = true;
        assert!(state.apply_speed_response(&limiter, Some(confirmed), false));
        assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 2, 1)));
        assert!(state.apply_speed_response(&limiter, Some(WSSpeedLimitData {
            version: "v".into(), revision: 2, full: false, users: Vec::new(),
        }), false));
        assert!(holder.active().is_some(), "an unchanged reply must not revoke a limit");
        let full = WSSpeedLimitData {
            version: "v".into(), revision: 3, full: true, users: Vec::new(),
        };
        assert!(state.apply_speed_response(&limiter, Some(full.clone()), false));
        assert!(holder.active().is_none());
        handle_ws_event(
            "test", &mut cfg, &mut client, &mut info, &engine, &limiter, &resync,
            &mut UserSync::default(), push,
        ).await;
        assert!(holder.active().is_none(), "stale delta must not revive a revoked penalty");
        assert!(!resync.load(Ordering::Relaxed));
        let replayed = HashMap::new();
        let report = state.speed_report(&limiter, Duration::from_millis(12_345), &replayed).unwrap();
        assert_eq!(report.speed_sample_ms, Some(12_345));
        assert_eq!(report.speed_ack.unwrap().revision, 3);
        assert!(!state.apply_speed_response(&limiter, None, true));
        let changed = WSSpeedLimitData { version: "next".into(), ..full };
        state.apply_speed_response(&limiter, Some(changed), true);
        assert!(state.refresh_config);
        assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 3, 0)));
    }

    #[tokio::test]
    async fn unsupported_v2_is_retried_without_double_posting_an_ambiguous_probe() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut cfg, info, limiter) = speed_node();
        cfg.api.api_host = format!("http://{}", listener.local_addr().unwrap());
        let client = PanelClient::new(&cfg.api, 0).unwrap();
        let engine = Engine::new();
        let table = engine.add_node("test".into(), &info, &cfg.options, limiter.clone()).await.unwrap();
        engine.replace_users("test", &[user(7, "00000000-0000-0000-0000-000000000007")]).unwrap();
        let slot = table.get_by_uid(7).unwrap();
        let mut state = ReportState::default();
        state.observe_policy("test", &engine, limiter.dynamic_version());

        let mock_panel = async {
            // Cycle 1 explicitly rejects V2, cycle 2 uses V1 during cooldown.
            // Cycle 3 might have been billed. Cycle 4 must carry only its new bytes.
            for (v2, status, bytes) in [
                (true, 404, 1), (false, 200, 1), (false, 200, 2),
                (true, 500, 3), (true, 200, 4),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut io = BufReader::new(socket);
                let mut line = String::new();
                io.read_line(&mut line).await.unwrap();
                let path = if v2 { "/api/v2/server/report?" } else { "/api/v1/server/UniProxy/push?" };
                assert!(line.starts_with(&format!("POST {path}")), "{line}");
                let mut len = 0;
                loop {
                    line.clear();
                    assert!(io.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" { break; }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; len];
                io.read_exact(&mut body).await.unwrap();
                let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let traffic = if v2 { &payload["traffic"] } else { &payload };
                assert_eq!(*traffic, json!({"7":[bytes,0]}));
                let response = r#"{"data":true,"speed_limit":{"version":"v","revision":5,"full":true,"users":[]}}"#;
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                );
                io.write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let send = async {
            for bytes in 1..=4 {
                if bytes == 3 {
                    state.v2_retry_at = Some(Instant::now());
                }
                slot.add_up(bytes);
                report_cycle(
                    "test", &client, &engine, &limiter, None, 0, &mut state,
                    tokio::time::Instant::now() + Duration::from_secs(2), true,
                ).await;
                assert_eq!(state.v2_retry_at.is_some(), bytes <= 2);
            }
            assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 5, 0)));
            assert!(engine.take_traffic("test", 0).is_empty());
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(mock_panel, send);
        }).await.unwrap();
        engine.close_all().await;
    }

    #[tokio::test]
    async fn a_fast_clock_is_measured_from_report_replies_before_their_snapshot_is_applied() {
        use r2bx_common::limiter::LimitCheck;
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut cfg, info, limiter) = speed_node();
        cfg.api.api_host = format!("http://{}", listener.local_addr().unwrap());
        let client = PanelClient::new(&cfg.api, 0).unwrap();
        let engine = Engine::new();
        engine.add_node("test".into(), &info, &cfg.options, limiter.clone()).await.unwrap();
        let mut state = ReportState::default();
        state.observe_policy("test", &engine, limiter.dynamic_version());
        let LimitCheck::Allowed { bucket: Some(holder), guard: _guard, .. } =
            limiter.check_and_register(7, "192.0.2.7".parse().unwrap(), false)
        else { panic!("connection should be registered") };

        // This machine's clock runs 20 minutes ahead of the panel's. The panel
        // gives user 7 ten minutes, which by our clock ended ten minutes ago.
        const AHEAD: Duration = Duration::from_secs(1200);
        let mock_panel = async {
            let mut acked = Vec::new();
            for _ in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut io = BufReader::new(socket);
                let (mut line, mut len) = (String::new(), 0);
                loop {
                    line.clear();
                    assert!(io.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" { break; }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; len];
                io.read_exact(&mut body).await.unwrap();
                let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
                acked.push(payload["speed_ack"]["active"].clone());
                let panel_now = SystemTime::now() - AHEAD;
                let expires_at = panel_now.duration_since(UNIX_EPOCH).unwrap().as_secs() + 600;
                let response = json!({"data":true,"speed_limit":{
                    "version":"v","revision":2,"full":true,
                    "users":[{"id":7,"limit_bps":1_000_000,"expires_at":expires_at,"revision":2}]
                }}).to_string();
                let reply = format!(
                    "HTTP/1.1 200 X\r\nDate: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    httpdate::fmt_http_date(panel_now), response.len()
                );
                io.write_all(reply.as_bytes()).await.unwrap();
            }
            acked
        };
        let send = async {
            let mut cycle = async || report_cycle(
                "test", &client, &engine, &limiter, None, 0, &mut state,
                tokio::time::Instant::now() + Duration::from_secs(2), true,
            ).await;
            // One reply is not yet proof of a skewed clock: the limit looks expired.
            cycle().await;
            assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 2, 0)));
            assert!(holder.active().is_none());
            // The second reply confirms the offset, and its own snapshot is the
            // first to be read with it.
            cycle().await;
            assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 2, 1)));
            let left = holder.active().expect("limited").expire_at() - r2bx_common::ratelimit::now_unix();
            assert!((596..=602).contains(&left), "ten minutes on our clock, got {left} s");
            cycle().await;
        };
        let (acked, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(mock_panel, send)
        }).await.unwrap();
        // The node tells the panel what it enforces, so the panel can show it.
        assert_eq!(acked, [json!(0), json!(0), json!(1)]);
        engine.close_all().await;
    }

    #[tokio::test]
    async fn report_retry_and_pre_activation_bytes_are_billed_but_not_resampled() {
        let (cfg, info, limiter) = speed_node();
        let engine = Engine::new();
        let table = engine.add_node("test".into(), &info, &cfg.options, limiter.clone()).await.unwrap();
        engine.replace_users("test", &[user(7, "00000000-0000-0000-0000-000000000007")]).unwrap();
        let slot = table.get_by_uid(7).unwrap();
        let mut state = ReportState::default();
        slot.add_down(100_000_000);
        state.observe_policy("test", &engine, limiter.dynamic_version());
        let client = PanelClient::new(&cfg.api, 0).unwrap();
        for n in 1..=2 {
            slot.add_up(1_000);
            state.sample_since = Instant::now() - Duration::from_secs(10);
            // An expired deadline makes this a definite non-delivery, no network.
            report_cycle(
                "test", &client, &engine, &limiter, None, u64::MAX, &mut state,
                tokio::time::Instant::now(), true,
            ).await;
            assert_eq!(state.restored[&7], [n * 1_000, 100_000_000]);
            assert!(!limiter.has_violations(), "replayed bytes inflated local speed");
        }
        let traffic = engine.take_traffic("test", 0);
        assert_eq!(traffic, [UserTraffic { uid: 7, upload: 2_000, download: 100_000_000 }]);
        assert_eq!(state.take_replayed(&traffic)[&7], [2_000, 100_000_000]);
        assert!(state.take_replayed(&traffic).is_empty());
        engine.close_all().await;
    }

    #[test]
    fn same_version_eligibility_changes_reload_config_without_starting_local_penalties() {
        let (_, _, limiter) = speed_node();
        let mut state = ReportState::default();
        let engine = Engine::new();
        for enabled in [true, false] {
            state.observe_policy("test", &engine, Some((enabled, "v".into())));
            let batch = WSSpeedLimitData {
                version: "v".into(), revision: if enabled { 0 } else { 5 }, full: true, users: vec![],
            };
            assert!(state.apply_speed_response(&limiter, Some(batch), false));
            assert!(std::mem::take(&mut state.refresh_config));
            assert_eq!(limiter.speed_checkpoint(), Some(("v".into(), 1, 0)));
        }
    }

    #[test]
    fn old_panels_keep_ws_fallback_and_disabled_policies_advertise_version_only() {
        let (_, _, limiter) = speed_node();
        let mut state = ReportState::default();
        let replayed = HashMap::new();
        assert!(state.speed_report(&limiter, Duration::ZERO, &replayed).is_none());
        for connected in [false, true] {
            assert_eq!(state.apply_speed_response(&limiter, None, connected), connected);
        }
        state.observe_policy("test", &Engine::new(), Some((false, "disabled".into())));
        let report = state.speed_report(&limiter, Duration::ZERO, &replayed).unwrap();
        assert_eq!(report.speed_version, "disabled");
        assert!(report.speed_sample_ms.is_none());
        assert!(report.speed_ack.is_none());
    }

    /// Generated by Xboard-pro DeviceSync and NodeRegistry with documentation
    /// addresses: baseline, patch, and the equivalent replacement snapshot.
    fn device_frames() -> [WSEvent; 3] {
        let mut frames = include_str!("../tests/fixtures/device-sync.ndjson").lines();
        std::array::from_fn(|_| serde_json::from_str(frames.next().unwrap()).unwrap())
    }

    fn device_limiter() -> Arc<NodeLimiter> {
        let l = NodeLimiter::new(&r2bx_common::config::LimitConfig::default());
        let users: Vec<_> = (1..=33)
            .map(|id| UserInfo { device_limit: 1, ..user(id, "test") })
            .collect();
        l.sync_users(&users);
        l
    }

    fn device_result(l: &Arc<NodeLimiter>, id: i64, ip: &str) -> &'static str {
        use r2bx_common::limiter::LimitCheck;
        match l.check_and_register(id, ip.parse().unwrap(), true) {
            LimitCheck::Rejected(reason) => reason,
            LimitCheck::Allowed { .. } => "accepted",
        }
    }

    #[test]
    fn php_device_delta_matches_full_and_clears_excess() {
        for existing in [false, true] {
            let [full, patch, replacement] = device_frames();
            let (a, b) = (device_limiter(), device_limiter());
            let mut sync = DeviceSync::default();
            sync.receive("a", &a, full);
            assert_eq!(device_result(&a, 1, "198.51.100.1"), "excess_device");
            sync.receive("a", &a, patch);
            assert!(!sync.pending);
            DeviceSync::default().receive("b", &b, replacement);
            for uid in 1..=33 {
                let ip = if existing { format!("192.0.2.{uid}") } else { "198.51.100.1".into() };
                let expected = if existing || uid == 2 { "accepted" } else { "device_limit" };
                assert_eq!(device_result(&b, uid, &ip), expected, "full: {uid}");
                assert_eq!(device_result(&a, uid, &ip), expected, "patch: {uid}");
            }
        }
    }

    #[test]
    fn device_gaps_require_a_fresh_full_and_requests_are_per_node() {
        let [full, patch, replacement] = device_frames();
        let (ws, mut rx) = WSHandle::detached(4);
        let (a, b) = (device_limiter(), device_limiter());
        let (mut left, mut right) = (DeviceSync::default(), DeviceSync::default());
        left.receive("a", &a, full.clone());
        // Joining late on the same machine cannot reuse another node's baseline.
        right.receive("b", &b, patch.clone());
        right.request_if_due(Some(&ws), 2);
        let mut wrong = patch.clone();
        wrong.data["base_rev"] = json!("dropped");
        left.receive("a", &a, wrong);
        left.request_if_due(Some(&ws), 1);
        for id in [2, 1] {
            let req: WSEvent = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
            assert_eq!(req.event, "request.devices");
            assert_eq!(req.data, json!({"node_id":id}));
        }
        // A delayed delta with the old base is now invalid, even if it matches.
        left.receive("a", &a, patch.clone());
        left.request_if_due(Some(&ws), 1);
        assert!(left.pending && rx.try_recv().is_err());
        assert_eq!(device_result(&a, 1, "198.51.100.1"), "excess_device");
        left.last_request = Some(Instant::now() - Duration::from_secs(30));
        left.request_if_due(Some(&ws), 1);
        assert!(rx.try_recv().is_ok());
        left.receive("a", &a, replacement);
        assert_eq!(device_result(&a, 1, "198.51.100.1"), "device_limit");
        right.receive("b", &b, full);
        right.receive("b", &b, patch);
        assert!(!left.pending && !right.pending);
    }

    #[test]
    fn broken_device_frames_cannot_replace_or_kick_good_state() {
        let [full, patch, _] = device_frames();
        let node = device_limiter();
        let mut sync = DeviceSync::default();
        for mut bad in [full.clone(), patch.clone()] {
            sync.receive("n", &node, full.clone());
            bad.data["users"] = json!({"1":["192.0.2.1"],"broken":[null]});
            bad.data["excess"] = json!({});
            sync.receive("n", &node, bad);
            assert!(sync.pending);
            assert_eq!(device_result(&node, 1, "198.51.100.1"), "excess_device");
        }
        sync.receive("n", &node, full.clone());
        let reconnect = ev("sync.config", json!(null));
        assert!(sync.route("n", &node, reconnect).is_some());
        assert!(
            sync.pending,
            "WS reconnect must immediately request a fresh sync.devices baseline"
        );
        sync.receive("n", &node, patch.clone());
        assert!(sync.pending);
        sync.receive("n", &node, full);
        sync.receive("n", &node, ev("sync.devices", json!({"users":{}})));
        assert!(!sync.pending);
        sync.receive("n", &node, patch);
        assert!(sync.pending);
        assert_eq!(device_result(&node, 1, "198.51.100.1"), "accepted");
    }

    #[test]
    fn coalesces_runs_and_keeps_order() {
        let out = coalesce_user_deltas(vec![
            ev("sync.user.delta", json!({"action": "add", "users": [{"id": 1}]})),
            ev("sync.user.delta", json!({"action": "update", "users": [{"id": 2}]})),
            ev("sync.user.delta", json!({"action": "remove", "users": [{"id": 1}]})),
            ev("sync.devices", json!({})),
            ev("sync.user.delta", json!({"action": "delete", "users": [{"id": 3}]})),
            ev("sync.user.delta", json!({"action": "remove", "users": [{"id": 4}]})),
        ]);
        let shape: Vec<(String, usize)> = out
            .iter()
            .map(|e| {
                let n = e.data.get("users").and_then(|u| u.as_array()).map_or(0, |a| a.len());
                (e.event.clone(), n)
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                ("sync.user.delta".into(), 2),
                ("sync.user.delta".into(), 1),
                ("sync.devices".into(), 0),
                ("sync.user.delta".into(), 2),
            ]
        );
        assert_eq!(out[0].data["action"], "update");
        assert_eq!(out[1].data["action"], "remove");
    }

    fn user(id: i64, uuid: &str) -> UserInfo {
        UserInfo { id, uuid: uuid.into(), speed_limit: 0, device_limit: 0, conn_limit: 0 }
    }

    fn ids(users: &[UserInfo]) -> Vec<(i64, &str)> {
        let mut v: Vec<_> = users.iter().map(|u| (u.id, u.uuid.as_str())).collect();
        v.sort();
        v
    }

    fn delta(add: Vec<UserInfo>, remove: Vec<i64>, total: usize) -> UserListUpdate {
        UserListUpdate::Delta { add, remove, total }
    }

    /// A user kicked over the WebSocket must not come back because a poll
    /// answered from a snapshot taken before the kick.
    #[test]
    fn stale_snapshot_does_not_undo_a_push() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut sync = UserSync::default();

        // t=100: uid 1 removed (traffic used up), uid 2 got a new UUID.
        sync.ws_delta([1, 2].into_iter(), at(100));

        // Poll answered from a snapshot taken at t=80: it still lists both as before.
        let full = UserListUpdate::Full(vec![user(1, "a"), user(2, "old"), user(3, "c")]);
        let PolledUsers::Full(users) = sync.reconcile(full, at(80), |_| vec![user(2, "new")]) else {
            panic!("expected a full list");
        };
        assert_eq!(ids(&users), [(2, "new"), (3, "c")]);

        // Next snapshot (t=130) is newer than the pushes and reports both changes.
        let PolledUsers::Delta { add, remove, total } =
            sync.reconcile(delta(vec![user(2, "new")], vec![1], 2), at(130), |_| vec![])
        else {
            panic!("expected a delta");
        };
        assert_eq!(ids(&add), [(2, "new")]);
        assert_eq!(remove, [1]);
        assert_eq!(total, Some(2));
        assert!(sync.touched.is_empty() && sync.deferred.is_empty());
    }

    /// A change the snapshot has but the push did not carry (made by bulk SQL
    /// right after the push) is held back once, then applied; it is not lost.
    #[test]
    fn held_back_change_is_applied_once_the_snapshot_is_newer() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut sync = UserSync::default();

        sync.ws_delta([5].into_iter(), at(98));
        // Snapshot at t=100 is within the grace of the push: held back, count check off.
        let PolledUsers::Delta { add, remove, total } =
            sync.reconcile(delta(vec![user(5, "bulk"), user(6, "x")], vec![7], 10), at(100), |_| vec![])
        else {
            panic!("expected a delta");
        };
        assert_eq!(ids(&add), [(6, "x")]);
        assert_eq!(remove, [7]);
        assert_eq!(total, None);

        // Snapshot at t=160 shows no further change for uid 5: the held one was right.
        let PolledUsers::Delta { add, remove, total } =
            sync.reconcile(delta(vec![], vec![], 10), at(160), |_| vec![])
        else {
            panic!("expected a delta");
        };
        assert_eq!(ids(&add), [(5, "bulk")]);
        assert!(remove.is_empty());
        assert_eq!(total, Some(10));
    }

    #[test]
    fn snapshot_older_than_a_ws_full_sync_is_ignored() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut sync = UserSync::default();
        sync.ws_delta([1].into_iter(), at(90));
        sync.ws_full(at(100));

        let stale = sync.reconcile(UserListUpdate::Full(vec![user(1, "a")]), at(85), |_| vec![]);
        assert!(matches!(stale, PolledUsers::Stale));
        let fresh = sync.reconcile(UserListUpdate::Full(vec![user(1, "a")]), at(140), |_| vec![]);
        assert!(matches!(fresh, PolledUsers::Full(u) if u.len() == 1));
    }
}

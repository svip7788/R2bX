use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use r2bx_common::config::NodeConfig;
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{NodeInfo, UserTraffic};
use r2bx_core::Engine;
use r2bx_panel::client::{to_fx_map, PanelClient, UserListUpdate};
use r2bx_panel::ws::{
    spawn_ws_client, WSDevicesData, WSEvent, WSSpeedLimitData, WSSpeedShareData, WSUserDeltaData,
    WSUsersData, WSHandle,
};

pub struct NodeController {
    pub tag: String,
    engine: Arc<Engine>,
    shutdown: Arc<Cancel>,
    ws_evt_tx: mpsc::Sender<WSEvent>,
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
        apply_node_policies(&limiter, &info, &cfg);

        if let Ok(alive) = client.get_user_alive().await {
            limiter.update_alive_counts(
                to_fx_map(alive.alive),
                alive.device_ipv4_prefix,
                to_fx_map(alive.excess),
            );
        }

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
        let own_ws = if shared_ws.is_none() {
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

        let ws_handle = shared_ws.or(own_ws.clone());
        let task = tokio::spawn(run_node_loop(
            tag.clone(),
            cfg,
            client,
            info,
            engine.clone(),
            limiter,
            ws_handle,
            own_ws,
            ws_evt_rx,
            shutdown.clone(),
            resync.clone(),
        ));

        Ok(Self {
            tag,
            engine,
            shutdown,
            ws_evt_tx,
            resync,
            task,
        })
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
    ws_handle: Option<WSHandle>,
    own_ws: Option<WSHandle>,
    mut ws_evt_rx: mpsc::Receiver<WSEvent>,
    shutdown: Arc<Cancel>,
    resync: Arc<AtomicBool>,
) {
    let mut seen_ws_overflow = ws_handle.as_ref().map(|w| w.overflow_count()).unwrap_or(0);
    let mut push_interval = normalize_interval(cur_info.push_interval, 60);
    let mut pull_interval = normalize_interval(cur_info.pull_interval, 60);
    let mut push_tick = tokio::time::interval(push_interval);
    let mut pull_tick = tokio::time::interval(pull_interval);
    push_tick.tick().await;
    pull_tick.tick().await;

    // Applies a panel-changed interval; called after every path that can replace
    // `cur_info` (WS push and HTTP poll), not only the WS one.
    fn retime(cur: &mut Duration, tick: &mut tokio::time::Interval, new: Duration) {
        if new != *cur {
            *cur = new;
            *tick = tokio::time::interval_at(tokio::time::Instant::now() + new, new);
        }
    }
    // Traffic handed back after a failed report, per uid, so the next cycle can
    // tell it apart from fresh traffic (see `report_cycle`).
    let mut restored: HashMap<i64, [u64; 2]> = HashMap::new();

    let mut v2_report_supported = true;
    let min_report_bytes = (cfg.options.min_report_traffic.max(0) as u64) * 1024;

    loop {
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
                    handle_ws_event(
                        &tag,
                        &mut cfg,
                        &mut client,
                        &mut cur_info,
                        &engine,
                        &limiter,
                        &resync,
                        evt,
                    ).await;
                }
                retime(&mut push_interval, &mut push_tick, normalize_interval(cur_info.push_interval, 60));
                retime(&mut pull_interval, &mut pull_tick, normalize_interval(cur_info.pull_interval, 60));
            }
            _ = push_tick.tick() => {
                // Bounded so a hung panel cannot hold a stop/restart past the service
                // manager's stop timeout; a timed-out report is restored and retried.
                report_cycle(
                    &tag,
                    &client,
                    &engine,
                    &limiter,
                    ws_handle.as_ref(),
                    min_report_bytes,
                    &mut v2_report_supported,
                    &mut restored,
                    Some(tokio::time::Instant::now() + REPORT_DEADLINE),
                ).await;
            }
            _ = pull_tick.tick() => {
                let ws_online = ws_handle.as_ref().map(|w| w.is_connected()).unwrap_or(false);
                // A WS event was dropped somewhere (queue overflow): the deltas it
                // carried are lost for good, so fall back to one full HTTP sync.
                let ws_overflow = ws_handle.as_ref().map(|w| w.overflow_count()).unwrap_or(0);
                let force = resync.swap(false, Ordering::AcqRel) | (ws_overflow != seen_ws_overflow);
                seen_ws_overflow = ws_overflow;
                if force {
                    warn!(tag, "WS events were dropped, forcing a full user/config resync");
                    client.reset_node_cache();
                    client.reset_user_ver();
                }
                // Always keep HTTP polling alive as fallback (slower when WS is online).
                // Each fetch gives way to shutdown: three sequential panel calls with
                // their own timeouts would otherwise delay the final traffic flush
                // past the stop timeout. (Dropping a GET mid-flight changes nothing.)
                let Some(info_res) = or_shutdown(&shutdown, client.get_node_info()).await else { break };
                if let Ok(Some(new_info)) = info_res {
                    apply_node_update(&tag, &mut cfg, &mut cur_info, new_info, &engine, &limiter, &resync).await;
                    retime(&mut push_interval, &mut push_tick, normalize_interval(cur_info.push_interval, 60));
                    retime(&mut pull_interval, &mut pull_tick, normalize_interval(cur_info.pull_interval, 60));
                }
                if !ws_online || force {
                    let Some(users_res) = or_shutdown(&shutdown, client.get_user_list()).await else { break };
                    match users_res {
                        Ok(Some(upd)) => apply_user_list_update(&tag, &mut client, &engine, upd),
                        Ok(None) => {}
                        Err(e) => {
                            warn!(tag, "Fetch user list failed: {e}");
                            // A forced resync must not be forgotten because one fetch failed.
                            if force {
                                resync.store(true, Ordering::Release);
                            }
                        }
                    }
                    let Some(alive_res) = or_shutdown(&shutdown, client.get_user_alive()).await else { break };
                    if let Ok(alive) = alive_res {
                        limiter.update_alive_counts(
                            to_fx_map(alive.alive),
                            alive.device_ipv4_prefix,
                            to_fx_map(alive.excess),
                        );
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
    // process exit; on timeout the traffic is restored (kept in the user table,
    // which the engine hands to the next node with the same tag).
    report_cycle(
        &tag,
        &client,
        &engine,
        &limiter,
        ws_handle.as_ref(),
        0,
        &mut v2_report_supported,
        &mut restored,
        Some(tokio::time::Instant::now() + std::time::Duration::from_secs(8)),
    )
    .await;

    if let Some(ws) = own_ws {
        ws.close();
    }
}

const WS_BATCH_MAX: usize = 512;
/// Upper bound for one regular report cycle (all of its panel calls together).
const REPORT_DEADLINE: Duration = Duration::from_secs(15);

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
    evt: WSEvent,
) {
    match evt.event.as_str() {
        "sync.config" => {
            if let Some(raw_cfg) = evt.data.get("config") {
                if let Ok(bytes) = serde_json::to_vec(raw_cfg) {
                    if let Ok(new_info) = client.parse_ws_config(&bytes) {
                        apply_node_update(tag, cfg, cur_info, new_info, engine, limiter, resync).await;
                    }
                }
            } else {
                // Empty `sync.config` (e.g. after WS reconnect): pull fresh config + users via HTTP.
                client.reset_node_cache();
                if let Ok(Some(new_info)) = client.get_node_info().await {
                    apply_node_update(tag, cfg, cur_info, new_info, engine, limiter, resync).await;
                }
                if let Ok(Some(upd)) = client.get_user_list().await {
                    apply_user_list_update(tag, client, engine, upd);
                }
            }
        }
        "sync.users" => {
            if let Ok(d) = serde_json::from_value::<WSUsersData>(evt.data) {
                client.mark_users_synced();
                let _ = engine.replace_users(tag, &d.users);
            }
        }
        "sync.user.delta" => {
            if let Ok(d) = serde_json::from_value::<WSUserDeltaData>(evt.data) {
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
        "sync.devices" => {
            if let Ok(d) = serde_json::from_value::<WSDevicesData>(evt.data) {
                let mut users_map = rustc_hash::FxHashMap::default();
                for (k, v) in d.users {
                    if let Ok(uid) = k.parse::<i64>() {
                        users_map.insert(uid, v);
                    }
                }
                let excess_fx = to_fx_map(d.excess.clone());
                limiter.update_ws_devices(users_map, excess_fx);
                for (uid, keys) in d.excess {
                    let set: HashSet<String> = keys.into_iter().collect();
                    let closed = limiter.close_user_excess_conns(uid, &set);
                    if closed > 0 {
                        info!(tag, uid, closed, "Kicked excess device connections");
                    }
                }
            }
        }
        "speed.limit" => {
            if let Ok(d) = serde_json::from_value::<WSSpeedLimitData>(evt.data) {
                for u in d.users {
                    limiter.apply_dynamic_speed_limit(u.id, u.limit_speed, u.limit_time);
                }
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
    let need_rebuild = cur_info.core_hash != new_info.core_hash;
    apply_panel_cert_override(cfg, &new_info);
    apply_node_policies(limiter, &new_info, cfg);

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

fn apply_node_policies(limiter: &NodeLimiter, info: &NodeInfo, cfg: &NodeConfig) {
    limiter.update_rules(&info.rules);
    limiter.update_dynamic_config(info.dynamic_speed_limit.clone());
    limiter.update_egress(info.user_egress.as_ref());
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
}

#[allow(clippy::too_many_arguments)]
async fn report_cycle(
    tag: &str,
    client: &PanelClient,
    engine: &Arc<Engine>,
    limiter: &Arc<NodeLimiter>,
    ws: Option<&WSHandle>,
    min_report_bytes: u64,
    v2_supported: &mut bool,
    restored: &mut HashMap<i64, [u64; 2]>,
    deadline: Option<tokio::time::Instant>,
) {
    // A timed-out call is treated like a failed one (traffic restored), never dropped.
    async fn bounded<T>(
        deadline: Option<tokio::time::Instant>,
        f: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        match deadline {
            Some(d) => tokio::time::timeout_at(d, f)
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("panel report timed out"))),
            None => f.await,
        }
    }

    let traffic = engine.take_traffic(tag, min_report_bytes);
    // The local dynamic speed limit must only see each byte once. Traffic handed
    // back after a failed report comes round again in the next `take`; counting
    // it again every cycle of a panel outage throttled users for traffic they
    // never sent.
    if restored.is_empty() {
        limiter.record_local_traffic(&traffic);
    } else {
        let fresh: Vec<UserTraffic> = traffic
            .iter()
            .map(|t| {
                let prev = restored.remove(&t.uid).unwrap_or([0, 0]);
                UserTraffic {
                    uid: t.uid,
                    upload: t.upload.saturating_sub(prev[0]),
                    download: t.download.saturating_sub(prev[1]),
                }
            })
            .collect();
        limiter.record_local_traffic(&fresh);
    }
    let mut give_back = |traffic: &[UserTraffic]| {
        engine.restore_traffic(tag, traffic);
        for t in traffic {
            let e = restored.entry(t.uid).or_insert([0, 0]);
            e[0] = e[0].saturating_add(t.upload);
            e[1] = e[1].saturating_add(t.download);
        }
    };
    let online: HashMap<i64, Vec<String>> = limiter.take_online_users();
    let violations = limiter.drain_violations();

    if !violations.is_empty() {
        if let Err(e) = bounded(deadline, client.report_violations(&violations)).await {
            warn!(tag, "Report violations failed, keeping them for the next cycle: {e}");
            for v in violations {
                limiter.push_violation(v);
            }
        }
    }

    if let Some(w) = ws {
        if w.is_connected() && !online.is_empty() {
            w.send_device_report(client.node_id, &online);
        }
    }

    if traffic.is_empty() && online.is_empty() {
        return;
    }

    if *v2_supported {
        match bounded(deadline, client.report_v2(&traffic, &online)).await {
            Ok(()) => return,
            Err(e) if e.is::<r2bx_panel::client::UnsupportedReportError>() => {
                *v2_supported = false;
            }
            Err(e) => {
                warn!(tag, "V2 report failed, restoring traffic: {e}");
                give_back(&traffic);
                return;
            }
        }
    }

    if !traffic.is_empty() {
        if let Err(e) = bounded(deadline, client.report_user_traffic_v1(&traffic)).await {
            warn!(tag, "V1 traffic report failed, restoring traffic: {e}");
            give_back(&traffic);
        }
    }
    if !online.is_empty() {
        if let Err(e) = bounded(deadline, client.report_online_users_v1(&online)).await {
            warn!(tag, "V1 online users report failed: {e}");
        }
    }
}

fn apply_user_list_update(
    tag: &str,
    client: &mut PanelClient,
    engine: &Arc<Engine>,
    upd: UserListUpdate,
) {
    match upd {
        UserListUpdate::Full(users) => {
            let _ = engine.replace_users(tag, &users);
        }
        UserListUpdate::Delta { add, remove, total } => {
            if !remove.is_empty() {
                let _ = engine.remove_uids(tag, &remove);
            }
            if !add.is_empty() {
                let _ = engine.upsert_users(tag, &add);
            }
            let have = engine.user_count(tag);
            if total > 0 && have != total {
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
    use serde_json::json;

    fn ev(event: &str, data: serde_json::Value) -> WSEvent {
        WSEvent {
            event: event.to_string(),
            data,
            timestamp: None,
        }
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
}

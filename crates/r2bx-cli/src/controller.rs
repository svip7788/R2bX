use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use r2bx_common::config::NodeConfig;
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::NodeInfo;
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
        let (ws_evt_tx, ws_evt_rx) = mpsc::channel::<WSEvent>(128);

        // Standalone mode: optionally establish per-node WebSocket
        let own_ws = if shared_ws.is_none() {
            match client.handshake().await {
                Ok(hs) if hs.websocket.enabled && !hs.websocket.ws_url.is_empty() => {
                    let (handle, mut rx) =
                        spawn_ws_client(hs.websocket.ws_url, cfg.api.key.clone(), 0, node_id);
                    let fwd_tx = ws_evt_tx.clone();
                    tokio::spawn(async move {
                        while let Some(evt) = rx.recv().await {
                            let _ = fwd_tx.try_send(evt);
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
        ));

        Ok(Self {
            tag,
            engine,
            shutdown,
            ws_evt_tx,
            task,
        })
    }

    /// Deliver a machine-level WS event routed to this node.
    pub fn push_ws_event(&self, evt: WSEvent) {
        let _ = self.ws_evt_tx.try_send(evt);
    }

    /// Force an immediate config & user sync from panel (e.g. on SIGHUP / remote reload).
    pub fn trigger_sync(&self) {
        let _ = self.ws_evt_tx.try_send(WSEvent {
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
) {
    let mut push_interval = normalize_interval(cur_info.push_interval, 60);
    let mut pull_interval = normalize_interval(cur_info.pull_interval, 60);
    let mut push_tick = tokio::time::interval(push_interval);
    let mut pull_tick = tokio::time::interval(pull_interval);
    push_tick.tick().await;
    pull_tick.tick().await;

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
                        evt,
                    ).await;
                }
                let new_push = normalize_interval(cur_info.push_interval, 60);
                let new_pull = normalize_interval(cur_info.pull_interval, 60);
                if new_push != push_interval {
                    push_interval = new_push;
                    push_tick = tokio::time::interval(push_interval);
                    push_tick.tick().await;
                }
                if new_pull != pull_interval {
                    pull_interval = new_pull;
                    pull_tick = tokio::time::interval(pull_interval);
                    pull_tick.tick().await;
                }
            }
            _ = push_tick.tick() => {
                report_cycle(
                    &tag,
                    &client,
                    &engine,
                    &limiter,
                    ws_handle.as_ref(),
                    min_report_bytes,
                    &mut v2_report_supported,
                    None,
                ).await;
            }
            _ = pull_tick.tick() => {
                let ws_online = ws_handle.as_ref().map(|w| w.is_connected()).unwrap_or(false);
                // Always keep HTTP polling alive as fallback (slower when WS is online).
                if let Ok(Some(new_info)) = client.get_node_info().await {
                    apply_node_update(&tag, &mut cfg, &mut cur_info, new_info, &engine, &limiter).await;
                }
                if !ws_online {
                    if let Ok(Some(upd)) = client.get_user_list().await {
                        apply_user_list_update(&tag, &mut client, &engine, upd);
                    }
                    if let Ok(alive) = client.get_user_alive().await {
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
        Some(tokio::time::Instant::now() + std::time::Duration::from_secs(8)),
    )
    .await;

    if let Some(ws) = own_ws {
        ws.close();
    }
}

const WS_BATCH_MAX: usize = 512;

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
    evt: WSEvent,
) {
    match evt.event.as_str() {
        "sync.config" => {
            if let Some(raw_cfg) = evt.data.get("config") {
                if let Ok(bytes) = serde_json::to_vec(raw_cfg) {
                    if let Ok(new_info) = client.parse_ws_config(&bytes) {
                        apply_node_update(tag, cfg, cur_info, new_info, engine, limiter).await;
                    }
                }
            } else {
                // Empty `sync.config` (e.g. after WS reconnect): pull fresh config + users via HTTP.
                client.reset_node_cache();
                if let Ok(Some(new_info)) = client.get_node_info().await {
                    apply_node_update(tag, cfg, cur_info, new_info, engine, limiter).await;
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
            error!(tag, "Rebuild inbound failed (keeping previous state if alive): {e:#}");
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
    limiter.record_local_traffic(&traffic);
    let online: HashMap<i64, Vec<String>> = limiter.take_online_users();
    let violations = limiter.drain_violations();

    if !violations.is_empty() {
        if let Err(e) = bounded(deadline, client.report_violations(&violations)).await {
            warn!(tag, "Report violations failed: {e}");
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
                engine.restore_traffic(tag, &traffic);
                return;
            }
        }
    }

    if !traffic.is_empty() {
        if let Err(e) = bounded(deadline, client.report_user_traffic_v1(&traffic)).await {
            warn!(tag, "V1 traffic report failed, restoring traffic: {e}");
            engine.restore_traffic(tag, &traffic);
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
        d.max(Duration::from_secs(10))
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

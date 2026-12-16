use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tracing::info;

use r2bx_common::config::NodeOptions;
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{NodeInfo, ProtocolConfig, SecurityMode, UserInfo, UserTraffic};
use r2bx_common::user_table::{AuthIndexKind, UserTable};

use crate::cert::build_tls_server_config;
use crate::outbound::{DialConfig, DnsStrategy};
use crate::protocol;
use crate::protocol::vless::reality::RealityConfig;

const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Runtime handle for a single running inbound node inside the Rust engine.
pub struct NodeHandle {
    pub tag: String,
    pub listen_addr: SocketAddr,
    pub users: Arc<UserTable>,
    pub limiter: Arc<NodeLimiter>,
    shutdown: Arc<Cancel>,
    task: JoinHandle<()>,
}

impl NodeHandle {
    /// Gracefully signal the listener loop to exit and wait for its bound socket to drop.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if tokio::time::timeout(STOP_WAIT_TIMEOUT, &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

/// Core multi-node proxy engine (single process, zero GC).
pub struct Engine {
    nodes: Mutex<HashMap<String, NodeHandle>>,
    /// User tables of stopped nodes, kept so a node restarted under the same tag
    /// (controller restart, failed rebuild retry) inherits unreported traffic and
    /// the counters still referenced by draining connections.
    retired_tables: Mutex<HashMap<String, Arc<UserTable>>>,
}

impl Engine {
    pub fn new() -> Arc<Self> {
        crate::cert::init_crypto_provider();
        Arc::new(Self {
            nodes: Mutex::new(HashMap::new()),
            retired_tables: Mutex::new(HashMap::new()),
        })
    }

    pub fn engine_type(&self) -> &'static str {
        "rust"
    }

    /// Pre-validate TLS / REALITY config before stopping an existing same-port listener
    /// so broken certificate or key edits never take down an already-healthy node.
    fn prevalidate_config(tag: &str, info: &NodeInfo, options: &NodeOptions) -> Result<()> {
        match &info.protocol {
            ProtocolConfig::AnyTls(cfg) => {
                let alpn = if cfg.has_fallback() {
                    vec![b"http/1.1".to_vec()]
                } else {
                    Vec::new()
                };
                let _ = build_tls_server_config(&options.cert_config, alpn)
                    .with_context(|| format!("prevalidate AnyTLS TLS config for {tag}"))?;
            }
            ProtocolConfig::Hysteria2(_) => {
                let _ = build_tls_server_config(&options.cert_config, vec![b"h3".to_vec()])
                    .with_context(|| format!("prevalidate Hysteria2 TLS config for {tag}"))?;
            }
            ProtocolConfig::Vless(cfg) => match info.security {
                SecurityMode::Reality => {
                    let _ = RealityConfig::from_panel_settings(&cfg.tls_settings, &cfg.reality_config)
                        .with_context(|| format!("prevalidate REALITY config for {tag}"))?;
                }
                SecurityMode::Tls => {
                    let _ = build_tls_server_config(&options.cert_config, Vec::new())
                        .with_context(|| format!("prevalidate VLESS TLS config for {tag}"))?;
                }
                SecurityMode::None => {}
            },
        }
        Ok(())
    }

    /// Start or seamlessly rebuild a node inbound listener.
    ///
    /// Improvements over stop-then-start:
    /// - Reuses the existing `Arc<UserTable>` when rebuilding the same `tag`, preserving
    ///   all authenticated users (zero auth gap) and all pending traffic counters (zero billing loss).
    /// - When the listen address changed (e.g., port migration), binds and starts the new listener
    ///   FIRST and only stops the old listener after the new one succeeds (zero downtime + auto rollback).
    /// - When the listen address is unchanged, pre-validates TLS/REALITY config BEFORE stopping the old
    ///   listener and awaits old socket drop before rebinding (eliminates `EADDRINUSE` races).
    pub async fn add_node(
        &self,
        tag: String,
        info: &NodeInfo,
        options: &NodeOptions,
        limiter: Arc<NodeLimiter>,
    ) -> Result<Arc<UserTable>> {
        crate::dns_hijack::warmup();
        let listen_ip: IpAddr = options
            .listen_ip
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let listen_addr = SocketAddr::new(listen_ip, info.server_port);

        let send_ip = options
            .send_ip
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| !ip.is_unspecified());
        let dial_cfg = DialConfig {
            send_ip,
            dns_strategy: DnsStrategy::parse(&options.dns_type),
            block_private: !options.allow_private_outbound,
            allow_quic: options.allow_quic,
        };

        // Peek existing node (if rebuilding): reuse its UserTable to avoid auth gaps & traffic loss.
        let (existing_users, same_addr) = {
            let guard = self.nodes.lock();
            match guard.get(&tag) {
                Some(old) => (Some(old.users.clone()), old.listen_addr == listen_addr),
                None => (None, false),
            }
        };

        // Pre-validate TLS / REALITY settings before touching a live same-port listener.
        if same_addr {
            Self::prevalidate_config(&tag, info, options)?;
            let old = self.nodes.lock().remove(&tag);
            if let Some(old) = old {
                // If the restart below fails, the table (unreported traffic) must
                // survive for the retry.
                self.retired_tables
                    .lock()
                    .insert(tag.clone(), old.users.clone());
                old.stop().await;
            }
        }

        let auth_kind = match &info.protocol {
            ProtocolConfig::AnyTls(_) => AuthIndexKind::Sha256,
            ProtocolConfig::Hysteria2(_) => AuthIndexKind::Password,
            ProtocolConfig::Vless(_) => AuthIndexKind::Uuid16,
        };
        // Reuse the live node's table, else the one parked by `del_node` / a failed
        // rebuild. A table built for another protocol's auth index cannot
        // authenticate this protocol's clients, so it is only reused when it matches.
        let users = existing_users
            .or_else(|| self.retired_tables.lock().get(&tag).cloned())
            .filter(|t| matches!(t.kind(), AuthIndexKind::All) || t.kind() == auth_kind)
            .unwrap_or_else(|| Arc::new(UserTable::new_for(auth_kind)));
        let shutdown = Arc::new(Cancel::new());

        let task = match &info.protocol {
            ProtocolConfig::AnyTls(cfg) => {
                protocol::anytls::spawn_server(
                    tag.clone(),
                    listen_addr,
                    cfg.clone(),
                    options.clone(),
                    dial_cfg,
                    users.clone(),
                    limiter.clone(),
                    shutdown.clone(),
                )
                .await?
            }
            ProtocolConfig::Hysteria2(cfg) => {
                protocol::hysteria2::spawn_server(
                    tag.clone(),
                    listen_addr,
                    cfg.clone(),
                    options.clone(),
                    dial_cfg,
                    users.clone(),
                    limiter.clone(),
                    shutdown.clone(),
                )
                .await?
            }
            ProtocolConfig::Vless(cfg) => {
                protocol::vless::spawn_server(
                    tag.clone(),
                    listen_addr,
                    info.security,
                    cfg.clone(),
                    options.clone(),
                    dial_cfg,
                    users.clone(),
                    limiter.clone(),
                    shutdown.clone(),
                )
                .await?
            }
        };

        info!(
            tag = %tag,
            proto = %info.node_type,
            listen = %listen_addr,
            "rust core: node started"
        );

        let handle = NodeHandle {
            tag: tag.clone(),
            listen_addr,
            users: users.clone(),
            limiter,
            shutdown,
            task,
        };
        self.retired_tables.lock().remove(&tag);
        let replaced = self.nodes.lock().insert(tag, handle);
        // If we migrated to a different listen address, stop the old listener AFTER the new one is live.
        if let Some(old) = replaced {
            let old_tag = old.tag.clone();
            let old_listen = old.listen_addr;
            old.stop().await;
            info!(tag = %old_tag, %old_listen, "rust core: stopped previous listener after port migration");
        }
        Ok(users)
    }

    /// First half of removing a node: stop accepting and close every live
    /// connection, but keep the node registered so the caller can still take a
    /// final traffic report before `del_node`. Returns the connections closed.
    pub fn begin_stop(&self, tag: &str) -> usize {
        let guard = self.nodes.lock();
        match guard.get(tag) {
            Some(h) => {
                h.shutdown.cancel();
                h.limiter.shutdown()
            }
            None => 0,
        }
    }

    pub async fn del_node(&self, tag: &str) {
        let handle = self.nodes.lock().remove(tag);
        if let Some(handle) = handle {
            handle.limiter.shutdown();
            let users = handle.users.clone();
            handle.stop().await;
            // Park the table only while it still holds unreported traffic (final
            // report failed): a node restarted under the same tag picks it up.
            // Otherwise drop it, so removed nodes do not pin their user tables.
            if users.has_pending_traffic() {
                self.retired_tables.lock().insert(tag.to_string(), users);
            } else {
                self.retired_tables.lock().remove(tag);
            }
            info!(tag = %tag, "rust core: node stopped");
        }
    }

    pub fn replace_users(&self, tag: &str, users: &[UserInfo]) -> Result<Vec<i64>> {
        let guard = self.nodes.lock();
        let Some(h) = guard.get(tag) else {
            bail!("node not found: {tag}");
        };
        h.limiter.sync_users(users);
        let removed = h.users.replace_users(users);
        let limiter = h.limiter.clone();
        drop(guard);
        for &uid in &removed {
            limiter.close_user_conns(uid);
        }
        Ok(removed)
    }

    pub fn upsert_users(&self, tag: &str, users: &[UserInfo]) -> Result<usize> {
        let guard = self.nodes.lock();
        let Some(h) = guard.get(tag) else {
            bail!("node not found: {tag}");
        };
        let (added, rekeyed) = h.users.upsert_users(users);
        // Delta only: O(len(users)), never a rebuild of every user's policy/bucket.
        h.limiter.upsert_user_policies(users);
        let limiter = h.limiter.clone();
        drop(guard);
        for uid in rekeyed {
            limiter.close_user_conns(uid);
        }
        Ok(added)
    }

    pub fn remove_uids(&self, tag: &str, uids: &[i64]) -> Result<usize> {
        let guard = self.nodes.lock();
        let Some(h) = guard.get(tag) else {
            bail!("node not found: {tag}");
        };
        let removed = h.users.remove_uids(uids);
        let limiter = h.limiter.clone();
        drop(guard);
        limiter.remove_uids(uids);
        for &uid in uids {
            limiter.close_user_conns(uid);
        }
        Ok(removed)
    }

    /// The node's user table, or the one parked while its inbound is down (a
    /// rebuild that failed after the old listener was stopped). Traffic counted
    /// before the failure stays reportable instead of being stranded until a
    /// later rebuild happens to succeed.
    fn traffic_table(&self, tag: &str) -> Option<Arc<UserTable>> {
        if let Some(h) = self.nodes.lock().get(tag) {
            return Some(h.users.clone());
        }
        self.retired_tables.lock().get(tag).cloned()
    }

    pub fn take_traffic(&self, tag: &str, min_bytes: u64) -> Vec<UserTraffic> {
        match self.traffic_table(tag) {
            Some(users) => users.take_traffic(min_bytes),
            None => Vec::new(),
        }
    }

    pub fn restore_traffic(&self, tag: &str, traffic: &[UserTraffic]) {
        if let Some(users) = self.traffic_table(tag) {
            users.restore_traffic(traffic);
        }
    }

    pub fn user_count(&self, tag: &str) -> usize {
        let guard = self.nodes.lock();
        guard.get(tag).map(|h| h.users.len()).unwrap_or(0)
    }

    /// The node's current entry for each of `uids` that it has.
    pub fn users_by_uid(&self, tag: &str, uids: impl IntoIterator<Item = i64>) -> Vec<UserInfo> {
        let guard = self.nodes.lock();
        let Some(h) = guard.get(tag) else {
            return Vec::new();
        };
        uids.into_iter()
            .filter_map(|uid| h.users.get_by_uid(uid))
            .map(|s| UserInfo {
                id: s.uid,
                uuid: s.uuid.to_string(),
                speed_limit: s.speed_limit,
                device_limit: s.device_limit,
                conn_limit: s.conn_limit,
            })
            .collect()
    }

    pub fn snapshot_users(&self, tag: &str) -> Vec<UserInfo> {
        let guard = self.nodes.lock();
        let Some(h) = guard.get(tag) else {
            return Vec::new();
        };
        let snap = h.users.load();
        snap.by_uid
            .values()
            .map(|s| UserInfo {
                id: s.uid,
                uuid: s.uuid.to_string(),
                speed_limit: s.speed_limit,
                device_limit: s.device_limit,
                conn_limit: s.conn_limit,
            })
            .collect()
    }

    pub async fn close_all(&self) {
        let drained: Vec<NodeHandle> = self.nodes.lock().drain().map(|(_, v)| v).collect();
        for h in drained {
            h.limiter.shutdown();
            h.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2bx_common::config::{CertConfig, LimitConfig};
    use r2bx_common::types::{AnyTlsConfig, NodeRules};
    use std::net::TcpListener;

    fn pick_free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn make_anytls_node(port: u16) -> (NodeInfo, NodeOptions) {
        let info = NodeInfo {
            id: 1,
            node_type: "anytls".to_string(),
            server_port: port,
            security: SecurityMode::Tls,
            push_interval: Duration::from_secs(60),
            pull_interval: Duration::from_secs(60),
            rules: NodeRules::default(),
            cert_config: None,
            dynamic_speed_limit: None,
            ip_watch: None,
            conn_limit: None,
            user_egress: None,
            core_hash: "h1".to_string(),
            protocol: ProtocolConfig::AnyTls(AnyTlsConfig {
                padding_scheme: Vec::new(),
                fallback_addr: String::new(),
                fallback_port: 0,
                server_name: "localhost".to_string(),
            }),
        };
        let mut opts = NodeOptions::default();
        opts.listen_ip = "127.0.0.1".to_string();
        opts.cert_config = CertConfig {
            cert_mode: "self".to_string(),
            cert_domain: "localhost".to_string(),
            ..CertConfig::default()
        };
        (info, opts)
    }

    #[tokio::test]
    async fn rebuild_preserves_users_traffic_and_survives_bad_config() {
        let engine = Engine::new();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let port1 = pick_free_port();
        let (info1, opts1) = make_anytls_node(port1);

        let users = engine
            .add_node("node-1".to_string(), &info1, &opts1, limiter.clone())
            .await
            .unwrap();
        engine
            .replace_users(
                "node-1",
                &[UserInfo {
                    id: 42,
                    uuid: "00000000-0000-0000-0000-000000000042".to_string(),
                    speed_limit: 0,
                    device_limit: 0,
                    conn_limit: 0,
                }],
            )
            .unwrap();
        // Record pending traffic before rebuild
        let snap = users.load();
        snap.by_uid.get(&42).unwrap().add_up(12345);
        snap.by_uid.get(&42).unwrap().add_down(67890);

        // 1. Bad cert on same-port rebuild MUST fail without taking down the live node!
        let mut bad_opts = opts1.clone();
        bad_opts.cert_config.cert_mode = "file".to_string();
        bad_opts.cert_config.cert_file = "/nonexistent/cert.pem".to_string();
        bad_opts.cert_config.key_file = "/nonexistent/key.pem".to_string();
        assert!(engine
            .add_node("node-1".to_string(), &info1, &bad_opts, limiter.clone())
            .await
            .is_err());

        // Existing node + users + pending traffic are still intact
        assert_eq!(engine.snapshot_users("node-1").len(), 1);

        // 2. Valid same-port rebuild succeeds cleanly without EADDRINUSE and preserves pending traffic
        engine
            .add_node("node-1".to_string(), &info1, &opts1, limiter.clone())
            .await
            .unwrap();
        assert_eq!(engine.snapshot_users("node-1").len(), 1);

        // 3. Port-migration rebuild starts new port BEFORE stopping old port and still preserves traffic
        let port2 = pick_free_port();
        let (info2, opts2) = make_anytls_node(port2);
        engine
            .add_node("node-1".to_string(), &info2, &opts2, limiter.clone())
            .await
            .unwrap();

        let traffic = engine.take_traffic("node-1", 0);
        assert_eq!(traffic.len(), 1);
        assert_eq!(traffic[0].uid, 42);
        assert_eq!(traffic[0].upload, 12345);
        assert_eq!(traffic[0].download, 67890);

        engine.close_all().await;
    }
}

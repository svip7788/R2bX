use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Result};
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::info;

use r2bx_common::config::NodeOptions;
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{NodeInfo, ProtocolConfig, UserInfo, UserTraffic};
use r2bx_common::user_table::UserTable;

use crate::outbound::{DialConfig, DnsStrategy};
use crate::protocol;

/// Runtime handle for a single running inbound node inside the Rust engine.
pub struct NodeHandle {
    pub tag: String,
    pub users: Arc<UserTable>,
    pub limiter: Arc<NodeLimiter>,
    shutdown: Arc<Notify>,
    task: JoinHandle<()>,
}

impl NodeHandle {
    pub fn stop(self) {
        self.shutdown.notify_waiters();
        self.task.abort();
    }
}

/// Core multi-node proxy engine (single process, zero GC).
pub struct Engine {
    nodes: Mutex<HashMap<String, NodeHandle>>,
}

impl Engine {
    pub fn new() -> Arc<Self> {
        crate::cert::init_crypto_provider();
        Arc::new(Self {
            nodes: Mutex::new(HashMap::new()),
        })
    }

    pub fn engine_type(&self) -> &'static str {
        "rust"
    }

    /// Start a new node inbound listener. Replaces any existing node with the same `tag`.
    pub async fn add_node(
        &self,
        tag: String,
        info: &NodeInfo,
        options: &NodeOptions,
        limiter: Arc<NodeLimiter>,
    ) -> Result<Arc<UserTable>> {
        self.del_node(&tag);

        let users = Arc::new(UserTable::new());
        let shutdown = Arc::new(Notify::new());

        let listen_ip: IpAddr = options.listen_ip.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let listen_addr = SocketAddr::new(listen_ip, info.server_port);

        let send_ip = options
            .send_ip
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| !ip.is_unspecified());
        let dial_cfg = DialConfig {
            send_ip,
            dns_strategy: DnsStrategy::parse(&options.dns_type),
        };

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
            users: users.clone(),
            limiter,
            shutdown,
            task,
        };
        self.nodes.lock().insert(tag, handle);
        Ok(users)
    }

    pub fn del_node(&self, tag: &str) {
        if let Some(handle) = self.nodes.lock().remove(tag) {
            handle.stop();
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
        let added = h.users.upsert_users(users);
        // Sync full user list into limiter policies
        let snap = h.users.load();
        let all: Vec<UserInfo> = snap
            .by_uid
            .values()
            .map(|s| UserInfo {
                id: s.uid,
                uuid: s.uuid.clone(),
                speed_limit: s.speed_limit,
                device_limit: s.device_limit,
                conn_limit: s.conn_limit,
            })
            .collect();
        h.limiter.sync_users(&all);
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

    pub fn take_traffic(&self, tag: &str, min_bytes: u64) -> Vec<UserTraffic> {
        let guard = self.nodes.lock();
        match guard.get(tag) {
            Some(h) => h.users.take_traffic(min_bytes),
            None => Vec::new(),
        }
    }

    pub fn restore_traffic(&self, tag: &str, traffic: &[UserTraffic]) {
        let guard = self.nodes.lock();
        if let Some(h) = guard.get(tag) {
            h.users.restore_traffic(traffic);
        }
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
                uuid: s.uuid.clone(),
                speed_limit: s.speed_limit,
                device_limit: s.device_limit,
                conn_limit: s.conn_limit,
            })
            .collect()
    }

    pub fn close_all(&self) {
        let drained: Vec<NodeHandle> = self.nodes.lock().drain().map(|(_, v)| v).collect();
        for h in drained {
            h.stop();
        }
    }
}

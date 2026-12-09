use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use rustc_hash::{FxHashMap, FxHashSet};
use tokio::sync::Notify;

use crate::addr::normalize_ip;
use crate::config::LimitConfig;
use crate::outbound::{parse_outbound, ParsedOutbound};
use crate::ratelimit::{now_unix, BucketHolder, TokenBucket};
use crate::sshguard::SshGuard;
use crate::types::{
    DynamicSpeedLimit, NodeRules, OnlineUser, UserEgress, UserInfo, UserTraffic, ViolationItem,
};

const ALIVE_IPS_MAX_AGE: Duration = Duration::from_secs(600);
const DEFAULT_BT_BAN_SECS: u64 = 120;

/// Handle held by an active connection; dropping it unregisters the connection.
pub struct ConnGuard {
    limiter: Arc<NodeLimiter>,
    uid: i64,
    conn_id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.limiter.unregister_conn(self.uid, self.conn_id);
    }
}

struct ActiveConn {
    ip: String,
    counted: bool,
    cancel: Arc<Notify>,
}

struct UserConnTable {
    conns: FxHashMap<u64, ActiveConn>,
}

#[derive(Default)]
struct UserDeviceState {
    current: HashMap<String, String>,
    reported: HashMap<String, String>,
}

#[derive(Clone, Default)]
struct UserPolicy {
    speed_limit: u64,
    device_limit: usize,
    conn_limit: usize,
    dynamic_speed_limit: u64,
    dynamic_expire: i64,
    share_divisor: u64,
    share_expire: i64,
}

impl UserPolicy {
    fn shared_speed_limit(&self, now: i64) -> u64 {
        if self.speed_limit == 0 || self.share_divisor <= 1 || self.share_expire <= now {
            return self.speed_limit;
        }
        ((self.speed_limit + self.share_divisor - 1) / self.share_divisor).max(1)
    }

    fn base_speed_limit(&self, node_limit: u64) -> u64 {
        match (self.speed_limit, node_limit) {
            (0, n) => n,
            (u, 0) => u,
            (u, n) => u.min(n),
        }
    }

    /// Returns `(base_mbps, override_mbps, override_expire)`.
    fn speed_buckets_spec(&self, node_limit: u64, now: i64) -> (u64, u64, i64) {
        let base = self.base_speed_limit(node_limit);
        let shared = self.shared_speed_limit(now);
        let mut ov = 0u64;
        let mut ov_exp = 0i64;
        if self.share_divisor > 1 && self.share_expire > now && shared > 0 && (base == 0 || shared < base) {
            ov = shared;
            ov_exp = self.share_expire;
        }
        if self.dynamic_speed_limit > 0 && self.dynamic_expire > now {
            let candidate = self.dynamic_speed_limit;
            let eff_cur = if ov > 0 { ov } else { base };
            if eff_cur == 0 || candidate < eff_cur {
                ov = candidate;
                ov_exp = self.dynamic_expire;
            }
        }
        (base, ov, ov_exp)
    }

    fn effective_speed_limit(&self, node_limit: u64, now: i64) -> (u64, i64) {
        let (base, ov, ov_exp) = self.speed_buckets_spec(node_limit, now);
        if ov > 0 {
            (ov, ov_exp)
        } else {
            (base, 0)
        }
    }
}

pub struct CompiledRelayRule {
    pub id: i64,
    pub matchers: Vec<DomainMatcher>,
    pub outbound: ParsedOutbound,
}

#[derive(Clone)]
pub enum DomainMatcher {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(Regex),
}

impl DomainMatcher {
    pub fn compile(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(v) = s.strip_prefix("full:") {
            return Some(Self::Exact(v.to_ascii_lowercase()));
        }
        if let Some(v) = s.strip_prefix("domain:") {
            return Some(Self::Suffix(v.to_ascii_lowercase()));
        }
        if let Some(v) = s.strip_prefix("regexp:") {
            return Regex::new(v).ok().map(Self::Regex);
        }
        if let Some(v) = s.strip_prefix("keyword:") {
            return Some(Self::Keyword(v.to_ascii_lowercase()));
        }
        if let Some(v) = s.strip_prefix("*.") {
            return Some(Self::Suffix(v.to_ascii_lowercase()));
        }
        Some(Self::Suffix(s.to_ascii_lowercase()))
    }

    pub fn matches(&self, target: &str) -> bool {
        let lower = target.to_ascii_lowercase();
        match self {
            Self::Exact(e) => lower == *e,
            Self::Suffix(s) => lower == *s || lower.ends_with(&format!(".{s}")),
            Self::Keyword(k) => lower.contains(k),
            Self::Regex(re) => re.is_match(&lower),
        }
    }
}

#[derive(Default)]
pub struct EgressTable {
    pub strict: bool,
    pub outbounds: FxHashMap<i64, ParsedOutbound>,
    pub user_map: FxHashMap<i64, i64>,
}

#[derive(Default)]
struct RulesSnapshot {
    domain_rules: Vec<Regex>,
    protocol_rules: Vec<String>,
    relay_rules: Vec<CompiledRelayRule>,
}

struct AliveState {
    alive_count: FxHashMap<i64, usize>,
    alive_ips: Option<FxHashMap<i64, Vec<String>>>,
    alive_ips_at: Option<Instant>,
    ipv4_prefix: u8,
    excess: FxHashMap<i64, HashSet<String>>,
}

impl Default for AliveState {
    fn default() -> Self {
        Self {
            alive_count: FxHashMap::default(),
            alive_ips: None,
            alive_ips_at: None,
            ipv4_prefix: 0,
            excess: FxHashMap::default(),
        }
    }
}

/// Complete per-node policy, rate-limiting, device-limiting, connection tracking,
/// and routing/egress rule engine.
pub struct NodeLimiter {
    node_speed_limit: u64,
    conn_limit: AtomicUsize,
    allow_bt: AtomicBool,
    bt_ban_secs: u64,
    next_conn_id: std::sync::atomic::AtomicU64,

    policies: RwLock<FxHashMap<i64, UserPolicy>>,
    buckets: RwLock<FxHashMap<i64, Arc<BucketHolder>>>,
    devices: Mutex<FxHashMap<i64, UserDeviceState>>,
    alive: RwLock<AliveState>,
    bt_banned: RwLock<FxHashMap<i64, i64>>,
    conns: Mutex<FxHashMap<i64, UserConnTable>>,

    rules: ArcSwap<RulesSnapshot>,
    egress: ArcSwap<Option<EgressTable>>,
    dynamic_cfg: RwLock<Option<DynamicSpeedLimit>>,
    local_dyn_traffic: Mutex<FxHashMap<i64, (i64, u64)>>, // uid -> (window_start_unix, bytes)
    violations: Mutex<Vec<ViolationItem>>,
    ssh_guard: SshGuard,
}

pub enum LimitCheck {
    Allowed {
        bucket: Option<Arc<BucketHolder>>,
        guard: ConnGuard,
        cancel: Arc<Notify>,
    },
    Rejected(&'static str),
}

impl NodeLimiter {
    pub fn new(limit_cfg: &LimitConfig) -> Arc<Self> {
        let bt_ban_secs = if limit_cfg.bt_ban_minutes > 0 {
            limit_cfg.bt_ban_minutes * 60
        } else {
            DEFAULT_BT_BAN_SECS
        };
        Arc::new(Self {
            node_speed_limit: limit_cfg.speed_limit,
            conn_limit: AtomicUsize::new(limit_cfg.conn_limit),
            allow_bt: AtomicBool::new(false),
            bt_ban_secs,
            next_conn_id: std::sync::atomic::AtomicU64::new(1),
            policies: RwLock::new(FxHashMap::default()),
            buckets: RwLock::new(FxHashMap::default()),
            devices: Mutex::new(FxHashMap::default()),
            alive: RwLock::new(AliveState::default()),
            bt_banned: RwLock::new(FxHashMap::default()),
            conns: Mutex::new(FxHashMap::default()),
            rules: ArcSwap::from_pointee(RulesSnapshot::default()),
            egress: ArcSwap::from_pointee(None),
            dynamic_cfg: RwLock::new(None),
            local_dyn_traffic: Mutex::new(FxHashMap::default()),
            violations: Mutex::new(Vec::new()),
            ssh_guard: SshGuard::new(),
        })
    }

    pub fn set_conn_limit(&self, limit: usize) {
        self.conn_limit.store(limit, Ordering::Relaxed);
    }

    pub fn set_allow_bt(&self, allow: bool) {
        self.allow_bt.store(allow, Ordering::Relaxed);
    }

    pub fn allow_bt(&self) -> bool {
        self.allow_bt.load(Ordering::Relaxed)
    }

    pub fn update_dynamic_config(&self, cfg: Option<DynamicSpeedLimit>) {
        *self.dynamic_cfg.write() = cfg;
    }

    pub fn update_rules(&self, rules: &NodeRules) {
        self.set_allow_bt(rules.allow_bt);
        let domain_rules = rules
            .regexp
            .iter()
            .filter_map(|p| Regex::new(p).ok())
            .collect();
        let protocol_rules = rules
            .protocol
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        let mut relay_rules = Vec::new();
        for r in &rules.relay {
            if let Ok(outbound) = parse_outbound(&r.outbound) {
                let matchers = r
                    .matches
                    .iter()
                    .filter_map(|m| DomainMatcher::compile(m))
                    .collect::<Vec<_>>();
                if !matchers.is_empty() {
                    relay_rules.push(CompiledRelayRule {
                        id: r.id,
                        matchers,
                        outbound,
                    });
                }
            }
        }
        self.rules.store(Arc::new(RulesSnapshot {
            domain_rules,
            protocol_rules,
            relay_rules,
        }));
    }

    pub fn update_egress(&self, egress: Option<&UserEgress>) {
        let Some(e) = egress else {
            self.egress.store(Arc::new(None));
            return;
        };
        let mut outbounds = FxHashMap::default();
        for o in &e.outbounds {
            if let Ok(parsed) = parse_outbound(&o.outbound) {
                outbounds.insert(o.id, parsed);
            }
        }
        let mut user_map = FxHashMap::default();
        for (uid_str, out_id) in &e.users {
            if let Ok(uid) = uid_str.parse::<i64>() {
                user_map.insert(uid, *out_id);
            }
        }
        self.egress.store(Arc::new(Some(EgressTable {
            strict: e.strict,
            outbounds,
            user_map,
        })));
    }

    /// Synchronize user policies and update active rate-limit buckets.
    /// Sparse storage: users with no limits (0/0/0) and no active override consume 0 bytes,
    /// and rate-limit buckets are created lazily on connection rather than upfront for offline users.
    pub fn sync_users(&self, users: &[UserInfo]) {
        let now = now_unix();
        let mut policies = self.policies.write();
        let mut buckets = self.buckets.write();

        let mut alive_uids: FxHashSet<i64> =
            FxHashSet::with_capacity_and_hasher(users.len(), Default::default());
        for u in users {
            alive_uids.insert(u.id);
            let has_base_limits = u.speed_limit > 0 || u.device_limit > 0 || u.conn_limit > 0;
            let policy_opt = if let Some(existing) = policies.get_mut(&u.id) {
                existing.speed_limit = u.speed_limit;
                existing.device_limit = u.device_limit;
                existing.conn_limit = u.conn_limit;
                let has_override = (existing.dynamic_speed_limit > 0 && existing.dynamic_expire > now)
                    || (existing.share_divisor > 1 && existing.share_expire > now);
                if has_base_limits || has_override {
                    Some(existing.clone())
                } else {
                    policies.remove(&u.id);
                    None
                }
            } else if has_base_limits {
                let p = UserPolicy {
                    speed_limit: u.speed_limit,
                    device_limit: u.device_limit,
                    conn_limit: u.conn_limit,
                    ..UserPolicy::default()
                };
                policies.insert(u.id, p.clone());
                Some(p)
            } else {
                None
            };

            // Only update already-active BucketHolders in-place; offline users create theirs lazily on connect.
            if let Some(holder) = buckets.get(&u.id) {
                let (base_mbps, ov_mbps, ov_exp) = match policy_opt {
                    Some(p) => p.speed_buckets_spec(self.node_speed_limit, now),
                    None => (self.node_speed_limit, 0, 0),
                };
                let base_b = TokenBucket::from_mbps(base_mbps, 0);
                let ov_b = TokenBucket::from_mbps(ov_mbps, ov_exp);
                holder.update(base_b, ov_b);
            }
        }

        policies.retain(|uid, _| alive_uids.contains(uid));
        buckets.retain(|uid, _| alive_uids.contains(uid));
    }

    /// Immediately remove policies & buckets for deleted UIDs (used by WS `sync.user.delta` remove).
    pub fn remove_uids(&self, uids: &[i64]) {
        let mut policies = self.policies.write();
        let mut buckets = self.buckets.write();
        for uid in uids {
            policies.remove(uid);
            buckets.remove(uid);
        }
    }

    pub fn update_speed_share(&self, uid: i64, divisor: u64, ttl_secs: i64) -> bool {
        let now = now_unix();
        let mut policies = self.policies.write();
        let Some(p) = policies.get_mut(&uid) else {
            return false;
        };
        let old_eff = p.effective_speed_limit(self.node_speed_limit, now).0;
        if divisor <= 1 || ttl_secs <= 0 {
            p.share_divisor = 0;
            p.share_expire = 0;
        } else {
            p.share_divisor = divisor;
            p.share_expire = now + ttl_secs;
        }
        let (base_mbps, ov_mbps, ov_exp) = p.speed_buckets_spec(self.node_speed_limit, now);
        let new_eff = if ov_mbps > 0 { ov_mbps } else { base_mbps };
        drop(policies);
        self.apply_buckets(uid, base_mbps, ov_mbps, ov_exp);
        new_eff > 0 && (old_eff == 0 || new_eff < old_eff)
    }

    pub fn apply_dynamic_speed_limit(&self, uid: i64, limit_mbps: u64, duration_secs: i64) {
        let now = now_unix();
        let mut policies = self.policies.write();
        let p = policies.entry(uid).or_default();
        if limit_mbps == 0 || duration_secs <= 0 {
            p.dynamic_speed_limit = 0;
            p.dynamic_expire = 0;
        } else {
            p.dynamic_speed_limit = limit_mbps;
            p.dynamic_expire = now + duration_secs;
        }
        let (base_mbps, ov_mbps, ov_exp) = p.speed_buckets_spec(self.node_speed_limit, now);
        drop(policies);
        self.apply_buckets(uid, base_mbps, ov_mbps, ov_exp);
    }

    /// Evaluate single-node (non-global) dynamic speed limit against per-cycle traffic deltas.
    /// When `dynamic_cfg.global == true`, evaluation is performed by Xboard-pro and pushed via WS.
    pub fn record_local_traffic(&self, traffic: &[UserTraffic]) {
        if traffic.is_empty() {
            return;
        }
        let cfg = match self.dynamic_cfg.read().clone() {
            Some(c) if c.enable && !c.global && c.trigger_time > 0 && c.trigger_speed > 0 && c.limit_speed > 0 && c.limit_time > 0 => c,
            _ => return,
        };
        let threshold_bytes = (cfg.trigger_speed.saturating_mul(1_000_000) / 8)
            .saturating_mul(cfg.trigger_time);
        if threshold_bytes == 0 {
            return;
        }
        let whitelist: HashSet<i64> = cfg
            .white_user_ids
            .split(',')
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .collect();
        let now = now_unix();
        let window_secs = cfg.trigger_time as i64;
        let mut to_limit = Vec::new();
        {
            let mut acc = self.local_dyn_traffic.lock();
            acc.retain(|_, (start, _)| now - *start <= window_secs * 2);
            for t in traffic {
                if whitelist.contains(&t.uid) {
                    continue;
                }
                let delta = t.upload.saturating_add(t.download);
                if delta == 0 {
                    continue;
                }
                let entry = acc.entry(t.uid).or_insert((now, 0));
                if now - entry.0 >= window_secs {
                    *entry = (now, delta);
                } else {
                    entry.1 = entry.1.saturating_add(delta);
                }
                if entry.1 >= threshold_bytes {
                    to_limit.push(t.uid);
                    entry.0 = now;
                    entry.1 = 0;
                }
            }
        }
        for uid in to_limit {
            self.apply_dynamic_speed_limit(uid, cfg.limit_speed, cfg.limit_time as i64);
        }
    }

    fn apply_buckets(&self, uid: i64, base_mbps: u64, ov_mbps: u64, ov_exp: i64) {
        let base_b = TokenBucket::from_mbps(base_mbps, 0);
        let ov_b = TokenBucket::from_mbps(ov_mbps, ov_exp);
        let mut buckets = self.buckets.write();
        if let Some(holder) = buckets.get(&uid) {
            holder.update(base_b, ov_b);
        } else {
            buckets.insert(uid, Arc::new(BucketHolder::new(base_b, ov_b)));
        }
    }

    pub fn update_alive_counts(
        &self,
        counts: FxHashMap<i64, usize>,
        ipv4_prefix: u8,
        excess: FxHashMap<i64, Vec<String>>,
    ) {
        let mut alive = self.alive.write();
        alive.alive_count = counts;
        if ipv4_prefix > 0 {
            alive.ipv4_prefix = ipv4_prefix;
        }
        alive.excess = excess
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
    }

    pub fn update_ws_devices(
        &self,
        users: FxHashMap<i64, Vec<String>>,
        excess: FxHashMap<i64, Vec<String>>,
    ) {
        let mut alive = self.alive.write();
        alive.alive_ips = Some(users);
        alive.alive_ips_at = Some(Instant::now());
        alive.excess = excess
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
    }

    /// Check BT ban, device limit, excess list, and connection count limit, and register the connection.
    pub fn check_and_register(
        self: &Arc<Self>,
        uid: i64,
        raw_ip: IpAddr,
        counted: bool,
    ) -> LimitCheck {
        let now = now_unix();
        // 1. BT ban check
        if let Some(&exp) = self.bt_banned.read().get(&uid) {
            if exp > now {
                return LimitCheck::Rejected("bt_banned");
            }
        }

        let ip = normalize_ip(raw_ip);
        let ip_str = ip.to_string();

        // 2. Policy lookup (sparse: absent entry means user is authenticated with 0/0/0 limits)
        let (device_limit, user_conn_limit, bucket_spec) = {
            let policies = self.policies.read();
            match policies.get(&uid) {
                Some(p) => (
                    p.device_limit,
                    p.conn_limit,
                    p.speed_buckets_spec(self.node_speed_limit, now),
                ),
                None => (0, 0, (self.node_speed_limit, 0, 0)),
            }
        };

        // 3. Device limit & panel excess check
        if counted {
            let alive = self.alive.read();
            let dev_key = device_key(ip, alive.ipv4_prefix);
            if let Some(ex) = alive.excess.get(&uid) {
                if ex.contains(&dev_key) || ex.contains(&ip_str) {
                    return LimitCheck::Rejected("excess_device");
                }
            }
            let alive_count = alive.alive_count.get(&uid).copied().unwrap_or(0);
            let global_ips = alive
                .alive_ips_at
                .filter(|t| t.elapsed() < ALIVE_IPS_MAX_AGE)
                .and_then(|_| alive.alive_ips.as_ref())
                .and_then(|m| m.get(&uid));

            let mut devs = self.devices.lock();
            let st = devs.entry(uid).or_default();
            if st.current.contains_key(&dev_key) {
                st.current.insert(dev_key, ip_str.clone());
            } else if st.reported.remove(&dev_key).is_some() {
                st.current.insert(dev_key, ip_str.clone());
            } else {
                let mut known = st.current.len() + st.reported.len();
                let mut allowed_by_global = false;
                if let Some(gips) = global_ips {
                    for g in gips {
                        if g == &dev_key {
                            allowed_by_global = true;
                            break;
                        }
                        if !st.current.contains_key(g) && !st.reported.contains_key(g) {
                            known += 1;
                        }
                    }
                } else if alive_count > known {
                    known = alive_count;
                }
                if !allowed_by_global && device_limit > 0 && known >= device_limit {
                    return LimitCheck::Rejected("device_limit");
                }
                st.current.insert(dev_key, ip_str.clone());
            }
        }

        // 4. Connection count limit & registration
        let eff_conn_limit = if user_conn_limit > 0 {
            user_conn_limit
        } else {
            self.conn_limit.load(Ordering::Relaxed)
        };

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let cancel = Arc::new(Notify::new());
        {
            let mut conns = self.conns.lock();
            let table = conns.entry(uid).or_insert_with(|| UserConnTable {
                conns: FxHashMap::default(),
            });
            if eff_conn_limit > 0 && table.conns.len() >= eff_conn_limit {
                self.push_violation(ViolationItem {
                    uid,
                    kind: "conn_limit".to_string(),
                    ip: ip_str,
                    dest: String::new(),
                    detail: format!("并发连接数达到上限 {eff_conn_limit}"),
                    at: now,
                });
                return LimitCheck::Rejected("conn_limit");
            }
            table.conns.insert(
                conn_id,
                ActiveConn {
                    ip: ip_str,
                    counted,
                    cancel: cancel.clone(),
                },
            );
        }

        // Lazily create BucketHolder on first active connection, seeded with current speed limits.
        let bucket = {
            if let Some(h) = self.buckets.read().get(&uid).cloned() {
                Some(h)
            } else {
                let (base_mbps, ov_mbps, ov_exp) = bucket_spec;
                let base_b = TokenBucket::from_mbps(base_mbps, 0);
                let ov_b = TokenBucket::from_mbps(ov_mbps, ov_exp);
                let mut buckets = self.buckets.write();
                Some(
                    buckets
                        .entry(uid)
                        .or_insert_with(|| Arc::new(BucketHolder::new(base_b, ov_b)))
                        .clone(),
                )
            }
        };
        LimitCheck::Allowed {
            bucket,
            guard: ConnGuard {
                limiter: self.clone(),
                uid,
                conn_id,
            },
            cancel,
        }
    }

    /// Check port-22 SSH scan protection and record a violation if repeat/severe scan detected.
    pub fn check_ssh(&self, uid: i64, client_ip: &str, dest_host: &str) -> bool {
        let res = self.ssh_guard.check(uid, dest_host);
        if res.report {
            self.push_violation(ViolationItem {
                uid,
                kind: "ssh_scan".to_string(),
                ip: client_ip.to_string(),
                dest: format!("{dest_host}:22"),
                detail: res.reason.to_string(),
                at: now_unix(),
            });
        }
        res.reject
    }

    fn unregister_conn(&self, uid: i64, conn_id: u64) {
        let mut conns = self.conns.lock();
        if let Some(table) = conns.get_mut(&uid) {
            table.conns.remove(&conn_id);
            if table.conns.is_empty() {
                conns.remove(&uid);
            }
        }
    }

    /// Force-close all live connections for `uid`.
    pub fn close_user_conns(&self, uid: i64) -> usize {
        let cancels: Vec<Arc<Notify>> = {
            let mut conns = self.conns.lock();
            match conns.remove(&uid) {
                Some(table) => table.conns.into_values().map(|c| c.cancel).collect(),
                None => return 0,
            }
        };
        let n = cancels.len();
        for c in cancels {
            c.notify_waiters();
        }
        n
    }

    /// Force-close live connections for `uid` whose device key or raw IP is in `keys`.
    pub fn close_user_excess_conns(&self, uid: i64, keys: &HashSet<String>) -> usize {
        let prefix = self.alive.read().ipv4_prefix;
        let cancels: Vec<Arc<Notify>> = {
            let mut conns = self.conns.lock();
            let Some(table) = conns.get_mut(&uid) else {
                return 0;
            };
            let mut matched = Vec::new();
            table.conns.retain(|_, c| {
                let k = c
                    .ip
                    .parse::<IpAddr>()
                    .map(|ip| device_key(ip, prefix))
                    .unwrap_or_else(|_| c.ip.clone());
                if keys.contains(&k) || keys.contains(&c.ip) {
                    matched.push(c.cancel.clone());
                    false
                } else {
                    true
                }
            });
            matched
        };
        let n = cancels.len();
        for c in cancels {
            c.notify_waiters();
        }
        n
    }

    pub fn ban_bittorrent(&self, uid: i64, ip: &str, dest: &str) {
        let now = now_unix();
        self.bt_banned
            .write()
            .insert(uid, now + self.bt_ban_secs as i64);
        self.push_violation(ViolationItem {
            uid,
            kind: "bt".to_string(),
            ip: ip.to_string(),
            dest: dest.to_string(),
            detail: "检测到 BitTorrent 协议".to_string(),
            at: now,
        });
        self.close_user_conns(uid);
    }

    pub fn check_domain_rule(&self, target: &str) -> bool {
        let rules = self.rules.load();
        rules.domain_rules.iter().any(|re| re.is_match(target))
    }

    pub fn check_protocol_rule(&self, proto: &str) -> bool {
        if proto.is_empty() {
            return false;
        }
        let rules = self.rules.load();
        rules
            .protocol_rules
            .iter()
            .any(|p| p.eq_ignore_ascii_case(proto))
    }

    pub fn match_relay_outbound(&self, target: &str) -> Option<ParsedOutbound> {
        let rules = self.rules.load();
        for r in &rules.relay_rules {
            if r.matchers.iter().any(|m| m.matches(target)) {
                return Some(r.outbound.clone());
            }
        }
        None
    }

    /// Resolve per-user assigned egress outbound.
    /// Returns `Ok(Some(outbound))` when user has a dedicated exit, `Ok(None)` to use default,
    /// or `Err(())` when strict mode or missing outbound requires dropping the connection.
    pub fn resolve_user_egress(&self, uid: i64) -> Result<Option<ParsedOutbound>, ()> {
        let eg = self.egress.load();
        let Some(table) = eg.as_ref() else {
            return Ok(None);
        };
        if let Some(&out_id) = table.user_map.get(&uid) {
            if let Some(ob) = table.outbounds.get(&out_id) {
                return Ok(Some(ob.clone()));
            }
            // Assigned exit is missing/unusable -> drop instead of leaking default IP.
            return Err(());
        }
        if table.strict {
            return Err(());
        }
        Ok(None)
    }

    /// Snapshot online devices (active connections + newly seen in current cycle) and rotate cycle.
    pub fn take_online_users(&self) -> HashMap<i64, Vec<String>> {
        let mut out: HashMap<i64, HashSet<String>> = HashMap::new();
        {
            let mut devs = self.devices.lock();
            for (&uid, st) in devs.iter_mut() {
                if !st.current.is_empty() {
                    let set = out.entry(uid).or_default();
                    for raw_ip in st.current.values() {
                        set.insert(raw_ip.clone());
                    }
                    st.reported = std::mem::take(&mut st.current);
                } else {
                    st.reported.clear();
                }
            }
            devs.retain(|_, st| !st.current.is_empty() || !st.reported.is_empty());
        }
        {
            let conns = self.conns.lock();
            for (&uid, table) in conns.iter() {
                for c in table.conns.values() {
                    if c.counted && !c.ip.is_empty() {
                        out.entry(uid).or_default().insert(c.ip.clone());
                    }
                }
            }
        }
        out.into_iter()
            .map(|(uid, set)| (uid, set.into_iter().collect()))
            .collect()
    }

    pub fn online_user_list(&self) -> Vec<OnlineUser> {
        let map = self.take_online_users();
        let mut out = Vec::new();
        for (uid, ips) in map {
            for ip in ips {
                out.push(OnlineUser { uid, ip });
            }
        }
        out
    }

    pub fn push_violation(&self, item: ViolationItem) {
        let mut v = self.violations.lock();
        if v.len() < 1024 {
            v.push(item);
        }
    }

    pub fn drain_violations(&self) -> Vec<ViolationItem> {
        let mut v = self.violations.lock();
        std::mem::take(&mut *v)
    }

    pub fn active_conn_count(&self) -> usize {
        self.conns.lock().values().map(|t| t.conns.len()).sum()
    }
}

/// Normalize device IP to merge key using IPv4 prefix (matching Xboard-pro panel behavior).
pub fn device_key(ip: IpAddr, ipv4_prefix: u8) -> String {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            if ipv4_prefix > 0 && ipv4_prefix < 32 {
                let mask = !0u32 << (32 - ipv4_prefix);
                let masked = Ipv4Addr::from(u32::from(v4) & mask);
                format!("{masked}/{ipv4_prefix}")
            } else {
                v4.to_string()
            }
        }
        IpAddr::V6(v6) => {
            // Standard /64 subnet aggregation for IPv6 devices
            let segs = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", segs[0], segs[1], segs[2], segs[3])
        }
    }
}

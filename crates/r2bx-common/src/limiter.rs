use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use regex::{Regex, RegexBuilder, RegexSetBuilder};
use rustc_hash::{FxHashMap, FxHashSet};
use crate::cancel::Cancel;

use crate::addr::normalize_ip;
use crate::config::LimitConfig;
use crate::ipwatch::{is_non_public_ip, IpPrefix, IpWatchMonitor};
use crate::outbound::{parse_outbound, ParsedOutbound};
use crate::ratelimit::{now_unix, BucketHolder, TokenBucket};
use crate::sniffer::{BtConfirmer, BtSignature};
use crate::sshguard::SshGuard;
use crate::types::{
    DynamicSpeedLimit, IPWatch, NodeRules, OnlineUser, UserEgress, UserInfo, UserTraffic,
    ViolationItem,
};

const ALIVE_IPS_MAX_AGE: Duration = Duration::from_secs(600);
/// Proactively request a fresh WS `sync.devices` baseline before `ALIVE_IPS_MAX_AGE`
/// expires so quiet nodes never lose their IP-deduplicated device table.
const ALIVE_IPS_REFRESH: Duration = Duration::from_secs(480);
const DEFAULT_BT_BAN_SECS: u64 = 120;
/// Same user + same kind is reported at most once per window (V2bX-pro
/// `violation.Report`); the panel merges a user's reports of one kind over the
/// same 10 minutes anyway, and a retrying client must not flood the queue.
const VIOLATION_DEDUPE_SECS: i64 = 600;
const VIOLATION_QUEUE_MAX: usize = 1024;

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
    cancel: Arc<Cancel>,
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
    /// `(domain, ".domain")`: the dotted form is precomputed so matching a
    /// connection never allocates.
    Suffix(String, String),
    Keyword(String),
    Regex(Regex),
    /// `port:22` or `port:8000-8100`
    PortRange(u16, u16),
    /// `ip:1.2.3.4`, `ip:1.2.3.0/24`, `cidr:10.0.0.0/8`, or bare IP/CIDR
    Prefix(IpPrefix),
}

fn parse_port_range(raw: &str) -> Option<(u16, u16)> {
    let v = raw.trim();
    let (lo, hi) = match v.split_once('-') {
        Some((a, b)) => (a.trim().parse::<u16>().ok()?, b.trim().parse::<u16>().ok()?),
        None => {
            let p = v.parse::<u16>().ok()?;
            (p, p)
        }
    };
    if lo == 0 || hi < lo {
        return None;
    }
    Some((lo, hi))
}

impl DomainMatcher {
    pub fn compile(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((kind, val)) = s.split_once(':') {
            let v = val.trim();
            match kind.trim().to_ascii_lowercase().as_str() {
                "port" => return parse_port_range(v).map(|(a, b)| Self::PortRange(a, b)),
                "ip" | "cidr" => return IpPrefix::parse(v).map(Self::Prefix),
                "full" => {
                    let d = v.trim_end_matches('.').to_ascii_lowercase();
                    return (!d.is_empty()).then_some(Self::Exact(d));
                }
                "domain" => return Self::suffix(v),
                "regexp" => {
                    return RegexBuilder::new(v)
                        .case_insensitive(true)
                        .build()
                        .ok()
                        .map(Self::Regex);
                }
                "keyword" => {
                    let k = v.to_ascii_lowercase();
                    return (!k.is_empty()).then_some(Self::Keyword(k));
                }
                _ => {
                    if let Some(p) = IpPrefix::parse(s) {
                        return Some(Self::Prefix(p));
                    }
                    return Self::suffix(s);
                }
            }
        }
        if let Some(p) = IpPrefix::parse(s) {
            return Some(Self::Prefix(p));
        }
        Self::suffix(s)
    }

    fn suffix(v: &str) -> Option<Self> {
        let d = v.trim().to_ascii_lowercase();
        let d = d.strip_prefix("*.").unwrap_or(&d).trim_matches('.').to_string();
        if d.is_empty() {
            return None;
        }
        let dotted = format!(".{d}");
        Some(Self::Suffix(d, dotted))
    }

    pub fn matches(&self, target: &str) -> bool {
        let lower = target.trim_end_matches('.').to_ascii_lowercase();
        let ip = lower.parse::<IpAddr>().ok();
        self.matches_target(&lower, ip, 0)
    }

    /// Match against `(lowercased_host, optional_ip, dest_port)` without allocating.
    #[inline]
    pub fn matches_target(&self, lower_host: &str, ip: Option<IpAddr>, port: u16) -> bool {
        match self {
            Self::PortRange(lo, hi) => port >= *lo && port <= *hi,
            Self::Prefix(p) => ip.is_some_and(|addr| p.contains(addr)),
            Self::Exact(e) => !lower_host.is_empty() && lower_host == e,
            Self::Suffix(d, dotted) => {
                !lower_host.is_empty() && (lower_host == d || lower_host.ends_with(dotted.as_str()))
            }
            Self::Keyword(k) => !lower_host.is_empty() && lower_host.contains(k.as_str()),
            Self::Regex(re) => !lower_host.is_empty() && re.is_match(lower_host),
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
    /// All block-list regexes compiled into one automaton: one scan per
    /// connection instead of one per rule.
    domain_rules: Option<regex::RegexSet>,
    protocol_rules: Vec<String>,
    relay_rules: Vec<CompiledRelayRule>,
    /// Panel `dns` routes; `outbound` is always `ParsedOutbound::Dns`.
    dns_rules: Vec<CompiledRelayRule>,
}

/// Each node owns one device map. Only versioned snapshots can be patched.
pub enum WsDeviceUpdate<'a> {
    Legacy,
    Full { rev: String },
    Delta { base_rev: &'a str, rev: String, removed: &'a [i64] },
}

struct AliveState {
    alive_count: FxHashMap<i64, usize>,
    alive_ips: Option<FxHashMap<i64, Vec<String>>>,
    alive_ips_at: Option<Instant>,
    device_rev: Option<String>,
    ipv4_prefix: u8,
    excess: FxHashMap<i64, HashSet<String>>,
    /// When `excess` was received. The panel only re-judges a node after that
    /// node reports devices, so an idle node would otherwise keep a stale verdict
    /// (and keep refusing the device) forever.
    excess_at: Option<Instant>,
}

impl Default for AliveState {
    fn default() -> Self {
        Self {
            alive_count: FxHashMap::default(),
            alive_ips: None,
            alive_ips_at: None,
            device_rev: None,
            ipv4_prefix: 0,
            excess: FxHashMap::default(),
            excess_at: None,
        }
    }
}

impl AliveState {
    fn fresh_excess(&self) -> Option<&FxHashMap<i64, HashSet<String>>> {
        self.excess_at
            .filter(|t| t.elapsed() < ALIVE_IPS_MAX_AGE)
            .map(|_| &self.excess)
    }
}

/// Traffic accumulated for the node-local dynamic speed limit since `since`.
struct DynTraffic {
    since: Instant,
    bytes: FxHashMap<i64, u64>,
}

impl Default for DynTraffic {
    fn default() -> Self {
        Self {
            since: Instant::now(),
            bytes: FxHashMap::default(),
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
    bt_confirm: BtConfirmer,
    utp_confirm: BtConfirmer,
    conns: Mutex<FxHashMap<i64, UserConnTable>>,

    rules: ArcSwap<RulesSnapshot>,
    egress: ArcSwap<Option<EgressTable>>,
    ip_watch: ArcSwap<Option<IpWatchMonitor>>,
    ip_watch_cfg: Mutex<Option<IPWatch>>,
    dynamic_cfg: RwLock<Option<DynamicSpeedLimit>>,
    local_dyn_traffic: Mutex<DynTraffic>,
    violations: Mutex<Vec<ViolationItem>>,
    /// (uid, kind) -> unix time of the last queued report, for dedupe.
    violation_seen: Mutex<FxHashMap<(i64, String), i64>>,
    ssh_guard: SshGuard,
    /// Set once the node is being removed: no new connection may register.
    stopped: AtomicBool,
}

/// Action to take on a connection/datagram that matched a BitTorrent signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtAction {
    /// Forward normally (`allow_bt` is on, or unconfirmed weak uTP signal).
    Allow,
    /// Block/drop only this BT connection or datagram without banning or reporting.
    Drop,
    /// Confirmed active BT swarm: user was banned, connections closed, violation queued.
    Ban,
}

pub enum LimitCheck {
    Allowed {
        bucket: Option<Arc<BucketHolder>>,
        guard: ConnGuard,
        cancel: Arc<Cancel>,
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
            bt_confirm: BtConfirmer::new(),
            utp_confirm: BtConfirmer::new(),
            conns: Mutex::new(FxHashMap::default()),
            rules: ArcSwap::from_pointee(RulesSnapshot::default()),
            egress: ArcSwap::from_pointee(None),
            ip_watch: ArcSwap::from_pointee(None),
            ip_watch_cfg: Mutex::new(None),
            dynamic_cfg: RwLock::new(None),
            local_dyn_traffic: Mutex::new(DynTraffic::default()),
            violations: Mutex::new(Vec::new()),
            violation_seen: Mutex::new(FxHashMap::default()),
            ssh_guard: SshGuard::new(),
            stopped: AtomicBool::new(false),
        })
    }

    /// Node is going away for good (removed from the panel, controller restart,
    /// process exit): refuse new registrations and close every live connection,
    /// so nothing keeps relaying against a user table nobody syncs or reports.
    /// Returns the number of connections closed. Idempotent.
    pub fn shutdown(&self) -> usize {
        self.stopped.store(true, Ordering::Release);
        let drained: Vec<UserConnTable> = {
            let mut conns = self.conns.lock();
            conns.drain().map(|(_, t)| t).collect()
        };
        let mut n = 0;
        for t in drained {
            for c in t.conns.into_values() {
                c.cancel.cancel();
                n += 1;
            }
        }
        n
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

    /// On the dynamic speed limit's whitelist (`white_user_ids`): such users are
    /// never throttled by it, whether the node or the panel (`speed.limit`) judges.
    pub fn is_dynamic_whitelisted(&self, uid: i64) -> bool {
        self.dynamic_cfg.read().as_ref().is_some_and(|c| {
            c.white_user_ids
                .split(',')
                .any(|s| s.trim().parse::<i64>().ok() == Some(uid))
        })
    }

    pub fn update_dynamic_config(&self, cfg: Option<DynamicSpeedLimit>) {
        *self.dynamic_cfg.write() = cfg;
    }

    pub fn update_ip_watch(&self, cfg: Option<&IPWatch>) {
        // Every config apply (each WS `sync.config`, every reconnect) used to throw
        // away the per-user hit counters, so users hitting a target just under the
        // threshold per reconnect were never reported. Keep them unless the
        // targets or threshold actually changed.
        let mut cur = self.ip_watch_cfg.lock();
        if cur.as_ref() == cfg {
            return;
        }
        *cur = cfg.cloned();
        let monitor = cfg.and_then(IpWatchMonitor::from_config);
        self.ip_watch.store(Arc::new(monitor));
    }

    #[inline]
    pub fn has_ip_watch(&self) -> bool {
        self.ip_watch.load().is_some()
    }

    /// Record a connection to `(dest_host, sniffed_domain)` against `ip_watch` targets.
    /// When the 10-minute sliding counter hits the configured threshold, queues a
    /// `kind: "ipquery"` violation for panel reporting (matching Xboard-pro `UserViolation::KIND_IPQUERY`).
    pub fn check_ip_watch(&self, uid: i64, client_ip: &str, dest_host: &str, sniffed_domain: &str) {
        let guard = self.ip_watch.load();
        let Some(mon) = guard.as_ref() else {
            return;
        };
        if let Some((target, count)) = mon.check(uid, dest_host, sniffed_domain) {
            self.push_violation(ViolationItem {
                uid,
                kind: "ipquery".to_string(),
                ip: client_ip.to_string(),
                target: target.clone(),
                detail: format!("10 分钟内访问监控目标 {target} 达到 {count} 次"),
                at: now_unix(),
            });
        }
    }

    pub fn update_rules(&self, rules: &NodeRules) {
        self.set_allow_bt(rules.allow_bt);
        // Compile case-insensitively so uppercase domains (e.g. WWW.PORNHUB.COM) never bypass block rules.
        let valid: Vec<&String> = rules
            .regexp
            .iter()
            .filter(|p| RegexBuilder::new(p).case_insensitive(true).build().is_ok())
            .collect();
        let domain_rules = if valid.is_empty() {
            None
        } else {
            RegexSetBuilder::new(valid)
                .case_insensitive(true)
                .build()
                .ok()
        };
        let protocol_rules = rules
            .protocol
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        for p in &rules.regexp {
            if RegexBuilder::new(p).case_insensitive(true).build().is_err() {
                tracing::warn!(rule = %p, "Skip invalid block rule (not a valid regex)");
            }
        }
        let mut relay_rules = Vec::new();
        for r in &rules.relay {
            // An outbound we can't honour keeps its rule (as `Invalid`) so matching
            // traffic is refused instead of silently going out direct.
            let outbound = parse_outbound(&r.outbound).unwrap_or_else(|e| {
                tracing::warn!(route = r.id, "Relay rule outbound is unusable, its traffic will be refused: {e:#}");
                ParsedOutbound::Invalid(e.to_string())
            });
            let mut matchers = Vec::with_capacity(r.matches.len());
            for m in &r.matches {
                match DomainMatcher::compile(m) {
                    Some(c) => matchers.push(c),
                    None => tracing::warn!(route = r.id, line = %m, "Skip invalid relay match line"),
                }
            }
            if matchers.is_empty() {
                tracing::warn!(route = r.id, "Skip relay rule without a usable match line");
                continue;
            }
            relay_rules.push(CompiledRelayRule {
                id: r.id,
                matchers,
                outbound,
            });
        }
        let mut dns_rules = Vec::new();
        for r in &rules.dns {
            let matchers: Vec<DomainMatcher> =
                r.matches.iter().filter_map(|m| DomainMatcher::compile(m)).collect();
            if matchers.is_empty() {
                tracing::warn!(route = r.id, "Skip dns rule without a usable match line");
                continue;
            }
            dns_rules.push(CompiledRelayRule {
                id: r.id,
                matchers,
                outbound: ParsedOutbound::Dns(r.server.clone()),
            });
        }
        if !dns_rules.is_empty() && !crate::config::custom_dns_allowed() {
            tracing::info!(
                "Panel dns routes are ignored: AllowCustomDNS is off, names resolve through the system resolver"
            );
        }
        self.rules.store(Arc::new(RulesSnapshot {
            domain_rules,
            protocol_rules,
            relay_rules,
            dns_rules,
        }));
    }

    pub fn update_egress(&self, egress: Option<&UserEgress>) {
        let table = egress.map(|e| {
            let mut outbounds = FxHashMap::default();
            for o in &e.outbounds {
                match parse_outbound(&o.outbound) {
                    Ok(parsed) => {
                        outbounds.insert(o.id, parsed);
                    }
                    // Users mapped to it are refused (see `resolve_user_egress`).
                    Err(err) => tracing::warn!(exit = o.id, "Unusable dedicated-IP exit: {err:#}"),
                }
            }
            let mut user_map = FxHashMap::default();
            for (uid_str, out_id) in &e.users {
                if let Ok(uid) = uid_str.parse::<i64>() {
                    user_map.insert(uid, *out_id);
                }
            }
            EgressTable {
                strict: e.strict,
                outbounds,
                user_map,
            }
        });
        let old = self.egress.swap(Arc::new(table));
        // Exits are looked up per connection, so a seat moved to another exit (or
        // an exit whose address changed and may now belong to someone else) kept
        // its open connections on the old IP until they closed. Kick every live
        // user whose exit resolves differently now.
        let new = self.egress.load();
        let live: Vec<i64> = self.conns.lock().keys().copied().collect();
        for uid in live {
            if egress_for(old.as_ref().as_ref(), uid) != egress_for(new.as_ref().as_ref(), uid) {
                self.close_user_conns(uid);
            }
        }
    }

    /// Full user-list sync: apply changed policies and drop users not in `users`.
    pub fn sync_users(&self, users: &[UserInfo]) {
        self.apply_user_policies(users, true);
    }

    /// Delta sync (`sync.user.delta` add/update): only touches the given users.
    pub fn upsert_user_policies(&self, users: &[UserInfo]) {
        self.apply_user_policies(users, false);
    }

    /// Sparse + incremental:
    /// - users with no limits (0/0/0) and no active override have no policy entry;
    /// - buckets are created lazily on first connection, so only already-active
    ///   holders are updated here;
    /// - users whose limits did not change are skipped entirely (bucket state kept,
    ///   no burst refill), so a sync costs O(changed) instead of O(all users).
    fn apply_user_policies(&self, users: &[UserInfo], full: bool) {
        let now = now_unix();
        let mut changed: Vec<(i64, u64, u64, i64)> = Vec::new();
        {
            let mut policies = self.policies.write();
            for u in users {
                let has_base = u.speed_limit > 0 || u.device_limit > 0 || u.conn_limit > 0;
                let spec = match policies.get_mut(&u.id) {
                    Some(p) => {
                        let has_override = (p.dynamic_speed_limit > 0 && p.dynamic_expire > now)
                            || (p.share_divisor > 1 && p.share_expire > now);
                        let same = p.speed_limit == u.speed_limit
                            && p.device_limit == u.device_limit
                            && p.conn_limit == u.conn_limit;
                        if !has_base && !has_override {
                            // Back to 0/0/0: drop the entry (no limits == absent).
                            policies.remove(&u.id);
                            if same {
                                continue;
                            }
                            (self.node_speed_limit, 0, 0)
                        } else if same {
                            continue;
                        } else {
                            p.speed_limit = u.speed_limit;
                            p.device_limit = u.device_limit;
                            p.conn_limit = u.conn_limit;
                            p.speed_buckets_spec(self.node_speed_limit, now)
                        }
                    }
                    None if !has_base => continue,
                    None => {
                        let p = UserPolicy {
                            speed_limit: u.speed_limit,
                            device_limit: u.device_limit,
                            conn_limit: u.conn_limit,
                            ..UserPolicy::default()
                        };
                        let spec = p.speed_buckets_spec(self.node_speed_limit, now);
                        policies.insert(u.id, p);
                        spec
                    }
                };
                changed.push((u.id, spec.0, spec.1, spec.2));
            }
            if full {
                let alive: FxHashSet<i64> = users.iter().map(|u| u.id).collect();
                policies.retain(|uid, _| alive.contains(uid));
                drop(policies);
                self.buckets.write().retain(|uid, _| alive.contains(uid));
            }
        }
        if changed.is_empty() {
            return;
        }
        // Only already-active holders; offline users create theirs lazily on connect.
        let buckets = self.buckets.read();
        for (uid, base_mbps, ov_mbps, ov_exp) in changed {
            if let Some(holder) = buckets.get(&uid) {
                holder.update(
                    TokenBucket::from_mbps(base_mbps, 0),
                    TokenBucket::from_mbps(ov_mbps, ov_exp),
                );
            }
        }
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
        // Sparse storage: a user with 0/0/0 limits has no entry but can still be
        // subject to the node-wide limit, so the share must apply to them too.
        let p = policies.entry(uid).or_default();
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

    /// Node-local dynamic speed limit (V2bX-pro `checkDynamicSpeed`): the average
    /// rate since the last check is compared with the trigger once `trigger_time`
    /// has passed. With `global` the panel judges across nodes and pushes
    /// `speed.limit` over the WebSocket, so the node only judges itself while the
    /// WebSocket is down. `slack` absorbs report-tick jitter.
    pub fn record_local_traffic(&self, traffic: &[UserTraffic], ws_connected: bool, slack: Duration) {
        let cfg = self.dynamic_cfg.read().clone();
        let mut acc = self.local_dyn_traffic.lock();
        let cfg = match cfg {
            Some(c)
                if c.enable
                    && !(c.global && ws_connected)
                    && in_time_ranges(&c.periods, now_unix()) =>
            {
                c
            }
            _ => {
                *acc = DynTraffic::default();
                return;
            }
        };
        for t in traffic {
            let delta = t.upload.saturating_add(t.download);
            if delta > 0 {
                let b = acc.bytes.entry(t.uid).or_insert(0);
                *b = b.saturating_add(delta);
            }
        }
        let trigger_time = if cfg.trigger_time > 0 { cfg.trigger_time } else { 60 };
        let since = acc.since.elapsed();
        if since + slack < Duration::from_secs(trigger_time) {
            return;
        }
        let elapsed = since.as_secs().max(1);
        let trigger_speed = if cfg.trigger_speed > 0 { cfg.trigger_speed } else { 100 };
        let limit_speed = if cfg.limit_speed > 0 { cfg.limit_speed } else { 30 };
        let limit_time = if cfg.limit_time > 0 { cfg.limit_time } else { 600 };
        let trigger_bps = trigger_speed.saturating_mul(1_000_000) / 8;
        let whitelist: HashSet<i64> = cfg
            .white_user_ids
            .split(',')
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .collect();
        let totals = std::mem::take(&mut *acc).bytes;
        drop(acc);
        let now = now_unix();
        for (uid, total) in totals {
            if whitelist.contains(&uid) {
                continue;
            }
            let avg = total / elapsed;
            if avg < trigger_bps {
                continue;
            }
            let limited = self
                .policies
                .read()
                .get(&uid)
                .is_some_and(|p| p.dynamic_speed_limit > 0 && p.dynamic_expire > now);
            if limited {
                continue;
            }
            self.apply_dynamic_speed_limit(uid, limit_speed, limit_time as i64);
            let avg_mbps = avg * 8 / 1_000_000;
            self.push_violation(ViolationItem {
                uid,
                kind: "speed".to_string(),
                ip: String::new(),
                target: format!("{avg_mbps}Mbps"),
                detail: format!(
                    "{elapsed} 秒均速 {avg_mbps}Mbps，限速 {limit_speed}Mbps {} 分钟",
                    limit_time.div_ceil(60)
                ),
                at: now,
            });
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
            if ipv4_prefix != alive.ipv4_prefix && alive.device_rev.is_some() {
                // HTTP may learn of a prefix change before WS. Old keys are
                // incompatible with the new grouping, so use HTTP until a full.
                alive.device_rev = None;
                alive.alive_ips_at = None;
            }
            alive.ipv4_prefix = ipv4_prefix;
        }
        alive.excess = excess
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        alive.excess_at = Some(Instant::now());
    }

    /// Preserve the last good table and its original expiry on a gap. Only a
    /// new full snapshot can make this node eligible for patches again.
    pub fn invalidate_device_revision(&self) -> bool {
        self.alive.write().device_rev.take().is_some()
    }

    /// True when the WS device IP table is missing or approaching expiry, so the
    /// controller should proactively request a fresh `sync.devices` snapshot.
    pub fn needs_device_refresh(&self) -> bool {
        self.alive
            .read()
            .alive_ips_at
            .is_none_or(|t| t.elapsed() >= ALIVE_IPS_REFRESH)
    }

    pub fn update_ws_devices(
        &self,
        users: FxHashMap<i64, Vec<String>>,
        ipv4_prefix: u8,
        excess: FxHashMap<i64, Vec<String>>,
        update: WsDeviceUpdate<'_>,
    ) -> bool {
        let excess = excess
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let mut alive = self.alive.write();
        let now = Instant::now();
        let mut old_users = None;
        let mut old_counts = None;
        match update {
            WsDeviceUpdate::Delta { base_rev, rev, removed } => {
                if alive.device_rev.as_deref() != Some(base_rev)
                    || ipv4_prefix != alive.ipv4_prefix
                    || !alive.alive_ips_at.is_some_and(|t| now.duration_since(t) < ALIVE_IPS_MAX_AGE)
                {
                    return false;
                }
                let AliveState { alive_ips: Some(ips), alive_count, .. } = &mut *alive else {
                    return false;
                };
                // Supersede only the affected HTTP counts. A newer HTTP poll
                // may have supplied useful fallback counts for other users.
                for uid in removed {
                    ips.remove(uid);
                    alive_count.remove(uid);
                }
                for (uid, devices) in users {
                    ips.insert(uid, devices);
                    alive_count.remove(&uid);
                }
                alive.device_rev = Some(rev);
            }
            full => {
                if ipv4_prefix > 0 {
                    alive.ipv4_prefix = ipv4_prefix;
                }
                old_users = alive.alive_ips.replace(users);
                alive.device_rev = if let WsDeviceUpdate::Full { rev } = full {
                    // A missing UID on a new baseline also means offline.
                    old_counts = Some(std::mem::take(&mut alive.alive_count));
                    Some(rev)
                } else {
                    None
                };
            }
        }
        let old_excess = std::mem::replace(&mut alive.excess, excess);
        alive.alive_ips_at = Some(now);
        alive.excess_at = Some(now);
        drop(alive);
        // Destruction of a large replaced map must not block new admissions.
        drop((old_users, old_counts, old_excess));
        true
    }

    /// Apply the panel's current excess verdict: close the excess devices' live
    /// connections and forget them locally, so a kicked device is neither kept
    /// reported nor silently re-admitted later without passing the limit check.
    /// Returns `(uid, closed)` for every user that had connections closed.
    pub fn enforce_excess(&self) -> Vec<(i64, usize)> {
        let excess: Vec<(i64, HashSet<String>)> = {
            let alive = self.alive.read();
            match alive.fresh_excess() {
                Some(ex) => ex
                    .iter()
                    .filter(|(_, keys)| !keys.is_empty())
                    .map(|(uid, keys)| (*uid, keys.clone()))
                    .collect(),
                None => return Vec::new(),
            }
        };
        let mut kicked = Vec::new();
        {
            let mut devs = self.devices.lock();
            for (uid, keys) in &excess {
                if let Some(st) = devs.get_mut(uid) {
                    st.current.retain(|k, raw| !keys.contains(k) && !keys.contains(raw));
                    st.reported.retain(|k, raw| !keys.contains(k) && !keys.contains(raw));
                }
            }
        }
        for (uid, keys) in excess {
            let n = self.close_user_excess_conns(uid, &keys);
            if n > 0 {
                kicked.push((uid, n));
            }
        }
        kicked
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
        // A device newly admitted here; released again if the conn limit rejects below.
        let mut new_dev: Option<String> = None;
        if counted {
            let alive = self.alive.read();
            let dev_key = device_key(ip, alive.ipv4_prefix);
            if let Some(ex) = alive.fresh_excess().and_then(|e| e.get(&uid)) {
                if ex.contains(&dev_key) || ex.contains(&ip_str) {
                    return LimitCheck::Rejected("excess_device");
                }
            }
            let alive_count = alive.alive_count.get(&uid).copied().unwrap_or(0);
            let global_ips_map = alive
                .alive_ips_at
                .filter(|t| t.elapsed() < ALIVE_IPS_MAX_AGE)
                .and_then(|_| alive.alive_ips.as_ref());
            let authoritative_ws = global_ips_map.is_some() && alive.device_rev.is_some();
            let global_ips = global_ips_map.and_then(|m| m.get(&uid));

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
                } else if !authoritative_ws
                    && (alive_count > device_limit || (alive_count == device_limit && known > 0))
                {
                    // Without a global IP list we cannot tell whether an incoming IP is one
                    // of the user's own devices switching nodes. At exactly the limit, admit
                    // only the first device on this node, so switching works but each node
                    // can't hand out a whole extra set of devices.
                    known = alive_count;
                }
                if !allowed_by_global && device_limit > 0 && known >= device_limit {
                    return LimitCheck::Rejected("device_limit");
                }
                new_dev = Some(dev_key.clone());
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
        let cancel = Arc::new(Cancel::new());
        {
            let mut conns = self.conns.lock();
            // Checked under the lock `shutdown` drains with: a connection either
            // sees the flag here or is in the table when it is drained.
            if self.stopped.load(Ordering::Acquire) {
                drop(conns);
                if let Some(k) = new_dev
                    && let Some(st) = self.devices.lock().get_mut(&uid)
                {
                    st.current.remove(&k);
                }
                return LimitCheck::Rejected("node_stopped");
            }
            let table = conns.entry(uid).or_insert_with(|| UserConnTable {
                conns: FxHashMap::default(),
            });
            if eff_conn_limit > 0 && table.conns.len() >= eff_conn_limit {
                drop(conns);
                if let Some(k) = new_dev {
                    // Don't let a rejected connection occupy a device slot.
                    if let Some(st) = self.devices.lock().get_mut(&uid) {
                        st.current.remove(&k);
                    }
                }
                self.push_violation(ViolationItem {
                    uid,
                    kind: "conn".to_string(),
                    ip: ip_str,
                    target: format!("上限 {eff_conn_limit}"),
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
                kind: "ssh".to_string(),
                ip: client_ip.to_string(),
                target: format!("{dest_host}:22"),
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
        let cancels: Vec<Arc<Cancel>> = {
            let mut conns = self.conns.lock();
            match conns.remove(&uid) {
                Some(table) => table.conns.into_values().map(|c| c.cancel).collect(),
                None => return 0,
            }
        };
        let n = cancels.len();
        for c in cancels {
            c.cancel();
        }
        n
    }

    /// Force-close live connections for `uid` whose device key or raw IP is in `keys`.
    pub fn close_user_excess_conns(&self, uid: i64, keys: &HashSet<String>) -> usize {
        let prefix = self.alive.read().ipv4_prefix;
        let cancels: Vec<Arc<Cancel>> = {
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
            c.cancel();
        }
        n
    }

    /// Enforce BitTorrent policy for a sniffed signature:
    /// - Idle DHT (`ping` / `find_node` / response) is dropped silently with no ban.
    /// - Weak uTP SYN is forwarded until 3 distinct destinations confirm within 60s.
    /// - Active BT signals (TCP handshake, trackers, DHT with `info_hash`) drop the
    ///   single connection/datagram immediately and only escalate to a temporary ban
    ///   + violation report once 3 distinct destinations hit within 60s.
    pub fn handle_bittorrent(
        &self,
        uid: i64,
        ip: &str,
        dest: &str,
        signature: BtSignature,
        first_of_flow: bool,
    ) -> BtAction {
        if self.allow_bt() {
            return BtAction::Allow;
        }
        if signature.is_drop_only() {
            return BtAction::Drop;
        }
        if signature.is_weak() {
            if first_of_flow && self.utp_confirm.confirm(uid, dest) {
                self.ban_bittorrent(uid, ip, dest, signature);
                return BtAction::Ban;
            }
            return BtAction::Allow;
        }
        if self.bt_confirm.confirm(uid, dest) {
            self.ban_bittorrent(uid, ip, dest, signature);
            return BtAction::Ban;
        }
        BtAction::Drop
    }

    pub fn ban_bittorrent(&self, uid: i64, ip: &str, dest: &str, signature: BtSignature) {
        let now = now_unix();
        self.bt_banned
            .write()
            .insert(uid, now + self.bt_ban_secs as i64);
        self.push_violation(ViolationItem {
            uid,
            kind: "bt".to_string(),
            ip: ip.to_string(),
            target: dest.to_string(),
            detail: signature.detail().to_string(),
            at: now,
        });
        self.close_user_conns(uid);
    }

    /// Cheap pre-check so per-packet paths can skip building the host string
    /// when no block rule is configured (the common case).
    #[inline]
    pub fn has_domain_rules(&self) -> bool {
        self.rules.load().domain_rules.is_some()
    }

    pub fn check_domain_rule(&self, target: &str) -> bool {
        let rules = self.rules.load();
        rules
            .domain_rules
            .as_ref()
            .is_some_and(|set| set.is_match(target))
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

    #[inline]
    pub fn has_relay_rules(&self) -> bool {
        let rules = self.rules.load();
        !rules.relay_rules.is_empty()
            || (!rules.dns_rules.is_empty() && crate::config::custom_dns_allowed())
    }

    /// Match a target `(host_or_domain, optional_ip, port)` against panel `proxy` relay rules.
    /// Private / loopback / localhost destinations are never forwarded to a relay server.
    pub fn match_relay_outbound(
        &self,
        host: &str,
        ip: Option<IpAddr>,
        port: u16,
    ) -> Option<ParsedOutbound> {
        let rules = self.rules.load();
        let dns_on = !rules.dns_rules.is_empty() && crate::config::custom_dns_allowed();
        if rules.relay_rules.is_empty() && !dns_on {
            return None;
        }
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return None;
        }
        let parsed_ip = ip.or_else(|| lower.parse::<IpAddr>().ok());
        if parsed_ip.is_some_and(is_non_public_ip) {
            return None;
        }
        for r in &rules.relay_rules {
            if r.matchers
                .iter()
                .any(|m| m.matches_target(&lower, parsed_ip, port))
            {
                return Some(r.outbound.clone());
            }
        }
        // No relay: a `dns` route picks the resolver for the target domain (V2bX-pro
        // `MatchDNS`: domains only, no port/IP matching).
        if dns_on && lower.parse::<IpAddr>().is_err() && !lower.is_empty() {
            for r in &rules.dns_rules {
                if r.matchers.iter().any(|m| m.matches_target(&lower, None, 0)) {
                    return Some(r.outbound.clone());
                }
            }
        }
        None
    }

    /// Snapshot current active connection counts per UID (for panel `online` report field).
    pub fn snapshot_online_conns(&self) -> HashMap<i64, usize> {
        let conns = self.conns.lock();
        conns
            .iter()
            .filter_map(|(&uid, t)| (!t.conns.is_empty()).then_some((uid, t.conns.len())))
            .collect()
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
            let conns = self.conns.lock();
            for (&uid, table) in conns.iter() {
                for c in table.conns.values() {
                    if c.counted && !c.ip.is_empty() {
                        let set = out.entry(uid).or_default();
                        if !set.contains(c.ip.as_str()) {
                            set.insert(c.ip.clone());
                        }
                    }
                }
            }
        }
        let ipv4_prefix = self.alive.read().ipv4_prefix;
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
            // A device is only (re)entered into `current` when it opens a connection.
            // One whose connections are all long-lived (a download, a game, a mux
            // session) would be forgotten here after two cycles while still online and
            // still reported: its next connection was then judged as a *new* device —
            // rejected at the limit because the panel's count already includes it —
            // and other devices were admitted past the limit. Keep every device with
            // a live connection known.
            for (&uid, ips) in out.iter() {
                let st = devs.entry(uid).or_default();
                for ip in ips {
                    if let Ok(addr) = ip.parse::<IpAddr>() {
                        st.reported
                            .entry(device_key(addr, ipv4_prefix))
                            .or_insert_with(|| ip.clone());
                    }
                }
            }
            devs.retain(|_, st| !st.current.is_empty() || !st.reported.is_empty());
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
        if item.uid <= 0 {
            return;
        }
        let now = now_unix();
        {
            let mut seen = self.violation_seen.lock();
            if seen.len() >= 4096 {
                seen.retain(|_, t| now - *t < VIOLATION_DEDUPE_SECS);
            }
            let key = (item.uid, item.kind.clone());
            if seen
                .get(&key)
                .is_some_and(|t| now - *t < VIOLATION_DEDUPE_SECS)
            {
                return;
            }
            seen.insert(key, now);
        }
        let mut v = self.violations.lock();
        if v.len() < VIOLATION_QUEUE_MAX {
            v.push(item);
        }
    }

    /// Put back reports that could not be delivered (they already passed dedupe).
    pub fn requeue_violations(&self, items: Vec<ViolationItem>) {
        let mut v = self.violations.lock();
        for it in items {
            if v.len() >= VIOLATION_QUEUE_MAX {
                break;
            }
            v.push(it);
        }
    }

    pub fn has_violations(&self) -> bool {
        !self.violations.lock().is_empty()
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
            // /64 aggregation, written in canonical (zero-compressed) form like the
            // panel's `inet_ntop` and Go's `netip.Prefix`: "2001:db8:1::/64", not
            // "2001:db8:1:0::/64", or excess keys never match.
            let s = v6.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{net}/64")
        }
    }
}

/// Resolved dedicated exit for `uid` under `table` (same rules as
/// `resolve_user_egress`), for detecting which users changed exit.
fn egress_for(table: Option<&EgressTable>, uid: i64) -> Result<Option<&ParsedOutbound>, ()> {
    let Some(t) = table else {
        return Ok(None);
    };
    match t.user_map.get(&uid) {
        Some(id) => t.outbounds.get(id).map(Some).ok_or(()),
        None if t.strict => Err(()),
        None => Ok(None),
    }
}

/// "HH:MM-HH:MM,..." in UTC+8; an end before the start wraps past midnight.
/// Empty (or nothing parseable) means all day, like V2bX-pro `inTimeRanges`.
fn in_time_ranges(periods: &str, now_unix: i64) -> bool {
    fn hhmm(s: &str) -> Option<i64> {
        let (h, m) = s.trim().split_once(':')?;
        let (h, m): (i64, i64) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
        ((0..=24).contains(&h) && (0..60).contains(&m) && h * 60 + m <= 1440).then_some(h * 60 + m)
    }
    let ranges: Vec<(i64, i64)> = periods
        .split(',')
        .filter_map(|p| {
            let (a, b) = p.split_once('-')?;
            Some((hhmm(a)?, hhmm(b)?))
        })
        .collect();
    if ranges.is_empty() {
        return true;
    }
    let cur = (now_unix + 8 * 3600).rem_euclid(86_400) / 60;
    ranges
        .iter()
        .any(|&(s, e)| if s <= e { cur >= s && cur < e } else { cur >= s || cur < e })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(id: i64, speed: u64, dev: usize, conn: usize) -> UserInfo {
        UserInfo {
            id,
            uuid: format!("00000000-0000-0000-0000-{id:012}"),
            speed_limit: speed,
            device_limit: dev,
            conn_limit: conn,
        }
    }

    fn active_bucket(l: &NodeLimiter, uid: i64) -> Option<Arc<TokenBucket>> {
        l.buckets.read().get(&uid).and_then(|h| h.active())
    }

    #[test]
    fn sync_keeps_unchanged_buckets_and_rebuilds_changed() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.sync_users(&[u(1, 100, 0, 0), u(2, 50, 0, 0), u(3, 0, 0, 0)]);
        // Buckets are lazy: nothing exists until a user connects.
        assert!(l.buckets.read().is_empty());
        assert!(!l.policies.read().contains_key(&3), "0/0/0 users are not stored");
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let _guards: Vec<_> = (1..=3).map(|uid| l.check_and_register(uid, ip, false)).collect();
        let b1 = active_bucket(&l, 1).unwrap();
        let b2 = active_bucket(&l, 2).unwrap();

        // Full sync with user 1 unchanged, user 2 changed, user 3 new.
        l.sync_users(&[u(1, 100, 0, 0), u(2, 20, 0, 0), u(3, 10, 0, 0)]);
        assert!(Arc::ptr_eq(&b1, &active_bucket(&l, 1).unwrap()), "unchanged user keeps bucket state");
        assert!(!Arc::ptr_eq(&b2, &active_bucket(&l, 2).unwrap()));
        assert!(active_bucket(&l, 3).is_some());

        // Delta touches only the listed user and removes nobody.
        l.upsert_user_policies(&[u(3, 5, 0, 0)]);
        assert!(Arc::ptr_eq(&b1, &active_bucket(&l, 1).unwrap()));
        assert!(l.policies.read().contains_key(&2));

        // Full sync drops missing users.
        l.sync_users(&[u(1, 100, 0, 0)]);
        assert!(!l.policies.read().contains_key(&2));
        assert!(!l.buckets.read().contains_key(&3));
    }

    #[test]
    fn conn_limit_rejection_releases_device_slot() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.sync_users(&[u(1, 0, 2, 1)]); // 2 devices, 1 connection
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "2.2.2.2".parse().unwrap();
        let c: IpAddr = "3.3.3.3".parse().unwrap();
        let g = match l.check_and_register(1, a, true) {
            LimitCheck::Allowed { guard, .. } => guard,
            LimitCheck::Rejected(r) => panic!("{r}"),
        };
        // Device b rejected by the conn limit must not consume the second device slot.
        assert!(matches!(l.check_and_register(1, b, true), LimitCheck::Rejected("conn_limit")));
        drop(g);
        assert!(matches!(l.check_and_register(1, c, true), LimitCheck::Allowed { .. }));
    }

    #[test]
    fn matchers_and_regex_set() {
        let s = DomainMatcher::compile("domain:Example.com").unwrap();
        assert!(s.matches("example.com"));
        assert!(s.matches("WWW.example.COM"));
        assert!(!s.matches("badexample.com"));
        assert!(DomainMatcher::compile("full:a.b").unwrap().matches("A.B"));
        assert!(DomainMatcher::compile("keyword:tube").unwrap().matches("youtube.com"));

        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_rules(&NodeRules {
            regexp: vec!["(bad".into(), r"(^|\.)blocked\.com$".into(), "torrent".into()],
            ..Default::default()
        });
        assert!(l.check_domain_rule("x.blocked.com"));
        assert!(l.check_domain_rule("X.BLOCKED.COM"));
        assert!(l.check_domain_rule("mytorrent.site"));
        assert!(!l.check_domain_rule("example.com"));
    }

    #[test]
    fn relay_port_ip_cidr_and_production_audit_rules() {
        use crate::types::RelayRule;

        let l = NodeLimiter::new(&LimitConfig::default());
        let audit_patterns: Vec<String> = vec![
            r"(api|ps|sv|offnavi|newvector|ulog\.imap|newloc)(\.map|)\.(baidu|n\.shifen)\.com",
            r"(\.|^)(360|so)\.(cn|com)",
            r"(torrent|xunlei|sandai|xlliveud|bt_key|ed2k)",
            r"(\.|^)(thunder|xunlei)\.(com|cn|net)",
            r"(\.|^)(tracker|trackers|announce|opentrackr|btdig|thepiratebay|1337x|rarbg|nyaa|dmhy|btbtt|bitcomet|utorrent|qbittorrent|transmissionbt)\.",
            r"(@)(guerrillamail|guerrillamailblock|sharklasers|grr|pokemail|spam4|bccto|chacuo|027168)\.(info|biz|com|de|net|org|me|la)",
            r"(\.|^)(10minutemail|temp-mail|tempmail|mailinator|yopmail|throwawaymail|maildrop|getnada|dispostable|mohmal|emailondeck|mail\.tm|tempmail\.plus)\.",
            r"(\.|^)(sms-activate|receive-smss|receive-sms|smsreceivefree|sms24|5sim|textnow|freephonenum|onlinesim)\.",
            r"(dafahao|mingjinglive|botanwang|minghui|dongtaiwang|falunaz|epochtimes|ntdtv|falundafa|falungong|wujieliulan|zhengjian)\.(org|com|net)",
            r"(\.|^)(guanjia\.qq\.com|qqpcmgr)",
            r"(\.|^)(rising|kingsoft|duba|xindubawukong|jinshanduba)\.(com|net|org)",
            r"(\.|^)(huorong|360safe|qihoo)\.(com|cn|net)",
            r"(\.|^)(netvigator|torproject)\.(com|cn|net|org)",
            r"(\.|^)(12377|12315|zhuichaguoji|efcc\.org|cyberpolice|aboluowang|tuidang|zhengjian|110\.qq|mingjingnews|inmediahk|breakgfw|chengmingmag|jinpianwang|qi-gong|mhradio|edoors|renminbao|soundofhope|xizang-zhiye|bannedbook|12321|dajiyuan|boxun|dwnews|huaglad|oneplusnews|epochweekly)\.(cn|com|org|net|club|fr|tw|hk|eu|info|me)",
            r"(\.|^)gov\.cn$",
            r"(\.|^)mil\.cn$",
            r"(\.|^)(12389|beian\.miit|cnnic|cert\.org|cncert|anva\.org|isc\.org)\.(cn|net\.cn|gov\.cn|org\.cn)",
            r"(\.|^)(miaozhen|cnzz|talkingdata|umeng)\.(cn|com)",
            r"(\.|^)(getui|jpush|igexin|growingio|sensorsdata)\.(com|cn)",
            r"(\.|^)bugly\.qq\.com",
            r"(\.|^)(pincong)\.(rocks)",
            r"(\.|^)(worldinsport)\.(com)",
            r"(\.|^)(dns\.google|cloudflare-dns\.com|dns\.adguard\.com|doh\.pub|dns\.alidns\.com)",
            r"(\.|^)(speedtest\.net|speedtest\.cn|fast\.com|speed\.cloudflare\.com|librespeed\.org|ookla\.com)",
            r"(\.|^)(pornhub|xvideos|xhamster|xnxx|redtube|youporn|spankbang|brazzers)\.(com|net|org)",
            r"(\.|^)(bet365|188bet|pinnacle|sbobet|betway|1xbet|fun88|bwin)\.(com|net|org)",
            r"(\.|^)(dafabet|vwin|manbetx|12bet|w88|m88|stake|betfair|williamhill|ladbrokes|unibet|888casino|pokerstars|ggpoker)\.(com|net|org|cc|io)",
            r"(casino|baccarat|bocai|caipiao)",
            r"(\.|^)(f2pool|antpool|viabtc|poolin|nanopool|2miners|ethermine|supportxmr|hashvault|herominers|minergate|nicehash|unmineable|c3pool|moneroocean|minexmr|kryptex)\.(com|org|net|io|pro)",
            r"(\.|^)(coinhive|cryptoloot|minero\.cc|coin-hive)",
            r"(\.|^)(localbitcoins|paxful|tornado\.cash|chipmixer|wasabiwallet)\.",
            r"(\.|^)(stresser|booter|ipstresser|stressthem|instant-stresser)\.",
            r"(\.|^)(joker|briansclub|carding|cardingmafia|validcc)\.",
            r"(\.|^)(silkroad|alphabay|darkfox|abacus)\.",
            r"(\.|^)smtp\.",
            r"\.onion$",
            r"(\.|^)(tor2web|onion\.ws|onion\.ly)",
            r"(\.|^)(doubleclick\.net|googlesyndication\.com|adservice\.google\.|pagead2\.googlesyndication)",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        l.update_rules(&NodeRules {
            dns: Vec::new(),
            allow_bt: false,
            regexp: audit_patterns,
            protocol: Vec::new(),
            relay: vec![
                RelayRule {
                    id: 3,
                    matches: vec!["port:22".into()],
                    outbound: "socks5://relay:pass@23.94.192.22:31080".into(),
                },
                RelayRule {
                    id: 4,
                    matches: vec!["abacus.ai".into(), "ai.azure.com".into(), "ip:8.8.8.0/24".into()],
                    outbound: "socks5://relay:pass@23.94.192.22:31080".into(),
                },
            ],
        });

        // Audit rules (case-insensitive)
        assert!(l.check_domain_rule("WWW.PORNHUB.COM"));
        assert!(l.check_domain_rule("smtp.gmail.com"));
        assert!(l.check_domain_rule("foo.gov.cn"));
        assert!(l.check_domain_rule("speed.cloudflare.com"));
        assert!(!l.check_domain_rule("api.openai.com"));

        // port:22 relay rule
        assert!(l.match_relay_outbound("github.com", None, 22).is_some());
        assert!(l.match_relay_outbound("1.2.3.4", Some("1.2.3.4".parse().unwrap()), 22).is_some());
        assert!(l.match_relay_outbound("github.com", None, 443).is_none());
        // Private / loopback targets must NEVER be relayed even on port 22
        assert!(l.match_relay_outbound("127.0.0.1", Some("127.0.0.1".parse().unwrap()), 22).is_none());
        assert!(l.match_relay_outbound("localhost", None, 22).is_none());

        // Domain & CIDR relay rules
        assert!(l.match_relay_outbound("chat.abacus.ai", None, 443).is_some());
        assert!(l.match_relay_outbound("8.8.8.8", Some("8.8.8.8".parse().unwrap()), 53).is_some());

        // IPWatch access monitoring (threshold=1 & threshold=2)
        l.update_ip_watch(Some(&IPWatch {
            enable: true,
            targets: vec!["8.138.80.41".into(), "ip.sb".into(), "203.0.113.0/24".into()],
            threshold: 1,
        }));
        // One report per user and kind per 10 minutes, so use three users.
        l.check_ip_watch(97, "1.2.3.4", "8.138.80.41", "");
        l.check_ip_watch(98, "1.2.3.4", "203.0.113.55", "");
        l.check_ip_watch(99, "1.2.3.4", "1.1.1.1", "api.ip.sb");
        let v = l.drain_violations();
        assert_eq!(v.len(), 3);
        assert!(v.iter().all(|item| item.kind == "ipquery"));
        assert_eq!(v[0].target, "8.138.80.41");
        assert_eq!(v[1].target, "203.0.113.55");
        assert_eq!(v[2].target, "api.ip.sb");
    }

    #[test]
    fn versioned_device_updates_retire_only_superseded_http_counts() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let counts = || [(1, 2), (2, 2), (3, 2), (4, 1)].into_iter().collect();
        l.update_alive_counts(counts(), 32, FxHashMap::default());
        l.update_ws_devices(
            FxHashMap::default(), 0, FxHashMap::default(), WsDeviceUpdate::Legacy,
        );
        assert_eq!(l.alive.read().alive_count, counts(), "old panel retains HTTP fallback");
        let users = [
            (1, vec!["192.0.2.1".into(), "192.0.2.2".into()]),
            (2, vec!["192.0.2.2".into()]),
            (3, vec!["192.0.2.3".into()]),
        ].into_iter().collect();
        assert!(l.update_ws_devices(
            users, 32, FxHashMap::default(), WsDeviceUpdate::Full { rev: "a".into() },
        ));
        assert!(l.alive.read().alive_count.is_empty());
        l.update_alive_counts(counts(), 32, FxHashMap::default());
        let old_ptr = l.alive.read().alive_ips.as_ref().unwrap()[&3][0].as_ptr();
        assert!(l.update_ws_devices(
            [(1, vec!["192.0.2.4".into()])].into_iter().collect(),
            32,
            [(1, vec!["192.0.2.4".into()])].into_iter().collect(),
            WsDeviceUpdate::Delta { base_rev: "a", rev: "b".into(), removed: &[2] },
        ));
        {
            let alive = l.alive.read();
            let users = alive.alive_ips.as_ref().unwrap();
            assert_eq!(alive.device_rev.as_deref(), Some("b"));
            assert_eq!(users.len(), 2);
            assert_eq!(users[&1], ["192.0.2.4"]);
            assert_eq!(users[&3][0].as_ptr(), old_ptr, "untouched devices stay allocated");
            assert_eq!(alive.alive_count, [(3, 2), (4, 1)].into_iter().collect());
            assert!(alive.excess[&1].contains("192.0.2.4"));
        }
        // A later HTTP poll may legitimately supply a new count for user 2.
        l.update_alive_counts(counts(), 32, FxHashMap::default());
        assert_eq!(l.alive.read().alive_count, counts());
    }

    #[test]
    fn device_delta_rejects_prefix_change_and_stale_baseline_without_refreshing() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let full = || {
            l.update_ws_devices(
                [(1, vec!["192.0.2.1".into()])].into_iter().collect(),
                32,
                [(1, vec!["192.0.2.2".into()])].into_iter().collect(),
                WsDeviceUpdate::Full { rev: "a".into() },
            )
        };
        let patch = |prefix| {
            l.update_ws_devices(
                FxHashMap::default(), prefix, FxHashMap::default(),
                WsDeviceUpdate::Delta { base_rev: "a", rev: "b".into(), removed: &[1] },
            )
        };
        assert!(full());
        let time = l.alive.read().alive_ips_at;
        assert!(!patch(24));
        {
            let alive = l.alive.read();
            assert_eq!(alive.ipv4_prefix, 32);
            assert_eq!(alive.alive_ips_at, time);
            assert_eq!(alive.excess_at, time);
            assert!(alive.excess[&1].contains("192.0.2.2"));
            assert!(alive.alive_ips.as_ref().unwrap().contains_key(&1));
        }
        l.alive.write().alive_ips_at = Some(Instant::now() - ALIVE_IPS_MAX_AGE);
        assert!(!patch(32));
        assert!(full());
        l.update_alive_counts(FxHashMap::default(), 24, FxHashMap::default());
        assert!(!patch(24), "HTTP prefix changes cannot rebase a WS patch");
        assert!(l.alive.read().alive_ips_at.is_none());
    }

    #[test]
    fn device_with_only_long_lived_connections_stays_known() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.sync_users(&[u(1, 0, 1, 0)]); // one device
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "2.2.2.2".parse().unwrap();
        let allowed = |ip| match l.check_and_register(1, ip, true) {
            LimitCheck::Allowed { guard, .. } => guard,
            LimitCheck::Rejected(r) => panic!("{r}"),
        };
        let g1 = allowed(a);
        // Report cycles pass while device a keeps its one connection open.
        for _ in 0..3 {
            assert_eq!(l.take_online_users().get(&1), Some(&vec!["1.1.1.1".to_string()]));
        }
        // Another device is still over the limit...
        assert!(matches!(l.check_and_register(1, b, true), LimitCheck::Rejected("device_limit")));
        // ...and device a itself is not mistaken for a new one.
        let g2 = allowed(a);

        // Once it is really gone it is forgotten and the slot frees up.
        drop((g1, g2));
        l.take_online_users();
        l.take_online_users();
        let _g = allowed(b);
    }

    #[test]
    fn violations_dedupe_per_user_and_kind() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let item = |uid, kind: &str| ViolationItem {
            uid,
            kind: kind.to_string(),
            ip: String::new(),
            target: String::new(),
            detail: String::new(),
            at: 0,
        };
        for _ in 0..50 {
            l.push_violation(item(1, "conn"));
        }
        l.push_violation(item(1, "bt"));
        l.push_violation(item(2, "conn"));
        l.push_violation(item(0, "bt")); // no user: dropped
        let v = l.drain_violations();
        assert_eq!(v.len(), 3);
        // Undelivered reports go back without being deduped away.
        l.requeue_violations(v);
        assert_eq!(l.drain_violations().len(), 3);
    }

    #[test]
    fn ipv6_device_key_is_canonical() {
        let ip: IpAddr = "2001:db8:1:0:abcd::1".parse().unwrap();
        assert_eq!(device_key(ip, 24), "2001:db8:1::/64");
        let ip: IpAddr = "2001:db8:1:2:abcd::1".parse().unwrap();
        assert_eq!(device_key(ip, 24), "2001:db8:1:2::/64");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(device_key(ip, 24), "1.2.3.0/24");
    }

    #[test]
    fn time_ranges_in_utc8() {
        // 2026-01-01 12:30 UTC == 20:30 UTC+8
        let t = 1_767_270_600;
        assert!(in_time_ranges("", t));
        assert!(in_time_ranges("20:00-24:00", t));
        assert!(!in_time_ranges("21:00-23:00", t));
        assert!(in_time_ranges("20:00-02:00", t)); // wraps past midnight
        assert!(in_time_ranges("08:00-09:00,20:00-21:00", t));
        assert!(in_time_ranges("garbage", t)); // nothing parseable = all day
    }

    #[test]
    fn excess_verdict_kicks_and_forgets_devices() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.sync_users(&[u(1, 0, 2, 0)]);
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let g = match l.check_and_register(1, a, true) {
            LimitCheck::Allowed { guard, cancel, .. } => (guard, cancel),
            LimitCheck::Rejected(r) => panic!("{r}"),
        };
        let mut excess = FxHashMap::default();
        excess.insert(1, vec!["1.1.1.1".to_string()]);
        l.update_alive_counts(FxHashMap::default(), 0, excess);
        assert_eq!(l.enforce_excess(), vec![(1, 1)]);
        assert!(g.1.is_cancelled());
        assert!(l.devices.lock().get(&1).is_none_or(|st| st.current.is_empty()));
        assert!(matches!(l.check_and_register(1, a, true), LimitCheck::Rejected("excess_device")));
        // A stale verdict no longer refuses the device.
        l.alive.write().excess_at = Some(Instant::now() - ALIVE_IPS_MAX_AGE);
        assert!(matches!(l.check_and_register(1, a, true), LimitCheck::Allowed { .. }));
    }

    #[test]
    fn changing_a_seat_exit_kicks_its_connections() {
        use crate::types::EgressOutbound;
        let l = NodeLimiter::new(&LimitConfig::default());
        let table = |out: &str| UserEgress {
            outbounds: vec![EgressOutbound { id: 7, outbound: out.to_string() }],
            users: [("5".to_string(), 7)].into_iter().collect(),
            strict: true,
        };
        l.update_egress(Some(&table("bind:1.2.3.4")));
        let reg = |uid| match l.check_and_register(uid, "9.9.9.9".parse().unwrap(), false) {
            LimitCheck::Allowed { guard, cancel, .. } => (guard, cancel),
            LimitCheck::Rejected(r) => panic!("{r}"),
        };
        let seat = reg(5);
        let other = reg(6);
        l.update_egress(Some(&table("bind:1.2.3.4"))); // unchanged
        assert!(!seat.1.is_cancelled());
        l.update_egress(Some(&table("bind:5.6.7.8")));
        assert!(seat.1.is_cancelled());
        // User 6 is refused under strict both times: nothing changed for it.
        assert!(!other.1.is_cancelled());
    }

    #[test]
    fn dynamic_whitelist_lookup() {
        let l = NodeLimiter::new(&LimitConfig::default());
        assert!(!l.is_dynamic_whitelisted(7));
        l.update_dynamic_config(Some(DynamicSpeedLimit {
            enable: true,
            periods: String::new(),
            trigger_time: 0,
            trigger_speed: 0,
            limit_speed: 0,
            limit_time: 0,
            white_user_ids: "3, 7,x".into(),
            global: true,
        }));
        assert!(l.is_dynamic_whitelisted(7) && l.is_dynamic_whitelisted(3));
        assert!(!l.is_dynamic_whitelisted(4));
    }

    #[test]
    fn local_dynamic_limit_only_without_ws_when_global() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(DynamicSpeedLimit {
            enable: true,
            periods: String::new(),
            trigger_time: 1,
            trigger_speed: 1,
            limit_speed: 5,
            limit_time: 60,
            white_user_ids: String::new(),
            global: true,
        }));
        let heavy = [UserTraffic { uid: 3, upload: 10_000_000, download: 0 }];
        let slack = Duration::from_secs(5);
        l.record_local_traffic(&heavy, true, slack);
        assert!(l.policies.read().get(&3).is_none());
        l.record_local_traffic(&heavy, false, slack);
        assert_eq!(l.policies.read().get(&3).map(|p| p.dynamic_speed_limit), Some(5));
        let v = l.drain_violations();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].kind, "speed");
    }

    #[test]
    fn dns_routes_apply_only_with_allow_custom_dns_and_after_relays() {
        use crate::types::{DnsRule, RelayRule};
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_rules(&NodeRules {
            relay: vec![RelayRule {
                id: 1,
                matches: vec!["openai.com".into()],
                outbound: "socks5://10.9.9.9:1080".into(),
            }],
            dns: vec![DnsRule {
                id: 2,
                matches: vec!["netflix.com".into(), "openai.com".into()],
                server: "8.8.8.8".into(),
            }],
            ..NodeRules::default()
        });
        crate::config::set_allow_custom_dns(false);
        assert_eq!(l.match_relay_outbound("www.netflix.com", None, 443), None);
        crate::config::set_allow_custom_dns(true);
        assert_eq!(
            l.match_relay_outbound("www.netflix.com", None, 443),
            Some(ParsedOutbound::Dns("8.8.8.8".into()))
        );
        // A relay rule wins over a dns rule for the same name.
        assert!(matches!(
            l.match_relay_outbound("api.openai.com", None, 443),
            Some(ParsedOutbound::Socks5 { .. })
        ));
        // IP targets never use a dns route.
        assert_eq!(l.match_relay_outbound("1.2.3.4", None, 443), None);
        assert_eq!(l.match_relay_outbound("example.com", None, 443), None);
        crate::config::set_allow_custom_dns(false);
    }

    #[test]
    fn bt_policy_drops_idle_and_stray_hits_then_bans_on_three_distinct_targets() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let (_guard, cancel) = match l.check_and_register(42, ip, true) {
            LimitCheck::Allowed { guard, cancel, .. } => (guard, cancel),
            LimitCheck::Rejected(r) => panic!("{r}"),
        };

        // Idle DHT across many targets is always Drop; normal connections stay alive.
        for i in 0..5 {
            assert_eq!(
                l.handle_bittorrent(42, "1.2.3.4", &format!("198.51.100.{i}:42585"), BtSignature::DhtIdle, true),
                BtAction::Drop
            );
        }
        assert!(!cancel.is_cancelled());
        assert!(l.drain_violations().is_empty());

        // Stray active hits (even repeated retries to the same target) only drop that flow.
        for _ in 0..5 {
            assert_eq!(
                l.handle_bittorrent(42, "1.2.3.4", "207.241.226.111:6969", BtSignature::UdpTracker, true),
                BtAction::Drop
            );
        }
        assert_eq!(
            l.handle_bittorrent(42, "1.2.3.4", "207.241.231.226:6969", BtSignature::HttpTracker, true),
            BtAction::Drop
        );
        assert!(!cancel.is_cancelled());
        assert!(l.drain_violations().is_empty());

        // Third distinct active target (mixed TCP/UDP signatures) confirms and bans.
        assert_eq!(
            l.handle_bittorrent(42, "1.2.3.4", "89.149.219.89:47214", BtSignature::PeerHandshake, true),
            BtAction::Ban
        );
        assert!(cancel.is_cancelled(), "confirmed BT closes live connections");
        assert!(matches!(l.check_and_register(42, ip, true), LimitCheck::Rejected("bt_banned")));
        let v = l.drain_violations();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].kind, "bt");
        assert_eq!(v[0].detail, BtSignature::PeerHandshake.detail());

        // allow_bt bypasses everything.
        l.set_allow_bt(true);
        assert_eq!(
            l.handle_bittorrent(43, "1.2.3.4", "89.149.219.89:47214", BtSignature::PeerHandshake, true),
            BtAction::Allow
        );
    }

    #[test]
    fn http_count_at_the_limit_admits_only_one_switching_device_per_node() {
        // Devices admitted on this node while `alive` are online elsewhere.
        let admitted = |limit: usize, alive: usize| {
            let l = NodeLimiter::new(&LimitConfig::default());
            l.sync_users(&[u(1, 0, limit, 0)]);
            l.update_alive_counts([(1, alive)].into_iter().collect(), 32, FxHashMap::default());
            let guards: Vec<_> = (1..=10u8)
                .filter_map(|i| match l.check_and_register(1, IpAddr::from([198, 51, 100, i]), true) {
                    LimitCheck::Allowed { guard, .. } => Some(guard),
                    LimitCheck::Rejected(_) => None,
                })
                .collect();
            guards.len()
        };
        for limit in [1, 3, 5] {
            assert_eq!(admitted(limit, limit), 1, "limit {limit}: one device may switch here");
            assert_eq!(admitted(limit, limit + 1), 0, "limit {limit}: already over");
            assert_eq!(admitted(limit, 0), limit, "limit {limit}: nothing online elsewhere");
        }
        assert_eq!(admitted(0, 3), 10, "no device limit");
    }

    #[test]
    fn single_device_can_switch_nodes_without_ws_ip_list_and_fresh_ws_ignores_stale_count() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.sync_users(&[u(1, 0, 1, 0), u(2, 0, 1, 0)]);

        // HTTP-only fallback: user 1 has 1 device online elsewhere (at limit, not over).
        // Without a global IP list this node cannot tell if it's the same phone switching nodes,
        // so it must admit the first local device instead of locking the user out of node switches.
        l.update_alive_counts([(1, 1), (2, 2)].into_iter().collect(), 32, FxHashMap::default());
        let g1 = match l.check_and_register(1, "198.51.100.1".parse().unwrap(), true) {
            LimitCheck::Allowed { guard, .. } => guard,
            LimitCheck::Rejected(r) => panic!("single device switching nodes was falsely rejected: {r}"),
        };
        // A second distinct device on THIS node is still rejected immediately.
        assert!(matches!(
            l.check_and_register(1, "198.51.100.2".parse().unwrap(), true),
            LimitCheck::Rejected("device_limit")
        ));
        // User 2 is strictly OVER limit globally (alive_count=2 > device_limit=1): rejected.
        assert!(matches!(
            l.check_and_register(2, "198.51.100.3".parse().unwrap(), true),
            LimitCheck::Rejected("device_limit")
        ));
        drop(g1);

        // Once a fresh versioned WS device table arrives without user 2 (0 global devices),
        // stale HTTP alive_count must never reject user 2.
        assert!(l.needs_device_refresh());
        l.update_ws_devices(
            FxHashMap::default(),
            32,
            FxHashMap::default(),
            WsDeviceUpdate::Full { rev: "r1".into() },
        );
        assert!(!l.needs_device_refresh());
        l.alive.write().alive_ips_at = Some(Instant::now() - ALIVE_IPS_REFRESH);
        assert!(l.needs_device_refresh(), "should refresh proactively before ALIVE_IPS_MAX_AGE");
        l.alive.write().alive_ips_at = Some(Instant::now());
        l.update_alive_counts([(2, 2)].into_iter().collect(), 32, FxHashMap::default());
        assert!(matches!(
            l.check_and_register(2, "198.51.100.3".parse().unwrap(), true),
            LimitCheck::Allowed { .. }
        ));
    }
}

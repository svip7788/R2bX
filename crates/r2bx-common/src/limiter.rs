use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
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
use crate::ratelimit::{now_unix, BucketHolder, SpeedPlan};
use crate::sniffer::{BtConfirmer, BtSignature};
use crate::sshguard::SshGuard;
use crate::types::{
    DynamicSpeedLimit, IPWatch, NodeRules, OnlineUser, SpeedLimitBatch, UserEgress, UserInfo,
    UserTraffic, ViolationItem,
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
    dynamic_bps: u64,
    dynamic_expire: i64,
    share_divisor: u64,
    share_expire: i64,
}

impl UserPolicy {
    fn speed_plan(&self, node_limit: u64) -> SpeedPlan {
        let base_mbps = match (self.speed_limit, node_limit) {
            (0, n) => n,
            (u, 0) => u,
            (u, n) => u.min(n),
        };
        let shared = if self.speed_limit > 0 && self.share_divisor > 1 {
            (self.speed_limit.saturating_mul(1_000_000) / self.share_divisor).max(8)
        } else {
            0
        };
        SpeedPlan {
            base_bps: base_mbps.saturating_mul(1_000_000),
            share: (shared, self.share_expire),
            dynamic: (self.dynamic_bps, self.dynamic_expire),
        }
    }

    fn empty(&self, now: i64) -> bool {
        self.speed_limit == 0
            && self.device_limit == 0
            && self.conn_limit == 0
            && self.dynamic_expire <= now
            && self.share_expire <= now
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

/// Only control-plane operations use this state, never the relay hot path.
/// Lock order: dynamic -> policies -> buckets. A full snapshot is a watermark;
/// only per-user changes newer than it need tombstones.
#[derive(Default)]
struct DynamicState {
    cfg: Option<DynamicSpeedLimit>,
    exempt: FxHashSet<i64>,
    ranges: Vec<(i64, i64)>,
    watermark: Option<u64>,
    // A local fallback or user removal can diverge from the last full snapshot
    // even when the number of policies is unchanged.
    needs_snapshot: bool,
    revisions: FxHashMap<i64, u64>,
    active: FxHashMap<i64, i64>,
    traffic: DynTraffic,
}

impl DynamicState {
    fn new(cfg: Option<DynamicSpeedLimit>) -> Self {
        let mut state = Self::default();
        if let Some(c) = cfg.as_ref() {
            state.exempt = c
                .white_user_ids
                .split(|ch: char| ch == ',' || ch == '，' || ch.is_whitespace())
                .filter_map(|id| id.parse().ok())
                .collect();
            state.ranges = parse_time_ranges(&c.periods);
        }
        state.cfg = cfg;
        state
    }

    fn exempt(&self, uid: i64) -> bool {
        self.exempt.contains(&uid)
            || self
                .cfg
                .as_ref()
                .is_some_and(|c| c.exempt_uid_from > 0 && uid >= c.exempt_uid_from)
    }
}

#[derive(Default)]
struct DynTraffic {
    period_start: i64,
    elapsed_ms: u64,
    users: FxHashMap<i64, DynHistory>,
}

#[derive(Default)]
struct DynHistory {
    samples: VecDeque<DynSample>,
    since_ms: u64,
    total: u128,
}

struct DynSample {
    end_ms: u64,
    duration_ms: u64,
    bytes: u64,
}

impl DynHistory {
    fn push(&mut self, end_ms: u64, duration_ms: u64, bytes: u64) {
        if self.samples.is_empty() {
            self.since_ms = end_ms - duration_ms;
        }
        self.total += bytes as u128;
        self.samples.push_back(DynSample {
            end_ms,
            duration_ms,
            bytes,
        });
    }

    /// The boundary sample may straddle the window. Interpolate just that
    /// sample; a node cannot infer sub-interval bursts from a report delta.
    fn bytes_since(&mut self, start_ms: u64) -> u128 {
        while self.samples.front().is_some_and(|s| s.end_ms <= start_ms) {
            self.total -= self.samples.pop_front().unwrap().bytes as u128;
        }
        let Some(first) = self.samples.front() else {
            return 0;
        };
        let outside = first.duration_ms.saturating_sub(first.end_ms - start_ms);
        self.total - first.bytes as u128 * outside as u128 / first.duration_ms as u128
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
    dynamic: Mutex<DynamicState>,
    /// Panel clock minus this machine's clock, in seconds. Periods and the
    /// panel's absolute expiries are on the panel's clock; policies and buckets
    /// are on this machine's, so the hot path never needs the offset.
    clock_offset: AtomicI64,
    /// The node's tag, for log lines: several nodes can share one process.
    label: OnceLock<String>,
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
            dynamic: Mutex::new(DynamicState::default()),
            clock_offset: AtomicI64::new(0),
            label: OnceLock::new(),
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

    /// Name this limiter's node in its log lines. Only the first call counts.
    pub fn set_label(&self, label: &str) {
        let _ = self.label.set(label.to_string());
    }

    fn tag(&self) -> &str {
        self.label.get().map_or("", String::as_str)
    }

    /// Tell the limiter how far the panel's clock is from this machine's
    /// (`panel - local`, seconds). Returns the previous offset when it changed.
    ///
    /// Expiries applied so far were converted with the old offset, so the next
    /// report asks the panel for a full snapshot and re-bases them.
    pub fn set_clock_offset(&self, secs: i64) -> Option<i64> {
        // Asked on every turn of the node loop: the usual answer takes no lock.
        if self.clock_offset.load(Ordering::Relaxed) == secs {
            return None;
        }
        let mut state = self.dynamic.lock();
        let old = self.clock_offset.swap(secs, Ordering::Relaxed);
        if old == secs {
            return None;
        }
        state.needs_snapshot = true;
        Some(old)
    }

    pub fn is_dynamic_whitelisted(&self, uid: i64) -> bool {
        self.dynamic.lock().exempt(uid)
    }

    pub fn dynamic_version(&self) -> Option<(bool, String)> {
        self.dynamic
            .lock()
            .cfg
            .as_ref()
            .map(|c| (c.enable, c.version.clone()))
    }

    /// A watermark alone is insufficient to skip a full reconciliation after
    /// local changes, or while newer WebSocket deltas are still unconfirmed.
    pub fn speed_checkpoint(&self) -> Option<(String, u64, usize)> {
        let state = self.dynamic.lock();
        if state.needs_snapshot || !state.revisions.is_empty() {
            return None;
        }
        Some((state.cfg.as_ref()?.version.clone(), state.watermark?, state.active.len()))
    }

    pub fn update_dynamic_config(&self, mut cfg: Option<DynamicSpeedLimit>) {
        let snapshot = cfg.as_mut().and_then(|c| c.snapshot.take());
        let mut state = self.dynamic.lock();
        let now = now_unix();
        if state.cfg != cfg {
            // Reconcile against the new snapshot directly. Clearing then
            // reapplying would briefly release sleepers and refill bursts.
            let mut next = DynamicState::new(cfg);
            if let (Some(old), Some(new)) = (&state.cfg, &next.cfg)
                && new.enable
                && old.enable
                && !new.version.is_empty()
                && old.version == new.version
            {
                next.watermark = state.watermark;
                next.revisions = std::mem::take(&mut state.revisions);
                next.needs_snapshot = true;
            }
            match &next.cfg {
                Some(c) => tracing::info!(
                    tag = self.tag(),
                    enable = c.enable,
                    global = c.global,
                    version = %c.version,
                    periods = %c.periods,
                    trigger_mbps = c.trigger_speed,
                    window_secs = c.trigger_time,
                    limit_mbps = c.limit_speed,
                    limit_secs = c.limit_time,
                    "Dynamic speed policy updated"
                ),
                None => tracing::info!(tag = self.tag(), "Dynamic speed policy removed"),
            }
            state.active.retain(|uid, _| {
                if next.exempt(*uid) {
                    self.set_dynamic(*uid, 0, 0, now);
                    tracing::info!(tag = self.tag(), uid, "Dynamic speed limit lifted: user is now exempt");
                    return false;
                }
                true
            });
            next.active = std::mem::take(&mut state.active);
            *state = next;
            // If only exemptions changed, keep the other UIDs in force even
            // when Redis was unavailable or the config snapshot was stale.
            if !snapshot.is_some_and(|batch| batch.full && self.apply_batch(&mut state, batch, now))
                && !state.needs_snapshot
            {
                let cleared = state.active.len();
                for (uid, _) in state.active.drain() {
                    self.set_dynamic(uid, 0, 0, now);
                }
                if cleared > 0 {
                    tracing::info!(
                        tag = self.tag(),
                        users = cleared,
                        "Dynamic speed limits lifted: they belonged to the previous policy"
                    );
                }
            }
        } else if let Some(batch) = snapshot.filter(|batch| batch.full) {
            self.apply_batch(&mut state, batch, now);
        }
    }

    /// Versioned updates use absolute times. A delayed or repeated event must
    /// never extend an expiry. Reject malformed snapshots before clearing any UID.
    pub fn apply_speed_batch(&self, batch: SpeedLimitBatch) -> bool {
        self.apply_batch(&mut self.dynamic.lock(), batch, now_unix())
    }

    fn apply_batch(&self, state: &mut DynamicState, batch: SpeedLimitBatch, now: i64) -> bool {
        let Err((malformed, reason)) = self.try_apply_batch(state, &batch, now) else {
            return true;
        };
        // Nothing of a refused batch is applied; the caller refreshes the config.
        let have = state.cfg.as_ref().map_or("", |c| c.version.as_str());
        if malformed {
            tracing::warn!(
                tag = self.tag(), reason, version = %batch.version, revision = batch.revision,
                full = batch.full, users = batch.users.len(),
                "Dynamic speed limits from the panel refused"
            );
        } else {
            tracing::info!(
                tag = self.tag(), reason, version = %batch.version, have_version = %have,
                revision = batch.revision, full = batch.full, users = batch.users.len(),
                "Dynamic speed limits from the panel not applied"
            );
        }
        false
    }

    /// `Err((malformed, reason))`: `malformed` when the batch itself is broken,
    /// as opposed to merely not being for this node's current policy.
    fn try_apply_batch(
        &self,
        state: &mut DynamicState,
        batch: &SpeedLimitBatch,
        now: i64,
    ) -> Result<(), (bool, &'static str)> {
        let Some(cfg) = state.cfg.as_ref() else {
            return Err((false, "this node has no dynamic speed policy"));
        };
        if cfg.version != batch.version {
            return Err((false, "policy version differs"));
        }
        if !cfg.global {
            return Err((false, "this node's policy is local, not the panel's"));
        }
        if !(cfg.enable || batch.full && batch.users.is_empty()) {
            return Err((false, "the policy is disabled on this node"));
        }
        let legacy = cfg.version.is_empty();
        if legacy && (batch.full || batch.revision != 0) {
            return Err((false, "versioned batch under an unversioned policy"));
        }
        if batch.full && state.watermark.is_some_and(|floor| batch.revision < floor) {
            return Err((false, "snapshot is older than the one already applied"));
        }
        let mut seen = FxHashSet::default();
        for u in &batch.users {
            if u.id <= 0 || !seen.insert(u.id) {
                return Err((true, "invalid or repeated user id"));
            }
            if legacy {
                if u.revision != 0 || u.limit_time < 0 {
                    return Err((true, "invalid unversioned entry"));
                }
            } else if u.revision == 0
                || u.revision > batch.revision
                || !((u.limit_bps == 0 && u.expires_at == 0)
                    || ((8..u64::MAX).contains(&u.limit_bps) && u.expires_at > 0))
            {
                return Err((true, "invalid revision, rate or expiry"));
            }
        }
        // Periods and absolute expiries are on the panel's clock. Convert each
        // expiry to this machine's clock, which is what the buckets compare with.
        let offset = self.clock_offset.load(Ordering::Relaxed);
        let panel_now = now.saturating_add(offset);
        let period_end = current_period(&state.ranges, panel_now).map(|(_, end)| end);
        if batch.full {
            // Replaying a snapshot at the same revision repairs a local fallback.
            // A later WS delta, including a revocation, must still win.
            state.active.retain(|uid, until| {
                if seen.contains(uid)
                    || state
                        .revisions
                        .get(uid)
                        .is_some_and(|&r| r > batch.revision)
                {
                    return true;
                }
                self.set_dynamic(*uid, 0, 0, now);
                if *until <= now {
                    tracing::debug!(tag = self.tag(), uid, "Dynamic speed limit expired");
                } else {
                    tracing::info!(
                        tag = self.tag(), uid, reason = "no longer in the panel's list",
                        remaining_secs = *until - now, "Dynamic speed limit lifted"
                    );
                }
                false
            });
        }
        for u in &batch.users {
            let prev = state.revisions.get(&u.id).copied().unwrap_or(0);
            if batch.full {
                if prev > batch.revision {
                    continue;
                }
            } else if !legacy {
                if u.revision <= prev.max(state.watermark.unwrap_or(0)) {
                    continue;
                }
                state.revisions.insert(u.id, u.revision);
            }
            let (bps, until) = if legacy {
                (
                    u.limit_speed.saturating_mul(1_000_000),
                    panel_now.saturating_add(u.limit_time),
                )
            } else {
                (u.limit_bps, u.expires_at)
            };
            // Outside every period nothing is in force, whatever the offset.
            let until = period_end.map_or(0, |end| until.min(end).saturating_sub(offset));
            state.traffic.users.remove(&u.id);
            let exempt = state.exempt(u.id);
            if bps == 0 || until <= now || exempt {
                let reason = if bps == 0 {
                    "revoked by the panel"
                } else if exempt {
                    "user is exempt"
                } else if period_end.is_none() {
                    "outside the limit periods"
                } else {
                    "already expired"
                };
                if state.active.remove(&u.id).is_some() {
                    tracing::info!(tag = self.tag(), uid = u.id, reason, "Dynamic speed limit lifted");
                } else if bps > 0 {
                    // A limit that never took effect is the one worth finding in
                    // a log. A skewed clock shows up here as "already expired".
                    tracing::debug!(
                        tag = self.tag(), uid = u.id, reason, clock_offset_secs = offset,
                        "Dynamic speed limit from the panel ignored"
                    );
                }
                self.set_dynamic(u.id, 0, 0, now);
            } else {
                let renewed = state.active.insert(u.id, until).is_some();
                let changed = self.set_dynamic(u.id, bps, until, now);
                // This node's share of the account's limit, so often a fraction.
                let limit_mbps = bps as f64 / 1e6;
                let expires_in_secs = until - now;
                if !renewed {
                    tracing::info!(
                        tag = self.tag(), uid = u.id, limit_mbps, expires_in_secs,
                        "Dynamic speed limit applied by the panel"
                    );
                } else if changed {
                    tracing::debug!(
                        tag = self.tag(), uid = u.id, limit_mbps, expires_in_secs,
                        "Dynamic speed limit share updated by the panel"
                    );
                }
            }
        }
        if batch.full {
            state.revisions.retain(|_, r| *r > batch.revision);
            state.watermark = Some(batch.revision);
            state.needs_snapshot = false;
        }
        Ok(())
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
        let mut valid = Vec::with_capacity(rules.regexp.len());
        for p in &rules.regexp {
            if RegexBuilder::new(p).case_insensitive(true).build().is_ok() {
                valid.push(p.as_str());
            } else {
                tracing::warn!(rule = %p, "Skip invalid block rule (not a valid regex)");
            }
        }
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

    /// Zero-limit users have no policy entry. Keep the policy lock through
    /// publication to avoid a first connection racing an in-flight update.
    fn apply_user_policies(&self, users: &[UserInfo], full: bool) {
        let now = now_unix();
        let mut dynamic = full.then(|| self.dynamic.lock());
        let mut policies = self.policies.write();
        let buckets = self.buckets.read();
        for u in users {
            if u.speed_limit == 0
                && u.device_limit == 0
                && u.conn_limit == 0
                && !policies.contains_key(&u.id)
            {
                continue;
            }
            let p = policies.entry(u.id).or_default();
            let speed_changed = p.speed_limit != u.speed_limit;
            p.speed_limit = u.speed_limit;
            p.device_limit = u.device_limit;
            p.conn_limit = u.conn_limit;
            if speed_changed && let Some(holder) = buckets.get(&u.id) {
                holder.set_plan(p.speed_plan(self.node_speed_limit), now);
            }
            if p.empty(now) {
                policies.remove(&u.id);
            }
        }
        drop(buckets);
        if let Some(state) = dynamic.as_mut() {
            let alive: FxHashSet<i64> = users.iter().map(|u| u.id).collect();
            policies.retain(|uid, _| alive.contains(uid));
            self.buckets.write().retain(|uid, _| alive.contains(uid));
            let before = state.active.len();
            state.active.retain(|uid, _| alive.contains(uid));
            state.needs_snapshot |= before != state.active.len();
            state.traffic.users.retain(|uid, _| alive.contains(uid));
        }
    }

    /// Immediately remove policies & buckets for deleted UIDs (used by WS `sync.user.delta` remove).
    pub fn remove_uids(&self, uids: &[i64]) {
        let mut state = self.dynamic.lock();
        let mut policies = self.policies.write();
        let mut buckets = self.buckets.write();
        for uid in uids {
            policies.remove(uid);
            buckets.remove(uid);
            if state.active.remove(uid).is_some() {
                state.needs_snapshot = true;
            }
            state.traffic.users.remove(uid);
        }
    }

    pub fn update_speed_share(&self, uid: i64, divisor: u64, ttl_secs: i64) -> bool {
        let now = now_unix();
        let mut policies = self.policies.write();
        let p = policies.entry(uid).or_default();
        let old_eff = p.speed_plan(self.node_speed_limit).effective_bps(now);
        if divisor <= 1 || ttl_secs <= 0 {
            p.share_divisor = 0;
            p.share_expire = 0;
        } else {
            p.share_divisor = divisor;
            p.share_expire = now.saturating_add(ttl_secs);
        }
        let plan = p.speed_plan(self.node_speed_limit);
        if p.empty(now) {
            policies.remove(&uid);
        }
        if let Some(holder) = self.buckets.read().get(&uid) {
            holder.set_plan(plan, now);
        }
        let new_eff = plan.effective_bps(now);
        new_eff > 0 && (old_eff == 0 || new_eff < old_eff)
    }

    /// Returns whether the user's dynamic limit changed.
    fn set_dynamic(&self, uid: i64, bps: u64, until: i64, now: i64) -> bool {
        let mut policies = self.policies.write();
        if bps == 0 && !policies.contains_key(&uid) {
            return false;
        }
        let p = policies.entry(uid).or_default();
        if p.dynamic_bps == bps && p.dynamic_expire == until {
            return false;
        }
        p.dynamic_bps = bps;
        p.dynamic_expire = until;
        let plan = p.speed_plan(self.node_speed_limit);
        if p.empty(now) {
            policies.remove(&uid);
        }
        if let Some(holder) = self.buckets.read().get(&uid) {
            holder.set_plan(plan, now);
        }
        true
    }

    /// Use fresh byte deltas and the interval measured at collection time,
    /// independently of HTTP latency. Empty intervals age the rolling window too.
    pub fn record_local_traffic_sample(
        &self,
        traffic: &[UserTraffic],
        panel_healthy: bool,
        elapsed: Duration,
        slack: Duration,
    ) {
        let mut state = self.dynamic.lock();
        let now = now_unix();
        let Some(cfg) = state.cfg.as_ref() else {
            return;
        };
        // The period is on the panel's clock; `start` stays there (it only names
        // the period), everything compared with `now` is brought back to ours.
        let offset = self.clock_offset.load(Ordering::Relaxed);
        let Some((start, end)) = current_period(&state.ranges, now.saturating_add(offset))
            .filter(|_| cfg.enable && !(cfg.global && panel_healthy))
        else {
            state.traffic = DynTraffic::default();
            return;
        };
        let (global, period_start, period_end) =
            (cfg.global, start.saturating_sub(offset), end.saturating_sub(offset));
        let defaulted = |v, fallback| if v == 0 { fallback } else { v };
        let window_secs = defaulted(cfg.trigger_time, 60);
        let trigger_bps = defaulted(cfg.trigger_speed, 100).saturating_mul(1_000_000);
        let limit_mbps = defaulted(cfg.limit_speed, 30);
        let limit_bps = limit_mbps.saturating_mul(1_000_000);
        let duration = defaulted(cfg.limit_time, 600).min(i64::MAX as u64) as i64;
        let until = now.saturating_add(duration).min(period_end);
        let window_ms = window_secs.saturating_mul(1000);
        let elapsed_ms = elapsed.as_millis().min(u64::MAX as u128) as u64;
        if elapsed_ms == 0 {
            return;
        }
        // Keep only the part of the sample inside the current period and
        // after any previous limit expired, as in the panel's rolling window.
        if state.traffic.period_start != start {
            state.traffic = DynTraffic {
                period_start: start,
                ..DynTraffic::default()
            };
        }
        let end_ms = state.traffic.elapsed_ms.saturating_add(elapsed_ms);
        state.traffic.elapsed_ms = end_ms;
        let since = |at| (now.saturating_sub(at).max(0) as u64).saturating_mul(1000);
        let available = elapsed_ms.min(since(period_start));
        for t in traffic {
            let bytes = t.upload.saturating_add(t.download);
            if bytes == 0 || t.uid <= 0 || state.exempt(t.uid) {
                continue;
            }
            let duration = state
                .active
                .get(&t.uid)
                .map_or(available, |&exp| available.min(since(exp)));
            if duration == 0 {
                continue;
            }
            let bytes = if duration < elapsed_ms {
                (bytes as u128 * duration as u128 / elapsed_ms as u128) as u64
            } else {
                bytes
            };
            state
                .traffic
                .users
                .entry(t.uid)
                .or_default()
                .push(end_ms, duration, bytes);
        }
        state.active.retain(|uid, until| {
            if *until > now {
                return true;
            }
            self.set_dynamic(*uid, 0, 0, now);
            tracing::debug!(tag = self.tag(), uid, "Dynamic speed limit expired");
            false
        });
        // Match the panel's 25 ms tolerance at the initial sample boundary.
        let jitter = slack.as_millis().min(25) as u64;
        if end_ms.saturating_add(jitter) < window_ms {
            return;
        }
        let start_ms = end_ms.saturating_sub(window_ms);
        let mut hits = Vec::new();
        state.traffic.users.retain(|uid, history| {
            let observed_ms = (end_ms - history.since_ms).min(window_ms);
            if observed_ms.saturating_add(jitter) < window_ms {
                return true;
            }
            let bytes = history.bytes_since(start_ms);
            let bps = bytes.saturating_mul(8000) / observed_ms as u128;
            if bps >= trigger_bps as u128 {
                hits.push((*uid, bps / 1_000_000));
                false
            } else {
                bytes > 0
            }
        });
        for (uid, avg_mbps) in hits {
            state.needs_snapshot = true;
            state.active.insert(uid, until);
            self.set_dynamic(uid, limit_bps, until, now);
            tracing::info!(
                tag = self.tag(), uid, avg_mbps = avg_mbps as u64, window_secs, limit_mbps,
                expires_in_secs = until - now,
                reason = if global { "the panel is not reconciling limits" } else { "local policy" },
                "Dynamic speed limit applied by this node"
            );
            self.push_violation(ViolationItem {
                uid,
                kind: "speed".to_string(),
                ip: String::new(),
                target: format!("{avg_mbps}Mbps"),
                detail: format!(
                    "{window_secs} 秒均速 {avg_mbps}Mbps，限速 {limit_mbps}Mbps {} 分钟",
                    ((until - now) as u64).div_ceil(60)
                ),
                at: now,
            });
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
        let (device_limit, user_conn_limit) = {
            let policies = self.policies.read();
            match policies.get(&uid) {
                Some(p) => (p.device_limit, p.conn_limit),
                None => (0, 0),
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
                let policies = self.policies.read();
                let plan = policies
                    .get(&uid)
                    .unwrap_or(&UserPolicy::default())
                    .speed_plan(self.node_speed_limit);
                let mut buckets = self.buckets.write();
                Some(
                    buckets
                        .entry(uid)
                        .or_insert_with(|| Arc::new(BucketHolder::from_plan(plan, now)))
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

const DAY: i64 = 86_400;

/// Precompute the union of contiguous UTC+8 ranges, including across midnight.
/// Empty or unparseable configuration means all day. Equal endpoints mean off.
fn parse_time_ranges(periods: &str) -> Vec<(i64, i64)> {
    fn hhmm(s: &str) -> Option<i64> {
        let (h, m) = s.trim().split_once(':')?;
        let (h, m): (i64, i64) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
        ((0..=24).contains(&h) && (0..60).contains(&m) && h * 60 + m <= 1440)
            .then_some(h * 3600 + m * 60)
    }
    let mut ranges = Vec::new();
    for (start, end) in periods.split(',').filter_map(|p| {
        let (a, b) = p.split_once('-')?;
        Some((hhmm(a)?, hhmm(b)?))
    }) {
        if start <= end {
            ranges.push((start, end));
        } else {
            ranges.push((start, DAY));
            ranges.push((0, end));
        }
    }
    if ranges.is_empty() {
        return vec![(0, DAY)];
    }
    ranges.sort_unstable();
    let mut merged: Vec<(i64, i64)> = Vec::new();
    for (start, end) in ranges {
        if start == end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    if merged.len() > 1 && merged[0].0 == 0 && merged.last().unwrap().1 == DAY {
        merged[0].0 = merged.pop().unwrap().0 - DAY;
    }
    merged
}

fn current_period(ranges: &[(i64, i64)], now: i64) -> Option<(i64, i64)> {
    if ranges == [(0, DAY)] {
        return Some((i64::MIN, i64::MAX));
    }
    let midnight = now - (now + 8 * 3600).rem_euclid(DAY);
    for &(start, end) in ranges {
        let day = if start < 0 && now >= midnight + DAY + start {
            midnight + DAY
        } else {
            midnight
        };
        if (day + start..day + end).contains(&now) {
            return Some((day + start, day + end));
        }
    }
    None
}

#[cfg(test)]
fn in_time_ranges(periods: &str, now: i64) -> bool {
    current_period(&parse_time_ranges(periods), now).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratelimit::TokenBucket;
    use crate::types::SpeedLimitItem;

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
            ..Default::default()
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
            ..Default::default()
        }));
        let heavy = [UserTraffic { uid: 3, upload: 10_000_000, download: 0 }];
        let slack = Duration::from_secs(5);
        l.record_local_traffic_sample(&heavy, true, Duration::from_secs(1), slack);
        assert!(l.policies.read().get(&3).is_none());
        l.record_local_traffic_sample(&heavy, false, Duration::from_secs(1), slack);
        assert_eq!(l.policies.read().get(&3).map(|p| p.dynamic_bps), Some(5_000_000));
        let v = l.drain_violations();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].kind, "speed");
    }

    fn rule() -> DynamicSpeedLimit {
        DynamicSpeedLimit {
            enable: true,
            global: true,
            trigger_time: 60,
            trigger_speed: 8,
            limit_speed: 3,
            limit_time: 300,
            version: "v1".into(),
            ..Default::default()
        }
    }

    fn item(id: i64, revision: u64, limit_bps: u64) -> SpeedLimitItem {
        SpeedLimitItem {
            id,
            revision,
            limit_bps,
            expires_at: if limit_bps > 0 { now_unix() + 300 } else { 0 },
            ..Default::default()
        }
    }

    fn batch(revision: u64, full: bool, users: Vec<SpeedLimitItem>) -> SpeedLimitBatch {
        SpeedLimitBatch {
            version: "v1".into(),
            revision,
            full,
            users,
        }
    }

    fn watermark(l: &NodeLimiter) -> Option<(String, u64)> {
        let state = l.dynamic.lock();
        Some((state.cfg.as_ref()?.version.clone(), state.watermark?))
    }

    #[test]
    fn snapshots_preserve_later_deltas_and_tombstones_per_uid() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let mut cfg = rule();
        cfg.snapshot = Some(batch(1, true, vec![item(1, 1, 123_456)]));
        l.update_dynamic_config(Some(cfg.clone()));
        assert_eq!(watermark(&l), Some(("v1".into(), 1)));
        assert!(l.apply_speed_batch(batch(6, false, vec![item(1, 6, 0), item(2, 5, 123_457)])));
        assert!(l.apply_speed_batch(batch(4, false, vec![item(3, 4, 123_458)])));
        assert_eq!(l.policies.read().get(&3).unwrap().dynamic_bps, 123_458);
        assert!(l.apply_speed_batch(batch(4, true, vec![item(1, 1, 111_111)])));
        assert_eq!(watermark(&l), Some(("v1".into(), 4)));
        assert_eq!(l.policies.read().get(&2).unwrap().dynamic_bps, 123_457);
        assert!(!l.policies.read().contains_key(&1));
        assert!(!l.policies.read().contains_key(&3));
        l.update_dynamic_config(Some(cfg)); // replayed config snapshot
        assert_eq!(watermark(&l), Some(("v1".into(), 4)));
        assert!(l.apply_speed_batch(batch(6, false, vec![item(1, 6, 123_459)])));
        assert!(l.apply_speed_batch(batch(7, true, vec![])));
        assert!(l.apply_speed_batch(batch(5, false, vec![item(2, 5, 123_457)])));
        assert!(l.policies.read().is_empty());
        assert!(l.dynamic.lock().revisions.is_empty());
    }

    #[test]
    fn local_changes_require_a_full_snapshot_even_if_the_count_is_unchanged() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let mut cfg = rule();
        l.update_dynamic_config(Some(cfg.clone()));
        let snapshot = batch(5, true, vec![item(1, 5, 7_000), item(2, 5, 9_000)]);
        assert!(l.apply_speed_batch(snapshot.clone()));
        assert_eq!(l.speed_checkpoint(), Some(("v1".into(), 5, 2)));
        cfg.white_user_ids = "1".into();
        l.update_dynamic_config(Some(cfg)); // seat changed but Redis was unavailable
        assert!(!l.policies.read().contains_key(&1));
        assert_eq!(l.policies.read().get(&2).unwrap().dynamic_bps, 9_000);
        assert!(l.speed_checkpoint().is_none());
        l.record_local_traffic_sample(
            &[UserTraffic { uid: 3, upload: 0, download: 90_000_000 }],
            false,
            Duration::from_secs(60),
            Duration::ZERO,
        );
        assert_eq!(l.dynamic.lock().active.len(), 2);
        assert!(l.speed_checkpoint().is_none());
        assert!(l.apply_speed_batch(snapshot));
        assert!(!l.policies.read().contains_key(&3));
        assert_eq!(l.speed_checkpoint(), Some(("v1".into(), 5, 1)));
        l.remove_uids(&[2]);
        assert!(l.speed_checkpoint().is_none());
    }

    #[test]
    fn reject_invalid_and_wrong_version_batches_atomically() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(rule()));
        assert!(l.apply_speed_batch(batch(1, true, vec![item(7, 1, 8)])));
        for invalid in [
            SpeedLimitBatch {
                version: "other".into(),
                ..batch(2, true, vec![])
            },
            batch(2, true, vec![item(7, 2, 0), item(8, 2, 1)]),
            batch(2, true, vec![item(9, 3, 123_456)]),
            batch(2, true, vec![item(7, 2, 123_456), item(7, 2, 0)]),
            batch(
                2,
                true,
                vec![SpeedLimitItem {
                    expires_at: 0,
                    ..item(1, 2, 1234)
                }],
            ),
            serde_json::from_str(
                r#"{"version":"v1","revision":2,"full":true,
                "users":[{"id":7,"revision":2}]}"#,
            )
            .unwrap(),
            serde_json::from_str(r#"{"users":[{"id":7,"limit_speed":1,"limit_time":30}]}"#)
                .unwrap(),
        ] {
            assert!(!l.apply_speed_batch(invalid));
            assert_eq!(watermark(&l), Some(("v1".into(), 1)));
            assert_eq!(l.policies.read().get(&7).unwrap().dynamic_bps, 8);
        }
        assert!(
            serde_json::from_str::<SpeedLimitBatch>(r#"{"version":"v1","revision":3,"full":true}"#)
                .is_err()
        );
    }

    #[test]
    fn legacy_panel_uses_relative_durations_only_with_legacy_config() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let cfg = DynamicSpeedLimit {
            version: String::new(),
            ..rule()
        };
        l.update_dynamic_config(Some(cfg));
        assert_eq!(l.dynamic_version(), Some((true, String::new())));
        assert!(
            l.apply_speed_batch(
                serde_json::from_str(r#"{"users":[{"id":7,"limit_speed":2,"limit_time":30}]}"#)
                    .unwrap()
            )
        );
        assert_eq!(l.policies.read().get(&7).unwrap().dynamic_bps, 2_000_000);
        assert!(watermark(&l).is_none());
        l.update_dynamic_config(None);
        assert!(l.policies.read().is_empty());
    }

    #[test]
    fn config_reload_keeps_connections_and_fixed_share_but_revokes_stale_limits() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.sync_users(&[u(7, 1, 0, 0)]);
        let _guard = l.check_and_register(7, "1.1.1.1".parse().unwrap(), false);
        let get = || active_bucket(&l, 7).unwrap();
        l.update_dynamic_config(Some(rule()));
        assert!(l.update_speed_share(7, 3, 180));
        assert_eq!(get().rate_bps(), 333_333);
        let first = batch(9, true, vec![item(7, 9, 100_003)]);
        assert!(l.apply_speed_batch(first.clone()));
        let old = get();
        assert_eq!(old.rate_bps(), 100_003);
        assert!(l.apply_speed_batch(first.clone()));
        assert!(Arc::ptr_eq(&old, &get()));
        let mut cfg = rule();
        cfg.white_user_ids = "7".into();
        cfg.snapshot = Some(first.clone());
        l.update_dynamic_config(Some(cfg));
        assert_eq!(get().rate_bps(), 333_333);
        let disabled = DynamicSpeedLimit {
            enable: false,
            version: "v2".into(),
            ..rule()
        };
        l.update_dynamic_config(Some(disabled));
        assert!(!l.apply_speed_batch(first));
        assert_eq!(get().rate_bps(), 333_333);
        l.update_speed_share(7, 1, 0);
        assert_eq!(get().rate_bps(), 1_000_000);
    }

    #[test]
    fn rolling_window_weights_partial_samples_and_ages_out_idle_bytes() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(rule()));
        let tick = |seconds, bytes: u64| {
            let row = UserTraffic {
                uid: 7,
                upload: bytes / 2,
                download: bytes / 2,
            };
            l.record_local_traffic_sample(
                &[row],
                false,
                Duration::from_secs(seconds),
                Duration::ZERO,
            );
        };
        tick(40, 32_000_000);
        tick(30, 30_000_000); // 30/40 * 32 + 30 = 54 MB in 60 s
        assert!(l.policies.read().is_empty());
        tick(10, 14_000_000); // 20/40 * 32 + 30 + 14 = 60 MB
        assert_eq!(l.policies.read().get(&7).unwrap().dynamic_bps, 3_000_000);
        assert!(l.apply_speed_batch(batch(0, true, vec![])));
        tick(30, 40_000_000);
        tick(70, 0);
        tick(30, 30_000_000);
        assert!(l.policies.read().is_empty());
        assert!(l.dynamic.lock().traffic.users.contains_key(&7));
        l.update_dynamic_config(Some(DynamicSpeedLimit {
            version: "v2".into(),
            ..rule()
        }));
        assert!(l.dynamic.lock().traffic.users.is_empty());
    }

    #[test]
    fn local_window_requires_a_full_observation_for_each_user() {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(rule()));
        let sample = [UserTraffic {
            uid: 7,
            upload: 0,
            download: 60_000_000,
        }];
        let tick = |rows: &[UserTraffic], secs| {
            l.record_local_traffic_sample(rows, false, Duration::from_secs(secs), Duration::ZERO);
        };
        tick(&[], 600);
        tick(&sample, 10);
        assert!(l.policies.read().is_empty());
        tick(&[], 50);
        assert!(l.policies.read().contains_key(&7));
    }

    #[test]
    fn fallback_is_reconciled_even_by_a_same_revision_snapshot_and_respects_exemptions() {
        let l = NodeLimiter::new(&LimitConfig::default());
        let cfg = DynamicSpeedLimit {
            white_user_ids: "1，2  3".into(),
            exempt_uid_from: 100,
            snapshot: Some(batch(1, true, vec![])),
            ..rule()
        };
        l.update_dynamic_config(Some(cfg));
        let rows = [1, 2, 3, 4, 100, 101].map(|uid| UserTraffic {
            uid,
            upload: 0,
            download: 100_000_000,
        });
        l.record_local_traffic_sample(&rows, false, Duration::from_secs(60), Duration::ZERO);
        assert_eq!(l.policies.read().len(), 1);
        assert!(l.policies.read().contains_key(&4));
        assert!(l.apply_speed_batch(batch(1, true, vec![])));
        assert!(l.policies.read().is_empty());
        assert!(l.apply_speed_batch(batch(2, false, vec![item(1, 2, 8), item(100, 2, 8)])));
        assert!(l.policies.read().is_empty());
    }

    #[test]
    fn cross_midnight_union_clips_expiry_and_rejects_out_of_hours_limits() {
        let t = 1_767_270_600; // 20:30 UTC+8
        let periods = "20:00-23:00,22:00-00:00,00:00-02:00";
        let ranges = parse_time_ranges(periods);
        let until = t + 5 * 3600 + 1800;
        assert_eq!(current_period(&ranges, t), Some((t - 1800, until)));
        assert_eq!(current_period(&ranges, until - 1), Some((t - 1800, until)));
        assert_eq!(current_period(&ranges, until), None);
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(DynamicSpeedLimit {
            periods: periods.into(),
            ..rule()
        }));
        let grant = |revision| {
            batch(
                revision,
                false,
                vec![SpeedLimitItem {
                    expires_at: until + 60,
                    ..item(1, revision, 1_000_000)
                }],
            )
        };
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(1), t));
        assert_eq!(l.policies.read().get(&1).unwrap().dynamic_expire, until);
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(2), until));
        assert!(l.policies.read().is_empty());
    }

    #[test]
    fn panel_expiries_and_periods_follow_the_panel_clock_on_a_skewed_node() {
        // The panel's clock reads 20:30 UTC+8; this machine's is 20 minutes ahead.
        let panel = 1_767_270_600;
        let local = panel + 1200;
        let l = NodeLimiter::new(&LimitConfig::default());
        let mut cfg = DynamicSpeedLimit { periods: "20:00-21:00".into(), ..rule() };
        cfg.snapshot = Some(batch(1, true, vec![]));
        l.update_dynamic_config(Some(cfg));
        let grant = |revision, full, expires_at| {
            let user = SpeedLimitItem { expires_at, ..item(1, revision, 1_000_000) };
            batch(revision, full, vec![user])
        };
        let expiry = |l: &NodeLimiter| l.policies.read().get(&1).map(|p| p.dynamic_expire);

        // Uncorrected, a ten-minute limit is over before it arrives.
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(2, false, panel + 600), local));
        assert_eq!(expiry(&l), None);

        // A changed offset voids the confirmed snapshot, so the next report
        // fetches the list again and re-bases it. Setting it again changes nothing.
        assert!(l.apply_batch(&mut l.dynamic.lock(), batch(3, true, vec![]), local));
        assert!(l.speed_checkpoint().is_some());
        assert_eq!(l.set_clock_offset(-1200), Some(0));
        assert_eq!(l.set_clock_offset(-1200), None);
        assert!(l.speed_checkpoint().is_none());
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(4, true, panel + 600), local));
        assert_eq!(l.speed_checkpoint(), Some(("v1".into(), 4, 1)));
        // Ten minutes on the panel's clock are ten minutes on ours.
        assert_eq!(expiry(&l), Some(local + 600));
        // 21:00 on the panel, where the period ends, is 21:20 here.
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(5, false, panel + 7200), local));
        assert_eq!(expiry(&l), Some(local + 1800));
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(6, false, panel + 7200), local + 1800));
        assert_eq!(expiry(&l), None);
        // Out of hours stays out of hours however far the clocks are apart.
        l.set_clock_offset(-(local + 7200) * 2);
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(7, false, i64::MAX), local + 7200));
        assert_eq!(expiry(&l), None);

        // A clock running behind would otherwise keep the limit 20 minutes too
        // long, and be out of hours while the panel's period is still open.
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(DynamicSpeedLimit { periods: "20:00-21:00".into(), ..rule() }));
        let (panel, local) = (panel + 1500, panel + 1500 - 7200); // 20:55 there, 18:55 here
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(1, false, panel + 600), local));
        assert_eq!(expiry(&l), None);
        l.set_clock_offset(7200);
        assert!(l.apply_batch(&mut l.dynamic.lock(), grant(2, false, panel + 600), local));
        assert_eq!(expiry(&l), Some(local + 300));

        // An unversioned panel sends lifetimes, which no clock can skew.
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_dynamic_config(Some(DynamicSpeedLimit { version: String::new(), ..rule() }));
        l.set_clock_offset(-1200);
        let relative = SpeedLimitItem { id: 1, limit_speed: 2, limit_time: 90, ..Default::default() };
        let legacy = SpeedLimitBatch { users: vec![relative], ..Default::default() };
        assert!(l.apply_batch(&mut l.dynamic.lock(), legacy, local));
        assert_eq!(expiry(&l), Some(local + 90));
    }

    #[test]
    fn local_detection_survives_any_clock_offset_with_an_all_day_period() {
        for offset in [-86_400 * 400, -1200, 1200, 86_400 * 400] {
            let l = NodeLimiter::new(&LimitConfig::default());
            l.update_dynamic_config(Some(DynamicSpeedLimit {
                enable: true,
                trigger_time: 1,
                trigger_speed: 1,
                limit_speed: 5,
                limit_time: 60,
                ..Default::default()
            }));
            l.set_clock_offset(offset);
            let heavy = [UserTraffic { uid: 3, upload: 10_000_000, download: 0 }];
            l.record_local_traffic_sample(&heavy, false, Duration::from_secs(1), Duration::from_secs(5));
            let p = l.policies.read().get(&3).cloned().expect("limited");
            // The lifetime is measured on this machine's own clock.
            assert!((58..=60).contains(&(p.dynamic_expire - now_unix())), "offset {offset}");
        }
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

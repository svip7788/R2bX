//! Non-blocking node-side access audit log collector and async Zstd/HTTP2 uploader.
//!
//! Design invariants:
//! - Disabled hot path is a single relaxed atomic load (`ANY_ENABLED`) with zero allocations.
//! - Enabled hot path never touches network/disk and never awaits: `try_send` into a bounded
//!   channel drops on overflow and increments `dropped` so proxy forwarding never stalls.
//! - Supports both global `config.json` `"AccessLog"` and per-site dynamic configs pushed from
//!   Xboard-pro `Machine` mode (`base_config.access_log`); multiple sites targeting the same
//!   audit server automatically share one sink, batcher, and HTTP/2 connection pool.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::sync::{mpsc, Notify};
use tracing::{debug, info, warn};

use crate::addr::Destination;
use crate::audit_proto::{
    encode_batch_zstd, fold_records, host_ignored, normalize_ip, normalize_site_key, now_unix_ms,
    parse_tag, AuditRecord, RecordKind, NET_TCP, NET_UDP, OUT_DIRECT, OUT_RELAY,
};
use crate::config::AccessLogConfig;

/// Maximum distinct destinations tracked per multi-dest UDP session before evicting oldest.
pub const MAX_UDP_AUDIT_DESTS: usize = 1024;
const UDP_EVICT_BATCH: usize = 256;
const PRIMARY_FAILOVER_STREAK: u32 = 3;
const PRIMARY_PROBE_INTERVAL: Duration = Duration::from_secs(60);
const SAMPLE_PERIOD_MS: i64 = 5_000;
const SAMPLE_GROUPS: usize = 20;
const MAX_SAMPLED_SESSIONS: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SinkKey {
    endpoints: Vec<String>,
    token: String,
    agent_name: String,
    queue_capacity: usize,
    max_retry_bytes: usize,
    flush_interval_ms: u64,
    max_batch_size: usize,
    fold_threshold: u32,
    ignore_hosts: Vec<String>,
    timeout_ms: u64,
    allow_insecure_tls: bool,
}

impl SinkKey {
    fn from_cfg(cfg: &AccessLogConfig) -> Option<Self> {
        if !cfg.enable {
            return None;
        }
        let endpoints: Vec<String> = cfg
            .endpoints
            .iter()
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())
            .collect();
        if endpoints.is_empty() || cfg.token.trim().is_empty() {
            return None;
        }
        let agent_name = if cfg.agent_name.trim().is_empty() {
            default_agent_name()
        } else {
            cfg.agent_name.trim().to_string()
        };
        let ignore_hosts: Vec<String> = cfg
            .ignore_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Some(Self {
            endpoints,
            token: cfg.token.trim().to_string(),
            agent_name,
            queue_capacity: cfg.queue_capacity.clamp(1024, 1_000_000),
            max_retry_bytes: cfg.max_retry_bytes.clamp(1024 * 1024, 512 * 1024 * 1024),
            flush_interval_ms: cfg.flush_interval_ms.clamp(200, 60_000),
            max_batch_size: cfg.max_batch_size.clamp(64, 50_000),
            fold_threshold: cfg.fold_threshold,
            ignore_hosts,
            timeout_ms: cfg.timeout_ms.clamp(1000, 60_000),
            allow_insecure_tls: cfg.allow_insecure_tls,
        })
    }
}

fn default_agent_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "r2bx".to_string())
}

pub struct AuditSink {
    tx: mpsc::Sender<AuditRecord>,
    track: mpsc::Sender<TrackedSession>,
    dropped: Arc<AtomicU64>,
    ignore_hosts: Arc<[String]>,
    shutdown: Arc<Notify>,
}

impl AuditSink {
    fn start(key: SinkKey) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(key.queue_capacity);
        let (track, sessions) = mpsc::channel(MAX_SAMPLED_SESSIONS);
        let dropped = Arc::new(AtomicU64::new(0));
        let ignore_hosts: Arc<[String]> = Arc::from(key.ignore_hosts.clone().into_boxed_slice());
        let shutdown = Arc::new(Notify::new());
        let sink = Arc::new(Self {
            tx,
            track,
            dropped: dropped.clone(),
            ignore_hosts,
            shutdown: shutdown.clone(),
        });

        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(run_sampler(Arc::downgrade(&sink), sessions));
                rt.spawn(run_uploader(key, rx, dropped, shutdown));
            }
            Err(_) => {
                // Unit tests without a Tokio runtime can still exercise queuing/dropping.
                drop(rx);
            }
        }
        sink
    }

    #[inline]
    pub fn try_push(&self, rec: AuditRecord) {
        if host_ignored(&rec.host, &self.ignore_hosts) {
            return;
        }
        // Keep headroom for complete access records during a sampling burst.
        if (rec.kind == RecordKind::Interval && self.tx.capacity() <= self.tx.max_capacity() / 8)
            || self.tx.try_send(rec).is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn finish(&self, mut rec: AuditRecord, mut progress: SampleProgress) {
        if progress.sampled() {
            rec.kind = RecordKind::Final;
            let end = rec.started_at_ms.saturating_add(rec.duration_ms as i64);
            if let Some(tail) = progress.advance(rec.started_at_ms, end, rec.up, rec.down) {
                self.try_push(tail.into_record(rec.clone()));
            }
        }
        self.try_push(rec);
    }

    #[inline]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn stop(&self) {
        self.shutdown.notify_one();
    }
}

/// Only the sampler and final drop touch this cursor. Packet accounting stays unchanged.
#[derive(Default)]
struct SampleProgress {
    through_ms: i64,
    up: u64,
    down: u64,
}

struct TrafficDelta {
    started_at_ms: i64,
    duration_ms: u32,
    up: u64,
    down: u64,
    conns: u32,
}

impl TrafficDelta {
    fn into_record(self, mut rec: AuditRecord) -> AuditRecord {
        rec.kind = RecordKind::Interval;
        rec.started_at_ms = self.started_at_ms;
        rec.duration_ms = self.duration_ms;
        rec.up = self.up;
        rec.down = self.down;
        rec.conns = self.conns;
        rec
    }
}

impl SampleProgress {
    fn sampled(&self) -> bool {
        self.through_ms != 0
    }

    fn advance(&mut self, start: i64, now: i64, up: u64, down: u64) -> Option<TrafficDelta> {
        let first = !self.sampled();
        if first && now.saturating_sub(start) < SAMPLE_PERIOD_MS {
            return None;
        }
        let since = if first { start } else { self.through_ms };
        // Advance even when idle so the first burst after an idle period has a short span.
        self.through_ms = now.max(since);
        if !first && self.up == up && self.down == down {
            return None;
        }
        let delta = TrafficDelta {
            started_at_ms: since,
            duration_ms: now.saturating_sub(since).clamp(0, u32::MAX as i64) as u32,
            up: up.saturating_sub(self.up),
            down: down.saturating_sub(self.down),
            conns: u32::from(first),
        };
        self.up = up;
        self.down = down;
        Some(delta)
    }
}

enum TrackedSession {
    Tcp(Weak<AuditConn>),
    Udp(Weak<Mutex<UdpAuditTracker>>),
}

impl TrackedSession {
    fn alive(&self) -> bool {
        match self {
            Self::Tcp(weak) => weak.strong_count() != 0,
            Self::Udp(weak) => weak.strong_count() != 0,
        }
    }

    fn sample(&self, now: i64) -> bool {
        match self {
            Self::Tcp(weak) => {
                let Some(conn) = weak.upgrade() else { return false };
                conn.sample(now);
            }
            Self::Udp(weak) => {
                let Some(session) = weak.upgrade() else { return false };
                let Some(mut udp) = session.try_lock() else { return true };
                let records = udp.sample(now);
                if records.is_empty() {
                    return true;
                }
                let sink = udp.sink.clone();
                drop(udp);
                for record in records {
                    sink.try_push(record);
                }
            }
        }
        true
    }
}

/// A bounded weak registry per sink. A full registry degrades to ordinary final-only
/// logging. Sampling never owns sessions between ticks or waits for a busy UDP lock.
async fn run_sampler(sink: Weak<AuditSink>, mut rx: mpsc::Receiver<TrackedSession>) {
    // Spread sessions across the period so samples don't fill the upload queue in one burst.
    let mut groups: [VecDeque<TrackedSession>; SAMPLE_GROUPS] = Default::default();
    let mut cursor = 0;
    let mut next = 0;
    let period = Duration::from_millis(SAMPLE_PERIOD_MS as u64 / SAMPLE_GROUPS as u64);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if sink.upgrade().is_none_or(|s| s.tx.is_closed()) {
            return;
        }
        let group = &mut groups[cursor];
        let mut now = now_unix_ms();
        for i in 0..group.len() {
            if i % 256 == 255 {
                tokio::task::yield_now().await;
                now = now_unix_ms();
            }
            let session = group.pop_front().unwrap();
            if session.sample(now) {
                group.push_back(session);
            }
        }
        cursor = (cursor + 1) % SAMPLE_GROUPS;
        let mut active = groups.iter().map(VecDeque::len).sum::<usize>();
        for _ in 0..rx.len() {
            let Ok(session) = rx.try_recv() else { break };
            if active < MAX_SAMPLED_SESSIONS && session.alive() {
                groups[next].push_back(session);
                next = (next + 1) % SAMPLE_GROUPS;
                active += 1;
            }
        }
    }
}

#[derive(Default)]
struct RegistrySnapshot {
    global: Option<Arc<AuditSink>>,
    /// Per-panel override keyed by normalized `api_host`.
    /// `Some(Some(sink))` = enabled by panel; `Some(None)` = explicitly disabled by panel;
    /// absent = fall back to `global`.
    by_site: FxHashMap<String, Option<Arc<AuditSink>>>,
}

impl RegistrySnapshot {
    fn resolve(&self, site: &str) -> Option<&Arc<AuditSink>> {
        let key = normalize_site_key(site);
        match self.by_site.get(&key) {
            Some(opt) => opt.as_ref(),
            None => self.global.as_ref(),
        }
    }

    fn any_enabled(&self) -> bool {
        self.global.is_some() || self.by_site.values().any(Option::is_some)
    }
}

#[derive(Default)]
struct RegistryWriter {
    global_key: Option<SinkKey>,
    site_keys: FxHashMap<String, Option<SinkKey>>,
    sinks: FxHashMap<SinkKey, Arc<AuditSink>>,
}

struct AuditRegistry {
    any_enabled: AtomicBool,
    snap: ArcSwap<RegistrySnapshot>,
    writer: Mutex<RegistryWriter>,
}

static GLOBAL: LazyLock<AuditRegistry> = LazyLock::new(AuditRegistry::new);

impl AuditRegistry {
    fn new() -> Self {
        Self {
            any_enabled: AtomicBool::new(false),
            snap: ArcSwap::from_pointee(RegistrySnapshot::default()),
            writer: Mutex::new(RegistryWriter::default()),
        }
    }

    fn rebuild(&self, w: &mut RegistryWriter) {
        let mut needed: FxHashMap<SinkKey, ()> = FxHashMap::default();
        if let Some(k) = &w.global_key {
            needed.insert(k.clone(), ());
        }
        for opt in w.site_keys.values() {
            if let Some(k) = opt {
                needed.insert(k.clone(), ());
            }
        }

        // Start newly needed sinks.
        for k in needed.keys() {
            if !w.sinks.contains_key(k) {
                info!(
                    endpoints = ?k.endpoints,
                    fold_threshold = k.fold_threshold,
                    "access audit log uploader started"
                );
                w.sinks.insert(k.clone(), AuditSink::start(k.clone()));
            }
        }

        // Stop sinks no longer referenced by global or any site.
        w.sinks.retain(|k, sink| {
            if needed.contains_key(k) {
                true
            } else {
                info!(endpoints = ?k.endpoints, "access audit log uploader stopped");
                sink.stop();
                false
            }
        });

        let global = w.global_key.as_ref().and_then(|k| w.sinks.get(k).cloned());
        let mut by_site = FxHashMap::default();
        for (site, opt) in &w.site_keys {
            let sink = opt.as_ref().and_then(|k| w.sinks.get(k).cloned());
            by_site.insert(site.clone(), sink);
        }

        let snap = RegistrySnapshot { global, by_site };
        self.any_enabled
            .store(snap.any_enabled(), Ordering::Relaxed);
        self.snap.store(Arc::new(snap));
    }

    fn set_global(&self, cfg: Option<&AccessLogConfig>) {
        let mut w = self.writer.lock();
        let next = cfg.and_then(SinkKey::from_cfg);
        if w.global_key == next {
            return;
        }
        w.global_key = next;
        self.rebuild(&mut w);
    }

    fn set_site(&self, api_host: &str, cfg: Option<&AccessLogConfig>) {
        let site_key = normalize_site_key(api_host);
        if site_key.is_empty() {
            return;
        }
        let mut w = self.writer.lock();
        match cfg {
            None => {
                // Panel omitted `access_log` (older panel): remove override so global applies.
                if w.site_keys.remove(&site_key).is_some() {
                    self.rebuild(&mut w);
                }
            }
            Some(c) => {
                let next = SinkKey::from_cfg(c);
                if w.site_keys.get(&site_key) == Some(&next) {
                    return;
                }
                w.site_keys.insert(site_key, next);
                self.rebuild(&mut w);
            }
        }
    }

    fn clear_site(&self, api_host: &str) {
        let site_key = normalize_site_key(api_host);
        let mut w = self.writer.lock();
        if w.site_keys.remove(&site_key).is_some() {
            self.rebuild(&mut w);
        }
    }

    fn shutdown_all(&self) {
        let mut w = self.writer.lock();
        w.global_key = None;
        w.site_keys.clear();
        for sink in w.sinks.values() {
            sink.stop();
        }
        w.sinks.clear();
        self.any_enabled.store(false, Ordering::Relaxed);
        self.snap.store(Arc::new(RegistrySnapshot::default()));
    }

    #[inline]
    fn enabled(&self) -> bool {
        self.any_enabled.load(Ordering::Relaxed)
    }

    #[inline]
    fn sink_for_tag(&self, tag: &str) -> Option<(Arc<AuditSink>, Arc<str>, u32)> {
        if !self.enabled() {
            return None;
        }
        let (site, node_id) = parse_tag(tag);
        let snap = self.snap.load();
        let sink = snap.resolve(site)?.clone();
        Some((sink, Arc::from(site), node_id))
    }
}

/// Global fast-path check: 1 relaxed atomic load.
#[inline]
pub fn enabled() -> bool {
    GLOBAL.enabled()
}

/// Apply top-level `config.json` `"AccessLog"` setting (hot-reloadable).
pub fn set_global_config(cfg: Option<&AccessLogConfig>) {
    GLOBAL.set_global(cfg);
}

/// Apply per-panel `base_config.access_log` pushed from Xboard-pro `Machine` mode.
pub fn set_site_config(api_host: &str, cfg: Option<&AccessLogConfig>) {
    GLOBAL.set_site(api_host, cfg);
}

/// Remove a stopped panel's site override.
pub fn clear_site_config(api_host: &str) {
    GLOBAL.clear_site(api_host);
}

/// Signal all uploaders to flush pending batches and exit cleanly.
pub fn shutdown_all() {
    GLOBAL.shutdown_all();
}

/// Create a per-connection audit tracker for TCP (or single-target UDP) if enabled for `tag`.
#[inline]
pub fn track(tag: &str, uid: i64, client_ip: IpAddr) -> Option<Arc<AuditConn>> {
    if !GLOBAL.enabled() || uid <= 0 {
        return None;
    }
    track_slow(tag, uid as u32, normalize_ip(client_ip))
}

#[cold]
fn track_slow(tag: &str, uid: u32, client_ip: IpAddr) -> Option<Arc<AuditConn>> {
    let (sink, site, node_id) = GLOBAL.sink_for_tag(tag)?;
    let conn = Arc::new(AuditConn {
        sink,
        site,
        node_id,
        uid,
        client_ip,
        opened: OnceLock::new(),
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
    });
    let _ = conn.sink.track.try_send(TrackedSession::Tcp(Arc::downgrade(&conn)));
    Some(conn)
}

/// Create a per-session multi-destination UDP audit tracker if enabled for `tag`.
#[inline]
pub fn track_udp(tag: &str, uid: i64, client_ip: IpAddr) -> Option<UdpAuditTracker> {
    if !GLOBAL.enabled() || uid <= 0 {
        return None;
    }
    track_udp_slow(tag, uid as u32, normalize_ip(client_ip))
}

#[cold]
fn track_udp_slow(tag: &str, uid: u32, client_ip: IpAddr) -> Option<UdpAuditTracker> {
    let (sink, site, node_id) = GLOBAL.sink_for_tag(tag)?;
    Some(UdpAuditTracker {
        sink,
        site,
        node_id,
        uid,
        client_ip,
        flows: FxHashMap::default(),
        by_peer: FxHashMap::default(),
    })
}

struct OpenedMeta {
    started_at_ms: i64,
    started: Instant,
    net: u8,
    proto: Arc<str>,
    host: String,
    port: u16,
    target_ip: Option<IpAddr>,
    out: u8,
    progress: Mutex<SampleProgress>,
}

/// Per-connection audit handle held on a connection's `UserSlot`.
/// Bytes are accumulated atomically; one record is emitted on `Drop` if opened.
pub struct AuditConn {
    sink: Arc<AuditSink>,
    site: Arc<str>,
    node_id: u32,
    uid: u32,
    client_ip: IpAddr,
    opened: OnceLock<OpenedMeta>,
    up: AtomicU64,
    down: AtomicU64,
}

impl AuditConn {
    #[inline]
    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_open(&self) -> bool {
        self.opened.get().is_some()
    }

    pub fn open_tcp(
        &self,
        host: String,
        port: u16,
        target_ip: Option<IpAddr>,
        proto: &str,
        is_relay: bool,
    ) {
        self.open_inner(NET_TCP, host, port, target_ip, proto, is_relay);
    }

    pub fn open_udp(
        &self,
        host: String,
        port: u16,
        target_ip: Option<IpAddr>,
        proto: &str,
        is_relay: bool,
    ) {
        self.open_inner(NET_UDP, host, port, target_ip, proto, is_relay);
    }

    fn open_inner(
        &self,
        net: u8,
        host: String,
        port: u16,
        target_ip: Option<IpAddr>,
        proto: &str,
        is_relay: bool,
    ) {
        let _ = self.opened.set(OpenedMeta {
            started_at_ms: now_unix_ms(),
            started: Instant::now(),
            net,
            proto: Arc::from(proto),
            host,
            port,
            target_ip: target_ip.map(normalize_ip),
            out: if is_relay { OUT_RELAY } else { OUT_DIRECT },
            progress: Mutex::default(),
        });
    }

    fn sample(&self, now: i64) {
        let Some(meta) = self.opened.get() else { return };
        let delta = meta.progress.lock().advance(
            meta.started_at_ms,
            now,
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        );
        if let Some(delta) = delta {
            self.sink.try_push(delta.into_record(self.record(meta)));
        }
    }

    fn record(&self, meta: &OpenedMeta) -> AuditRecord {
        AuditRecord {
            kind: RecordKind::Legacy,
            started_at_ms: meta.started_at_ms,
            duration_ms: meta.started.elapsed().as_millis().min(u32::MAX as u128) as u32,
            site: self.site.clone(),
            node_id: self.node_id,
            uid: self.uid,
            client_ip: self.client_ip,
            net: meta.net,
            proto: meta.proto.clone(),
            host: meta.host.clone(),
            port: meta.port,
            target_ip: meta.target_ip,
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            conns: 1,
            out: meta.out,
        }
    }
}

impl Drop for AuditConn {
    fn drop(&mut self) {
        let Some(meta) = self.opened.get() else { return };
        let progress = std::mem::take(&mut *meta.progress.lock());
        self.sink.finish(self.record(meta), progress);
    }
}

struct UdpFlowEntry {
    started_at_ms: i64,
    last_seen_ms: i64,
    host: String,
    port: u16,
    target_ip: Option<IpAddr>,
    proto: &'static str,
    out: u8,
    up: u64,
    down: u64,
    progress: SampleProgress,
}

/// Bounded per-destination audit tracker for multi-dest UDP sessions
/// (AnyTLS UoT v2, Hysteria2 UDP, VLESS XUDP) and single-dest VLESS UDP.
pub struct UdpAuditTracker {
    sink: Arc<AuditSink>,
    site: Arc<str>,
    node_id: u32,
    uid: u32,
    client_ip: IpAddr,
    flows: FxHashMap<Destination, UdpFlowEntry>,
    /// Reverse lookup from resolved remote peer `SocketAddr` -> original uplink `Destination`
    /// so downlink packets arriving from an IP match domain-addressed uplink flows.
    by_peer: FxHashMap<SocketAddr, Destination>,
}

fn normalize_dest(dest: &Destination) -> Destination {
    match &dest.host {
        crate::addr::Host::Ip(ip) => Destination::udp(crate::addr::Host::Ip(normalize_ip(*ip)), dest.port),
        crate::addr::Host::Domain(_) => dest.clone(),
    }
}

impl UdpAuditTracker {
    pub fn record_up(
        &mut self,
        dest: &Destination,
        target_ip: Option<IpAddr>,
        bytes: u64,
        proto: &'static str,
        is_relay: bool,
    ) {
        let now = now_unix_ms();
        let key = normalize_dest(dest);
        let norm_ip = target_ip.map(normalize_ip);
        if let Some(ip) = norm_ip {
            self.by_peer.insert(SocketAddr::new(ip, key.port), key.clone());
        }
        if let Some(f) = self.flows.get_mut(&key) {
            f.last_seen_ms = now;
            f.up = f.up.saturating_add(bytes);
            if f.target_ip.is_none() && norm_ip.is_some() {
                f.target_ip = norm_ip;
            }
            if f.proto.is_empty() && !proto.is_empty() {
                f.proto = proto;
            }
            return;
        }
        if self.flows.len() >= MAX_UDP_AUDIT_DESTS {
            self.evict_oldest(UDP_EVICT_BATCH);
        }
        self.flows.insert(
            key.clone(),
            UdpFlowEntry {
                started_at_ms: now,
                last_seen_ms: now,
                host: key.host_str(),
                port: key.port,
                target_ip: norm_ip,
                proto,
                out: if is_relay { OUT_RELAY } else { OUT_DIRECT },
                up: bytes,
                down: 0,
                progress: SampleProgress::default(),
            },
        );
    }

    pub fn record_down(&mut self, dest: &Destination, bytes: u64) {
        let key = normalize_dest(dest);
        if let Some(f) = self.flows.get_mut(&key) {
            f.last_seen_ms = now_unix_ms();
            f.down = f.down.saturating_add(bytes);
            return;
        }
        if let crate::addr::Host::Ip(ip) = key.host
            && let Some(orig_key) = self.by_peer.get(&SocketAddr::new(ip, key.port)).cloned()
            && let Some(f) = self.flows.get_mut(&orig_key)
        {
            f.last_seen_ms = now_unix_ms();
            f.down = f.down.saturating_add(bytes);
        }
    }

    pub fn update_sni(&mut self, dest: &Destination, sni: &str) {
        let key = normalize_dest(dest);
        if let Some(f) = self.flows.get_mut(&key) {
            f.host = sni.to_string();
            f.proto = "quic";
        }
    }

    fn evict_oldest(&mut self, count: usize) {
        let mut keys: Vec<(i64, Destination)> = self
            .flows
            .iter()
            .map(|(k, v)| (v.last_seen_ms, k.clone()))
            .collect();
        keys.sort_unstable_by_key(|(ts, _)| *ts);
        for (_, k) in keys.into_iter().take(count) {
            if let Some(entry) = self.flows.remove(&k) {
                if let Some(ip) = entry.target_ip {
                    self.by_peer.remove(&SocketAddr::new(ip, entry.port));
                }
                self.emit_entry(entry);
            }
        }
    }

    fn sample(&mut self, now: i64) -> Vec<AuditRecord> {
        let mut records = Vec::new();
        for e in self.flows.values_mut() {
            if let Some(delta) = e.progress.advance(e.started_at_ms, now, e.up, e.down) {
                let rec = e.record(&self.site, self.node_id, self.uid, self.client_ip);
                records.push(delta.into_record(rec));
            }
        }
        records
    }

    fn emit_entry(&self, e: UdpFlowEntry) {
        let rec = e.record(&self.site, self.node_id, self.uid, self.client_ip);
        self.sink.finish(rec, e.progress);
    }
}

impl UdpFlowEntry {
    fn record(&self, site: &Arc<str>, node_id: u32, uid: u32, client_ip: IpAddr) -> AuditRecord {
        let dur = self
            .last_seen_ms
            .saturating_sub(self.started_at_ms)
            .clamp(0, u32::MAX as i64) as u32;
        AuditRecord {
            kind: RecordKind::Legacy,
            started_at_ms: self.started_at_ms,
            duration_ms: dur,
            site: site.clone(),
            node_id,
            uid,
            client_ip,
            net: NET_UDP,
            proto: Arc::from(self.proto),
            host: self.host.clone(),
            port: self.port,
            target_ip: self.target_ip,
            up: self.up,
            down: self.down,
            conns: 1,
            out: self.out,
        }
    }
}

impl Drop for UdpAuditTracker {
    fn drop(&mut self) {
        let entries: Vec<UdpFlowEntry> = self.flows.drain().map(|(_, v)| v).collect();
        for e in entries {
            self.emit_entry(e);
        }
    }
}

/// Shared thread-safe wrapper for multi-task UDP sessions (uplink + downlink tasks).
pub type SharedUdpAudit = Arc<Mutex<UdpAuditTracker>>;

#[inline]
pub fn track_udp_shared(tag: &str, uid: i64, client_ip: IpAddr) -> Option<SharedUdpAudit> {
    let tracker = track_udp(tag, uid, client_ip)?;
    let tx = tracker.sink.track.clone();
    let shared = Arc::new(Mutex::new(tracker));
    let _ = tx.try_send(TrackedSession::Udp(Arc::downgrade(&shared)));
    Some(shared)
}

// ---- Background batcher & resilient HTTP/2 uploader ------------------------

struct QueuedBatch {
    body: Bytes,
    rows: u64,
}

async fn run_uploader(
    cfg: SinkKey,
    mut rx: mpsc::Receiver<AuditRecord>,
    dropped: Arc<AtomicU64>,
    shutdown: Arc<Notify>,
) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_millis(cfg.timeout_ms))
        .pool_idle_timeout(Duration::from_secs(90))
        .http2_adaptive_window(true)
        .danger_accept_invalid_certs(cfg.allow_insecure_tls)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("build access audit HTTP client failed: {e}");
            return;
        }
    };

    let mut pending: Vec<AuditRecord> = Vec::with_capacity(cfg.max_batch_size.min(4096));
    let mut retry_q: VecDeque<QueuedBatch> = VecDeque::new();
    let mut retry_bytes: usize = 0;

    let mut active_ep: usize = 0;
    let mut ep_failures: u32 = 0;
    let mut last_primary_probe = Instant::now();
    let mut backoff_until: Option<Instant> = None;
    let mut backoff_ms: u64 = 1000;

    let mut tick = tokio::time::interval(Duration::from_millis(cfg.flush_interval_ms));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let enqueue_batch = |pending: &mut Vec<AuditRecord>,
                         retry_q: &mut VecDeque<QueuedBatch>,
                         retry_bytes: &mut usize,
                         dropped: &AtomicU64| {
        if pending.is_empty() {
            return;
        }
        let raw_rows = pending.len() as u64;
        let folded = fold_records(std::mem::take(pending), cfg.fold_threshold);
        let dropped_delta = dropped.swap(0, Ordering::Relaxed);
        match encode_batch_zstd(&cfg.agent_name, dropped_delta, &folded) {
            Ok(compressed) => {
                let body = Bytes::from(compressed);
                let len = body.len();
                while *retry_bytes + len > cfg.max_retry_bytes {
                    let Some(old) = retry_q.pop_front() else {
                        break;
                    };
                    *retry_bytes = retry_bytes.saturating_sub(old.body.len());
                    dropped.fetch_add(old.rows, Ordering::Relaxed);
                }
                if len <= cfg.max_retry_bytes {
                    *retry_bytes += len;
                    retry_q.push_back(QueuedBatch {
                        body,
                        rows: raw_rows,
                    });
                } else {
                    dropped.fetch_add(raw_rows, Ordering::Relaxed);
                }
            }
            Err(e) => {
                warn!("encode access audit batch failed: {e}");
                dropped.fetch_add(raw_rows + dropped_delta, Ordering::Relaxed);
            }
        }
    };

    let send_one = |client: &reqwest::Client,
                    endpoint: &str,
                    token: &str,
                    body: Bytes| {
        let req = client
            .post(endpoint)
            .bearer_auth(token)
            .header("Content-Type", "application/msgpack")
            .header("Content-Encoding", "zstd")
            .body(body);
        async move { req.send().await }
    };

    let mut shutting_down = false;
    loop {
        if shutting_down {
            // Drain any remaining queued records and try a quick 2s flush.
            while let Ok(rec) = rx.try_recv() {
                pending.push(rec);
                if pending.len() >= cfg.max_batch_size {
                    enqueue_batch(&mut pending, &mut retry_q, &mut retry_bytes, &dropped);
                }
            }
            enqueue_batch(&mut pending, &mut retry_q, &mut retry_bytes, &dropped);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while let Some(front) = retry_q.front() {
                let ep = &cfg.endpoints[active_ep];
                let res = tokio::time::timeout_at(
                    deadline,
                    send_one(&client, ep, &cfg.token, front.body.clone()),
                )
                .await;
                match res {
                    Ok(Ok(resp)) if resp.status().is_success() => {
                        if let Some(done) = retry_q.pop_front() {
                            retry_bytes = retry_bytes.saturating_sub(done.body.len());
                        }
                    }
                    _ => break,
                }
            }
            return;
        }

        // Flush retry queue if allowed by backoff.
        if !retry_q.is_empty() && backoff_until.is_none_or(|t| Instant::now() >= t) {
            if active_ep != 0 && last_primary_probe.elapsed() >= PRIMARY_PROBE_INTERVAL {
                active_ep = 0;
                ep_failures = 0;
                last_primary_probe = Instant::now();
            }
            // Send up to 16 queued batches per turn so outage backlogs drain quickly
            // while keeping `rx` responsive.
            for _ in 0..16 {
                let Some(front) = retry_q.front() else {
                    break;
                };
                let ep = &cfg.endpoints[active_ep];
                match send_one(&client, ep, &cfg.token, front.body.clone()).await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Some(done) = retry_q.pop_front() {
                            retry_bytes = retry_bytes.saturating_sub(done.body.len());
                        }
                        ep_failures = 0;
                        backoff_until = None;
                        backoff_ms = 1000;
                    }
                    Ok(resp)
                        if matches!(
                            resp.status().as_u16(),
                            400 | 401 | 403 | 413 | 422
                        ) =>
                    {
                        warn!(
                            endpoint = ep,
                            status = resp.status().as_u16(),
                            "access audit ingest rejected batch; dropping"
                        );
                        if let Some(bad) = retry_q.pop_front() {
                            retry_bytes = retry_bytes.saturating_sub(bad.body.len());
                            dropped.fetch_add(bad.rows, Ordering::Relaxed);
                        }
                        backoff_until = Some(Instant::now() + Duration::from_secs(5));
                        break;
                    }
                    Ok(resp) => {
                        debug!(
                            endpoint = ep,
                            status = resp.status().as_u16(),
                            "access audit ingest temporary error"
                        );
                        ep_failures += 1;
                        if ep_failures >= PRIMARY_FAILOVER_STREAK && cfg.endpoints.len() > 1 {
                            active_ep = (active_ep + 1) % cfg.endpoints.len();
                            ep_failures = 0;
                            last_primary_probe = Instant::now();
                            warn!(
                                next_endpoint = %cfg.endpoints[active_ep],
                                "access audit log failing over to backup endpoint"
                            );
                        }
                        backoff_until = Some(Instant::now() + Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(30_000);
                        break;
                    }
                    Err(e) => {
                        debug!(endpoint = ep, "access audit ingest send error: {e}");
                        ep_failures += 1;
                        if ep_failures >= PRIMARY_FAILOVER_STREAK && cfg.endpoints.len() > 1 {
                            active_ep = (active_ep + 1) % cfg.endpoints.len();
                            ep_failures = 0;
                            last_primary_probe = Instant::now();
                            warn!(
                                next_endpoint = %cfg.endpoints[active_ep],
                                "access audit log failing over to backup endpoint"
                            );
                        }
                        backoff_until = Some(Instant::now() + Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(30_000);
                        break;
                    }
                }
            }
        }

        tokio::select! {
            _ = shutdown.notified() => {
                shutting_down = true;
            }
            maybe = rx.recv() => {
                match maybe {
                    Some(rec) => {
                        pending.push(rec);
                        while pending.len() < cfg.max_batch_size {
                            match rx.try_recv() {
                                Ok(r) => pending.push(r),
                                Err(_) => break,
                            }
                        }
                        if pending.len() >= cfg.max_batch_size {
                            enqueue_batch(&mut pending, &mut retry_q, &mut retry_bytes, &dropped);
                        }
                    }
                    None => shutting_down = true,
                }
            }
            _ = tick.tick() => {
                enqueue_batch(&mut pending, &mut retry_q, &mut retry_bytes, &dropped);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Host;
    use crate::audit_proto::decode_batch_zstd;

    fn test_cfg(endpoint: &str, token: &str) -> AccessLogConfig {
        AccessLogConfig {
            enable: true,
            endpoints: vec![endpoint.to_string()],
            token: token.to_string(),
            flush_interval_ms: 200,
            max_batch_size: 64,
            ..AccessLogConfig::default()
        }
    }

    fn recording_sink() -> (Arc<AuditSink>, mpsc::Receiver<AuditRecord>) {
        let (tx, rx) = mpsc::channel(32);
        let (track, _) = mpsc::channel(32);
        let sink = AuditSink {
            tx,
            track,
            dropped: Arc::default(),
            ignore_hosts: Arc::from([]),
            shutdown: Arc::default(),
        };
        (Arc::new(sink), rx)
    }

    #[test]
    fn tcp_sampling_emits_only_deltas_then_one_full_log_and_releases_weak_handle() {
        let (sink, mut rx) = recording_sink();
        let mut conn = AuditConn {
            sink,
            site: Arc::from("site"),
            node_id: 3,
            uid: 1,
            client_ip: "192.0.2.1".parse().unwrap(),
            opened: OnceLock::new(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        };
        conn.open_tcp("upload.example".into(), 443, None, "tls", false);
        let start = now_unix_ms() - 190_000;
        let meta = conn.opened.get_mut().unwrap();
        meta.started_at_ms = start;
        meta.started = Instant::now() - Duration::from_secs(190);
        let conn = Arc::new(conn);
        let tracked = TrackedSession::Tcp(Arc::downgrade(&conn));
        conn.add_up(120);
        assert!(tracked.sample(start + 1_000));
        assert!(rx.try_recv().is_err());
        assert!(tracked.sample(start + 6_000));
        let first = rx.try_recv().unwrap();
        assert_eq!(first.kind, RecordKind::Interval);
        assert_eq!((first.duration_ms, first.conns, first.up), (6_000, 1, 120));
        assert!(tracked.sample(start + 182_000));
        assert!(rx.try_recv().is_err());
        conn.add_down(30);
        conn.add_up(10);
        assert!(tracked.sample(start + 187_000));
        let next = rx.try_recv().unwrap();
        assert_eq!(next.started_at_ms, start + 182_000);
        assert_eq!((next.duration_ms, next.conns, next.up, next.down), (5_000, 0, 10, 30));
        conn.add_up(50);
        drop(conn);
        assert!(!tracked.sample(start + 192_000));
        let tail = rx.try_recv().unwrap();
        let full = rx.try_recv().unwrap();
        assert_eq!(tail.kind, RecordKind::Interval);
        assert_eq!((tail.conns, tail.up, tail.down), (0, 50, 0));
        assert_eq!(full.kind, RecordKind::Final);
        assert_eq!(full.started_at_ms, start);
        assert_eq!((full.conns, full.up, full.down), (1, 180, 30));
        assert_eq!(first.up + next.up + tail.up, full.up);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn udp_sampling_keeps_destinations_separate_and_idle_close_does_not_repeat_bytes() {
        let (sink, mut rx) = recording_sink();
        let udp = Arc::new(Mutex::new(UdpAuditTracker {
            sink,
            site: Arc::from("site"),
            node_id: 3,
            uid: 1,
            client_ip: "192.0.2.1".parse().unwrap(),
            flows: FxHashMap::default(),
            by_peer: FxHashMap::default(),
        }));
        let tracked = TrackedSession::Udp(Arc::downgrade(&udp));
        let start = now_unix_ms() - 600_000;
        let dest = Destination::udp(Host::Domain("upload.example".into()), 443);
        let peer = "192.0.2.5".parse().unwrap();
        {
            let mut guard = udp.lock();
            guard.record_up(&dest, Some(peer), 120, "quic", false);
            guard.record_down(&Destination::udp(Host::Ip(peer), 443), 50);
            let f = guard.flows.get_mut(&dest).unwrap();
            f.started_at_ms = start;
            f.last_seen_ms = start + 1_000;
            assert!(tracked.sample(start + 5_000)); // busy forwarding, skip without blocking
            assert!(rx.try_recv().is_err());
        }
        assert!(tracked.sample(start + 10_000));
        let first = rx.try_recv().unwrap();
        assert_eq!(first.kind, RecordKind::Interval);
        assert_eq!((first.conns, first.up, first.down), (1, 120, 50));
        assert!(tracked.sample(start + 590_000));
        udp.lock().evict_oldest(1);
        let full = rx.try_recv().unwrap();
        assert_eq!(full.kind, RecordKind::Final);
        assert_eq!((full.duration_ms, full.up, full.down), (1_000, 120, 50));
        assert!(rx.try_recv().is_err());

        udp.lock().record_up(&dest, Some(peer), 40, "", false);
        drop(udp);
        assert!(!tracked.sample(now_unix_ms()));
        let short = rx.try_recv().unwrap();
        assert_eq!(short.kind, RecordKind::Legacy);
        assert_eq!((short.conns, short.up, short.down), (1, 40, 0));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn site_override_beats_global_and_deduplicates_sinks() {
        let reg = AuditRegistry::new();
        assert!(!reg.enabled());

        let c1 = test_cfg("http://127.0.0.1:9/ingest", "tok");
        let c_off = AccessLogConfig {
            enable: false,
            ..c1.clone()
        };

        reg.set_global(Some(&c1));
        assert!(reg.enabled());
        assert!(reg.sink_for_tag("[https://a.example]-vless:1").is_some());

        // Site A explicitly disabled by panel -> overrides global
        reg.set_site("https://a.example/", Some(&c_off));
        assert!(reg.sink_for_tag("[https://a.example]-vless:1").is_none());
        // Site B still inherits global
        assert!(reg.sink_for_tag("[https://b.example]-vless:2").is_some());

        // Site A re-enabled with same SinkKey -> shares exact same sink Arc
        reg.set_site("https://a.example", Some(&c1));
        let (sa, _, _) = reg.sink_for_tag("[https://a.example]-vless:1").unwrap();
        let (sb, _, _) = reg.sink_for_tag("[https://b.example]-vless:2").unwrap();
        assert!(Arc::ptr_eq(&sa, &sb));

        reg.shutdown_all();
        assert!(!reg.enabled());
    }

    #[tokio::test]
    async fn uploader_flushes_zstd_msgpack_to_mock_http_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_len = None;
            let mut hdr_end = None;
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if hdr_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        hdr_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                }
                if let (Some(he), Some(cl)) = (hdr_end, content_len) {
                    if buf.len() >= he + cl {
                        break;
                    }
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let he = hdr_end.unwrap();
            let hdr = String::from_utf8_lossy(&buf[..he]).to_string();
            let body = buf[he..he + content_len.unwrap()].to_vec();
            (hdr, body)
        });

        let cfg = test_cfg(&format!("http://{addr}/api/v1/ingest"), "secret-tok");
        let reg = AuditRegistry::new();
        reg.set_global(Some(&cfg));

        let (sink, site, node_id) = reg.sink_for_tag("[https://site.test]-vless:9").unwrap();
        let conn = AuditConn {
            sink: sink.clone(),
            site: site.clone(),
            node_id,
            uid: 42,
            client_ip: "1.2.3.4".parse().unwrap(),
            opened: OnceLock::new(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        };
        conn.open_tcp(
            "example.com".into(),
            443,
            Some("93.184.216.34".parse().unwrap()),
            "tls",
            false,
        );
        conn.add_up(120);
        conn.add_down(500);
        drop(conn);

        // Also exercise UdpAuditTracker (including domain uplink -> IP downlink attribution)
        let mut udp = UdpAuditTracker {
            sink,
            site,
            node_id,
            uid: 42,
            client_ip: "1.2.3.4".parse().unwrap(),
            flows: FxHashMap::default(),
            by_peer: FxHashMap::default(),
        };
        let d_dom = Destination::udp(Host::Domain("dns.google".into()), 53);
        let d_reply = Destination::udp(Host::Ip("::ffff:8.8.8.8".parse().unwrap()), 53);
        udp.record_up(&d_dom, Some("8.8.8.8".parse().unwrap()), 80, "", false);
        udp.record_down(&d_reply, 200);
        drop(udp);

        let (hdr, body) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(hdr.contains("authorization: Bearer secret-tok") || hdr.contains("Authorization: Bearer secret-tok"));
        assert!(hdr.to_ascii_lowercase().contains("content-encoding: zstd"));

        let (_batch, records) = decode_batch_zstd(&body, 1024 * 1024).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].host, "example.com");
        assert_eq!(records[0].target_ip, Some("93.184.216.34".parse().unwrap()));
        assert_eq!((records[0].up, records[0].down), (120, 500));
        assert_eq!(records[1].host, "dns.google");
        assert_eq!(records[1].target_ip, Some("8.8.8.8".parse().unwrap()));
        assert_eq!(records[1].net, NET_UDP);
        assert_eq!((records[1].up, records[1].down), (80, 200));

        reg.shutdown_all();
    }
}

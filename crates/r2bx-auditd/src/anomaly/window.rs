//! Each slot aggregates identical endpoints instead of retaining individual logs.
//! Only accounts that can exceed a threshold need a second pass over endpoints.

use std::cmp::Reverse;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use r2bx_common::audit_proto::{AuditRecord, NET_TCP, NET_UDP, RecordKind};
use rustc_hash::{FxHashMap, FxHashSet};

use super::{
    AnomalyConfig, AnomalyRow, is_major_benign_target, is_public_dns, is_scan_service_port,
};

const SLICES: usize = 6;
const MAX_KEYS_PER_SLOT: usize = 100_000;
const MAX_KEYS_PER_USER_SLOT: usize = 4096;
const MAX_SHORT_MS: u32 = 10_000;
const MAX_CLOCK_LEAD_MS: i64 = 5_000;
const MAX_SCAN_DOWN: u64 = 4096;
const MAX_CC_AVG_DOWN: u64 = 64 * 1024;
const UDP_CAP: u64 = 300 * 1024 * 1024;
const MIN_TCP_UPLOAD_CONNECTIONS: u64 = 100;
const MIN_WATCH_COOLDOWN: u64 = 3600;

#[derive(Hash, PartialEq, Eq, Clone)]
struct User {
    site: Arc<str>,
    uid: u32,
}

#[derive(Hash, PartialEq, Eq, PartialOrd, Ord)]
struct Endpoint {
    host: Arc<str>,
    ip: Option<IpAddr>,
    port: u16,
    node: u32,
    client: IpAddr,
}

impl Endpoint {
    fn destination(&self) -> Destination<'_> {
        self.ip
            .map(Destination::Ip)
            .unwrap_or(Destination::Host(&self.host))
    }
}

#[derive(Hash, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Destination<'a> {
    Ip(IpAddr),
    Host(&'a str),
}

#[derive(Default, Clone, Copy)]
struct Traffic {
    conns: u64,
    up: u64,
    down: u64,
}

impl Traffic {
    fn add(&mut self, other: Self) {
        self.conns = self.conns.saturating_add(other.conns);
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }
}

#[derive(Default, Clone, Copy)]
struct Counts {
    short: Traffic,
    response_weight: u64,
    probes: u64,
    raw_web_probe: bool,
    tcp: Traffic,
    udp: Traffic,
}

impl Counts {
    fn add(&mut self, other: Self) {
        self.short.add(other.short);
        self.response_weight = self.response_weight.saturating_add(other.response_weight);
        self.probes = self.probes.saturating_add(other.probes);
        self.raw_web_probe |= other.raw_web_probe;
        self.tcp.add(other.tcp);
        self.udp.add(other.udp);
    }

    fn from_record(cfg: &AnomalyConfig, r: &AuditRecord) -> Option<Self> {
        if !matches!(r.net, NET_TCP | NET_UDP) || is_public_dns(&r.host, r.target_ip, r.port) {
            return None;
        }
        let short =
            r.net == NET_TCP && r.kind != RecordKind::Interval && r.duration_ms <= MAX_SHORT_MS;
        let benign = is_major_benign_target(&r.host, r.target_ip);
        let mut counts = Self::default();
        let flow = Traffic {
            conns: u64::from(if r.kind == RecordKind::Interval {
                r.conns
            } else {
                r.conns.max(1)
            }),
            up: r.up,
            down: r.down,
        };
        // A folded record is a group of connections to the same endpoint.
        // Its per-connection sizes are means, not individual response statuses.
        let avg_down = flow.down / flow.conns.max(1);
        if short && cfg.cc_conn_threshold > 0 && !benign {
            counts.short = flow;
            // A response on one connection must not validate an entire folded
            // batch. Use a bounded byte-based weight, never a claimed count of
            // successes. Large folds need stronger evidence in both directions.
            counts.response_weight = match flow.conns {
                1 => u64::from(flow.down >= 16 && flow.up > 0),
                2..=100 => flow.conns.min(flow.up / 64).min(flow.down / 128),
                _ => flow.conns.min(flow.up / 128).min(flow.down / 2048),
            };
        }
        // Keep unusual ports even on popular services for single-host scans.
        if short
            && cfg.scan_target_threshold > 0
            && avg_down <= MAX_SCAN_DOWN
            && !(benign && is_web_port(r.port))
        {
            counts.probes = flow.conns;
            counts.raw_web_probe = is_web_port(r.port)
                && avg_down <= 512
                && flow.up / flow.conns <= 512
                && (r.host.is_empty() || r.host.parse::<IpAddr>().is_ok());
        }
        // Intervals are actual deltas. Final records would count the same bytes twice.
        if cfg.up_spike_bytes > 0 && !benign && r.kind != RecordKind::Final {
            if r.net == NET_TCP {
                counts.tcp = flow;
            } else {
                counts.udp = flow;
            }
        }
        (counts.short.conns != 0
            || counts.probes != 0
            || counts.tcp.conns != 0
            || counts.tcp.up != 0
            || counts.tcp.down != 0
            || counts.udp.up != 0
            || counts.udp.down != 0)
            .then_some(counts)
    }
}

struct Entry {
    first_ms: i64,
    counts: Counts,
}

#[derive(Default)]
struct UserSlot {
    endpoints: FxHashMap<Endpoint, Entry>,
    totals: Counts,
}

#[derive(Default)]
struct Slot {
    tick: i64,
    users: FxHashMap<User, UserSlot>,
    keys: usize,
}

#[derive(Hash, PartialEq, Eq)]
struct Cooldown {
    user: User,
    family: &'static str,
    target: Option<(Arc<str>, u16)>,
}

#[derive(Default)]
pub(super) struct WindowState {
    // One extra slot for the partially expired oldest slice.
    slots: [Slot; SLICES + 1],
    cooldowns: FxHashMap<Cooldown, Instant>,
    last_tick: i64,
    watermark_ms: i64,
}

impl WindowState {
    pub(super) fn observe(
        &mut self,
        cfg: &AnomalyConfig,
        records: &[AuditRecord],
        now: Instant,
        ts_ms: i64,
    ) -> Vec<AnomalyRow> {
        // Live calls can take the lock in a different order from clock sampling.
        self.watermark_ms = self.watermark_ms.max(ts_ms);
        let ts_ms = self.watermark_ms;
        let window_ms = cfg.window_sec as i64 * 1000;
        let slice_ms = (window_ms + SLICES as i64 - 1) / SLICES as i64;
        let cutoff = ts_ms.saturating_sub(window_ms);
        let tick = ts_ms.div_euclid(slice_ms);
        if tick != self.last_tick {
            self.last_tick = tick;
            self.cooldowns.retain(|_, expiry| *expiry > now);
            for s in &mut self.slots {
                if s.tick < cutoff.div_euclid(slice_ms) {
                    *s = Slot::default();
                }
            }
        }
        let mut touched = FxHashSet::default();
        for r in records {
            // Only use whole observations inside the window. Never infer a peak
            // from a long legacy session's lifetime bytes, or replay an outage.
            let end = r.started_at_ms.saturating_add(i64::from(r.duration_ms));
            if r.started_at_ms < cutoff
                || i64::from(r.duration_ms) > window_ms
                || end > ts_ms.saturating_add(MAX_CLOCK_LEAD_MS)
            {
                continue;
            }
            let Some(delta) = Counts::from_record(cfg, r) else {
                continue;
            };
            let start = r.started_at_ms.min(ts_ms);
            let event_tick = start.div_euclid(slice_ms);
            let slot = &mut self.slots[event_tick.rem_euclid((SLICES + 1) as i64) as usize];
            if slot.tick != event_tick {
                *slot = Slot {
                    tick: event_tick,
                    ..Slot::default()
                };
            }
            let user = User {
                site: r.site.clone(),
                uid: r.uid,
            };
            if slot.keys >= MAX_KEYS_PER_SLOT && !slot.users.contains_key(&user) {
                continue;
            }
            let data = slot.users.entry(user.clone()).or_default();
            let host = r.host.trim().trim_end_matches('.');
            let ep = Endpoint {
                host: if host.is_empty() {
                    r.target_ip
                        .map(|ip| Arc::from(ip.to_string()))
                        .unwrap_or_default()
                } else {
                    Arc::from(host.to_ascii_lowercase())
                },
                ip: r.target_ip.or_else(|| host.parse().ok()),
                port: r.port,
                node: r.node_id,
                client: r.client_ip,
            };
            if (slot.keys >= MAX_KEYS_PER_SLOT || data.endpoints.len() >= MAX_KEYS_PER_USER_SLOT)
                && !data.endpoints.contains_key(&ep)
            {
                continue;
            }
            let entry = data.endpoints.entry(ep).or_insert_with(|| {
                slot.keys += 1;
                Entry {
                    first_ms: start,
                    counts: Counts::default(),
                }
            });
            entry.first_ms = entry.first_ms.min(start);
            entry.counts.add(delta);
            data.totals.add(delta);
            touched.insert(user);
        }

        let mut fired = Vec::new();
        for user in touched {
            let slots = self.slots.iter().filter_map(|s| s.users.get(&user));
            let mut upper = Counts::default();
            for data in slots.clone() {
                upper.add(data.totals);
            }
            let cc = cfg.cc_conn_threshold > 0 && upper.short.conns >= cfg.cc_conn_threshold;
            let scan =
                cfg.scan_target_threshold > 0 && upper.probes >= cfg.scan_target_threshold.min(100);
            let upload = cfg.up_spike_bytes > 0
                && (upper.udp.up >= cfg.up_spike_bytes.min(UDP_CAP)
                    || (upper.tcp.up >= cfg.up_spike_bytes
                        && upper.tcp.conns >= MIN_TCP_UPLOAD_CONNECTIONS));
            if !(cc || scan || upload) {
                continue;
            }
            let mut endpoints = FxHashMap::<&Endpoint, Counts>::default();
            for data in slots {
                for (ep, entry) in &data.endpoints {
                    // Conservatively omit a partially expired endpoint aggregate.
                    if entry.first_ms >= cutoff {
                        endpoints.entry(ep).or_default().add(entry.counts);
                    }
                }
            }
            let mut ctx = Context {
                cfg,
                user: &user,
                now,
                ts_ms,
                cooldowns: &mut self.cooldowns,
                fired: &mut fired,
            };
            if cc {
                ctx.check_cc(&endpoints);
            }
            if scan {
                ctx.check_scan(&endpoints);
            }
            if upload {
                // The oldest partially expired slice can contain replies.
                // Include all of its downlink, never its expired uplink.
                ctx.check_upload(&endpoints, false, upper.tcp.down);
                ctx.check_upload(&endpoints, true, upper.udp.down);
            }
        }
        fired.sort_by(|a, b| {
            (&a.site, a.uid, a.rule, &a.host, a.port)
                .cmp(&(&b.site, b.uid, b.rule, &b.host, b.port))
        });
        fired
    }
}

fn is_web_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 8080 | 8081 | 8443)
}

// Only exact connectivity test endpoints, never all hosts behind a shared CDN.
fn is_probe_host(host: &str) -> bool {
    matches!(
        host,
        "cp.cloudflare.com"
            | "connectivitycheck.gstatic.com"
            | "connectivitycheck.android.com"
            | "captive.apple.com"
            | "detectportal.firefox.com"
            | "www.msftconnecttest.com"
            | "www.msftncsi.com"
            | "nmcheck.gnome.org"
            | "network-test.debian.org"
    )
}

type Endpoints<'a> = FxHashMap<&'a Endpoint, Counts>;

/// All weights come from the same rule and metric. Select a real tuple from
/// the busiest destination, then its busiest node and client, with stable ties.
struct Evidence<'a> {
    sample: &'a Endpoint,
    node_count: usize,
    busiest_node: u32,
    busiest_weight: u64,
    target_count: usize,
    target_weight: u64,
    total: u64,
}

impl<'a> Evidence<'a> {
    fn collect(rows: impl Iterator<Item = (&'a Endpoint, u64)> + Clone) -> Option<Self> {
        let mut nodes = FxHashMap::<u32, u64>::default();
        let mut targets = FxHashMap::default();
        let mut total = 0_u64;
        for (ep, weight) in rows.clone() {
            let n = nodes.entry(ep.node).or_default();
            *n = n.saturating_add(weight);
            let t = targets.entry((ep.destination(), ep.port)).or_insert(0_u64);
            *t = t.saturating_add(weight);
            total = total.saturating_add(weight);
        }
        let (&busiest_node, &busiest_weight) =
            nodes.iter().max_by_key(|&(id, w)| (*w, Reverse(*id)))?;
        // For a scan every distinct endpoint has weight one. Prefer the
        // dominant node in a tie instead of whichever address sorts first.
        let target = rows
            .clone()
            .map(|(ep, _)| ((ep.destination(), ep.port), ep.node))
            .max_by_key(|(id, node)| (targets[id], nodes[node], Reverse(*id)))?
            .0;
        let target_weight = targets[&target];
        let mut on_target = FxHashMap::default();
        for (ep, weight) in rows
            .clone()
            .filter(|(ep, _)| (ep.destination(), ep.port) == target)
        {
            let e = on_target.entry(ep.node).or_insert(0_u64);
            *e = e.saturating_add(weight);
        }
        let (sample, _) = rows
            .filter(|(ep, _)| (ep.destination(), ep.port) == target)
            .max_by_key(|&(ep, w)| (on_target[&ep.node], nodes[&ep.node], w, Reverse(ep)))?;
        Some(Self {
            sample,
            node_count: nodes.len(),
            busiest_node,
            busiest_weight,
            target_count: targets.len(),
            target_weight,
            total,
        })
    }

    fn description(&self) -> String {
        let pct = |weight: u64| 100.0 * weight as f64 / self.total.max(1) as f64;
        format!(
            "{} 个节点，最多的 #{} 占 {:.1}%，{} 个目标端点，样本端点占 {:.1}%",
            self.node_count,
            self.busiest_node,
            pct(self.busiest_weight),
            self.target_count,
            pct(self.target_weight)
        )
    }
}

struct Context<'a> {
    cfg: &'a AnomalyConfig,
    user: &'a User,
    now: Instant,
    ts_ms: i64,
    cooldowns: &'a mut FxHashMap<Cooldown, Instant>,
    fired: &'a mut Vec<AnomalyRow>,
}

impl Context<'_> {
    fn emit(&mut self, rule: &'static str, evidence: Evidence<'_>, message: String) {
        let ep = evidence.sample;
        let watch = matches!(rule, "probe_watch" | "other_watch");
        let key = Cooldown {
            user: self.user.clone(),
            family: if watch { "watch" } else { rule },
            target: (rule == "cc_burst").then(|| (ep.host.clone(), ep.port)),
        };
        if self
            .cooldowns
            .get(&key)
            .is_some_and(|expiry| *expiry > self.now)
        {
            return;
        }
        let minimum = if watch {
            MIN_WATCH_COOLDOWN
        } else {
            self.cfg.window_sec
        };
        let cooldown = Duration::from_secs(self.cfg.cooldown_sec.max(minimum));
        let Some(expiry) = self.now.checked_add(cooldown) else {
            return;
        };
        self.cooldowns.insert(key, expiry);
        self.fired.push(AnomalyRow {
            detected_at_ms: self.ts_ms,
            rule,
            site: self.user.site.to_string(),
            uid: self.user.uid,
            node_id: ep.node,
            client_ip: Some(ep.client),
            target_ip: ep.ip,
            host: ep.host.to_string(),
            port: ep.port,
            metric_val: evidence.total,
            window_sec: self.cfg.window_sec as u16,
            detail: format!(
                "{}s 内{}，{}",
                self.cfg.window_sec,
                message,
                evidence.description()
            ),
        });
    }

    fn check_cc(&mut self, endpoints: &Endpoints<'_>) {
        let mut groups = FxHashMap::<(&str, u16), Counts>::default();
        for (&ep, counts) in endpoints {
            if counts.short.conns > 0 && !ep.host.is_empty() {
                groups.entry((&ep.host, ep.port)).or_default().add(*counts);
            }
        }
        // A shared watch cooldown should retain the largest ambiguous signal.
        let mut candidates: Vec<_> = groups
            .into_iter()
            .filter(|(_, c)| c.short.conns >= self.cfg.cc_conn_threshold)
            .collect();
        candidates.sort_by_key(|(key, c)| (Reverse(c.short.conns), *key));
        for ((host, port), counts) in candidates {
            let flow = counts.short;
            let up = flow.up / flow.conns;
            let down = flow.down / flow.conns;
            if down >= MAX_CC_AVG_DOWN {
                continue;
            }
            let rows = endpoints
                .iter()
                .filter(|(ep, c)| ep.host.as_ref() == host && ep.port == port && c.short.conns > 0);
            let Some(evidence) =
                Evidence::collect(rows.clone().map(|(&ep, c)| (ep, c.short.conns)))
            else {
                continue;
            };
            let distributed = evidence.node_count >= 8
                && evidence.busiest_weight <= flow.conns / 4
                && evidence.busiest_weight < self.cfg.cc_conn_threshold;
            let known = is_web_port(port) && is_probe_host(host);
            // Connection tests contact the same small endpoint through many
            // routes. Require both little concentration and consistent sizes.
            if distributed && is_web_port(port) && up <= 4096 && down <= 16 * 1024 {
                let alike = rows
                    .filter(|(_, c)| {
                        let f = c.short;
                        (f.up / f.conns).abs_diff(up) <= (up / 5).max(64)
                            && (f.down / f.conns).abs_diff(down) <= (down / 5).max(128)
                    })
                    .map(|(_, c)| c.short.conns)
                    .fold(0_u64, u64::saturating_add);
                if known || alike >= flow.conns - flow.conns / 6 {
                    continue;
                }
            }
            let (rule, note) = if known {
                ("probe_watch", "常见连通性检测目标，需复核")
            } else if matches!(port, 25 | 110 | 143 | 465 | 587 | 993 | 995) {
                ("other_watch", "常见邮件端口，可能是客户端重连")
            } else if counts.response_weight < flow.conns.div_ceil(2) {
                ("other_watch", "有效双向流量较少，可能是重试")
            } else if distributed {
                ("other_watch", "多节点分散访问，需复核")
            } else {
                ("cc_burst", "集中高频短连接")
            };
            self.emit(
                rule,
                evidence,
                format!(
                    "对 {host}:{port} 有 {} 次短 TCP 连接，平均上行 {up} B、下行 {down} B，{note}",
                    flow.conns
                ),
            );
        }
    }

    fn check_upload(&mut self, endpoints: &Endpoints<'_>, udp: bool, down_upper: u64) {
        let traffic = |c: &Counts| if udp { c.udp } else { c.tcp };
        let mut flow = Traffic::default();
        for counts in endpoints.values() {
            flow.add(traffic(counts));
        }
        let threshold = if udp {
            self.cfg.up_spike_bytes.min(UDP_CAP)
        } else {
            self.cfg.up_spike_bytes
        };
        if flow.up < threshold
            || flow.up <= down_upper.saturating_mul(8)
            || (!udp && flow.conns < MIN_TCP_UPLOAD_CONNECTIONS)
        {
            return;
        }
        let Some(evidence) = Evidence::collect(endpoints.iter().filter_map(|(&ep, c)| {
            let up = traffic(c).up;
            (up > 0).then_some((ep, up))
        })) else {
            return;
        };
        let (rule, label) = if udp {
            ("udp_upload", "UDP".to_owned())
        } else {
            ("tcp_upload", format!("TCP（{} 个连接）", flow.conns))
        };
        let mib = |bytes: u64| bytes as f64 / 1_048_576.0;
        self.emit(
            rule,
            evidence,
            format!(
                "{label} 上行 {:.2} MiB，下行上界 {:.2} MiB（含边界时间片），上行超过下行 8 倍",
                mib(flow.up),
                mib(down_upper)
            ),
        );
    }

    fn check_scan(&mut self, endpoints: &Endpoints<'_>) {
        // Count distinct reachable endpoints, not connection attempts. Repeated
        // connections to the same address must not inflate a sweep.
        let mut distinct = FxHashMap::default();
        for (&ep, counts) in endpoints {
            if counts.probes == 0 || ep.host.is_empty() {
                continue;
            }
            let best = distinct
                .entry((ep.destination(), ep.port))
                .or_insert((ep, counts));
            if (counts.probes, Reverse(ep)) > (best.1.probes, Reverse(best.0)) {
                *best = (ep, counts);
            }
        }
        let threshold = self.cfg.scan_target_threshold;
        if (distinct.len() as u64) < threshold.min(100) {
            return;
        }
        let mut hosts = FxHashMap::<Destination<'_>, u64>::default();
        for &(dst, _) in distinct.keys() {
            *hosts.entry(dst).or_default() += 1;
        }
        if let Some((&dst, &n)) = hosts.iter().max_by_key(|&(dst, n)| (*n, Reverse(*dst)))
            && n >= threshold.min(100)
        {
            let sample = distinct
                .values()
                .filter_map(|(ep, _)| (ep.destination() == dst).then_some((*ep, 1)));
            if let Some(evidence) = Evidence::collect(sample) {
                self.emit(
                    "scan_host",
                    evidence,
                    format!("对同一目标建立了 {n} 个不同端口的低下行 TCP 连接"),
                );
            }
            // A single host must not earn an additional sweep for the same ports.
            return;
        }
        if (distinct.len() as u64) < threshold {
            return;
        }

        let mut service = Vec::new();
        let mut web = FxHashMap::<IpAddr, Vec<&Endpoint>>::default();
        for &(ep, counts) in distinct.values() {
            if !is_web_port(ep.port) {
                if is_scan_service_port(ep.port) {
                    service.push(ep);
                }
                continue;
            }
            // Normal browsing, ECH, CDN fan-out and latency probes frequently
            // reach many 443 endpoints. Only consider dense raw-IP sweeps with
            // very little application data within one /16 or IPv6 /48.
            if counts.raw_web_probe
                && let Some(ip) = ep.ip
            {
                let prefix = match ip {
                    IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & 0xffff_0000).into()),
                    IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 80)).into()),
                };
                web.entry(prefix).or_default().push(ep);
            }
        }
        let (rows, kind) = match web
            .into_iter()
            .max_by_key(|(ip, rows)| (rows.len(), Reverse(*ip)))
        {
            Some((_, rows)) if rows.len() > service.len() => (rows, "同网段直连 IP 的低数据量 Web"),
            _ => (service, "低下行 TCP 服务"),
        };
        let n = rows.len() as u64;
        if n >= threshold
            && let Some(evidence) = Evidence::collect(rows.into_iter().map(|ep| (ep, 1)))
        {
            self.emit(
                "scan_sweep",
                evidence,
                format!("访问 {n} 个不同的{kind}端点"),
            );
        }
    }
}

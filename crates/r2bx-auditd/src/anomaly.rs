//! Real-time sliding-window anomaly detector for proactive abuse detection.
//!
//! Runs in-memory on the ingest hot path with strict memory bounds (`MAX_KEYS`),
//! catching:
//! - `cc_flood`: one `(site, uid)` hammering a single target IP/host
//! - `port_scan`: one `(site, uid)` fanning out across many distinct `(target, port)`
//! - `up_spike`: abnormal heavy upload with `up > down * 3` (DDoS/exfil)

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use r2bx_common::audit_proto::{now_unix_ms, AuditRecord, NET_TCP, NET_UDP};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::warn;

use crate::config::AnomalyConfig;
use crate::rowbinary::AnomalyRow;

const BUCKETS: usize = 6;
const MAX_CC_KEYS: usize = 100_000;
const MAX_SCAN_USERS: usize = 50_000;
const MAX_SCAN_TARGETS_PER_USER: usize = 1024;
const RECENT_ALERTS_CAP: usize = 200;
/// Only count low-downlink TCP connections as scan probes (normal browsing downloads > 4 KB).
const SCAN_PROBE_MAX_DOWN_BYTES: u64 = 4096;
/// Average downlink per connection >= 64 KB indicates media/video streaming, not a CC flood.
const CC_MAX_AVG_DOWN_PER_CONN: u64 = 64 * 1024;
/// Sustained UDP-only upload threshold (100 MB in window with up > down * 5) catches UDP floods.
const UDP_FLOOD_MIN_UP_BYTES: u64 = 100 * 1024 * 1024;
/// TCP upload spike requires >= 50 connections so single-stream file/video backups don't false-fire.
const TCP_FLOOD_MIN_CONNS: u64 = 50;

/// Public DNS resolvers & ports that generate normal high-frequency lookups across every user.
pub(crate) fn is_public_dns(host: &str, target_ip: Option<IpAddr>, port: u16) -> bool {
    if matches!(port, 53 | 853) {
        return true;
    }
    let h = host.trim().to_ascii_lowercase();
    if matches!(
        h.as_str(),
        "8.8.8.8"
            | "8.8.4.4"
            | "1.1.1.1"
            | "1.0.0.1"
            | "9.9.9.9"
            | "149.112.112.112"
            | "208.67.222.222"
            | "208.67.220.220"
            | "223.5.5.5"
            | "223.6.6.6"
            | "119.29.29.29"
            | "114.114.114.114"
            | "2001:4860:4860::8888"
            | "2001:4860:4860::8844"
            | "2606:4700:4700::1111"
            | "2606:4700:4700::1001"
            | "dns.google"
            | "dns.google.com"
            | "cloudflare-dns.com"
            | "one.one.one.one"
            | "dns.quad9.net"
            | "doh.pub"
            | "dns.alidns.com"
    ) {
        return true;
    }
    if let Some(ip) = target_ip {
        let s = ip.to_string();
        if matches!(
            s.as_str(),
            "8.8.8.8"
                | "8.8.4.4"
                | "1.1.1.1"
                | "1.0.0.1"
                | "9.9.9.9"
                | "223.5.5.5"
                | "223.6.6.6"
                | "119.29.29.29"
                | "114.114.114.114"
                | "2001:4860:4860::8888"
                | "2001:4860:4860::8844"
                | "2606:4700:4700::1111"
                | "2606:4700:4700::1001"
        ) {
            return true;
        }
    }
    false
}

/// Major cloud/media/game domains & IP blocks that routinely see heavy legitimate uploads or
/// video-segment fan-out. Intentionally excludes generic reverse-proxy CDNs (e.g. Cloudflare)
/// so CC floods against sites behind Cloudflare are still detected.
fn is_major_benign_target(host: &str, target_ip: Option<IpAddr>) -> bool {
    const SUFFIXES: &[&str] = &[
        "apple.com",
        "icloud.com",
        "icloud-content.com",
        "mzstatic.com",
        "aaplimg.com",
        "google.com",
        "googleapis.com",
        "googlevideo.com",
        "googleusercontent.com",
        "gstatic.com",
        "youtube.com",
        "ytimg.com",
        "ggpht.com",
        "twimg.com",
        "x.com",
        "twitter.com",
        "steampowered.com",
        "steamcommunity.com",
        "steamserver.net",
        "steamstatic.com",
        "valve.net",
        "microsoft.com",
        "windowsupdate.com",
        "live.com",
        "onedrive.com",
        "sharepoint.com",
        "github.com",
        "githubusercontent.com",
        "amazonaws.com",
        "openai.com",
        "chatgpt.com",
        "tiktok.com",
        "tiktokcdn.com",
        "tiktokv.com",
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
        "whatsapp.net",
        "telegram.org",
        "discord.com",
        "discordapp.com",
        "douyinvod.com",
        "douyinstatic.com",
        "zjcdn.com",
        "byteoversea.com",
        "bilibili.com",
        "bilivideo.com",
    ];
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !h.is_empty()
        && SUFFIXES
            .iter()
            .any(|sfx| h == *sfx || (h.len() > sfx.len() && h.ends_with(sfx) && h.as_bytes()[h.len() - sfx.len() - 1] == b'.'))
    {
        return true;
    }
    if let Some(IpAddr::V4(v4)) = target_ip {
        let o = v4.octets();
        // Apple 17.0.0.0/8, Google 142.250/15 & 172.217/16 & 216.58.192/19,
        // Valve/Steam 155.133/16 & 146.66.152/21 & 185.25.180/22 & 45.121.184/22
        if o[0] == 17
            || (o[0] == 142 && (o[1] & 0xfe) == 250)
            || (o[0] == 172 && o[1] == 217)
            || (o[0] == 216 && o[1] == 58 && (o[2] & 0xe0) == 192)
            || (o[0] == 155 && o[1] == 133)
            || (o[0] == 146 && o[1] == 66 && (o[2] & 0xf8) == 152)
            || (o[0] == 185 && o[1] == 25 && (o[2] & 0xfc) == 180)
            || (o[0] == 45 && o[1] == 121 && (o[2] & 0xfc) == 184)
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertSummary {
    pub detected_at_ms: i64,
    pub rule: String,
    pub site: String,
    pub node_id: u32,
    pub uid: u32,
    pub client_ip: String,
    pub target_ip: String,
    pub host: String,
    pub port: u16,
    pub metric_val: u64,
    pub window_sec: u16,
    pub detail: String,
}

impl From<&AnomalyRow> for AlertSummary {
    fn from(a: &AnomalyRow) -> Self {
        Self {
            detected_at_ms: a.detected_at_ms,
            rule: a.rule.to_string(),
            site: a.site.clone(),
            node_id: a.node_id,
            uid: a.uid,
            client_ip: a.client_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            target_ip: a.target_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            host: a.host.clone(),
            port: a.port,
            metric_val: a.metric_val,
            window_sec: a.window_sec,
            detail: a.detail.clone(),
        }
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct CcKey {
    site: Arc<str>,
    uid: u32,
    target: String,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct UserKey {
    site: Arc<str>,
    uid: u32,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct CooldownKey {
    rule: &'static str,
    site: Arc<str>,
    uid: u32,
    target: String,
}

#[derive(Default)]
struct Bucket {
    /// `(conns, down_bytes)` per `(site, uid, target)` for non-benign CC evaluation.
    cc: FxHashMap<CcKey, (u64, u64)>,
    /// Distinct TCP low-downlink `(target, port)` probes per `(site, uid)`.
    scan: FxHashMap<UserKey, FxHashSet<(String, u16)>>,
    /// `(tcp_up, tcp_down, tcp_conns, udp_up, udp_down)` for non-benign upload flood detection.
    traffic: FxHashMap<UserKey, (u64, u64, u64, u64, u64)>,
}

struct WindowState {
    bucket_dur: Duration,
    last_rotate: Instant,
    cursor: usize,
    buckets: Vec<Bucket>,
    cooldowns: FxHashMap<CooldownKey, Instant>,
    recent: VecDeque<AlertSummary>,
}

impl WindowState {
    fn new(window_sec: u64) -> Self {
        let bucket_sec = (window_sec / BUCKETS as u64).max(5);
        Self {
            bucket_dur: Duration::from_secs(bucket_sec),
            last_rotate: Instant::now(),
            cursor: 0,
            buckets: (0..BUCKETS).map(|_| Bucket::default()).collect(),
            cooldowns: FxHashMap::default(),
            recent: VecDeque::with_capacity(RECENT_ALERTS_CAP),
        }
    }

    fn maybe_rotate(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_rotate);
        let steps = (elapsed.as_secs() / self.bucket_dur.as_secs().max(1)) as usize;
        if steps == 0 {
            return;
        }
        let clear_n = steps.min(BUCKETS);
        for _ in 0..clear_n {
            self.cursor = (self.cursor + 1) % BUCKETS;
            self.buckets[self.cursor] = Bucket::default();
        }
        self.last_rotate = now;
        if self.cooldowns.len() > 10_000 {
            self.cooldowns.retain(|_, exp| *exp > now);
        }
    }
}

pub struct AnomalyDetector {
    cfg: AnomalyConfig,
    state: Mutex<WindowState>,
    sink: mpsc::Sender<AnomalyRow>,
}

impl AnomalyDetector {
    pub fn new(cfg: AnomalyConfig, sink: mpsc::Sender<AnomalyRow>) -> Arc<Self> {
        let win = cfg.window_sec.clamp(30, 600);
        Arc::new(Self {
            cfg,
            state: Mutex::new(WindowState::new(win)),
            sink,
        })
    }

    pub fn recent_alerts(&self) -> Vec<AlertSummary> {
        self.state.lock().recent.iter().cloned().collect()
    }

    /// Inspect a batch of ingested records and fire alerts (non-blocking).
    /// Returns the number of newly triggered anomalies.
    pub fn observe(&self, records: &[AuditRecord]) -> u64 {
        if !self.cfg.enable || records.is_empty() {
            return 0;
        }
        let now = Instant::now();
        let cooldown = Duration::from_secs(self.cfg.cooldown_sec.max(30));
        let window_sec = self.cfg.window_sec.clamp(30, 600) as u16;
        let mut fired: Vec<AnomalyRow> = Vec::new();

        {
            let mut st = self.state.lock();
            st.maybe_rotate(now);
            let cur = st.cursor;

            // Track keys touched by this batch so we only aggregate touched keys.
            let mut touched_cc: FxHashMap<CcKey, &AuditRecord> = FxHashMap::default();
            let mut touched_users: FxHashMap<UserKey, &AuditRecord> = FxHashMap::default();

            for r in records {
                if is_public_dns(&r.host, r.target_ip, r.port) {
                    continue;
                }
                let benign = is_major_benign_target(&r.host, r.target_ip);
                let target_label = if !r.host.is_empty() {
                    r.host.clone()
                } else {
                    r.target_ip.map(|ip| ip.to_string()).unwrap_or_default()
                };
                if !benign && !target_label.is_empty() {
                    let cc_key = CcKey {
                        site: r.site.clone(),
                        uid: r.uid,
                        target: target_label.clone(),
                    };
                    let b = &mut st.buckets[cur];
                    if b.cc.len() < MAX_CC_KEYS || b.cc.contains_key(&cc_key) {
                        let e = b.cc.entry(cc_key.clone()).or_insert((0, 0));
                        e.0 = e.0.saturating_add(r.conns.max(1) as u64);
                        e.1 = e.1.saturating_add(r.down);
                        touched_cc.entry(cc_key).or_insert(r);
                    }
                }

                let ukey = UserKey {
                    site: r.site.clone(),
                    uid: r.uid,
                };
                let b = &mut st.buckets[cur];
                // Port/IP scan: TCP-only + low downlink (ignores Steam/game UDP probes & video P2P)
                if self.cfg.scan_target_threshold > 0
                    && r.net == NET_TCP
                    && r.down <= SCAN_PROBE_MAX_DOWN_BYTES
                    && !benign
                    && (b.scan.len() < MAX_SCAN_USERS || b.scan.contains_key(&ukey))
                {
                    let set = b.scan.entry(ukey.clone()).or_default();
                    if set.len() < MAX_SCAN_TARGETS_PER_USER {
                        let dest_key = r
                            .target_ip
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| r.host.clone());
                        set.insert((dest_key, r.port));
                    }
                    touched_users.entry(ukey.clone()).or_insert(r);
                }
                if self.cfg.up_spike_bytes > 0
                    && !benign
                    && (b.traffic.len() < MAX_SCAN_USERS || b.traffic.contains_key(&ukey))
                {
                    let entry = b.traffic.entry(ukey.clone()).or_insert((0, 0, 0, 0, 0));
                    if r.net == NET_UDP {
                        entry.3 = entry.3.saturating_add(r.up);
                        entry.4 = entry.4.saturating_add(r.down);
                    } else {
                        entry.0 = entry.0.saturating_add(r.up);
                        entry.1 = entry.1.saturating_add(r.down);
                        entry.2 = entry.2.saturating_add(r.conns.max(1) as u64);
                    }
                    touched_users.entry(ukey).or_insert(r);
                }
            }

            let ts_ms = now_unix_ms();

            // Evaluate CC flood rule (requires high conn rate AND non-streaming avg downlink)
            if self.cfg.cc_conn_threshold > 0 {
                for (k, sample) in touched_cc {
                    let (mut total_conns, mut total_down) = (0u64, 0u64);
                    for b in &st.buckets {
                        if let Some(&(c, d)) = b.cc.get(&k) {
                            total_conns = total_conns.saturating_add(c);
                            total_down = total_down.saturating_add(d);
                        }
                    }
                    let avg_down = total_down / total_conns.max(1);
                    if total_conns >= self.cfg.cc_conn_threshold && avg_down < CC_MAX_AVG_DOWN_PER_CONN {
                        let ck = CooldownKey {
                            rule: "cc_flood",
                            site: k.site.clone(),
                            uid: k.uid,
                            target: k.target.clone(),
                        };
                        if st.cooldowns.get(&ck).is_none_or(|exp| *exp <= now) {
                            st.cooldowns.insert(ck, now + cooldown);
                            fired.push(AnomalyRow {
                                detected_at_ms: ts_ms,
                                rule: "cc_flood",
                                site: k.site.to_string(),
                                node_id: sample.node_id,
                                uid: k.uid,
                                client_ip: Some(sample.client_ip),
                                target_ip: sample.target_ip,
                                host: k.target.clone(),
                                port: sample.port,
                                metric_val: total_conns,
                                window_sec,
                                detail: format!(
                                    "{}s 内对 {}:{} 发起 {} 次短连接（均下行 {}B，疑似 CC 攻击）",
                                    window_sec, k.target, sample.port, total_conns, avg_down
                                ),
                            });
                        }
                    }
                }
            }

            // Evaluate TCP Port/IP scan and upload flood rules
            for (uk, sample) in touched_users {
                if self.cfg.scan_target_threshold > 0 {
                    let mut merged: FxHashSet<&(String, u16)> = FxHashSet::default();
                    for b in &st.buckets {
                        if let Some(set) = b.scan.get(&uk) {
                            for item in set {
                                merged.insert(item);
                                if merged.len() as u64 >= self.cfg.scan_target_threshold {
                                    break;
                                }
                            }
                        }
                        if merged.len() as u64 >= self.cfg.scan_target_threshold {
                            break;
                        }
                    }
                    let count = merged.len() as u64;
                    if count >= self.cfg.scan_target_threshold {
                        let ck = CooldownKey {
                            rule: "port_scan",
                            site: uk.site.clone(),
                            uid: uk.uid,
                            target: String::new(),
                        };
                        if st.cooldowns.get(&ck).is_none_or(|exp| *exp <= now) {
                            st.cooldowns.insert(ck, now + cooldown);
                            fired.push(AnomalyRow {
                                detected_at_ms: ts_ms,
                                rule: "port_scan",
                                site: uk.site.to_string(),
                                node_id: sample.node_id,
                                uid: uk.uid,
                                client_ip: Some(sample.client_ip),
                                target_ip: sample.target_ip,
                                host: sample.host.clone(),
                                port: sample.port,
                                metric_val: count,
                                window_sec,
                                detail: format!(
                                    "{}s 内发起超过 {} 个不同 TCP 探测目标/端口（疑似扫描）",
                                    window_sec, count
                                ),
                            });
                        }
                    }
                }

                if self.cfg.up_spike_bytes > 0 {
                    let (mut tcp_up, mut tcp_down, mut tcp_conns, mut udp_up, mut udp_down) =
                        (0u64, 0u64, 0u64, 0u64, 0u64);
                    for b in &st.buckets {
                        if let Some(&(tu, td, tc, uu, ud)) = b.traffic.get(&uk) {
                            tcp_up = tcp_up.saturating_add(tu);
                            tcp_down = tcp_down.saturating_add(td);
                            tcp_conns = tcp_conns.saturating_add(tc);
                            udp_up = udp_up.saturating_add(uu);
                            udp_down = udp_down.saturating_add(ud);
                        }
                    }
                    let udp_threshold = self.cfg.up_spike_bytes.min(UDP_FLOOD_MIN_UP_BYTES);
                    let is_udp_flood =
                        udp_up >= udp_threshold && udp_up > udp_down.saturating_mul(5);
                    let is_tcp_flood = tcp_up >= self.cfg.up_spike_bytes
                        && tcp_conns >= TCP_FLOOD_MIN_CONNS
                        && tcp_up > tcp_down.saturating_mul(5);
                    if is_udp_flood || is_tcp_flood {
                        let ck = CooldownKey {
                            rule: "up_spike",
                            site: uk.site.clone(),
                            uid: uk.uid,
                            target: String::new(),
                        };
                        if st.cooldowns.get(&ck).is_none_or(|exp| *exp <= now) {
                            st.cooldowns.insert(ck, now + cooldown);
                            let metric_up = if is_udp_flood { udp_up } else { tcp_up };
                            let mb = metric_up / (1024 * 1024);
                            let detail = if is_udp_flood {
                                format!(
                                    "{}s 内 UDP 异常发包 {} MB（上行远大于下行，疑似 UDP 洪水攻击）",
                                    window_sec, mb
                                )
                            } else {
                                format!(
                                    "{}s 内多连接({})异常上行 {} MB（远高于下行，疑似发包/外传）",
                                    window_sec, tcp_conns, mb
                                )
                            };
                            fired.push(AnomalyRow {
                                detected_at_ms: ts_ms,
                                rule: "up_spike",
                                site: uk.site.to_string(),
                                node_id: sample.node_id,
                                uid: uk.uid,
                                client_ip: Some(sample.client_ip),
                                target_ip: sample.target_ip,
                                host: sample.host.clone(),
                                port: sample.port,
                                metric_val: metric_up,
                                window_sec,
                                detail,
                            });
                        }
                    }
                }
            }

            for a in &fired {
                if st.recent.len() >= RECENT_ALERTS_CAP {
                    st.recent.pop_back();
                }
                st.recent.push_front(AlertSummary::from(a));
            }
        }

        let count = fired.len() as u64;
        for row in fired {
            let _ = self.sink.try_send(row);
        }
        count
    }
}

/// Async webhook + Telegram dispatcher for triggered anomalies.
pub async fn send_external_notifications(
    client: &reqwest::Client,
    cfg: &AnomalyConfig,
    row: &AnomalyRow,
) {
    let summary = AlertSummary::from(row);
    if !cfg.webhook_url.trim().is_empty() {
        if let Err(e) = client
            .post(cfg.webhook_url.trim())
            .json(&summary)
            .send()
            .await
        {
            warn!("anomaly webhook push failed: {e}");
        }
    }
    if !cfg.telegram_bot_token.trim().is_empty() && !cfg.telegram_chat_id.trim().is_empty() {
        let url = format!(
            "https://api.telegram.org/bot{}/sendMessage",
            cfg.telegram_bot_token.trim()
        );
        let text = format!(
            "⚠️ [R2bX 异常告警] {}\n站点: {}\n节点: #{}\n用户 UID: {}\n用户 IP: {}\n目标: {} ({}:{})\n详情: {}",
            row.rule,
            row.site,
            row.node_id,
            row.uid,
            summary.client_ip,
            row.host,
            summary.target_ip,
            row.port,
            row.detail
        );
        if let Err(e) = client
            .post(&url)
            .json(&serde_json::json!({
                "chat_id": cfg.telegram_chat_id.trim(),
                "text": text,
            }))
            .send()
            .await
        {
            warn!("anomaly telegram push failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2bx_common::audit_proto::{NET_TCP, OUT_DIRECT};

    fn make_rec(uid: u32, host: &str, port: u16, conns: u32, up: u64) -> AuditRecord {
        AuditRecord {
            started_at_ms: now_unix_ms(),
            duration_ms: 10,
            site: Arc::from("https://site.test"),
            node_id: 2,
            uid,
            client_ip: "1.2.3.4".parse().unwrap(),
            net: NET_TCP,
            proto: Arc::from("tls"),
            host: host.into(),
            port,
            target_ip: Some("203.0.113.9".parse().unwrap()),
            up,
            down: 10,
            conns,
            out: OUT_DIRECT,
        }
    }

    #[test]
    fn detects_cc_scan_and_respects_cooldown() {
        let (tx, mut rx) = mpsc::channel(16);
        let cfg = AnomalyConfig {
            enable: true,
            window_sec: 60,
            cooldown_sec: 300,
            cc_conn_threshold: 50,
            scan_target_threshold: 5,
            up_spike_bytes: 1000,
            ..AnomalyConfig::default()
        };
        let det = AnomalyDetector::new(cfg, tx);

        // Trigger CC flood via folded record (conns=60, low avg downlink)
        assert_eq!(det.observe(&[make_rec(10, "victim.com", 443, 60, 100)]), 1);
        let a = rx.try_recv().unwrap();
        assert_eq!(a.rule, "cc_flood");
        assert_eq!(a.uid, 10);
        // Second burst within cooldown does not duplicate
        assert_eq!(det.observe(&[make_rec(10, "victim.com", 443, 60, 100)]), 0);

        // Trigger TCP port scan (5 distinct ports, low downlink)
        let scan: Vec<_> = (80..85).map(|p| make_rec(20, "scan.test", p, 1, 10)).collect();
        assert_eq!(det.observe(&scan), 1);
        assert_eq!(rx.try_recv().unwrap().rule, "port_scan");

        // Trigger up_spike via UDP flood
        let mut udp_flood = make_rec(30, "203.0.113.55", 9999, 1, 2000);
        udp_flood.net = NET_UDP;
        assert_eq!(det.observe(&[udp_flood]), 1);
        assert_eq!(rx.try_recv().unwrap().rule, "up_spike");

        // False-positive checks: Steam UDP probes, public DNS, iCloud backup, video streaming must NOT fire
        let steam_udp: Vec<_> = (27015..27025)
            .map(|p| {
                let mut r = make_rec(40, "155.133.252.52", p, 1, 200);
                r.net = NET_UDP;
                r.target_ip = Some("155.133.252.52".parse().unwrap());
                r
            })
            .collect();
        assert_eq!(det.observe(&steam_udp), 0);

        let dns_burst = make_rec(41, "8.8.8.8", 53, 100, 1000);
        assert_eq!(det.observe(&[dns_burst]), 0);

        let icloud_backup = make_rec(42, "uslax2.icloud-content.com", 443, 80, 10_000_000);
        assert_eq!(det.observe(&[icloud_backup]), 0);

        let mut video_stream = make_rec(43, "media.example.org", 443, 80, 1000);
        video_stream.down = 80 * 128 * 1024; // 128 KB/conn -> streaming, not CC
        assert_eq!(det.observe(&[video_stream]), 0);
    }
}

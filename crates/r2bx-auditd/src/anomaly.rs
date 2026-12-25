//! Real-time sliding-window anomaly detector for proactive abuse detection.
//!
//! Runs in-memory on the ingest hot path with strict memory bounds (`MAX_KEYS`),
//! catching:
//! - `cc_flood`: one `(site, uid)` hammering a single target IP/host
//! - `port_scan`: one `(site, uid)` fanning out across many distinct `(target, port)`
//! - `up_spike`: abnormal heavy upload with `up > down * 3` (DDoS/exfil)

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use r2bx_common::audit_proto::{now_unix_ms, AuditRecord};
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
    cc: FxHashMap<CcKey, u64>,
    scan: FxHashMap<UserKey, FxHashSet<(String, u16)>>,
    traffic: FxHashMap<UserKey, (u64, u64)>, // (up, down)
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
                let target_label = if !r.host.is_empty() {
                    r.host.clone()
                } else {
                    r.target_ip.map(|ip| ip.to_string()).unwrap_or_default()
                };
                if !target_label.is_empty() {
                    let cc_key = CcKey {
                        site: r.site.clone(),
                        uid: r.uid,
                        target: target_label.clone(),
                    };
                    let b = &mut st.buckets[cur];
                    if b.cc.len() < MAX_CC_KEYS || b.cc.contains_key(&cc_key) {
                        *b.cc.entry(cc_key.clone()).or_insert(0) += r.conns.max(1) as u64;
                        touched_cc.entry(cc_key).or_insert(r);
                    }
                }

                let ukey = UserKey {
                    site: r.site.clone(),
                    uid: r.uid,
                };
                let b = &mut st.buckets[cur];
                if self.cfg.scan_target_threshold > 0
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
                    && (b.traffic.len() < MAX_SCAN_USERS || b.traffic.contains_key(&ukey))
                {
                    let entry = b.traffic.entry(ukey.clone()).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(r.up);
                    entry.1 = entry.1.saturating_add(r.down);
                    touched_users.entry(ukey).or_insert(r);
                }
            }

            let ts_ms = now_unix_ms();

            // Evaluate CC flood rule
            if self.cfg.cc_conn_threshold > 0 {
                for (k, sample) in touched_cc {
                    let total: u64 = st
                        .buckets
                        .iter()
                        .filter_map(|b| b.cc.get(&k))
                        .copied()
                        .sum();
                    if total >= self.cfg.cc_conn_threshold {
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
                                metric_val: total,
                                window_sec,
                                detail: format!(
                                    "{}s 内对 {}:{} 发起 {} 次连接（疑似 CC 攻击）",
                                    window_sec, k.target, sample.port, total
                                ),
                            });
                        }
                    }
                }
            }

            // Evaluate Port/IP scan and upload spike rules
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
                                    "{}s 内访问超过 {} 个不同目标/端口（疑似扫描）",
                                    window_sec, count
                                ),
                            });
                        }
                    }
                }

                if self.cfg.up_spike_bytes > 0 {
                    let (mut sum_up, mut sum_down) = (0u64, 0u64);
                    for b in &st.buckets {
                        if let Some(&(u, d)) = b.traffic.get(&uk) {
                            sum_up = sum_up.saturating_add(u);
                            sum_down = sum_down.saturating_add(d);
                        }
                    }
                    if sum_up >= self.cfg.up_spike_bytes && sum_up > sum_down.saturating_mul(3) {
                        let ck = CooldownKey {
                            rule: "up_spike",
                            site: uk.site.clone(),
                            uid: uk.uid,
                            target: String::new(),
                        };
                        if st.cooldowns.get(&ck).is_none_or(|exp| *exp <= now) {
                            st.cooldowns.insert(ck, now + cooldown);
                            let mb = sum_up / (1024 * 1024);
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
                                metric_val: sum_up,
                                window_sec,
                                detail: format!(
                                    "{}s 内异常上行 {} MB（远高于下行，疑似发包/外传）",
                                    window_sec, mb
                                ),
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
            target_ip: Some("9.9.9.9".parse().unwrap()),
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

        // Trigger CC flood via folded record (conns=60)
        assert_eq!(det.observe(&[make_rec(10, "victim.com", 443, 60, 100)]), 1);
        let a = rx.try_recv().unwrap();
        assert_eq!(a.rule, "cc_flood");
        assert_eq!(a.uid, 10);
        // Second burst within cooldown does not duplicate
        assert_eq!(det.observe(&[make_rec(10, "victim.com", 443, 60, 100)]), 0);

        // Trigger port scan (5 distinct ports)
        let scan: Vec<_> = (80..85).map(|p| make_rec(20, "scan.test", p, 1, 10)).collect();
        assert_eq!(det.observe(&scan), 1);
        assert_eq!(rx.try_recv().unwrap().rule, "port_scan");

        // Trigger up_spike (2000B up vs 10B down)
        assert_eq!(det.observe(&[make_rec(30, "exfil.test", 443, 1, 2000)]), 1);
        assert_eq!(rx.try_recv().unwrap().rule, "up_spike");
    }
}

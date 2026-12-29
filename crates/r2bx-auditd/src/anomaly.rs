//! Event-time anomaly detection. The live path and historical replay use the same
//! rules. Only the live wrapper writes alerts or feeds the dashboard.

#[path = "anomaly/window.rs"]
mod window;
use window::WindowState;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use r2bx_common::audit_proto::{AuditRecord, now_unix_ms};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::warn;

use crate::config::AnomalyConfig;
use crate::rowbinary::AnomalyRow;

const RECENT_ALERTS_CAP: usize = 200;

/// Ports commonly targeted by masscan/zmap/brute-force scans that generate ISP/DC abuse notices.
/// Excludes ephemeral high ports (>1024) used by BitTorrent/IPFS/P2P unless known abuse-prone services.
fn is_scan_service_port(port: u16) -> bool {
    port <= 1024
        || matches!(
            port,
            1433 | 1521
                | 2082
                | 2083
                | 2222
                | 2375
                | 2376
                | 3128
                | 3306
                | 3389
                | 5432
                | 5900
                | 5901
                | 6379
                | 7001
                | 8000
                | 8080
                | 8081
                | 8443
                | 8888
                | 9000
                | 9200
                | 9300
                | 11211
                | 27017
        )
}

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
        "aliyuncs.com",
        "myqcloud.com",
        "tencent-cloud.net",
        "r2.cloudflarestorage.com",
        "backblazeb2.com",
        "wasabisys.com",
        "dropbox.com",
        "mega.nz",
        "box.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "cursor.com",
        "cursor.sh",
        "tiktok.com",
        "tiktokcdn.com",
        "tiktokv.com",
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
        "facebook.com",
        "whatsapp.net",
        "telegram.org",
        "discord.com",
        "discordapp.com",
        "zoom.us",
        "twitch.tv",
        "netflix.com",
        "nflxvideo.net",
        "spotify.com",
        "douyinvod.com",
        "douyinstatic.com",
        "zjcdn.com",
        "byteoversea.com",
        "bilibili.com",
        "bilivideo.com",
        "qq.com",
        "wechat.com",
    ];
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !h.is_empty()
        && SUFFIXES.iter().any(|sfx| {
            h == *sfx
                || (h.len() > sfx.len()
                    && h.ends_with(sfx)
                    && h.as_bytes()[h.len() - sfx.len() - 1] == b'.')
        })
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

pub struct AnomalyDetector {
    cfg: AnomalyConfig,
    state: Mutex<WindowState>,
    recent: Mutex<VecDeque<AlertSummary>>,
    sink: mpsc::Sender<AnomalyRow>,
}

impl AnomalyDetector {
    pub fn new(mut cfg: AnomalyConfig, sink: mpsc::Sender<AnomalyRow>) -> Arc<Self> {
        cfg.window_sec = cfg.window_sec.clamp(30, 600);
        Arc::new(Self {
            cfg,
            state: Mutex::new(WindowState::default()),
            recent: Mutex::new(VecDeque::with_capacity(RECENT_ALERTS_CAP)),
            sink,
        })
    }

    pub fn recent_alerts(&self) -> Vec<AlertSummary> {
        self.recent.lock().iter().cloned().collect()
    }

    /// Caller supplies both clocks for deterministic replay. No I/O or notifications.
    pub fn observe_at(&self, records: &[AuditRecord], now: Instant, ts_ms: i64) -> Vec<AnomalyRow> {
        if !self.cfg.enable || records.is_empty() {
            return Vec::new();
        }
        self.state.lock().observe(&self.cfg, records, now, ts_ms)
    }

    pub fn observe(&self, records: &[AuditRecord]) -> u64 {
        let rows = self.observe_at(records, Instant::now(), now_unix_ms());
        let count = rows.len() as u64;
        if !rows.is_empty() {
            let mut recent = self.recent.lock();
            for row in rows {
                if recent.len() >= RECENT_ALERTS_CAP {
                    recent.pop_back();
                }
                recent.push_front(AlertSummary::from(&row));
                if let Err(err) = self.sink.try_send(row) {
                    warn!("anomaly sink unavailable: {err}");
                }
            }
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
    if !cfg.webhook_url.trim().is_empty()
        && let Err(e) = client
            .post(cfg.webhook_url.trim())
            .json(&summary)
            .send()
            .await
    {
        warn!("anomaly webhook push failed: {e}");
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
#[path = "anomaly/tests.rs"]
mod tests;

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use reqwest::header::{HeaderMap, HeaderValue, AGE, DATE, IF_NONE_MATCH, USER_AGENT};
use reqwest::{Client as HttpClient, StatusCode};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use r2bx_common::config::ApiConfig;
use r2bx_common::sniffer::BITTORRENT;
use r2bx_common::types::{
    de_null_default, AnyTlsConfig, DynamicSpeedLimit, Hysteria2Config, IPWatch, NodeInfo,
    DnsRule, NodeRules, PanelCertConfig, ProtocolConfig, RealityExtraConfig, RelayRule, SecurityMode,
    SpeedLimitBatch, TlsSettings, UserEgress, UserInfo, UserTraffic, ViolationItem, VlessConfig,
};

use crate::ws::HandshakeResponse;

const DEFAULT_FULL_REFRESH: Duration = Duration::from_secs(300);
const DELTA_FULL_REFRESH: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Default, Clone, Deserialize)]
pub struct AliveMap {
    #[serde(default, deserialize_with = "de_null_default")]
    pub alive: HashMap<i64, usize>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub device_ipv4_prefix: u8,
    #[serde(default, deserialize_with = "de_null_default")]
    pub excess: HashMap<i64, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserListMsgpack {
    // `Option`, not a defaulted Vec: a 200 response without the key (an error or
    // maintenance body) must not be read as "this node has no users", which
    // would disconnect everyone.
    #[serde(default)]
    users: Option<Vec<UserInfo>>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserListJson {
    #[serde(default, deserialize_with = "de_null_default")]
    ver: String,
    #[serde(default, deserialize_with = "de_null_default")]
    delta: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    total: usize,
    /// Seconds between the panel taking this snapshot and answering with it.
    #[serde(default, deserialize_with = "de_null_default")]
    age: u64,
    #[serde(default)]
    users: Option<Vec<UserInfo>>,
    #[serde(default, deserialize_with = "de_null_default")]
    add: Vec<UserInfo>,
    #[serde(default, deserialize_with = "de_null_default")]
    remove: Vec<i64>,
}

#[derive(Debug, Serialize)]
pub struct SpeedAck {
    pub version: String,
    pub revision: u64,
    pub active: usize,
}

/// Only versioned panels receive these fields. The accounting payload always
/// contains all billable bytes, even when a sample excludes a previous retry.
#[derive(Debug, Serialize)]
pub struct SpeedReport<'a> {
    pub speed_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_sample_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_ack: Option<SpeedAck>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub speed_replayed: &'a HashMap<i64, [u64; 2]>,
}

#[derive(Deserialize)]
struct ReportResponse {
    speed_limit: Option<SpeedLimitBatch>,
}

#[derive(Debug, Serialize)]
struct ReportRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    traffic: Option<HashMap<i64, [u64; 2]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alive: Option<&'a HashMap<i64, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    online: Option<&'a HashMap<i64, usize>>,
    #[serde(flatten)]
    speed: Option<SpeedReport<'a>>,
}

#[derive(Debug)]
pub struct UnsupportedReportError;

impl std::fmt::Display for UnsupportedReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v2 report endpoint unsupported")
    }
}
impl std::error::Error for UnsupportedReportError {}

/// The panel (or a gateway in front of it) answered a report with a non-success status.
#[derive(Debug)]
pub struct StatusError(pub StatusCode);

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "panel answered {}", self.0)
    }
}
impl std::error::Error for StatusError {}

/// True when a failed report certainly never reached the panel's accounting: the
/// connection could not be made (dial / DNS / TLS), or a gateway said the upstream
/// was unavailable. Only then is it safe to send the same traffic again.
///
/// Everything else (a timeout after the request went out, a dropped connection,
/// a 500) leaves it unknown whether the panel already booked the traffic. The
/// panel has no de-duplication, and a resend carries the old traffic merged with
/// the new, so retrying an ambiguous failure bills users twice, then three
/// times, for as long as the panel stays slow.
pub fn is_not_delivered(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(se) = cause.downcast_ref::<StatusError>() {
            // 429 rate limited; 502/503 upstream down; 521-523 Cloudflare could not reach the origin.
            return matches!(se.0.as_u16(), 429 | 502 | 503 | 521 | 522 | 523);
        }
        if let Some(re) = cause.downcast_ref::<reqwest::Error>() {
            return re.is_connect();
        }
    }
    false
}

pub enum UserListUpdate {
    Full(Vec<UserInfo>),
    Delta {
        add: Vec<UserInfo>,
        remove: Vec<i64>,
        total: usize,
    },
}

/// A response slower than this says too little about when its `Date` was stamped.
const CLOCK_MAX_ROUND_TRIP: Duration = Duration::from_secs(2);
/// `Date` has one-second resolution and the round trip adds up to another:
/// below this the two clocks count as in step and nothing is corrected.
const CLOCK_DEADBAND_SECS: i64 = 5;
/// A new estimate replaces the current one only when it differs by at least
/// this much, and a second sample agrees with it to within the same margin.
const CLOCK_STEP_SECS: i64 = 2;

/// Panel clock minus this machine's clock, estimated from response `Date`
/// headers. The panel hands out dynamic speed limits with absolute expiry
/// times, so a node whose clock runs ahead would drop them early or outright.
///
/// The header is stamped by whatever answers the node (the panel's web server,
/// or a CDN in front of it), which is assumed to keep the same time as the
/// panel application itself.
#[derive(Default)]
struct ClockSync {
    adopted: i64,
    candidate: Option<i64>,
}

impl ClockSync {
    fn observe(&mut self, sample: i64) -> i64 {
        let target = if sample.abs() < CLOCK_DEADBAND_SECS { 0 } else { sample };
        if (target - self.adopted).abs() < CLOCK_STEP_SECS {
            self.candidate = None;
        } else if self.candidate.is_some_and(|c| (c - target).abs() < CLOCK_STEP_SECS) {
            // One odd header (a proxy's stale copy, a stalled request) must not
            // move every limit on the node: wait for a second matching sample.
            self.adopted = target;
            self.candidate = None;
        } else {
            self.candidate = Some(target);
        }
        self.adopted
    }
}

/// When a request left, on both clocks: the wall clock to compare with `Date`,
/// the monotonic one to time the round trip.
struct ClockProbe {
    wall: SystemTime,
    sent: Instant,
}

impl ClockProbe {
    fn start() -> Self {
        Self { wall: SystemTime::now(), sent: Instant::now() }
    }

    /// Panel clock minus local clock in whole seconds, when this response can tell.
    fn offset(&self, headers: &HeaderMap) -> Option<i64> {
        let round_trip = self.sent.elapsed();
        // `Age` marks a response replayed from a cache: its `Date` is that old.
        if round_trip > CLOCK_MAX_ROUND_TRIP || headers.contains_key(AGE) {
            return None;
        }
        let date = httpdate::parse_http_date(headers.get(DATE)?.to_str().ok()?).ok()?;
        let unix = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs_f64());
        // `Date` is truncated to the second (hence the half), and was stamped
        // somewhere between sending the request and reading the answer.
        let panel = unix(date)? + 0.5;
        let local = unix(self.wall)? + round_trip.as_secs_f64() / 2.0;
        Some((panel - local).round() as i64)
    }
}

/// Per-node HTTP client for Xboard-pro (supports both standalone V1 and machine-mode V2).
pub struct PanelClient {
    http: HttpClient,
    pub api_host: String,
    pub token: String,
    pub node_type: String,
    pub node_id: i64,
    pub machine_id: i64,

    node_etag: String,
    node_body_hash: String,
    user_etag: String,
    user_ver: String,
    last_full_fetch: Option<Instant>,
    user_list_at: Option<Instant>,
    clock: parking_lot::Mutex<ClockSync>,
}

pub(crate) fn build_http_client(send_ip: &str, timeout_secs: u64) -> Result<HttpClient> {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(crate::USER_AGENT));
    let timeout = Duration::from_secs(if timeout_secs == 0 { 15 } else { timeout_secs });
    let mut builder = HttpClient::builder()
        .default_headers(headers)
        .timeout(timeout)
        // Shorter than a report cycle's deadline, so an unreachable panel fails as a
        // connect error (traffic safely kept) and not as an ambiguous timeout.
        .connect_timeout(timeout.min(Duration::from_secs(6)))
        .pool_max_idle_per_host(4);
    if !send_ip.is_empty() {
        if let Ok(ip) = send_ip.parse::<IpAddr>() {
            builder = builder.local_address(ip);
        }
    }
    builder.build().context("build reqwest client")
}

impl PanelClient {
    pub fn new(cfg: &ApiConfig, machine_id: i64) -> Result<Self> {
        let http = build_http_client(&cfg.api_send_ip, cfg.timeout)?;
        Ok(Self {
            http,
            api_host: cfg.api_host.trim_end_matches('/').to_string(),
            token: cfg.key.clone(),
            node_type: cfg.node_type.to_ascii_lowercase(),
            node_id: cfg.node_id,
            machine_id,
            node_etag: String::new(),
            node_body_hash: String::new(),
            user_etag: String::new(),
            user_ver: String::new(),
            last_full_fetch: None,
            user_list_at: None,
            clock: parking_lot::Mutex::new(ClockSync::default()),
        })
    }

    /// Seconds to add to this machine's clock to get the panel's; 0 while the
    /// two agree to within a few seconds or nothing has been measured yet.
    pub fn clock_offset(&self) -> i64 {
        self.clock.lock().adopted
    }

    fn observe_clock(&self, probe: &ClockProbe, headers: &HeaderMap) {
        if let Some(sample) = probe.offset(headers) {
            self.clock.lock().observe(sample);
        }
    }

    fn api_path(&self, v1_path: &str) -> String {
        if self.machine_id <= 0 {
            format!("{}{}", self.api_host, v1_path)
        } else {
            let tail = v1_path.rsplit('/').next().unwrap_or("");
            format!("{}/api/v2/server/{}", self.api_host, tail)
        }
    }

    fn auth_query(&self) -> Vec<(&'static str, String)> {
        if self.machine_id > 0 {
            vec![
                ("machine_id", self.machine_id.to_string()),
                ("node_id", self.node_id.to_string()),
                ("token", self.token.clone()),
            ]
        } else {
            vec![
                ("node_type", self.node_type.clone()),
                ("node_id", self.node_id.to_string()),
                ("token", self.token.clone()),
            ]
        }
    }

    pub fn reset_node_cache(&mut self) {
        self.node_etag.clear();
        self.node_body_hash.clear();
    }

    pub async fn handshake(&self) -> Result<HandshakeResponse> {
        let url = format!("{}/api/v2/server/handshake", self.api_host);
        let resp = self
            .http
            .post(&url)
            .query(&self.auth_query())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(reqwest::Error::without_url)?;
        if !status.is_success() {
            bail!("handshake failed: {status} {}", err_body(&body, &self.token));
        }
        serde_json::from_slice(&body).context("decode handshake response")
    }

    /// Fetch node info. Returns `Ok(None)` when unchanged (304 or identical body hash).
    pub async fn get_node_info(&mut self) -> Result<Option<NodeInfo>> {
        let url = self.api_path("/api/v1/server/UniProxy/config");
        let mut req = self.http.get(&url).query(&self.auth_query());
        if !self.node_etag.is_empty() {
            req = req.header(IF_NONE_MATCH, &self.node_etag);
        }
        let probe = ClockProbe::start();
        let resp = req.send().await.map_err(reqwest::Error::without_url).with_context(|| format!("GET {url}"))?;
        self.observe_clock(&probe, resp.headers());
        if resp.status() == StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let status = resp.status();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp.bytes().await.map_err(reqwest::Error::without_url)?;
        if !status.is_success() {
            bail!("get_node_info failed: {status} {}", err_body(&body, &self.token));
        }
        let hash = hex::encode(Sha256::digest(&body));
        if hash == self.node_body_hash {
            return Ok(None);
        }
        let info = parse_node_info(self.node_id, &self.node_type, &body)?;
        // A failed parse must not commit a validator for a policy we never applied.
        self.node_body_hash = hash;
        self.node_etag = etag;
        Ok(Some(info))
    }

    /// Parse raw JSON config pushed via WebSocket `sync.config`.
    pub fn parse_ws_config(&self, raw: &[u8]) -> Result<NodeInfo> {
        parse_node_info(self.node_id, &self.node_type, raw)
    }

    pub fn reset_user_ver(&mut self) {
        self.user_ver.clear();
        self.user_etag.clear();
    }

    pub fn mark_users_synced(&mut self) {
        self.last_full_fetch = Some(Instant::now());
    }

    /// The moment (on this machine's clock) the last fetched user list describes.
    /// The panel serves a snapshot that can be half a minute old and says how old
    /// (`age`); anything pushed over the WebSocket after this moment is newer
    /// than the list.
    pub fn user_list_at(&self) -> Option<Instant> {
        self.user_list_at
    }

    /// Fetch user list (supports msgpack, ETag 304, and Xboard-pro `ver` delta sync).
    /// Returns `Ok(None)` when unchanged (304). Never keeps a duplicate copy of users in RAM.
    pub async fn get_user_list(&mut self) -> Result<Option<UserListUpdate>> {
        let url = self.api_path("/api/v1/server/UniProxy/user");
        let refresh_window = if self.user_ver.is_empty() {
            DEFAULT_FULL_REFRESH
        } else {
            DELTA_FULL_REFRESH
        };
        let fresh = self
            .last_full_fetch
            .map(|t| t.elapsed() < refresh_window)
            .unwrap_or(false);
        let ver = if fresh && !self.user_ver.is_empty() {
            self.user_ver.clone()
        } else {
            "0".to_string()
        };

        let mut query = self.auth_query();
        query.push(("ver", ver.clone()));
        let mut req = self
            .http
            .get(&url)
            .query(&query)
            .header("X-Response-Format", "msgpack");
        if fresh && !self.user_etag.is_empty() {
            req = req.header(IF_NONE_MATCH, &self.user_etag);
        }

        let probe = ClockProbe::start();
        let sent_at = probe.sent;
        let resp = req.send().await.map_err(reqwest::Error::without_url).with_context(|| format!("GET {url}"))?;
        self.observe_clock(&probe, resp.headers());
        if resp.status() == StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let status = resp.status();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp.bytes().await.map_err(reqwest::Error::without_url)?;
        if !status.is_success() {
            bail!("get_user_list failed: {status} {}", err_body(&body, &self.token));
        }

        if content_type.contains("application/x-msgpack") {
            let parsed: UserListMsgpack =
                rmp_serde::from_slice(&body).context("decode msgpack user list")?;
            drop(body);
            let Some(users) = parsed.users else {
                bail!("user list response has no `users` field");
            };
            self.user_ver.clear();
            self.user_etag = etag;
            self.last_full_fetch = Some(Instant::now());
            self.user_list_at = Some(sent_at);
            return Ok(Some(UserListUpdate::Full(users)));
        }

        let parsed: UserListJson =
            serde_json::from_slice(&body).context("decode json user list")?;
        drop(body);
        self.user_list_at = Some(
            sent_at
                .checked_sub(Duration::from_secs(parsed.age.min(86_400)))
                .unwrap_or(sent_at),
        );
        if parsed.delta {
            if ver == "0" {
                bail!("unexpected delta user list without base version");
            }
            self.user_ver = parsed.ver;
            return Ok(Some(UserListUpdate::Delta {
                add: parsed.add,
                remove: parsed.remove,
                total: parsed.total,
            }));
        }

        let Some(users) = parsed.users else {
            bail!("user list response has no `users` field");
        };
        self.user_ver = parsed.ver;
        self.user_etag = etag;
        self.last_full_fetch = Some(Instant::now());
        Ok(Some(UserListUpdate::Full(users)))
    }

    pub async fn get_user_alive(&self) -> Result<AliveMap> {
        let url = self.api_path("/api/v1/server/UniProxy/alivelist");
        let resp = self
            .http
            .get(&url)
            .query(&self.auth_query())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(reqwest::Error::without_url)?;
        if !status.is_success() {
            bail!("get_user_alive failed: {status}");
        }
        serde_json::from_slice(&body).context("decode alivelist")
    }

    /// Merged V2 report (traffic + alive + active connection counts).
    /// Returns `UnsupportedReportError` on 404/405/501.
    /// With nothing to report it still posts `{}`: the panel refreshes the node's
    /// "last seen" time on this call, and it is the only one an idle node on a
    /// live WebSocket makes.
    pub async fn report_v2(
        &self,
        traffic: &[UserTraffic],
        alive: &HashMap<i64, Vec<String>>,
        online: &HashMap<i64, usize>,
    ) -> Result<()> {
        self.report_v2_with_speed(traffic, alive, online, None).await.map(drop)
    }

    pub async fn report_v2_with_speed(
        &self,
        traffic: &[UserTraffic],
        alive: &HashMap<i64, Vec<String>>,
        online: &HashMap<i64, usize>,
        speed: Option<SpeedReport<'_>>,
    ) -> Result<Option<SpeedLimitBatch>> {
        let traffic_map = if traffic.is_empty() {
            None
        } else {
            let mut m: HashMap<i64, [u64; 2]> = HashMap::with_capacity(traffic.len());
            for t in traffic {
                let entry = m.entry(t.uid).or_insert([0, 0]);
                entry[0] += t.upload;
                entry[1] += t.download;
            }
            Some(m)
        };
        let req = ReportRequest {
            traffic: traffic_map,
            alive: if alive.is_empty() { None } else { Some(alive) },
            online: if online.is_empty() { None } else { Some(online) },
            speed,
        };
        let url = format!("{}/api/v2/server/report", self.api_host);
        let probe = ClockProbe::start();
        let resp = self
            .http
            .post(&url)
            .query(&self.auth_query())
            .json(&req)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("POST {url}"))?;
        // The one call every node makes each push interval, WebSocket or not.
        self.observe_clock(&probe, resp.headers());
        let status = resp.status();
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
        ) {
            return Err(anyhow!(UnsupportedReportError));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow::Error::new(StatusError(status)).context(format!(
                "report_v2 failed: {status} {}",
                err_body(body.as_bytes(), &self.token)
            )));
        }
        // The 2xx status settles billing. A malformed or truncated control
        // response must never become a delivery error and replay these bytes.
        if req.speed.is_none() {
            return Ok(None);
        }
        match resp.json::<ReportResponse>().await {
            Ok(response) => Ok(response.speed_limit),
            Err(e) => {
                tracing::warn!(
                    node_id = self.node_id,
                    "report accepted but speed snapshot unreadable: {}", e.without_url()
                );
                Ok(None)
            }
        }
    }

    pub async fn report_user_traffic_v1(&self, traffic: &[UserTraffic]) -> Result<()> {
        let mut m: HashMap<i64, [u64; 2]> = HashMap::with_capacity(traffic.len());
        for t in traffic {
            let entry = m.entry(t.uid).or_insert([0, 0]);
            entry[0] += t.upload;
            entry[1] += t.download;
        }
        let url = self.api_path("/api/v1/server/UniProxy/push");
        let resp = self
            .http
            .post(&url)
            .query(&self.auth_query())
            .json(&m)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("POST {url}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(anyhow::Error::new(StatusError(status))
                .context(format!("report_user_traffic_v1 failed: {status}")));
        }
        Ok(())
    }

    pub async fn report_online_users_v1(&self, alive: &HashMap<i64, Vec<String>>) -> Result<()> {
        let url = self.api_path("/api/v1/server/UniProxy/alive");
        let resp = self
            .http
            .post(&url)
            .query(&self.auth_query())
            .json(alive)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("POST {url}"))?;
        if !resp.status().is_success() {
            bail!("report_online_users_v1 failed: {}", resp.status());
        }
        Ok(())
    }

    pub async fn report_violations(&self, items: &[ViolationItem]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let url = self.api_path("/api/v1/server/UniProxy/violation");
        let resp = self
            .http
            .post(&url)
            .query(&self.auth_query())
            .json(items)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("POST {url}"))?;
        if !resp.status().is_success() {
            bail!("report_violations failed: {}", resp.status());
        }
        Ok(())
    }
}

fn parse_speed_policy(mut raw: Value) -> Result<DynamicSpeedLimit> {
    // A bad snapshot must not erase the current limits, prevent node startup,
    // or block a valid policy change. The next V2 response can repair it.
    let snapshot = raw.as_object_mut().and_then(|obj| obj.remove("snapshot"));
    let mut cfg: DynamicSpeedLimit = serde_json::from_value(raw)
        .context("invalid dynamic_speed_limit in node config")?;
    if let Some(value) = snapshot.filter(|s| !s.is_null()) {
        match serde_json::from_value::<SpeedLimitBatch>(value) {
            Ok(batch) if batch.full && batch.version == cfg.version => cfg.snapshot = Some(batch),
            _ => tracing::warn!("Ignoring invalid speed snapshot in node config"),
        }
    }
    Ok(cfg)
}

pub fn parse_node_info(node_id: i64, node_type: &str, body: &[u8]) -> Result<NodeInfo> {
    let mut v: Value = serde_json::from_slice(body).context("parse node config json")?;

    // VLESS and AnyTLS are served over plain TCP only. A ws / grpc / xhttp /
    // httpupgrade node used to start as raw TCP anyway: up, but every client
    // failed. Refuse it so the mistake shows in the log.
    if matches!(node_type, "vless" | "anytls") {
        let network = v.get("network").and_then(Value::as_str).unwrap_or("").trim();
        if !matches!(network.to_ascii_lowercase().as_str(), "" | "tcp" | "raw") {
            bail!(
                "{node_type} node {node_id} uses transport {network:?}, which R2bX does not \
                 support (only tcp); set the node's transport to tcp in the panel"
            );
        }
    }

    let server_port = v
        .get("server_port")
        .and_then(|x| x.as_u64())
        .unwrap_or(0) as u16;
    // AnyTLS / Hysteria2: the name a self-signed certificate is issued for
    // (V2bX-pro: `server_name`, else `host`).
    let server_name = ["server_name", "host"]
        .iter()
        .filter_map(|k| v.get(*k).and_then(|x| x.as_str()).map(str::trim))
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();

    let (security, protocol) = match node_type {
        "anytls" => {
            let padding_scheme = v
                .get("padding_scheme")
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let fallback_addr = v
                .get("fallback_addr")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let fallback_port = v
                .get("fallback_port")
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as u16;
            (
                SecurityMode::Tls,
                ProtocolConfig::AnyTls(AnyTlsConfig {
                    padding_scheme,
                    fallback_addr,
                    fallback_port,
                    server_name,
                }),
            )
        }
        "hysteria2" => {
            let ignore_client_bandwidth = v
                .get("ignore_client_bandwidth")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let up_mbps = v.get("up_mbps").and_then(|x| x.as_u64()).unwrap_or(0);
            let down_mbps = v.get("down_mbps").and_then(|x| x.as_u64()).unwrap_or(0);
            let obfs_type = v
                .get("obfs")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let obfs_password = v
                .get("obfs-password")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            (
                SecurityMode::Tls,
                ProtocolConfig::Hysteria2(Hysteria2Config {
                    ignore_client_bandwidth,
                    up_mbps,
                    down_mbps,
                    obfs_type,
                    obfs_password,
                    server_name,
                }),
            )
        }
        "vless" => {
            let tls_val = v.get("tls").and_then(|x| x.as_u64()).unwrap_or(0);
            let sec = match tls_val {
                1 => SecurityMode::Tls,
                2 => SecurityMode::Reality,
                _ => SecurityMode::None,
            };
            let tls_raw = v
                .get("tls_settings")
                .filter(|x| !x.is_null())
                .or_else(|| v.get("tlsSettings"));
            let tls_settings: TlsSettings = tls_raw
                .and_then(|x| serde_json::from_value(x.clone()).ok())
                .unwrap_or_default();
            let reality_config: RealityExtraConfig = v
                .get("reality_config")
                .or_else(|| v.get("realityConfig"))
                .and_then(|x| serde_json::from_value(x.clone()).ok())
                .unwrap_or_default();
            let flow = v
                .get("flow")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let network = v
                .get("network")
                .and_then(|x| x.as_str())
                .unwrap_or("tcp")
                .to_string();
            let net_raw = v
                .get("network_settings")
                .filter(|x| !x.is_null())
                .or_else(|| v.get("networkSettings"));
            let accept_proxy_protocol = net_raw
                .and_then(|x| x.get("acceptProxyProtocol"))
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            (
                sec,
                ProtocolConfig::Vless(VlessConfig {
                    flow,
                    network,
                    tls_settings,
                    reality_config,
                    accept_proxy_protocol,
                }),
            )
        }
        other => bail!("unsupported protocol in rust core: {other}"),
    };

    let mut rules = NodeRules {
        allow_bt: v.get("allow_bt").and_then(|x| x.as_bool()).unwrap_or(false),
        ..NodeRules::default()
    };
    if let Some(routes) = v.get("routes").and_then(|x| x.as_array()) {
        for r in routes {
            let action = r.get("action").and_then(|x| x.as_str()).unwrap_or("");
            let matches = parse_route_matches(r.get("match"));
            match action {
                "block" => {
                    for m in matches {
                        if let Some(proto) = m.strip_prefix("protocol:") {
                            // 节点放行 BT 时，审计规则里的 protocol:bittorrent 也不生效
                            if rules.allow_bt && proto.eq_ignore_ascii_case(BITTORRENT) {
                                continue;
                            }
                            rules.protocol.push(proto.to_string());
                        } else {
                            rules
                                .regexp
                                .push(m.strip_prefix("regexp:").unwrap_or(&m).to_string());
                        }
                    }
                }
                // `match[0] == "main"` carries a raw xray DNS config, which only
                // applies to xray-based nodes.
                "dns" if matches.first().is_some_and(|m| m != "main") => {
                    let server = r
                        .get("action_value")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let id = r.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    if !server.is_empty() {
                        rules.dns.push(DnsRule { id, matches, server });
                    }
                }
                "proxy" => {
                    let outbound = r
                        .get("action_value")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let id = r.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    if !outbound.is_empty() && !matches.is_empty() {
                        rules.relay.push(RelayRule {
                            id,
                            matches,
                            outbound,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    let push_interval = Duration::from_secs(parse_interval(
        v.get("base_config").and_then(|b| b.get("push_interval")),
    ));
    let pull_interval = Duration::from_secs(parse_interval(
        v.get("base_config").and_then(|b| b.get("pull_interval")),
    ));

    let cert_config = v
        .get("cert_config")
        .and_then(|x| serde_json::from_value::<PanelCertConfig>(x.clone()).ok())
        .filter(|c| !c.cert_mode.is_empty() && c.cert_mode != "none");
    let dynamic_speed_limit = v
        .get_mut("dynamic_speed_limit")
        .filter(|x| !x.is_null())
        .map(|x| parse_speed_policy(x.take()))
        .transpose()?;
    let ip_watch = v
        .get("ip_watch")
        .and_then(|x| serde_json::from_value::<IPWatch>(x.clone()).ok());
    let conn_limit = v
        .get("conn_limit")
        .and_then(|x| x.as_u64())
        .map(|n| n as usize);
    // Present but unreadable must not mean "no dedicated IPs": that would send
    // every seat out of the node's own address. Refuse all seats instead.
    let user_egress = v.get("user_egress").filter(|x| !x.is_null()).map(|x| {
        serde_json::from_value::<UserEgress>(x.clone()).unwrap_or_else(|e| {
            tracing::warn!("user_egress is malformed, refusing all dedicated-IP seats: {e}");
            UserEgress {
                outbounds: Vec::new(),
                users: Default::default(),
                strict: true,
            }
        })
    });

    let core_hash = compute_canonical_core_hash(
        node_type,
        server_port,
        security,
        &protocol,
        cert_config.as_ref(),
    );

    Ok(NodeInfo {
        id: node_id,
        node_type: node_type.to_string(),
        server_port,
        security,
        push_interval,
        pull_interval,
        rules,
        cert_config,
        dynamic_speed_limit,
        ip_watch,
        conn_limit,
        user_egress,
        core_hash,
        protocol,
    })
}

/// Hash ONLY the parsed inbound-defining fields so panel metadata/timestamp differences
/// between HTTP `/config` and WS `sync.config` never trigger false-positive inbound rebuilds.
fn compute_canonical_core_hash(
    node_type: &str,
    server_port: u16,
    security: SecurityMode,
    protocol: &ProtocolConfig,
    cert_config: Option<&PanelCertConfig>,
) -> String {
    let canonical = format!("{node_type}|{server_port}|{security:?}|{protocol:?}|{cert_config:?}");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

fn parse_route_matches(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_interval(val: Option<&Value>) -> u64 {
    let secs = match val {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)).unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    };
    // Capped at a day: an absurd value overflows timer arithmetic downstream.
    secs.min(86_400)
}

/// A panel error body for logs: short, and with the node token blanked in case
/// the page echoes the request URL (debug pages do).
pub(crate) fn err_body(body: &[u8], token: &str) -> String {
    let text = String::from_utf8_lossy(body);
    let mut out: String = text.chars().take(200).collect();
    if !token.is_empty() {
        out = out.replace(token, "***");
    }
    out
}

pub fn to_fx_map<V>(m: HashMap<i64, V>) -> FxHashMap<i64, V> {
    m.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tcp_transport_is_accepted_for_vless_and_anytls() {
        let body = |net: &str| format!(r#"{{"server_port": 443, "network": {net}}}"#);
        for ok in ["\"tcp\"", "\"raw\"", "null", "\"\""] {
            assert!(parse_node_info(1, "vless", body(ok).as_bytes()).is_ok(), "{ok}");
        }
        for bad in ["\"ws\"", "\"grpc\"", "\"xhttp\""] {
            let e = parse_node_info(1, "vless", body(bad).as_bytes()).unwrap_err();
            assert!(e.to_string().contains("only tcp"), "{e}");
            assert!(parse_node_info(1, "anytls", body(bad).as_bytes()).is_err());
        }
        assert!(parse_node_info(1, "hysteria2", body("\"ws\"").as_bytes()).is_ok());
    }

    #[test]
    fn allow_bt_node_drops_bittorrent_protocol_block_only() {
        let body = |allow: bool| format!(
            r#"{{"server_port":443,"allow_bt":{allow},"routes":[{{"id":1,"action":"block","match":["protocol:BitTorrent","protocol:quic","(torrent|xunlei)"]}}]}}"#
        );
        let r = parse_node_info(1, "hysteria2", body(true).as_bytes()).unwrap().rules;
        assert!(r.allow_bt);
        assert_eq!(r.protocol, vec!["quic".to_string()]);
        assert_eq!(r.regexp, vec!["(torrent|xunlei)".to_string()]);
        let r = parse_node_info(1, "hysteria2", body(false).as_bytes()).unwrap().rules;
        assert_eq!(r.protocol, vec!["BitTorrent".to_string(), "quic".to_string()]);
    }

    #[test]
    fn err_body_is_short_and_hides_the_token() {
        let body = format!("<html>GET /api?token=s3cr3t-token {}</html>", "x".repeat(1000));
        let out = err_body(body.as_bytes(), "s3cr3t-token");
        assert!(!out.contains("s3cr3t-token"));
        assert!(out.contains("token=***"));
        assert!(out.chars().count() <= 200);
    }

    #[test]
    fn user_list_without_users_key_is_not_an_empty_list() {
        let j: UserListJson = serde_json::from_str(r#"{"message":"maintenance"}"#).unwrap();
        assert!(j.users.is_none(), "must be rejected, not treated as zero users");
        let j: UserListJson = serde_json::from_str(r#"{"users":[]}"#).unwrap();
        assert_eq!(j.users.map(|u| u.len()), Some(0));
    }

    #[test]
    fn malformed_dynamic_policy_must_not_silently_restore_local_defaults() {
        let parse = |cfg| {
            let value = serde_json::json!({"server_port":443, "dynamic_speed_limit":cfg});
            parse_node_info(1, "vless", &serde_json::to_vec(&value).unwrap())
        };
        assert!(parse(Value::Null).unwrap().dynamic_speed_limit.is_none());
        assert!(parse(serde_json::json!({"enable":true,"limit_speed":"broken"})).is_err());
        let off = parse(serde_json::json!({"enable":false})).unwrap();
        assert!(!off.dynamic_speed_limit.unwrap().enable);
        let broken = parse(serde_json::json!({
            "enable":true,"version":"v","snapshot":{"full":true,"version":"v"}
        })).unwrap().dynamic_speed_limit.unwrap();
        assert!(broken.enable && broken.snapshot.is_none());
    }

    fn test_client(port: u16) -> PanelClient {
        let cfg: ApiConfig = serde_json::from_value(serde_json::json!({
            "ApiHost": format!("http://127.0.0.1:{port}"),
            "ApiKey": "k",
            "NodeID": 1,
            "NodeType": "vless",
            "Timeout": 1,
        }))
        .unwrap();
        PanelClient::new(&cfg, 0).unwrap()
    }

    /// One-request HTTP server: answers with `status`, or never answers when `None`.
    /// Returns its port and the request body it received.
    async fn serve_once(status: Option<u16>) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        serve_with_response(status, "").await
    }

    async fn serve_with_response(
        status: Option<u16>,
        response: &'static str,
    ) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        serve_with_headers(status, String::new(), response).await
    }

    /// `headers`: extra response header lines, each ending in `\r\n`.
    async fn serve_with_headers(
        status: Option<u16>,
        headers: String,
        response: &'static str,
    ) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let body = loop {
                let n = sock.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(head_end) = text.find("\r\n\r\n") {
                    let len: usize = text[..head_end]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap_or(0);
                    if text.len() >= head_end + 4 + len {
                        break text[head_end + 4..].to_string();
                    }
                }
                if n == 0 {
                    break String::new();
                }
            };
            let _ = tx.send(body);
            match status {
                Some(code) => {
                    let resp = format!(
                        "HTTP/1.1 {code} X\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{response}",
                        response.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                None => tokio::time::sleep(Duration::from_secs(30)).await,
            }
        });
        (port, rx)
    }

    #[test]
    fn clock_offset_ignores_jitter_and_needs_a_second_matching_sample() {
        let mut clock = ClockSync::default();
        // Second-resolution headers and network delay on a synced machine.
        for sample in [0, 2, -3, 4, -4] {
            assert_eq!(clock.observe(sample), 0);
        }
        // One wild header changes nothing, and neither do two that disagree.
        assert_eq!(clock.observe(900), 0);
        assert_eq!(clock.observe(0), 0);
        assert_eq!(clock.observe(900), 0);
        assert_eq!(clock.observe(-900), 0);
        assert_eq!(clock.observe(-901), -901);
        // Reading the same skew a second apart keeps the adopted value...
        assert_eq!(clock.observe(-900), -901);
        // ...a clock that keeps drifting is followed...
        assert_eq!(clock.observe(-905), -901);
        assert_eq!(clock.observe(-906), -906);
        // ...and one that was fixed goes back to no correction at all.
        assert_eq!(clock.observe(1), -906);
        assert_eq!(clock.observe(-1), 0);
    }

    #[tokio::test]
    async fn report_date_header_measures_the_panel_clock_but_not_from_a_cached_reply() {
        let date = |ahead: bool, secs: u64| {
            let d = Duration::from_secs(secs);
            let now = SystemTime::now();
            format!("date: {}\r\n", httpdate::fmt_http_date(if ahead { now + d } else { now - d }))
        };
        let mut client = test_client(0);
        let mut report = async |headers: String| {
            let (port, _body) = serve_with_headers(Some(200), headers, "").await;
            client.api_host = format!("http://127.0.0.1:{port}");
            client.report_v2(&[], &HashMap::new(), &HashMap::new()).await.unwrap();
            client.clock_offset()
        };
        assert_eq!(report(date(true, 600)).await, 0, "one sample is not enough");
        let offset = report(date(true, 600)).await;
        assert!((598..=602).contains(&offset), "panel is 600 s ahead, measured {offset}");
        // A proxy replaying an hour-old response says nothing about the clock.
        for _ in 0..2 {
            assert_eq!(report(date(false, 3600) + "age: 3600\r\n").await, offset);
        }
        // No `Date` at all: keep what we know.
        assert_eq!(report(String::new()).await, offset);
        assert_eq!(report(date(true, 0)).await, offset);
        assert_eq!(report(date(true, 0)).await, 0);
    }

    #[tokio::test]
    async fn idle_report_still_posts_an_empty_heartbeat() {
        let (port, body) = serve_once(Some(200)).await;
        test_client(port)
            .report_v2(&[], &HashMap::new(), &HashMap::new())
            .await
            .unwrap();
        assert_eq!(body.await.unwrap(), "{}");
    }

    #[tokio::test]
    async fn speed_snapshot_round_trip_keeps_billing_and_sample_separate() {
        let (port, body) = serve_with_response(
            Some(200),
            r#"{"data":true,"speed_limit":{"version":"v","revision":5,"full":true,"users":[{"id":7,"limit_bps":4500000,"expires_at":2000000000,"revision":5}]}}"#,
        ).await;
        let replayed = HashMap::from([(7, [1, 2])]);
        let speed = SpeedReport {
            speed_version: "v",
            speed_sample_ms: Some(12_345),
            speed_ack: Some(SpeedAck { version: "v".into(), revision: 4, active: 2 }),
            speed_replayed: &replayed,
        };
        let result = test_client(port).report_v2_with_speed(
            &[UserTraffic { uid: 7, upload: 11, download: 22 }],
            &HashMap::new(), &HashMap::new(), Some(speed),
        ).await.unwrap().unwrap();
        assert!(result.full);
        assert_eq!(result.revision, 5);
        assert_eq!(result.users[0].limit_bps, 4_500_000);
        assert_eq!(
            serde_json::from_str::<Value>(&body.await.unwrap()).unwrap(),
            serde_json::json!({
                "traffic":{"7":[11,22]}, "speed_replayed":{"7":[1,2]},
                "speed_version":"v", "speed_sample_ms":12345,
                "speed_ack":{"version":"v","revision":4,"active":2}
            })
        );
    }

    #[tokio::test]
    async fn broken_control_body_cannot_retry_an_accepted_traffic_report() {
        for response in [
            "", "not-json", r#"{"data":true}"#,
            r#"{"speed_limit":{"version":"v","revision":2,"full":true}}"#,
        ] {
            let (port, body) = serve_with_response(Some(200), response).await;
            let got = test_client(port).report_v2_with_speed(
                &[UserTraffic { uid: 7, upload: 1, download: 2 }],
                &HashMap::new(), &HashMap::new(),
                Some(SpeedReport {
                    speed_version: "v", speed_sample_ms: None, speed_ack: None,
                    speed_replayed: &HashMap::new(),
                }),
            ).await.unwrap();
            assert!(got.is_none());
            assert_eq!(
                serde_json::from_str::<Value>(&body.await.unwrap()).unwrap(),
                serde_json::json!({"traffic":{"7":[1,2]}, "speed_version":"v"})
            );
        }
    }

    #[tokio::test]
    async fn only_undelivered_reports_may_be_resent() {
        let traffic = [UserTraffic { uid: 7, upload: 1, download: 2 }];
        let alive = HashMap::new();
        let online = HashMap::new();

        // Nothing listening: the request never left.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let e = test_client(port).report_v2(&traffic, &alive, &online).await.unwrap_err();
        assert!(is_not_delivered(&e), "refused connection: {e:#}");

        // Gateway says the panel is down.
        let (port, _b) = serve_once(Some(503)).await;
        let e = test_client(port).report_v2(&traffic, &alive, &online).await.unwrap_err();
        assert!(is_not_delivered(&e), "503: {e:#}");

        // The panel got the request and then failed or went quiet: it may have
        // booked the traffic, so sending it again would bill it twice.
        let (port, _b) = serve_once(Some(500)).await;
        let e = test_client(port).report_v2(&traffic, &alive, &online).await.unwrap_err();
        assert!(!is_not_delivered(&e), "500: {e:#}");

        let (port, body) = serve_once(None).await;
        let e = test_client(port).report_v2(&traffic, &alive, &online).await.unwrap_err();
        assert!(!is_not_delivered(&e), "timeout after send: {e:#}");
        assert_eq!(body.await.unwrap(), r#"{"traffic":{"7":[1,2]}}"#);
    }

    #[test]
    fn absurd_intervals_are_capped() {
        assert_eq!(parse_interval(Some(&serde_json::json!(1e19))), 86_400);
        assert_eq!(parse_interval(Some(&serde_json::json!(u64::MAX))), 86_400);
        assert_eq!(parse_interval(Some(&serde_json::json!("30"))), 30);
    }
}

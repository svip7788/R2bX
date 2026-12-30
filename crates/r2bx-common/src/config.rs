use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use url::Url;

pub const MACHINE_ASSET_DIR: &str = "/etc/R2bX/";
/// Where V2bX-pro keeps machine-mode node certificates (`{prefix}node{id}.crt`).
pub const V2BX_CERT_DIR: &str = "/etc/V2bX/cert/";

/// Taking over a node from V2bX-pro: copy its self-signed certificate rather
/// than issue a new one, so clients that pinned it keep connecting. Only when
/// this node has no certificate of its own yet.
pub fn adopt_v2bx_cert(src_cert: &str, src_key: &str, dst_cert: &str, dst_key: &str) -> bool {
    if Path::new(dst_cert).exists() || Path::new(dst_key).exists() {
        return false;
    }
    let (Ok(cert), Ok(key)) = (fs::read(src_cert), fs::read(src_key)) else {
        return false;
    };
    let write = || -> std::io::Result<()> {
        if let Some(dir) = Path::new(dst_cert).parent() {
            fs::create_dir_all(dir)?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        std::io::Write::write_all(&mut opts.open(dst_key)?, &key)?;
        fs::write(dst_cert, &cert)
    };
    match write() {
        Ok(()) => {
            tracing::info!(from = src_cert, to = dst_cert, "reusing V2bX-pro's certificate for this node");
            true
        }
        Err(e) => {
            let _ = fs::remove_file(dst_key);
            let _ = fs::remove_file(dst_cert);
            tracing::warn!(from = src_cert, "copy V2bX-pro certificate: {e}");
            false
        }
    }
}

static ALLOW_CUSTOM_DNS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `AllowCustomDNS` (V2bX-pro `conf.CustomDNSAllowed`): off by default, every
/// name resolves through the host's resolver (/etc/resolv.conf, where the
/// datacenter's unlock DNS lives) and panel `dns` routes are ignored.
pub fn custom_dns_allowed() -> bool {
    ALLOW_CUSTOM_DNS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_allow_custom_dns(v: bool) {
    ALLOW_CUSTOM_DNS.store(v, std::sync::atomic::Ordering::Relaxed);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conf {
    #[serde(rename = "Log", default)]
    pub log: LogConfig,
    #[serde(rename = "Nodes", default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<NodeConfig>,
    #[serde(rename = "Machine", default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<MachineConfig>,
    #[serde(rename = "Machines", default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<MachineConfig>,
    #[serde(rename = "AllowCustomDNS", default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_custom_dns: bool,
    #[serde(rename = "AccessLog", default, skip_serializing_if = "Option::is_none")]
    pub access_log: Option<AccessLogConfig>,
}

impl Default for Conf {
    fn default() -> Self {
        Self {
            log: LogConfig::default(),
            nodes: Vec::new(),
            machine: None,
            machines: Vec::new(),
            allow_custom_dns: false,
            access_log: None,
        }
    }
}

/// Optional node-side access audit log uploader configuration.
/// Can be set locally in `config.json` (`"AccessLog"`) or pushed dynamically
/// per site via Xboard-pro `Machine` mode (`base_config.access_log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLogConfig {
    #[serde(rename = "Enable", alias = "enable", default)]
    pub enable: bool,
    #[serde(rename = "Endpoints", alias = "endpoints", default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "Token", alias = "token", default)]
    pub token: String,
    #[serde(rename = "AgentName", alias = "agent_name", default)]
    pub agent_name: String,
    #[serde(
        rename = "QueueCapacity",
        alias = "queue_capacity",
        default = "default_audit_queue_capacity"
    )]
    pub queue_capacity: usize,
    #[serde(
        rename = "MaxRetryBytes",
        alias = "max_retry_bytes",
        default = "default_audit_max_retry_bytes"
    )]
    pub max_retry_bytes: usize,
    #[serde(
        rename = "FlushIntervalMs",
        alias = "flush_interval_ms",
        default = "default_audit_flush_ms"
    )]
    pub flush_interval_ms: u64,
    #[serde(
        rename = "MaxBatchSize",
        alias = "max_batch_size",
        default = "default_audit_max_batch"
    )]
    pub max_batch_size: usize,
    #[serde(
        rename = "FoldThreshold",
        alias = "fold_threshold",
        default = "default_audit_fold_threshold"
    )]
    pub fold_threshold: u32,
    #[serde(rename = "IgnoreHosts", alias = "ignore_hosts", default)]
    pub ignore_hosts: Vec<String>,
    #[serde(
        rename = "TimeoutMs",
        alias = "timeout_ms",
        default = "default_audit_timeout_ms"
    )]
    pub timeout_ms: u64,
    #[serde(rename = "AllowInsecureTls", alias = "allow_insecure_tls", default)]
    pub allow_insecure_tls: bool,
}

fn default_audit_queue_capacity() -> usize {
    65_536
}
fn default_audit_max_retry_bytes() -> usize {
    32 * 1024 * 1024
}
fn default_audit_flush_ms() -> u64 {
    3_000
}
fn default_audit_max_batch() -> usize {
    4_096
}
fn default_audit_fold_threshold() -> u32 {
    20
}
fn default_audit_timeout_ms() -> u64 {
    5_000
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            enable: false,
            endpoints: Vec::new(),
            token: String::new(),
            agent_name: String::new(),
            queue_capacity: default_audit_queue_capacity(),
            max_retry_bytes: default_audit_max_retry_bytes(),
            flush_interval_ms: default_audit_flush_ms(),
            max_batch_size: default_audit_max_batch(),
            fold_threshold: default_audit_fold_threshold(),
            ignore_hosts: Vec::new(),
            timeout_ms: default_audit_timeout_ms(),
            allow_insecure_tls: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(rename = "Level", default = "default_log_level")]
    pub level: String,
    #[serde(rename = "Output", default)]
    pub output: String,
}

fn default_log_level() -> String {
    "warning".to_string()
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            output: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineConfig {
    #[serde(rename = "ApiHost", default)]
    pub api_host: String,
    #[serde(rename = "ApiSendIP", default, skip_serializing_if = "String::is_empty")]
    pub api_send_ip: String,
    #[serde(rename = "MachineID", default)]
    pub machine_id: i64,
    #[serde(rename = "Token", default)]
    pub token: String,
    #[serde(rename = "Core", default, skip_serializing_if = "String::is_empty")]
    pub core: String,
    #[serde(rename = "Timeout", default)]
    pub timeout: u64,
    #[serde(rename = "NodeDefaults", default, skip_serializing_if = "Option::is_none")]
    pub node_defaults: Option<serde_json::Value>,
    #[serde(skip)]
    pub cert_prefix: String,
}

impl MachineConfig {
    pub fn enabled(&self) -> bool {
        self.machine_id > 0
    }

    pub fn panel_key(&self) -> String {
        self.api_host.trim().trim_end_matches('/').to_lowercase()
    }

    pub fn panel_slug(&self) -> String {
        let key = self.panel_key();
        let host = Url::parse(&key)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or(key);
        host.chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn build_node_config(&self, node_id: i64, node_type: &str, proxy_protocol: bool) -> Result<NodeConfig> {
        let timeout = if self.timeout == 0 { 30 } else { self.timeout };
        let need_cert = matches!(node_type, "hysteria2" | "anytls");
        let cert_mode = if need_cert { "self" } else { "none" };
        let cert_file = format!("{MACHINE_ASSET_DIR}{}node-{node_id}.crt", self.cert_prefix);
        let key_file = format!("{MACHINE_ASSET_DIR}{}node-{node_id}.key", self.cert_prefix);
        if need_cert {
            let legacy = format!("{V2BX_CERT_DIR}{}node{node_id}", self.cert_prefix);
            adopt_v2bx_cert(&format!("{legacy}.crt"), &format!("{legacy}.key"), &cert_file, &key_file);
        }

        let mut options = NodeOptions {
            listen_ip: "0.0.0.0".to_string(),
            send_ip: "0.0.0.0".to_string(),
            enable_proxy_protocol: proxy_protocol,
            cert_config: CertConfig {
                cert_mode: cert_mode.to_string(),
                cert_domain: String::new(),
                cert_file,
                key_file,
                ..CertConfig::default()
            },
            ..NodeOptions::default()
        };

        if let Some(defaults) = &self.node_defaults {
            if let Ok(mut base) = serde_json::to_value(&options) {
                merge_json(&mut base, defaults);
                if let Ok(merged) = serde_json::from_value::<NodeOptions>(base) {
                    options = merged;
                }
            }
        }
        if proxy_protocol {
            options.enable_proxy_protocol = true;
        }

        Ok(NodeConfig {
            api: ApiConfig {
                api_host: self.api_host.trim_end_matches('/').to_string(),
                api_send_ip: self.api_send_ip.clone(),
                key: self.token.clone(),
                node_id,
                node_type: node_type.to_string(),
                timeout,
            },
            options,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    #[serde(flatten)]
    pub api: ApiConfig,
    #[serde(flatten)]
    pub options: NodeOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    #[serde(rename = "ApiHost", default)]
    pub api_host: String,
    #[serde(rename = "ApiSendIP", default)]
    pub api_send_ip: String,
    #[serde(rename = "ApiKey", default)]
    pub key: String,
    #[serde(rename = "NodeID", default)]
    pub node_id: i64,
    #[serde(rename = "NodeType", default)]
    pub node_type: String,
    #[serde(rename = "Timeout", default = "default_timeout")]
    pub timeout: u64,
}

fn default_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeOptions {
    #[serde(rename = "ListenIP", default = "default_listen_ip")]
    pub listen_ip: String,
    #[serde(rename = "SendIP", default = "default_listen_ip")]
    pub send_ip: String,
    #[serde(rename = "DeviceOnlineMinTraffic", default = "default_device_online_min")]
    pub device_online_min_traffic: i64,
    /// V2bX-pro spells it `ReportMinTraffic`.
    #[serde(rename = "MinReportTraffic", alias = "ReportMinTraffic", default)]
    pub min_report_traffic: i64,
    #[serde(rename = "EnableProxyProtocol", default)]
    pub enable_proxy_protocol: bool,
    #[serde(rename = "DisableSniffing", default)]
    pub disable_sniffing: bool,
    #[serde(rename = "DNSType", default = "default_dns_type")]
    pub dns_type: String,
    /// Let users reach loopback / LAN / link-local (cloud metadata) addresses
    /// through this node. Off by default: otherwise any user can talk to
    /// services bound to 127.0.0.1 on the node or to the provider's metadata API.
    #[serde(rename = "AllowPrivateOutbound", default)]
    pub allow_private_outbound: bool,
    /// Relay QUIC (UDP 443) to IP targets. Off by default: exit-node DNS unlock
    /// SNI proxies do not speak QUIC, and modern browsers send GREASE ECH on
    /// every handshake (which cannot be distinguished from real ECH and thus
    /// cannot re-address by SNI). Rejecting IP-addressed QUIC with a GREASE
    /// Version Negotiation sends clients straight to TCP in 1 RTT with no
    /// timeout stall, while domain-addressed QUIC (FakeDNS / system proxy) is
    /// still resolved via the node's DNS and probed per target IP. Set `true`
    /// to allow IP-addressed QUIC (plain-SNI flows route by SNI; ECH/GREASE-ECH
    /// flows keep the client IP with deny-only outer SNI checks).
    #[serde(rename = "AllowQUIC", default = "default_allow_quic")]
    pub allow_quic: bool,
    #[serde(rename = "LimitConfig", default)]
    pub limit_config: LimitConfig,
    #[serde(rename = "CertConfig", default)]
    pub cert_config: CertConfig,
}

fn default_listen_ip() -> String {
    "0.0.0.0".to_string()
}

fn default_device_online_min() -> i64 {
    200
}

fn default_allow_quic() -> bool {
    false
}

fn default_dns_type() -> String {
    "ForceIPv4".to_string()
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            listen_ip: default_listen_ip(),
            send_ip: default_listen_ip(),
            device_online_min_traffic: default_device_online_min(),
            min_report_traffic: 0,
            enable_proxy_protocol: false,
            disable_sniffing: false,
            dns_type: default_dns_type(),
            allow_private_outbound: false,
            allow_quic: default_allow_quic(),
            limit_config: LimitConfig::default(),
            cert_config: CertConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LimitConfig {
    #[serde(rename = "EnableDynamicSpeedLimit", default)]
    pub enable_dynamic_speed_limit: bool,
    #[serde(rename = "DynamicSpeedLimitConfig", default)]
    pub dynamic_speed_limit_config: DynamicSpeedLimitConfig,
    #[serde(rename = "SpeedLimit", default)]
    pub speed_limit: u64,
    #[serde(rename = "ConnLimit", default)]
    pub conn_limit: usize,
    #[serde(rename = "BTBanMinutes", default)]
    pub bt_ban_minutes: u64,
}

/// Node-local dynamic speed limit, used when the panel sends none (V2bX-pro
/// `DynamicSpeedLimitConfig`; zero fields take its defaults).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicSpeedLimitConfig {
    /// Time periods (UTC+8), e.g. `"20:00-24:00,00:00-02:00"`; empty = all day.
    #[serde(rename = "DyLimitDuration", default)]
    pub duration: String,
    /// Averaging window in seconds (default 60).
    #[serde(rename = "DyLimitTriggerTime", default)]
    pub trigger_time: u64,
    /// Trigger threshold in Mbps (default 100).
    #[serde(rename = "DyLimitTriggerSpeed", default)]
    pub trigger_speed: u64,
    /// Limit applied once triggered, in Mbps (default 30).
    #[serde(rename = "DyLimitSpeed", default)]
    pub limit_speed: u64,
    /// How long the limit lasts, in seconds (default 600).
    #[serde(rename = "DyLimitTime", default)]
    pub limit_time: u64,
    /// Whitelisted user IDs, comma separated.
    #[serde(rename = "DyLimitWhiteUserID", default)]
    pub white_user_ids: String,
}

impl LimitConfig {
    /// The local dynamic speed limit in the panel's shape, if turned on.
    pub fn local_dynamic(&self) -> Option<crate::types::DynamicSpeedLimit> {
        let c = &self.dynamic_speed_limit_config;
        self.enable_dynamic_speed_limit.then(|| crate::types::DynamicSpeedLimit {
            enable: true,
            periods: c.duration.clone(),
            trigger_time: c.trigger_time,
            trigger_speed: c.trigger_speed,
            limit_speed: c.limit_speed,
            limit_time: c.limit_time,
            white_user_ids: c.white_user_ids.clone(),
            global: false,
            ..Default::default()
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CertConfig {
    #[serde(rename = "CertMode", default = "default_cert_mode")]
    pub cert_mode: String,
    #[serde(rename = "RejectUnknownSni", default)]
    pub reject_unknown_sni: bool,
    #[serde(rename = "CertDomain", default = "default_cert_domain")]
    pub cert_domain: String,
    #[serde(rename = "CertFile", default)]
    pub cert_file: String,
    #[serde(rename = "KeyFile", default)]
    pub key_file: String,
    #[serde(rename = "Email", default)]
    pub email: String,
    #[serde(rename = "Provider", default)]
    pub provider: String,
}

fn default_cert_mode() -> String {
    "none".to_string()
}

/// Empty: a self-signed certificate is issued for the panel's `server_name`
/// (else `host`, else `localhost`), as V2bX-pro does.
fn default_cert_domain() -> String {
    String::new()
}

impl Conf {
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("read config file {}", path.as_ref().display()))?;
        Self::parse(&raw).with_context(|| format!("parse config file {}", path.as_ref().display()))
    }

    /// Parse a config file's text, accepting V2bX-pro's node layouts too:
    /// `Include` (a local file holding the node), nested `ApiConfig` / `Options`
    /// blocks, and `NodeID` as a list or a `"1,2"` string (one node per ID).
    pub fn parse(raw: &str) -> Result<Self> {
        let mut v: serde_json::Value = serde_json::from_str(&strip_json_comments(raw))?;
        if let Some(nodes) = v.get_mut("Nodes").and_then(|n| n.as_array_mut()) {
            let mut out = Vec::with_capacity(nodes.len());
            for (i, node) in std::mem::take(nodes).into_iter().enumerate() {
                out.extend(expand_legacy_node(node).with_context(|| format!("Nodes[{i}]"))?);
            }
            *nodes = out;
        }
        Ok(serde_json::from_value(v)?)
    }

    /// Return all enabled machine configs, deduplicated by normalized APIHost.
    pub fn enabled_machines(&self) -> Vec<MachineConfig> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut add = |m: &MachineConfig, extra: bool| {
            if !m.enabled() {
                return;
            }
            let key = m.panel_key();
            if !seen.insert(key) {
                return;
            }
            let mut m = m.clone();
            if extra {
                m.cert_prefix = format!("{}-", m.panel_slug());
            }
            out.push(m);
        };
        if let Some(m) = &self.machine {
            add(m, false);
        }
        for m in &self.machines {
            add(m, true);
        }
        out
    }
}

/// One V2bX-pro style node entry → R2bX's flat node entries.
fn expand_legacy_node(mut node: serde_json::Value) -> Result<Vec<serde_json::Value>> {
    use serde_json::Value;
    if let Some(inc) = node.get("Include").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        let inc = inc.trim().to_string();
        anyhow::ensure!(
            !inc.starts_with("http://") && !inc.starts_with("https://"),
            "Include from a URL is not supported; download {inc} and include the local file"
        );
        let raw = fs::read_to_string(&inc).with_context(|| format!("read Include file {inc}"))?;
        node = serde_json::from_str(&strip_json_comments(&raw))
            .with_context(|| format!("parse Include file {inc}"))?;
    }
    let Value::Object(mut map) = node else {
        anyhow::bail!("a node must be a JSON object");
    };
    // V2bX-pro: a nested block, when present, is used instead of the top level.
    for block in ["ApiConfig", "Options"] {
        if let Some(Value::Object(inner)) = map.remove(block) {
            map.extend(inner);
        }
    }
    let ids = match map.get("NodeID") {
        None | Some(Value::Null) => return Ok(vec![Value::Object(map)]),
        Some(id) => node_ids(id)?,
    };
    if ids.len() == 1 {
        map.insert("NodeID".into(), ids[0].into());
        return Ok(vec![Value::Object(map)]);
    }
    Ok(ids
        .into_iter()
        .map(|id| {
            let mut m = map.clone();
            m.insert("NodeID".into(), id.into());
            Value::Object(m)
        })
        .collect())
}

/// `NodeID` as a number, a `"1,2"` string or a list of either.
fn node_ids(v: &serde_json::Value) -> Result<Vec<i64>> {
    use serde_json::Value;
    let mut ids = Vec::new();
    fn collect(v: &Value, ids: &mut Vec<i64>) -> Result<()> {
        match v {
            Value::Number(n) => ids.push(n.as_i64().with_context(|| format!("bad NodeID {n}"))?),
            Value::String(s) => {
                for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    ids.push(part.parse().with_context(|| format!("bad NodeID {part:?}"))?);
                }
            }
            Value::Array(a) => {
                for x in a {
                    collect(x, ids)?;
                }
            }
            other => anyhow::bail!("unsupported NodeID {other}"),
        }
        Ok(())
    }
    collect(v, &mut ids)?;
    let mut seen = HashSet::new();
    for &id in &ids {
        anyhow::ensure!(id > 0, "invalid NodeID {id}");
        anyhow::ensure!(seen.insert(id), "duplicate NodeID {id}");
    }
    anyhow::ensure!(!ids.is_empty(), "empty NodeID");
    Ok(ids)
}

/// Supported Rust-engine protocols (strictly AnyTLS, Hysteria2, VLESS).
pub fn normalize_supported_node_type(t: &str) -> Option<&'static str> {
    match t.trim().to_ascii_lowercase().as_str() {
        "anytls" => Some("anytls"),
        "hysteria2" => Some("hysteria2"),
        "vless" => Some("vless"),
        _ => None,
    }
}

fn merge_json(dst: &mut serde_json::Value, src: &serde_json::Value) {
    match (dst, src) {
        (serde_json::Value::Object(d), serde_json::Value::Object(s)) => {
            for (k, v) in s {
                if let Some(dv) = d.get_mut(k) {
                    merge_json(dv, v);
                } else {
                    d.insert(k.clone(), v.clone());
                }
            }
        }
        (d, s) => *d = s.clone(),
    }
}

/// Strip `//` and `/* */` comments and trailing commas for JSON5 compatibility.
///
/// Works on bytes and only ever drops ASCII, so multi-byte UTF-8 inside strings
/// (Chinese remarks, node names) passes through intact.
pub fn strip_json_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
        } else if b == b'"' {
            in_str = true;
            out.push(b);
            i += 1;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if b == b',' {
            // Trailing comma before `}` / `]` (comments already gone to the left;
            // look past whitespace and comments to the right).
            let mut k = i + 1;
            loop {
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if bytes.get(k) == Some(&b'/') && bytes.get(k + 1) == Some(&b'/') {
                    while k < bytes.len() && bytes[k] != b'\n' {
                        k += 1;
                    }
                } else if bytes.get(k) == Some(&b'/') && bytes.get(k + 1) == Some(&b'*') {
                    k += 2;
                    while k + 1 < bytes.len() && !(bytes[k] == b'*' && bytes[k + 1] == b'/') {
                        k += 1;
                    }
                    k = (k + 2).min(bytes.len());
                } else {
                    break;
                }
            }
            if !matches!(bytes.get(k), Some(b'}') | Some(b']')) {
                out.push(b',');
            }
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    // Only ASCII bytes outside strings were dropped, so this stays valid UTF-8.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_to_ip_is_rejected_unless_turned_on() {
        let o: NodeOptions = serde_json::from_str("{}").unwrap();
        assert!(!o.allow_quic);
        assert!(!NodeOptions::default().allow_quic);
        let o: NodeOptions = serde_json::from_str(r#"{"AllowQUIC": false}"#).unwrap();
        assert!(!o.allow_quic);
        let o: NodeOptions = serde_json::from_str(r#"{"AllowQUIC": true}"#).unwrap();
        assert!(o.allow_quic);
    }

    #[test]
    fn v2bx_pro_certificate_is_adopted_once() {
        let d = std::env::temp_dir().join(format!("r2bx-adopt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("v2bx")).unwrap();
        let p = |s: &str| d.join(s).to_string_lossy().into_owned();
        fs::write(p("v2bx/node3.crt"), "CERT").unwrap();
        fs::write(p("v2bx/node3.key"), "KEY").unwrap();
        assert!(adopt_v2bx_cert(&p("v2bx/node3.crt"), &p("v2bx/node3.key"), &p("r/node-3.crt"), &p("r/node-3.key")));
        assert_eq!(fs::read_to_string(p("r/node-3.key")).unwrap(), "KEY");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(p("r/node-3.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Never over a certificate R2bX already serves.
        fs::write(p("v2bx/node3.crt"), "NEWER").unwrap();
        assert!(!adopt_v2bx_cert(&p("v2bx/node3.crt"), &p("v2bx/node3.key"), &p("r/node-3.crt"), &p("r/node-3.key")));
        assert_eq!(fs::read_to_string(p("r/node-3.crt")).unwrap(), "CERT");
        // Nothing to adopt.
        assert!(!adopt_v2bx_cert(&p("v2bx/node4.crt"), &p("v2bx/node4.key"), &p("r/node-4.crt"), &p("r/node-4.key")));
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn v2bx_pro_node_layouts_are_accepted() {
        let raw = r#"{"Nodes": [
            {"ApiHost": "http://p", "ApiKey": "k", "NodeType": "vless", "NodeID": "3, 5",
             "ReportMinTraffic": 7},
            {"ApiConfig": {"ApiHost": "http://p", "ApiKey": "k", "NodeType": "anytls", "NodeID": [8]},
             "Options": {"ListenIP": "::", "DeviceOnlineMinTraffic": 50}},
            {"ApiHost": "http://p", "ApiKey": "k", "NodeType": "hysteria2", "NodeID": 9},
        ]}"#;
        let c = Conf::parse(raw).unwrap();
        let ids: Vec<_> = c.nodes.iter().map(|n| (n.api.node_id, n.api.node_type.as_str())).collect();
        assert_eq!(ids, [(3, "vless"), (5, "vless"), (8, "anytls"), (9, "hysteria2")]);
        assert_eq!(c.nodes[1].options.min_report_traffic, 7);
        assert_eq!(c.nodes[2].options.listen_ip, "::");
        assert_eq!(c.nodes[2].options.device_online_min_traffic, 50);
        assert!(Conf::parse(r#"{"Nodes": [{"NodeID": "1,1"}]}"#).is_err());
        assert!(Conf::parse(r#"{"Nodes": [{"NodeID": [0]}]}"#).is_err());
    }

    #[test]
    fn local_dynamic_speed_limit_uses_v2bx_pro_keys() {
        let l: LimitConfig = serde_json::from_str(
            r#"{"EnableDynamicSpeedLimit": true, "DynamicSpeedLimitConfig": {
                "DyLimitDuration": "20:00-24:00", "DyLimitTriggerSpeed": 80,
                "DyLimitSpeed": 20, "DyLimitWhiteUserID": "1,2"}}"#,
        )
        .unwrap();
        let d = l.local_dynamic().unwrap();
        assert!(d.enable && !d.global);
        assert_eq!((d.periods.as_str(), d.trigger_speed, d.limit_speed), ("20:00-24:00", 80, 20));
        assert_eq!(d.white_user_ids, "1,2");
        assert!(LimitConfig::default().local_dynamic().is_none());
    }

    #[test]
    fn comment_stripping_keeps_utf8_and_slashes_in_strings() {
        let raw = "{\"Name\": \"香港节点 // 不是注释\", /* c */ \"Url\": \"http://a/b\", // x\n \"E\": \"\\\"q\\\"\",\n // tail\n}";
        let v: serde_json::Value = serde_json::from_str(&strip_json_comments(raw)).unwrap();
        assert_eq!(v["Name"], "香港节点 // 不是注释");
        assert_eq!(v["Url"], "http://a/b");
        assert_eq!(v["E"], "\"q\"");
    }

    #[test]
    fn json5_comments_and_trailing_comma() {
        let raw = r#"{
            // comment
            "Log": { "Level": "error", /* inline */ },
            "Machine": { "ApiHost": "https://example.com/a//b", "MachineID": 1, "Token": "abc", },
        }"#;
        let cleaned = strip_json_comments(raw);
        let c: Conf = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(c.log.level, "error");
        assert_eq!(c.machine.unwrap().api_host, "https://example.com/a//b");
    }
}

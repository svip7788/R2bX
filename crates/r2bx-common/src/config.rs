use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use url::Url;

pub const MACHINE_ASSET_DIR: &str = "/etc/R2bX/";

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
}

impl Default for Conf {
    fn default() -> Self {
        Self {
            log: LogConfig::default(),
            nodes: Vec::new(),
            machine: None,
            machines: Vec::new(),
            allow_custom_dns: false,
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

        let mut options = NodeOptions {
            listen_ip: "0.0.0.0".to_string(),
            send_ip: "0.0.0.0".to_string(),
            enable_proxy_protocol: proxy_protocol,
            cert_config: CertConfig {
                cert_mode: cert_mode.to_string(),
                cert_domain: "localhost".to_string(),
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
    #[serde(rename = "MinReportTraffic", default)]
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
    /// Relay QUIC (UDP 443) to IP targets. On by default: blocking it made
    /// every TUN-mode client wait out its QUIC attempt before falling back to
    /// TCP (slow video starts, speed tests that never ramp up). Off, a client
    /// that resolved the name with its own DNS cannot bypass the node's (unlock)
    /// DNS over QUIC; it falls back to TCP, whose TLS SNI is resolved on the node.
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
    true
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicSpeedLimitConfig {
    #[serde(rename = "Periodic", default)]
    pub periodic: u64,
    #[serde(rename = "Traffic", default)]
    pub traffic: u64,
    #[serde(rename = "SpeedLimit", default)]
    pub speed_limit: u64,
    #[serde(rename = "ExpireTime", default)]
    pub expire_time: u64,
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

fn default_cert_domain() -> String {
    "node1.test.com".to_string()
}

impl Conf {
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("read config file {}", path.as_ref().display()))?;
        let cleaned = strip_json_comments(&raw);
        let conf: Conf = serde_json::from_str(&cleaned)
            .with_context(|| format!("parse config file {}", path.as_ref().display()))?;
        Ok(conf)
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
pub fn strip_json_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let c = bytes[i] as char;
            out.push(c);
            if c == '\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    // Strip trailing commas before `}` or `]`.
    let ob = out.as_bytes();
    let mut clean = String::with_capacity(out.len());
    let mut j = 0;
    in_str = false;
    while j < ob.len() {
        if in_str {
            clean.push(ob[j] as char);
            if ob[j] == b'\\' && j + 1 < ob.len() {
                j += 1;
                clean.push(ob[j] as char);
            } else if ob[j] == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if ob[j] == b'"' {
            in_str = true;
            clean.push('"');
            j += 1;
        } else if ob[j] == b',' {
            let mut k = j + 1;
            while k < ob.len() && ob[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < ob.len() && (ob[k] == b'}' || ob[k] == b']') {
                j += 1;
                continue;
            }
            clean.push(',');
            j += 1;
        } else {
            clean.push(ob[j] as char);
            j += 1;
        }
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_is_allowed_unless_turned_off() {
        let o: NodeOptions = serde_json::from_str("{}").unwrap();
        assert!(o.allow_quic);
        assert!(NodeOptions::default().allow_quic);
        let o: NodeOptions = serde_json::from_str(r#"{"AllowQUIC": false}"#).unwrap();
        assert!(!o.allow_quic);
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

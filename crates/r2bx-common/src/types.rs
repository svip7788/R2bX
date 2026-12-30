use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    None,
    Tls,
    Reality,
}

pub fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub uuid: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub speed_limit: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub device_limit: usize,
    #[serde(default, deserialize_with = "de_null_default")]
    pub conn_limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserTraffic {
    pub uid: i64,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlineUser {
    pub uid: i64,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViolationItem {
    pub uid: i64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    pub target: String,
    pub detail: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelCertConfig {
    #[serde(default, deserialize_with = "de_null_default")]
    pub cert_mode: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub cert_file: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub key_file: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub cert_domain: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub provider: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub email: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub reject_unknown_sni: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicSpeedLimit {
    #[serde(default, deserialize_with = "de_null_default")]
    pub enable: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub periods: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub trigger_time: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub trigger_speed: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_speed: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_time: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub white_user_ids: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub global: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SpeedLimitBatch>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub exempt_uid_from: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedLimitBatch {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub full: bool,
    // A malformed full snapshot must never be treated as an empty list.
    pub users: Vec<SpeedLimitItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedLimitItem {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_speed: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_time: i64,
    // On a versioned panel only an explicit 0/0 pair lifts a limit. Keep
    // missing fields distinguishable from that pair for legacy messages.
    #[serde(default = "missing_limit_bps")]
    pub limit_bps: u64,
    #[serde(default = "missing_expiry")]
    pub expires_at: i64,
    #[serde(default)]
    pub revision: u64,
}

fn missing_limit_bps() -> u64 {
    u64::MAX
}

fn missing_expiry() -> i64 {
    -1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IPWatch {
    #[serde(default, deserialize_with = "de_null_default")]
    pub enable: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub targets: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub threshold: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressOutbound {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub outbound: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEgress {
    #[serde(default, deserialize_with = "de_null_default")]
    pub outbounds: Vec<EgressOutbound>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: HashMap<String, i64>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub strict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRule {
    pub id: i64,
    pub matches: Vec<String>,
    pub outbound: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeRules {
    pub allow_bt: bool,
    pub regexp: Vec<String>,
    pub protocol: Vec<String>,
    pub relay: Vec<RelayRule>,
    pub dns: Vec<DnsRule>,
}

/// Panel route `action: dns`: names matching `matches` resolve through `server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRule {
    pub id: i64,
    pub matches: Vec<String>,
    pub server: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsSettings {
    #[serde(default, deserialize_with = "de_null_default")]
    pub server_name: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub dest: String,
    #[serde(default, deserialize_with = "de_string_or_int")]
    pub server_port: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub short_id: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub private_key: String,
    #[serde(rename = "mldsa65Seed", default, deserialize_with = "de_null_default")]
    pub mldsa65_seed: String,
    #[serde(default, deserialize_with = "de_u64_or_string")]
    pub xver: u64,
}

#[derive(Debug, Clone)]
pub struct AnyTlsConfig {
    pub padding_scheme: Vec<String>,
    pub fallback_addr: String,
    pub fallback_port: u16,
    pub server_name: String,
}

impl AnyTlsConfig {
    pub fn has_fallback(&self) -> bool {
        !self.fallback_addr.is_empty() && self.fallback_port > 0
    }
}

#[derive(Debug, Clone)]
pub struct Hysteria2Config {
    pub ignore_client_bandwidth: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub obfs_type: String,
    pub obfs_password: String,
    pub server_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealityExtraConfig {
    #[serde(rename = "Xver", alias = "xver", default, deserialize_with = "de_u64_or_string")]
    pub xver: u64,
    #[serde(rename = "MinClientVer", alias = "min_client_ver", default)]
    pub min_client_ver: String,
    #[serde(rename = "MaxClientVer", alias = "max_client_ver", default)]
    pub max_client_ver: String,
    #[serde(rename = "MaxTimeDiff", alias = "max_time_diff", default)]
    pub max_time_diff: String,
}

#[derive(Debug, Clone)]
pub struct VlessConfig {
    pub flow: String,
    pub network: String,
    pub tls_settings: TlsSettings,
    pub reality_config: RealityExtraConfig,
    pub accept_proxy_protocol: bool,
}

#[derive(Debug, Clone)]
pub enum ProtocolConfig {
    AnyTls(AnyTlsConfig),
    Hysteria2(Hysteria2Config),
    Vless(VlessConfig),
}

#[derive(Debug, Clone)]
pub struct NodeInfo {
    pub id: i64,
    pub node_type: String,
    pub server_port: u16,
    pub security: SecurityMode,
    pub push_interval: Duration,
    pub pull_interval: Duration,
    pub rules: NodeRules,
    pub cert_config: Option<PanelCertConfig>,
    pub dynamic_speed_limit: Option<DynamicSpeedLimit>,
    pub ip_watch: Option<IPWatch>,
    pub conn_limit: Option<usize>,
    pub user_egress: Option<UserEgress>,
    pub core_hash: String,
    pub protocol: ProtocolConfig,
}

impl NodeInfo {
    /// The name clients ask for (panel `server_name`, else `host`): what a
    /// self-signed certificate is issued for, as V2bX-pro does.
    pub fn tls_server_name(&self) -> &str {
        match &self.protocol {
            ProtocolConfig::AnyTls(c) => &c.server_name,
            ProtocolConfig::Hysteria2(c) => &c.server_name,
            ProtocolConfig::Vless(c) => &c.tls_settings.server_name,
        }
    }
}

fn de_string_or_int<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        _ => Ok(String::new()),
    }
}

fn de_u64_or_string<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;
    match v {
        serde_json::Value::Number(n) => Ok(n.as_u64().unwrap_or(0)),
        serde_json::Value::String(s) => Ok(s.parse().unwrap_or(0)),
        _ => Ok(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_info_deserializes_null_limits_as_zero() {
        let raw = r#"{"id":123,"uuid":"11111111-2222-3333-4444-555555555555","speed_limit":null,"device_limit":null,"conn_limit":null}"#;
        let u: UserInfo = serde_json::from_str(raw).unwrap();
        assert_eq!(u.id, 123);
        assert_eq!(u.speed_limit, 0);
        assert_eq!(u.device_limit, 0);
        assert_eq!(u.conn_limit, 0);
    }
}

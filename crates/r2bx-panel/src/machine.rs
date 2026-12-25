use anyhow::{bail, Context, Result};
use reqwest::Client as HttpClient;
use serde::{Deserialize, Serialize};

use r2bx_common::config::{AccessLogConfig, MachineConfig};
use r2bx_common::types::de_null_default;

use crate::client::build_http_client;
use crate::ws::HandshakeResponse;

#[derive(Debug, Clone, Deserialize)]
pub struct MachineNode {
    pub id: i64,
    #[serde(rename = "type", default, deserialize_with = "de_null_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub node_type: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub proxy_protocol: bool,
}

impl MachineNode {
    pub fn effective_type(&self) -> &str {
        if !self.node_type.is_empty() {
            &self.node_type
        } else {
            &self.kind
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MachineBaseConfig {
    #[serde(default, deserialize_with = "de_null_default")]
    pub push_interval: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub pull_interval: u64,
    /// Optional per-site access audit log policy pushed from Xboard-pro admin.
    /// Absent (`None`) on older panels; `Some(cfg)` with `enable = false` disables
    /// audit logging for this panel's nodes even if a global fallback exists.
    #[serde(default)]
    pub access_log: Option<AccessLogConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MachineNodesResponse {
    #[serde(default, deserialize_with = "de_null_default")]
    pub nodes: Vec<MachineNode>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub base_config: MachineBaseConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct Usage {
    pub total: u64,
    pub used: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetSpeed {
    pub in_speed: f64,
    pub out_speed: f64,
}

/// Panel field name is `v2bx` for compatibility; `core` tells Xboard-pro which
/// node core runs on the machine (V2bX omits it), so install/upgrade pick the right
/// release, service name and paths.
#[derive(Debug, Clone, Serialize)]
pub struct V2bXStatus {
    pub status: String,
    pub version: String,
    pub core: &'static str,
}

impl V2bXStatus {
    pub const CORE: &'static str = "r2bx";
}

#[derive(Debug, Clone, Serialize)]
pub struct MachineStatus {
    pub cpu: f64,
    pub mem: Usage,
    pub swap: Usage,
    pub disk: Usage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<NetSpeed>,
    pub v2bx: V2bXStatus,
}

pub struct MachineClient {
    http: HttpClient,
    pub api_host: String,
    pub machine_id: i64,
    pub token: String,
}

impl MachineClient {
    pub fn new(cfg: &MachineConfig) -> Result<Self> {
        if !cfg.enabled() {
            bail!("machine config incomplete");
        }
        let http = build_http_client(&cfg.api_send_ip, cfg.timeout)?;
        Ok(Self {
            http,
            api_host: cfg.api_host.trim_end_matches('/').to_string(),
            machine_id: cfg.machine_id,
            token: cfg.token.clone(),
        })
    }

    fn auth_query(&self) -> [(&'static str, String); 2] {
        [
            ("machine_id", self.machine_id.to_string()),
            ("token", self.token.clone()),
        ]
    }

    pub async fn fetch_nodes(&self) -> Result<MachineNodesResponse> {
        let url = format!("{}/api/v2/server/machine/nodes", self.api_host);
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
            bail!("fetch_nodes failed: {status} {}", crate::client::err_body(&body, &self.token));
        }
        // The node list decides which inbounds run. A 200 body without `nodes`
        // (an error or maintenance page) is not "this machine has no nodes": acting
        // on it would stop every node.
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            nodes: Option<Vec<MachineNode>>,
            #[serde(default, deserialize_with = "de_null_default")]
            base_config: MachineBaseConfig,
        }
        let raw: Raw = serde_json::from_slice(&body).context("decode machine nodes")?;
        let Some(nodes) = raw.nodes else {
            bail!("machine nodes response has no `nodes` field");
        };
        Ok(MachineNodesResponse { nodes, base_config: raw.base_config })
    }

    pub async fn report_status(&self, s: &MachineStatus) -> Result<()> {
        let url = format!("{}/api/v2/server/machine/status", self.api_host);
        let resp = self
            .http
            .post(&url)
            .query(&self.auth_query())
            .json(s)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("POST {url}"))?;
        if !resp.status().is_success() {
            bail!("report_status failed: {}", resp.status());
        }
        Ok(())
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
            bail!("machine handshake failed: {status} {}", crate::client::err_body(&body, &self.token));
        }
        serde_json::from_slice(&body).context("decode handshake")
    }
}

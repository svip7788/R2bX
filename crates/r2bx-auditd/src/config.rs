use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use r2bx_common::config::strip_json_comments;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditdConfig {
    #[serde(rename = "Listen", alias = "listen", default = "default_listen")]
    pub listen: String,
    #[serde(rename = "IngestTokens", alias = "ingest_tokens", default)]
    pub ingest_tokens: Vec<String>,
    #[serde(
        rename = "MaxCompressedBodyBytes",
        alias = "max_compressed_body_bytes",
        default = "default_max_compressed"
    )]
    pub max_compressed_body_bytes: usize,
    #[serde(
        rename = "MaxDecompressedBodyBytes",
        alias = "max_decompressed_body_bytes",
        default = "default_max_decompressed"
    )]
    pub max_decompressed_body_bytes: usize,
    #[serde(rename = "ClickHouse", alias = "clickhouse", default)]
    pub clickhouse: ClickHouseConfig,
    #[serde(rename = "Wal", alias = "wal", default)]
    pub wal: WalConfig,
    #[serde(rename = "Anomaly", alias = "anomaly", default)]
    pub anomaly: AnomalyConfig,
    #[serde(rename = "Web", alias = "web", default)]
    pub web: WebConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClickHouseConfig {
    #[serde(rename = "Url", alias = "url", default = "default_ch_url")]
    pub url: String,
    #[serde(rename = "Database", alias = "database", default = "default_ch_db")]
    pub database: String,
    #[serde(rename = "User", alias = "user", default = "default_ch_user")]
    pub user: String,
    #[serde(rename = "Password", alias = "password", default)]
    pub password: String,
    #[serde(
        rename = "FlushIntervalMs",
        alias = "flush_interval_ms",
        default = "default_flush_ms"
    )]
    pub flush_interval_ms: u64,
    #[serde(
        rename = "MaxBatchRows",
        alias = "max_batch_rows",
        default = "default_max_batch_rows"
    )]
    pub max_batch_rows: usize,
    #[serde(
        rename = "QueryTimeoutSec",
        alias = "query_timeout_sec",
        default = "default_query_timeout"
    )]
    pub query_timeout_sec: u64,
    #[serde(rename = "AutoInitSchema", alias = "auto_init_schema", default = "default_true")]
    pub auto_init_schema: bool,
    #[serde(rename = "RetentionDays", alias = "retention_days", default = "default_retention_days")]
    pub retention_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalConfig {
    #[serde(rename = "Dir", alias = "dir", default = "default_wal_dir")]
    pub dir: String,
    #[serde(rename = "MaxBytes", alias = "max_bytes", default = "default_wal_max_bytes")]
    pub max_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyConfig {
    #[serde(rename = "Enable", alias = "enable", default = "default_true")]
    pub enable: bool,
    #[serde(rename = "WindowSec", alias = "window_sec", default = "default_window_sec")]
    pub window_sec: u64,
    #[serde(rename = "CooldownSec", alias = "cooldown_sec", default = "default_cooldown_sec")]
    pub cooldown_sec: u64,
    #[serde(
        rename = "CcConnThreshold",
        alias = "cc_conn_threshold",
        default = "default_cc_threshold"
    )]
    pub cc_conn_threshold: u64,
    #[serde(
        rename = "ScanTargetThreshold",
        alias = "scan_target_threshold",
        default = "default_scan_threshold"
    )]
    pub scan_target_threshold: u64,
    /// Window bytes for high upload (up > 8 × down). TCP also needs 100
    /// connections. UDP uses the lesser of this limit and 300 MiB. 0 disables.
    #[serde(
        rename = "UpSpikeBytes",
        alias = "up_spike_bytes",
        default = "default_up_spike_bytes"
    )]
    pub up_spike_bytes: u64,
    #[serde(rename = "WebhookUrl", alias = "webhook_url", default)]
    pub webhook_url: String,
    #[serde(rename = "TelegramBotToken", alias = "telegram_bot_token", default)]
    pub telegram_bot_token: String,
    #[serde(rename = "TelegramChatId", alias = "telegram_chat_id", default)]
    pub telegram_chat_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfig {
    #[serde(rename = "Enable", alias = "enable", default = "default_true")]
    pub enable: bool,
    #[serde(rename = "Username", alias = "username", default = "default_web_user")]
    pub username: String,
    #[serde(rename = "Password", alias = "password", default)]
    pub password: String,
    /// Optional API token accepted via `X-Admin-Token` for Xboard-pro server-to-server proxy calls.
    #[serde(rename = "AdminToken", alias = "admin_token", default)]
    pub admin_token: String,
    #[serde(
        rename = "MaxExportRows",
        alias = "max_export_rows",
        default = "default_max_export_rows"
    )]
    pub max_export_rows: usize,
}

fn default_listen() -> String {
    "0.0.0.0:9100".to_string()
}
fn default_max_compressed() -> usize {
    16 * 1024 * 1024
}
fn default_max_decompressed() -> usize {
    64 * 1024 * 1024
}
fn default_ch_url() -> String {
    "http://127.0.0.1:8123".to_string()
}
fn default_ch_db() -> String {
    "r2bx_audit".to_string()
}
fn default_ch_user() -> String {
    "default".to_string()
}
fn default_flush_ms() -> u64 {
    2_000
}
fn default_max_batch_rows() -> usize {
    100_000
}
fn default_query_timeout() -> u64 {
    30
}
fn default_retention_days() -> u32 {
    30
}
fn default_wal_dir() -> String {
    "/var/lib/r2bx-auditd/wal".to_string()
}
fn default_wal_max_bytes() -> u64 {
    20 * 1024 * 1024 * 1024
}
fn default_true() -> bool {
    true
}
fn default_window_sec() -> u64 {
    60
}
fn default_cooldown_sec() -> u64 {
    300
}
fn default_cc_threshold() -> u64 {
    3_000
}
fn default_scan_threshold() -> u64 {
    300
}
fn default_up_spike_bytes() -> u64 {
    512 * 1024 * 1024
}
fn default_web_user() -> String {
    "admin".to_string()
}
fn default_max_export_rows() -> usize {
    100_000
}

impl Default for ClickHouseConfig {
    fn default() -> Self {
        Self {
            url: default_ch_url(),
            database: default_ch_db(),
            user: default_ch_user(),
            password: String::new(),
            flush_interval_ms: default_flush_ms(),
            max_batch_rows: default_max_batch_rows(),
            query_timeout_sec: default_query_timeout(),
            auto_init_schema: true,
            retention_days: default_retention_days(),
        }
    }
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            dir: default_wal_dir(),
            max_bytes: default_wal_max_bytes(),
        }
    }
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            enable: true,
            window_sec: default_window_sec(),
            cooldown_sec: default_cooldown_sec(),
            cc_conn_threshold: default_cc_threshold(),
            scan_target_threshold: default_scan_threshold(),
            up_spike_bytes: default_up_spike_bytes(),
            webhook_url: String::new(),
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
        }
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enable: true,
            username: default_web_user(),
            password: String::new(),
            admin_token: String::new(),
            max_export_rows: default_max_export_rows(),
        }
    }
}

impl Default for AuditdConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            ingest_tokens: Vec::new(),
            max_compressed_body_bytes: default_max_compressed(),
            max_decompressed_body_bytes: default_max_decompressed(),
            clickhouse: ClickHouseConfig::default(),
            wal: WalConfig::default(),
            anomaly: AnomalyConfig::default(),
            web: WebConfig::default(),
        }
    }
}

impl AuditdConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("read auditd config {}", path.as_ref().display()))?;
        let mut cfg: Self = serde_json::from_str(&strip_json_comments(&raw))
            .with_context(|| format!("parse auditd config {}", path.as_ref().display()))?;
        cfg.apply_env();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("AUDITD_LISTEN")
            && !v.trim().is_empty()
        {
            self.listen = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("AUDITD_INGEST_TOKENS")
            && !v.trim().is_empty()
        {
            self.ingest_tokens = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("AUDITD_CLICKHOUSE_URL")
            && !v.trim().is_empty()
        {
            self.clickhouse.url = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("AUDITD_CLICKHOUSE_USER")
            && !v.trim().is_empty()
        {
            self.clickhouse.user = v.trim().to_string();
        }
        if let Ok(v) = std::env::var("AUDITD_CLICKHOUSE_PASSWORD") {
            self.clickhouse.password = v;
        }
        if let Ok(v) = std::env::var("AUDITD_WEB_PASSWORD")
            && !v.is_empty()
        {
            self.web.password = v;
        }
        if let Ok(v) = std::env::var("AUDITD_ADMIN_TOKEN")
            && !v.is_empty()
        {
            self.web.admin_token = v;
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.ingest_tokens.iter().all(|t| t.trim().is_empty()) {
            bail!("IngestTokens must contain at least one non-empty token");
        }
        if !self
            .clickhouse
            .database
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || self.clickhouse.database.is_empty()
        {
            bail!("ClickHouse.Database must be alphanumeric/underscore");
        }
        let ch_url = url::Url::parse(&self.clickhouse.url)
            .with_context(|| format!("invalid ClickHouse.Url {:?}", self.clickhouse.url))?;
        if !matches!(ch_url.scheme(), "http" | "https") {
            bail!("ClickHouse.Url must be http:// or https://");
        }
        if self.web.enable && self.web.password.is_empty() && self.web.admin_token.is_empty() {
            bail!("Web.Enable is true but both Web.Password and Web.AdminToken are empty");
        }
        Ok(())
    }
}

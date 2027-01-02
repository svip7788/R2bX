//! Parameterized ClickHouse query engine for forensic lookups, logs, exports,
//! and the anomaly overview dashboard.
//!
//! Every user-supplied filter value is bound via ClickHouse HTTP query parameters
//! (`param_<name>=...` + `{name:Type}`) — never interpolated into SQL text.

use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::{bail, Context, Result};
use r2bx_common::audit_proto::now_unix_ms;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::anomaly::AlertSummary;
use crate::config::ClickHouseConfig;
use crate::risk::{current_rule_ids, level_for, risk_score, rule_label};

// IDs come only from the static scoring policy. Apply before grouping and LIMIT.
fn current_rules_sql() -> String {
    current_rule_ids()
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone)]
pub struct ClickHouseClient {
    http: reqwest::Client,
    pub(crate) cfg: ClickHouseConfig,
}

const PUBLIC_DNS_HOST_SQL: &str = "'8.8.8.8','8.8.4.4','1.1.1.1','1.0.0.1','9.9.9.9','149.112.112.112','208.67.222.222','208.67.220.220','223.5.5.5','223.6.6.6','119.29.29.29','114.114.114.114','2001:4860:4860::8888','2001:4860:4860::8844','2606:4700:4700::1111','2606:4700:4700::1001','dns.google','dns.google.com','cloudflare-dns.com','one.one.one.one','dns.quad9.net','doh.pub','dns.alidns.com'";

#[derive(Debug, Default, Deserialize)]
pub struct LogQuery {
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub site: Option<String>,
    pub node_id: Option<u32>,
    /// Single UID (`"42"`) or comma-separated list (`"42,1000000010"`) so panel queries can cover a user and their dedicated IP seats in one scan.
    pub uid: Option<String>,
    pub client_ip: Option<String>,
    pub net: Option<String>,
    pub host: Option<String>,
    pub target_ip: Option<String>,
    pub port: Option<u16>,
    pub min_conns: Option<u32>,
    pub hide_dns: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
    pub page: Option<u32>,
    pub page_size: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ForensicsQuery {
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub site: Option<String>,
    pub node_id: Option<u32>,
    pub target_ip: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LogSummary {
    pub total_rows: u64,
    pub total_conns: u64,
    pub total_up: u64,
    pub total_down: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LogItem {
    pub started_at_ms: i64,
    pub duration_ms: u32,
    pub site: String,
    pub node_id: u32,
    pub uid: u32,
    pub client_ip: String,
    pub net: String,
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub target_ip: String,
    pub up: u64,
    pub down: u64,
    pub conns: u32,
    pub out: String,
}

#[derive(Debug, Serialize)]
pub struct LogsResponse {
    pub summary: LogSummary,
    pub page: u32,
    pub page_size: u32,
    pub items: Vec<LogItem>,
    pub sites: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ForensicsSuspect {
    pub site: String,
    pub uid: u32,
    pub node_ids: Vec<u32>,
    pub client_ips: Vec<String>,
    pub hit_rows: u64,
    pub total_conns: u64,
    pub total_up: u64,
    pub total_down: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub sample_hosts: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ForensicsResponse {
    pub start_ms: i64,
    pub end_ms: i64,
    pub suspects: Vec<ForensicsSuspect>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HourlyPoint {
    pub hour_ms: i64,
    pub rows: u64,
    pub conns: u64,
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TopTargetItem {
    pub target_ip: String,
    pub host: String,
    pub rows: u64,
    pub conns: u64,
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Serialize)]
pub struct SuspiciousUser {
    pub site: String,
    pub uid: u32,
    pub risk_level: &'static str, // "high" | "medium" | "watch"
    pub risk_score: u32,
    pub reasons: Vec<String>,
    pub alert_count: u64,
    pub conns: u64,
    pub rows: u64,
    pub up: u64,
    pub down: u64,
    pub up_ratio: f64,
    pub last_alert_ms: Option<i64>,
    pub sample_detail: String,
}

#[derive(Debug, Serialize)]
pub struct DashboardOverview {
    pub hours: u32,
    pub total_rows: u64,
    pub total_conns: u64,
    pub total_up: u64,
    pub total_down: u64,
    pub active_users: u64,
    #[serde(flatten)]
    pub alerts: AlertTotals,
}

#[derive(Debug, Default, Serialize)]
pub struct AlertTotals {
    pub alerted_users: usize,
    pub high_risk_users: usize,
    pub medium_risk_users: usize,
    pub alert_count: u64,
    // Retained for clients using the original dashboard response shape.
    pub unscored_alert_count: u64,
}

#[derive(Debug, Serialize)]
pub struct DashboardAlert {
    #[serde(flatten)]
    pub alert: AlertSummary,
    pub rule_label: &'static str,
    pub unscored: bool,
}

#[derive(Debug, Serialize)]
pub struct DashboardResponse {
    pub overview: DashboardOverview,
    pub hourly_series: Vec<HourlyPoint>,
    pub suspicious_users: Vec<SuspiciousUser>,
    pub top_targets: Vec<TopTargetItem>,
    pub recent_anomalies: Vec<DashboardAlert>,
    pub recent_from_cache: bool,
    pub sites: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct UserHourlyAgg {
    site: String,
    uid: u32,
    rows: u64,
    conns: u64,
    up: u64,
    down: u64,
}

#[derive(Debug, Deserialize)]
struct UserAlertAgg {
    site: String,
    uid: u32,
    alert_count: u64,
    rule: String,
    signal_windows: u64,
    last_alert_ms: i64,
    sample_detail: String,
}

impl UserAlertAgg {
    fn score(&self) -> u32 {
        risk_score([(self.rule.as_str(), self.signal_windows)])
    }
}

/// One row per (site, uid, rule). Count all accounts before applying the display
/// limit, keeping multiple sites with the same numerical uid strictly separate.
fn rank_accounts(rows: Vec<UserAlertAgg>) -> (AlertTotals, Vec<SuspiciousUser>) {
    let mut totals = AlertTotals::default();
    let mut by_user = HashMap::new();
    for row in rows {
        if row.score() == 0 {
            continue;
        }
        totals.alert_count += row.alert_count;
        by_user
            .entry((row.site.clone(), row.uid))
            .or_insert_with(Vec::new)
            .push(row);
    }
    totals.alerted_users = by_user.len();
    let mut users = Vec::with_capacity(by_user.len());
    for ((site, uid), mut signals) in by_user {
        // Display the strongest evidence first, even if a later signal was low priority.
        signals.sort_by_key(|s| std::cmp::Reverse((s.score(), s.last_alert_ms)));
        let risk_score = signals[0].score();
        let risk_level = level_for(risk_score);
        match risk_level {
            "high" => totals.high_risk_users += 1,
            "medium" => totals.medium_risk_users += 1,
            _ => {}
        }
        let reasons = signals
            .iter()
            .filter_map(|s| {
                let label = rule_label(&s.rule)?;
                Some(format!("{label} · {} 个时段", s.signal_windows))
            })
            .collect();
        users.push(SuspiciousUser {
            site,
            uid,
            risk_level,
            risk_score,
            reasons,
            alert_count: signals.iter().map(|s| s.alert_count).sum(),
            last_alert_ms: signals.iter().map(|s| s.last_alert_ms).max(),
            sample_detail: std::mem::take(&mut signals[0].sample_detail),
            rows: 0,
            conns: 0,
            up: 0,
            down: 0,
            up_ratio: 0.0,
        });
    }
    users.sort_unstable_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then(b.last_alert_ms.cmp(&a.last_alert_ms))
            .then(a.site.cmp(&b.site))
            .then(a.uid.cmp(&b.uid))
    });
    users.truncate(30);
    (totals, users)
}

#[derive(Debug, Deserialize)]
struct SiteRow {
    site: String,
}

#[derive(Debug, Deserialize)]
struct OverviewRow {
    total_rows: u64,
    total_conns: u64,
    total_up: u64,
    total_down: u64,
    active_users: u64,
}

impl ClickHouseClient {
    pub fn new(http: reqwest::Client, cfg: ClickHouseConfig) -> Self {
        Self { http, cfg }
    }

    pub async fn ping(&self) -> bool {
        let base = self.cfg.url.trim_end_matches('/');
        self.http
            .get(format!("{base}/ping"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    /// Idempotently bootstrap database, tuned tables, skip indexes, and materialized views.
    pub async fn init_schema(&self) -> Result<()> {
        let db = &self.cfg.database;
        let days = self.cfg.retention_days.clamp(1, 3650);
        let stmts = [
            format!("CREATE DATABASE IF NOT EXISTS {db}"),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.access_logs (
                    started_at  DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
                    duration_ms UInt32               CODEC(T64, ZSTD(1)),
                    site        LowCardinality(String),
                    node_id     UInt32               CODEC(T64, ZSTD(1)),
                    uid         UInt32               CODEC(T64, ZSTD(1)),
                    client_ip   IPv6                 CODEC(ZSTD(1)),
                    net         Enum8('tcp' = 1, 'udp' = 2),
                    proto       LowCardinality(String),
                    host        String               CODEC(ZSTD(1)),
                    port        UInt16               CODEC(T64, ZSTD(1)),
                    target_ip   IPv6                 CODEC(ZSTD(1)),
                    up          UInt64               CODEC(T64, ZSTD(1)),
                    down        UInt64               CODEC(T64, ZSTD(1)),
                    conns       UInt32               CODEC(T64, ZSTD(1)),
                    out         Enum8('direct' = 1, 'relay' = 2),
                    INDEX idx_uid       uid       TYPE bloom_filter(0.01) GRANULARITY 4,
                    INDEX idx_client_ip client_ip TYPE bloom_filter(0.01) GRANULARITY 4,
                    INDEX idx_host_tok  host      TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
                )
                ENGINE = MergeTree
                PARTITION BY toYYYYMMDD(started_at)
                ORDER BY (toStartOfHour(started_at), target_ip, host, site, uid, started_at)
                TTL toDateTime(started_at) + INTERVAL {days} DAY DELETE
                SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.user_hourly (
                    hour  DateTime('UTC'),
                    site  LowCardinality(String),
                    uid   UInt32,
                    rows  UInt64,
                    conns UInt64,
                    up    UInt64,
                    down  UInt64
                )
                ENGINE = SummingMergeTree
                PARTITION BY toYYYYMM(hour)
                ORDER BY (hour, site, uid)
                TTL hour + INTERVAL 90 DAY DELETE"
            ),
            format!(
                "CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_user_hourly
                TO {db}.user_hourly AS
                SELECT
                    toStartOfHour(started_at) AS hour,
                    site,
                    uid,
                    count()    AS rows,
                    sum(conns) AS conns,
                    sum(up)    AS up,
                    sum(down)  AS down
                FROM {db}.access_logs
                GROUP BY hour, site, uid"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.target_hourly (
                    hour      DateTime('UTC'),
                    site      LowCardinality(String),
                    target_ip IPv6,
                    host      String,
                    rows      UInt64,
                    conns     UInt64,
                    up        UInt64,
                    down      UInt64
                )
                ENGINE = SummingMergeTree
                PARTITION BY toYYYYMM(hour)
                ORDER BY (hour, site, target_ip, host)
                TTL hour + INTERVAL 90 DAY DELETE"
            ),
            format!(
                "CREATE MATERIALIZED VIEW IF NOT EXISTS {db}.mv_target_hourly
                TO {db}.target_hourly AS
                SELECT
                    toStartOfHour(started_at) AS hour,
                    site,
                    target_ip,
                    host,
                    count()    AS rows,
                    sum(conns) AS conns,
                    sum(up)    AS up,
                    sum(down)  AS down
                FROM {db}.access_logs
                GROUP BY hour, site, target_ip, host"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.anomalies (
                    detected_at DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
                    rule        LowCardinality(String),
                    site        LowCardinality(String),
                    node_id     UInt32               CODEC(T64, ZSTD(1)),
                    uid         UInt32               CODEC(T64, ZSTD(1)),
                    client_ip   IPv6                 CODEC(ZSTD(1)),
                    target_ip   IPv6                 CODEC(ZSTD(1)),
                    host        String               CODEC(ZSTD(1)),
                    port        UInt16               CODEC(T64, ZSTD(1)),
                    metric_val  UInt64               CODEC(T64, ZSTD(1)),
                    window_sec  UInt16               CODEC(T64, ZSTD(1)),
                    detail      String               CODEC(ZSTD(1))
                )
                ENGINE = MergeTree
                PARTITION BY toYYYYMM(detected_at)
                ORDER BY (detected_at, site, uid)
                TTL toDateTime(detected_at) + INTERVAL 90 DAY DELETE"
            ),
        ];

        for sql in &stmts {
            self.exec(sql).await?;
        }
        info!(database = %db, retention_days = days, "ClickHouse audit schema ready");
        Ok(())
    }

    async fn exec(&self, sql: &str) -> Result<()> {
        let base = self.cfg.url.trim_end_matches('/');
        let mut req = self.http.post(format!("{base}/")).body(sql.to_string());
        if !self.cfg.user.is_empty() {
            req = req.header("X-ClickHouse-User", &self.cfg.user);
        }
        if !self.cfg.password.is_empty() {
            req = req.header("X-ClickHouse-Key", &self.cfg.password);
        }
        let resp = req.send().await.context("ClickHouse exec")?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("ClickHouse DDL failed ({st}): {}", body.trim());
        }
        Ok(())
    }

    pub(crate) async fn query_rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[(String, String)],
    ) -> Result<Vec<T>> {
        let base = self.cfg.url.trim_end_matches('/');
        let mut qp: Vec<(String, String)> = Vec::with_capacity(params.len() + 2);
        qp.push(("max_execution_time".into(), self.cfg.query_timeout_sec.to_string()));
        qp.push(("output_format_json_quote_64bit_integers".into(), "0".into()));
        for (k, v) in params {
            qp.push((format!("param_{k}"), v.clone()));
        }
        let full_sql = format!("{sql}\nFORMAT JSONEachRow");
        let mut req = self
            .http
            .post(format!("{base}/"))
            .query(&qp)
            .body(full_sql);
        if !self.cfg.user.is_empty() {
            req = req.header("X-ClickHouse-User", &self.cfg.user);
        }
        if !self.cfg.password.is_empty() {
            req = req.header("X-ClickHouse-Key", &self.cfg.password);
        }
        let resp = req.send().await.context("ClickHouse query request")?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("ClickHouse query failed ({st}): {}", body.trim());
        }
        let text = resp.text().await.context("read ClickHouse response")?;
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            out.push(serde_json::from_str::<T>(line).context("decode ClickHouse JSONEachRow")?);
        }
        Ok(out)
    }

    fn build_log_filters(q: &LogQuery) -> Result<(String, Vec<(String, String)>)> {
        let now = now_unix_ms();
        let end_ms = q.end_ms.unwrap_or(now);
        let start_ms = q.start_ms.unwrap_or(end_ms - 3_600_000);
        // Qualify columns with `t.` so SELECT aliases (`AS client_ip`, `AS target_ip`)
        // never shadow the underlying IPv6 table columns in ClickHouse WHERE clauses.
        let mut conds = vec![
            "t.started_at >= fromUnixTimestamp64Milli({start_ms:Int64})".to_string(),
            "t.started_at <= fromUnixTimestamp64Milli({end_ms:Int64})".to_string(),
        ];
        let mut params = vec![
            ("start_ms".into(), start_ms.to_string()),
            ("end_ms".into(), end_ms.to_string()),
        ];

        if let Some(site) = q.site.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("t.site = {site:String}".into());
            params.push(("site".into(), site.to_string()));
        }
        if let Some(node_id) = q.node_id {
            conds.push("t.node_id = {node_id:UInt32}".into());
            params.push(("node_id".into(), node_id.to_string()));
        }
        if let Some(raw_uid) = q.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let mut uids = Vec::new();
            for part in raw_uid.split(',') {
                let s = part.trim();
                if s.is_empty() {
                    continue;
                }
                let parsed: u32 = s
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid uid filter: {s:?}"))?;
                if !uids.contains(&parsed) {
                    uids.push(parsed);
                }
                if uids.len() > 256 {
                    bail!("too many uids in filter (max 256)");
                }
            }
            if uids.is_empty() {
                bail!("invalid uid filter: {raw_uid:?}");
            }
            if uids.len() == 1 {
                conds.push("t.uid = {uid:UInt32}".into());
                params.push(("uid".into(), uids[0].to_string()));
            } else if uids.len() > 1 {
                let mut holders = Vec::with_capacity(uids.len());
                for (i, u) in uids.iter().enumerate() {
                    let key = format!("uid_{i}");
                    holders.push(format!("{{{key}:UInt32}}"));
                    params.push((key, u.to_string()));
                }
                conds.push(format!("t.uid IN ({})", holders.join(",")));
            }
        }
        if let Some(net) = q.net.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let norm = net.to_ascii_lowercase();
            if matches!(norm.as_str(), "tcp" | "udp") {
                conds.push("t.net = {net:String}".into());
                params.push(("net".into(), norm));
            }
        }
        if let Some(port) = q.port {
            conds.push("t.port = {port:UInt16}".into());
            params.push(("port".into(), port.to_string()));
        }
        if let Some(min_conns) = q.min_conns
            && min_conns > 1
        {
            conds.push("t.conns >= {min_conns:UInt32}".into());
            params.push(("min_conns".into(), min_conns.to_string()));
        }
        if q.hide_dns
            .as_deref()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        {
            conds.push(format!(
                "t.port NOT IN (53, 853) AND lowerUTF8(t.host) NOT IN ({PUBLIC_DNS_HOST_SQL})"
            ));
        }
        if let Some(host) = q.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("positionCaseInsensitive(t.host, {host:String}) > 0".into());
            params.push(("host".into(), host.to_string()));
        }
        if let Some(cip) = q.client_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            push_ip_filter("t.client_ip", "client_ip", cip, &mut conds, &mut params)?;
        }
        if let Some(tip) = q.target_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            push_ip_filter("t.target_ip", "target_ip", tip, &mut conds, &mut params)?;
        }
        Ok((conds.join(" AND "), params))
    }

    pub async fn list_sites(&self) -> Vec<String> {
        let db = &self.cfg.database;
        let sql = format!("SELECT DISTINCT site FROM {db}.user_hourly ORDER BY site LIMIT 200");
        self.query_rows::<SiteRow>(&sql, &[])
            .await
            .map(|rows| rows.into_iter().map(|r| r.site).collect())
            .unwrap_or_default()
    }

    pub async fn query_logs(&self, q: &LogQuery) -> Result<LogsResponse> {
        let db = &self.cfg.database;
        let (where_sql, mut params) = Self::build_log_filters(q)?;
        let page = q.page.unwrap_or(1).max(1);
        let page_size = q.page_size.unwrap_or(50).clamp(10, 500);
        let offset = ((page - 1) as u64) * (page_size as u64);

        let sort_col = match q.sort_by.as_deref().unwrap_or("started_at") {
            "duration_ms" => "t.duration_ms",
            "up" => "t.up",
            "down" => "t.down",
            "conns" => "t.conns",
            _ => "t.started_at",
        };
        let sort_dir = match q.sort_dir.as_deref().unwrap_or("desc") {
            "asc" => "ASC",
            _ => "DESC",
        };

        let summary_sql = format!(
            "SELECT
                count() AS total_rows,
                toUInt64(sum(t.conns)) AS total_conns,
                toUInt64(sum(t.up)) AS total_up,
                toUInt64(sum(t.down)) AS total_down
             FROM {db}.access_logs AS t
             WHERE {where_sql}"
        );

        let mut list_params = params.clone();
        list_params.push(("limit".into(), page_size.to_string()));
        list_params.push(("offset".into(), offset.to_string()));
        params.clear();

        let list_sql = format!(
            "SELECT
                toUnixTimestamp64Milli(t.started_at) AS started_at_ms,
                t.duration_ms,
                t.site,
                t.node_id,
                t.uid,
                replaceRegexpOne(IPv6NumToString(t.client_ip), '^::ffff:', '') AS client_ip,
                toString(t.net) AS net,
                t.proto,
                t.host,
                t.port,
                if(t.target_ip = toIPv6('::'), '', replaceRegexpOne(IPv6NumToString(t.target_ip), '^::ffff:', '')) AS target_ip,
                t.up,
                t.down,
                t.conns,
                toString(t.out) AS out
             FROM {db}.access_logs AS t
             WHERE {where_sql}
             ORDER BY {sort_col} {sort_dir}
             LIMIT {{limit:UInt32}} OFFSET {{offset:UInt64}}"
        );

        let (summary_rows, items, sites) = tokio::try_join!(
            self.query_rows::<LogSummary>(&summary_sql, &list_params[..list_params.len() - 2]),
            self.query_rows::<LogItem>(&list_sql, &list_params),
            async { Ok(self.list_sites().await) }
        )?;

        let summary = summary_rows.into_iter().next().unwrap_or(LogSummary {
            total_rows: 0,
            total_conns: 0,
            total_up: 0,
            total_down: 0,
        });

        Ok(LogsResponse {
            summary,
            page,
            page_size,
            items,
            sites,
        })
    }

    pub async fn export_logs_csv(&self, q: &LogQuery, max_rows: usize) -> Result<String> {
        let db = &self.cfg.database;
        let (where_sql, mut params) = Self::build_log_filters(q)?;
        params.push(("limit".into(), max_rows.clamp(1, 500_000).to_string()));
        let sql = format!(
            "SELECT
                toUnixTimestamp64Milli(t.started_at) AS started_at_ms,
                t.duration_ms,
                t.site,
                t.node_id,
                t.uid,
                replaceRegexpOne(IPv6NumToString(t.client_ip), '^::ffff:', '') AS client_ip,
                toString(t.net) AS net,
                t.proto,
                t.host,
                t.port,
                if(t.target_ip = toIPv6('::'), '', replaceRegexpOne(IPv6NumToString(t.target_ip), '^::ffff:', '')) AS target_ip,
                t.up,
                t.down,
                t.conns,
                toString(t.out) AS out
             FROM {db}.access_logs AS t
             WHERE {where_sql}
             ORDER BY t.started_at DESC
             LIMIT {{limit:UInt32}}"
        );
        let items = self.query_rows::<LogItem>(&sql, &params).await?;
        let mut csv = String::from(
            "\u{feff}开始时间(UTC ms),持续时间(ms),站点,节点ID,用户ID,用户IP,协议,嗅探协议,访问地址,端口,目标IP,上行(B),下行(B),连接次数,出口\n",
        );
        for r in items {
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                r.started_at_ms,
                r.duration_ms,
                csv_escape(&r.site),
                r.node_id,
                r.uid,
                csv_escape(&r.client_ip),
                r.net,
                csv_escape(&r.proto),
                csv_escape(&r.host),
                r.port,
                csv_escape(&r.target_ip),
                r.up,
                r.down,
                r.conns,
                r.out
            ));
        }
        Ok(csv)
    }

    pub async fn query_forensics(&self, q: &ForensicsQuery) -> Result<ForensicsResponse> {
        let has_ip = q.target_ip.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_host = q.host.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_ip && !has_host {
            bail!("请至少输入目标 IP 或目标域名进行通报反查");
        }
        let db = &self.cfg.database;
        let now = now_unix_ms();
        let end_ms = q.end_ms.unwrap_or(now);
        let start_ms = q.start_ms.unwrap_or(end_ms - 6 * 3_600_000);
        let limit = q.limit.unwrap_or(100).clamp(1, 500);

        let mut conds = vec![
            "t.started_at >= fromUnixTimestamp64Milli({start_ms:Int64})".to_string(),
            "t.started_at <= fromUnixTimestamp64Milli({end_ms:Int64})".to_string(),
        ];
        let mut params = vec![
            ("start_ms".into(), start_ms.to_string()),
            ("end_ms".into(), end_ms.to_string()),
            ("limit".into(), limit.to_string()),
        ];

        if let Some(site) = q.site.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("t.site = {site:String}".into());
            params.push(("site".into(), site.to_string()));
        }
        if let Some(node_id) = q.node_id {
            conds.push("t.node_id = {node_id:UInt32}".into());
            params.push(("node_id".into(), node_id.to_string()));
        }
        if let Some(port) = q.port {
            conds.push("t.port = {port:UInt16}".into());
            params.push(("port".into(), port.to_string()));
        }
        if let Some(tip) = q.target_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            push_ip_filter("t.target_ip", "target_ip", tip, &mut conds, &mut params)?;
        }
        if let Some(host) = q.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("positionCaseInsensitive(t.host, {host:String}) > 0".into());
            params.push(("host".into(), host.to_string()));
        }

        let sql = format!(
            "SELECT
                t.site,
                t.uid,
                groupUniqArray(16)(t.node_id) AS node_ids,
                groupUniqArray(8)(replaceRegexpOne(IPv6NumToString(t.client_ip), '^::ffff:', '')) AS client_ips,
                count() AS hit_rows,
                toUInt64(sum(t.conns)) AS total_conns,
                toUInt64(sum(t.up)) AS total_up,
                toUInt64(sum(t.down)) AS total_down,
                toUnixTimestamp64Milli(min(t.started_at)) AS first_seen_ms,
                toUnixTimestamp64Milli(max(t.started_at)) AS last_seen_ms,
                groupUniqArray(5)(t.host) AS sample_hosts
             FROM {db}.access_logs AS t
             WHERE {}
             GROUP BY t.site, t.uid
             ORDER BY total_conns DESC, (total_up + total_down) DESC
             LIMIT {{limit:UInt32}}",
            conds.join(" AND ")
        );
        let suspects = self.query_rows::<ForensicsSuspect>(&sql, &params).await?;
        Ok(ForensicsResponse {
            start_ms,
            end_ms,
            suspects,
        })
    }

    pub async fn query_anomalies(
        &self,
        hours: u32,
        site: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AlertSummary>> {
        self.query_anomalies_at(hours, site, limit, now_unix_ms())
            .await
    }

    async fn query_anomalies_at(
        &self,
        hours: u32,
        site: Option<&str>,
        limit: u32,
        end_ms: i64,
    ) -> Result<Vec<AlertSummary>> {
        let db = &self.cfg.database;
        let hours = hours.clamp(1, 24 * 30);
        let limit = limit.clamp(1, 500);
        let mut params = vec![
            ("hours".into(), hours.to_string()),
            ("end_ms".into(), end_ms.to_string()),
            ("limit".into(), limit.to_string()),
        ];
        let site_cond = if let Some(s) = site.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("site".into(), s.to_string()));
            " AND t.site = {site:String}"
        } else {
            ""
        };
        let sql = format!(
            "SELECT
                toUnixTimestamp64Milli(t.detected_at) AS detected_at_ms,
                toString(t.rule) AS rule,
                t.site,
                t.node_id,
                t.uid,
                replaceRegexpOne(IPv6NumToString(t.client_ip), '^::ffff:', '') AS client_ip,
                if(t.target_ip = toIPv6('::'), '', replaceRegexpOne(IPv6NumToString(t.target_ip), '^::ffff:', '')) AS target_ip,
                t.host,
                t.port,
                t.metric_val,
                t.window_sec,
                t.detail
             FROM {db}.anomalies AS t
             WHERE t.detected_at >= fromUnixTimestamp64Milli({{end_ms:Int64}}) - INTERVAL {{hours:UInt32}} HOUR
               AND t.detected_at <= fromUnixTimestamp64Milli({{end_ms:Int64}}){site_cond}
               AND t.rule IN ({})
             ORDER BY t.detected_at DESC
             LIMIT {{limit:UInt32}}",
            current_rules_sql()
        );
        self.query_rows::<AlertSummary>(&sql, &params).await
    }

    /// Powers the at-a-glance Anomaly Overview Dashboard using pre-aggregated
    /// materialized views (`user_hourly`, `target_hourly`) + `anomalies`.
    pub async fn query_dashboard(
        &self,
        hours: u32,
        site: Option<&str>,
        live_recent: Vec<AlertSummary>,
    ) -> Result<DashboardResponse> {
        let db = &self.cfg.database;
        let hours = hours.clamp(1, 24 * 30);
        let end_ms = now_unix_ms();
        let mut params = vec![("hours".into(), hours.to_string())];
        let site_cond = if let Some(s) = site.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("site".into(), s.to_string()));
            " AND site = {site:String}"
        } else {
            ""
        };

        let overview_sql = format!(
            "SELECT
                toUInt64(sum(rows)) AS total_rows,
                toUInt64(sum(conns)) AS total_conns,
                toUInt64(sum(up)) AS total_up,
                toUInt64(sum(down)) AS total_down,
                uniqExact((site, uid)) AS active_users
             FROM {db}.user_hourly
             WHERE hour >= toStartOfHour(now() - INTERVAL {{hours:UInt32}} HOUR){site_cond}"
        );
        let series_sql = format!(
            "SELECT
                toUnixTimestamp(hour) * 1000 AS hour_ms,
                toUInt64(sum(rows)) AS rows,
                toUInt64(sum(conns)) AS conns,
                toUInt64(sum(up)) AS up,
                toUInt64(sum(down)) AS down
             FROM {db}.user_hourly
             WHERE hour >= toStartOfHour(now() - INTERVAL {{hours:UInt32}} HOUR){site_cond}
             GROUP BY hour
             ORDER BY hour ASC"
        );
        let mut alert_params = params.clone();
        alert_params.push(("end_ms".into(), end_ms.to_string()));
        let user_alerts_sql = format!(
            "SELECT
                t.site,
                t.uid,
                toString(t.rule) AS rule,
                count() AS alert_count,
                uniqExact(intDiv(toUnixTimestamp64Milli(t.detected_at), greatest(toInt64(t.window_sec), 1) * 1000)) AS signal_windows,
                toUnixTimestamp64Milli(max(t.detected_at)) AS last_alert_ms,
                argMax(t.detail, t.detected_at) AS sample_detail
             FROM {db}.anomalies AS t
             WHERE t.detected_at >= fromUnixTimestamp64Milli({{end_ms:Int64}}) - INTERVAL {{hours:UInt32}} HOUR
               AND t.detected_at <= fromUnixTimestamp64Milli({{end_ms:Int64}}){site_cond}
               AND t.rule IN ({})
             GROUP BY t.site, t.uid, t.rule",
            current_rules_sql()
        );
        let top_targets_sql = format!(
            "SELECT
                if(t.target_ip = toIPv6('::'), '', replaceRegexpOne(IPv6NumToString(t.target_ip), '^::ffff:', '')) AS target_ip,
                t.host,
                toUInt64(sum(t.rows)) AS rows,
                toUInt64(sum(t.conns)) AS conns,
                toUInt64(sum(t.up)) AS up,
                toUInt64(sum(t.down)) AS down
             FROM {db}.target_hourly AS t
             WHERE t.hour >= toStartOfHour(now() - INTERVAL {{hours:UInt32}} HOUR)
               AND lowerUTF8(t.host) NOT IN ({PUBLIC_DNS_HOST_SQL})
               AND replaceRegexpOne(IPv6NumToString(t.target_ip), '^::ffff:', '') NOT IN ({PUBLIC_DNS_HOST_SQL}){}
             GROUP BY t.target_ip, t.host
             ORDER BY conns DESC, (up + down) DESC
             LIMIT 20",
            if site_cond.is_empty() { "" } else { " AND t.site = {site:String}" }
        );

        let (ov_rows, hourly_series, user_alerts, top_targets, db_anomalies, sites) = tokio::try_join!(
            self.query_rows::<OverviewRow>(&overview_sql, &params),
            self.query_rows::<HourlyPoint>(&series_sql, &params),
            self.query_rows::<UserAlertAgg>(&user_alerts_sql, &alert_params),
            self.query_rows::<TopTargetItem>(&top_targets_sql, &params),
            self.query_anomalies_at(hours, site, 50, end_ms),
            async { Ok(self.list_sites().await) }
        )?;

        let (alerts, mut suspicious_users) = rank_accounts(user_alerts);
        // Restrict the hourly lookup to the displayed rows only. A missing traffic
        // rollup cannot change the score or the total number of alerted users.
        if !suspicious_users.is_empty() {
            let uid_list = suspicious_users
                .iter()
                .map(|u| u.uid.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let alert_users_sql = format!(
                "SELECT
                    site,
                    uid,
                    toUInt64(sum(rows)) AS rows,
                    toUInt64(sum(conns)) AS conns,
                    toUInt64(sum(up)) AS up,
                    toUInt64(sum(down)) AS down
                 FROM {db}.user_hourly
                 WHERE hour >= toStartOfHour(now() - INTERVAL {{hours:UInt32}} HOUR){site_cond}
                   AND uid IN ({uid_list})
                 GROUP BY site, uid"
            );
            let hourly = self
                .query_rows::<UserHourlyAgg>(&alert_users_sql, &params)
                .await
                .unwrap_or_default();
            let by_user: HashMap<_, _> = hourly
                .iter()
                .map(|u| ((u.site.as_str(), u.uid), u))
                .collect();
            for user in &mut suspicious_users {
                if let Some(stats) = by_user.get(&(user.site.as_str(), user.uid)) {
                    user.rows = stats.rows;
                    user.conns = stats.conns;
                    user.up = stats.up;
                    user.down = stats.down;
                    let total = user.up.saturating_add(user.down);
                    if total > 0 {
                        user.up_ratio = ((user.up as f64 / total as f64) * 1000.0).round() / 1000.0;
                    }
                }
            }
        }

        // Cached samples can precede a database flush. Keep them separate from
        // persisted counts and never show stale entries for an empty time range.
        let recent_from_cache = db_anomalies.is_empty();
        let recent_anomalies = if recent_from_cache {
            live_recent
        } else {
            db_anomalies
        };
        let start_ms = end_ms - i64::from(hours) * 3_600_000;
        let recent_anomalies: Vec<_> = recent_anomalies
            .into_iter()
            .filter(|a| (start_ms..=end_ms).contains(&a.detected_at_ms))
            .filter(|a| site.is_none_or(|s| s.trim().is_empty() || a.site == s.trim()))
            .filter_map(|alert| {
                Some(DashboardAlert {
                    rule_label: rule_label(&alert.rule)?,
                    unscored: false,
                    alert,
                })
            })
            .take(50)
            .collect();

        let ov = ov_rows.into_iter().next().unwrap_or(OverviewRow {
            total_rows: 0,
            total_conns: 0,
            total_up: 0,
            total_down: 0,
            active_users: 0,
        });

        Ok(DashboardResponse {
            overview: DashboardOverview {
                hours,
                total_rows: ov.total_rows,
                total_conns: ov.total_conns,
                total_up: ov.total_up,
                total_down: ov.total_down,
                active_users: ov.active_users,
                alerts,
            },
            hourly_series,
            suspicious_users,
            top_targets,
            recent_from_cache: recent_from_cache && !recent_anomalies.is_empty(),
            recent_anomalies,
            sites,
        })
    }
}

fn push_ip_filter(
    col: &str,
    param_name: &str,
    raw: &str,
    conds: &mut Vec<String>,
    params: &mut Vec<(String, String)>,
) -> Result<()> {
    if let Some((ip_part, prefix_part)) = raw.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .with_context(|| format!("无效的 IP/CIDR: {raw}"))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .with_context(|| format!("无效的 CIDR 前缀: {raw}"))?;
        let max_p = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max_p {
            bail!("CIDR 前缀超出范围: {raw}");
        }
        // Primary-key-friendly CIDR range filter via ClickHouse IPv6CIDRToRange:
        // IPv4 CIDRs map cleanly into ::ffff:a.b.c.d/(96+prefix).
        let (mapped_ip, mapped_prefix) = match ip {
            IpAddr::V4(v4) => (v4.to_ipv6_mapped().to_string(), 96u8 + prefix),
            IpAddr::V6(v6) => (v6.to_string(), prefix),
        };
        let p_ip = format!("{param_name}_ip");
        let p_pre = format!("{param_name}_pre");
        conds.push(format!(
            "{col} >= tupleElement(IPv6CIDRToRange(toIPv6({{{p_ip}:String}}), {{{p_pre}:UInt8}}), 1) \
             AND {col} <= tupleElement(IPv6CIDRToRange(toIPv6({{{p_ip}:String}}), {{{p_pre}:UInt8}}), 2)"
        ));
        params.push((p_ip, mapped_ip));
        params.push((p_pre, mapped_prefix.to_string()));
    } else {
        let ip: IpAddr = raw
            .parse()
            .with_context(|| format!("无效的 IP 地址: {raw}"))?;
        let ch_ip = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().to_string(),
            IpAddr::V6(v6) => v6.to_string(),
        };
        conds.push(format!("{col} = toIPv6({{{param_name}:String}})"));
        params.push((param_name.into(), ch_ip));
    }
    Ok(())
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(site: &str, uid: u32, rule: &str, count: u64, windows: u64) -> UserAlertAgg {
        UserAlertAgg {
            site: site.to_string(),
            uid,
            rule: rule.to_string(),
            alert_count: count,
            signal_windows: windows,
            last_alert_ms: count as i64 * 60_000,
            sample_detail: format!("sample for {rule}"),
        }
    }

    #[test]
    fn risk_isolated_by_site_and_based_on_distinct_windows() {
        let (totals, users) = rank_accounts(vec![
            signal("a", 1, "cc_burst", 200, 1),
            signal("a", 1, "up_spike", 400, 50),
            signal("b", 1, "scan_host", 2, 2),
            signal("a", 2, "probe_watch", 228, 228),
            signal("b", 2, "port_scan", 1000, 1000),
        ]);
        assert_eq!(totals.alerted_users, 3);
        assert_eq!(users.len(), 3);
        assert_eq!(totals.medium_risk_users, 1);
        assert_eq!(totals.high_risk_users, 1);
        assert_eq!(totals.alert_count, 430);
        assert_eq!(totals.unscored_alert_count, 0);
        assert_eq!(users[0].site, "b");
        assert_eq!(users[0].risk_level, "high");
        assert_eq!(users[1].site, "a");
        assert_eq!(users[1].risk_level, "medium");
        assert_eq!(users[1].risk_score, 40);
        assert_eq!(users[1].alert_count, 200);
        assert_eq!(users[1].reasons, ["集中高频短连接 · 1 个时段"]);
        assert_eq!(users[1].last_alert_ms, Some(200 * 60_000));
        assert_eq!(users[1].sample_detail, "sample for cc_burst");
        assert_eq!(users[2].risk_level, "watch");
        assert_eq!(users[2].risk_score, 15);
    }

    #[test]
    fn legacy_only_period_has_no_visible_alerts() {
        let (totals, users) = rank_accounts(vec![
            signal("a", 1, "cc_flood", 5, 5),
            signal("a", 2, "port_scan", 4, 4),
            signal("a", 3, "up_spike", 8, 8),
            signal("a", 4, "unknown", 1, 1),
        ]);
        assert!(users.is_empty());
        assert_eq!(totals.alerted_users, 0);
        assert_eq!(totals.alert_count, 0);
    }

    #[test]
    fn totals_are_computed_before_display_limits() {
        let mut rows: Vec<_> = (0..75)
            .map(|id| signal("a", id, "scan_sweep", 6, 6))
            .collect();
        rows.push(signal("b", 0, "up_spike", 38, 38));
        let (totals, users) = rank_accounts(rows);
        assert_eq!(users.len(), 30);
        assert_eq!(totals.alerted_users, 75);
        assert_eq!(totals.high_risk_users, 75);
        assert_eq!(totals.alert_count, 450);
        assert_eq!(totals.unscored_alert_count, 0);
        assert!(users.iter().all(|u| u.risk_level == "high"));
    }

    #[tokio::test]
    async fn dashboard_limits_only_samples_and_excludes_stale_cache() {
        use axum::{Router, extract::Query, routing::post};
        use serde_json::json;
        use tokio::net::TcpListener;

        async fn reply(Query(params): Query<HashMap<String, String>>, sql: String) -> String {
            if sql.contains(".anomalies") {
                assert_eq!(params["param_hours"], "24");
                assert_eq!(params["param_site"], "demo");
                assert!(params.contains_key("param_end_ms"));
                assert!(sql.contains("AND t.rule IN ("));
                assert!(sql.contains("'cc_burst'") && sql.contains("'probe_watch'"));
                assert!(!sql.contains("'cc_flood'"));
                if sql.contains("AS signal_windows") {
                    assert!(sql.contains("GROUP BY t.site, t.uid, t.rule"));
                    assert!(!sql.contains("LIMIT"));
                    return json!({
                        "site": "demo", "uid": 42, "rule": "probe_watch", "alert_count": 228,
                        "signal_windows": 100, "last_alert_ms": now_unix_ms(), "sample_detail": "probe"
                    }).to_string();
                }
                assert!(sql.contains("LIMIT"));
            } else if sql.contains("uid IN (42)") {
                return json!({
                    "site": "demo", "uid": 42, "rows": 8, "conns": 13, "up": 7, "down": 3
                })
                .to_string();
            }
            String::new()
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = ClickHouseConfig {
            url: format!("http://{}", listener.local_addr().unwrap()),
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", post(reply)))
                .await
                .unwrap();
        });
        let client = ClickHouseClient::new(reqwest::Client::new(), cfg);
        let cached = |site: &str, detected_at_ms: i64| AlertSummary {
            detected_at_ms,
            rule: "probe_watch".to_owned(),
            site: site.to_owned(),
            node_id: 1,
            uid: 42,
            client_ip: String::new(),
            target_ip: String::new(),
            host: String::new(),
            port: 0,
            metric_val: 1,
            window_sec: 60,
            detail: "cached".to_owned(),
        };
        let mut live: Vec<_> = (0..50)
            .map(|_| AlertSummary {
                rule: "cc_flood".to_string(),
                ..cached("demo", now_unix_ms())
            })
            .collect();
        live.extend([
            cached("demo", 0),
            cached("other", now_unix_ms()),
            cached("demo", now_unix_ms()),
        ]);
        let result = client
            .query_dashboard(24, Some("demo"), live)
            .await
            .unwrap();
        server.abort();
        let js = serde_json::to_value(result).unwrap();
        assert_eq!(js["overview"]["alert_count"], 228);
        assert_eq!(js["overview"]["high_risk_users"], 0);
        assert_eq!(js["overview"]["alerted_users"], 1);
        assert_eq!(js["suspicious_users"][0]["up_ratio"], 0.7);
        assert_eq!(js["recent_from_cache"], true);
        assert_eq!(js["recent_anomalies"].as_array().unwrap().len(), 1);
        assert_eq!(js["recent_anomalies"][0]["rule"], "probe_watch");
    }

    #[test]
    fn build_log_filters_supports_single_and_multi_uid() {
        let single = LogQuery {
            uid: Some("42".into()),
            ..Default::default()
        };
        let (sql, params) = ClickHouseClient::build_log_filters(&single).unwrap();
        assert!(sql.contains("t.uid = {uid:UInt32}"));
        assert!(params.contains(&("uid".into(), "42".into())));

        let multi = LogQuery {
            uid: Some("42, 1000000005, 42, 1000000009".into()),
            ..Default::default()
        };
        let (sql, params) = ClickHouseClient::build_log_filters(&multi).unwrap();
        assert!(sql.contains("t.uid IN ({uid_0:UInt32},{uid_1:UInt32},{uid_2:UInt32})"));
        assert!(params.contains(&("uid_0".into(), "42".into())));
        assert!(params.contains(&("uid_1".into(), "1000000005".into())));
        assert!(params.contains(&("uid_2".into(), "1000000009".into())));

        let invalid = LogQuery {
            uid: Some("42,abc".into()),
            ..Default::default()
        };
        assert!(ClickHouseClient::build_log_filters(&invalid).is_err());

        let commas_only = LogQuery {
            uid: Some(",,,".into()),
            ..Default::default()
        };
        assert!(ClickHouseClient::build_log_filters(&commas_only).is_err());
    }
}

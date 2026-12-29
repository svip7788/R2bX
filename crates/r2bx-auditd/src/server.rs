//! Axum HTTP router for node ingestion, admin query APIs, metrics, and embedded SPA UI.

use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use r2bx_common::audit_proto::{AuditRecord, RecordKind, decode_batch_msgpack, decode_batch_zstd};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::anomaly::AnomalyDetector;
use crate::auth::AuthGuard;
use crate::clickhouse::{ClickHouseClient, ForensicsQuery, LogQuery};
use crate::config::AuditdConfig;
use crate::ingest::Metrics;

const INDEX_HTML: &str = include_str!("web/index.html");

pub struct AppState {
    pub accepted: parking_lot::Mutex<AcceptedBatches>,
    pub regular: crate::regular::Cache,
    pub cfg: AuditdConfig,
    pub auth: AuthGuard,
    pub ch: ClickHouseClient,
    pub batch_tx: mpsc::Sender<Vec<AuditRecord>>,
    pub anomaly: Arc<AnomalyDetector>,
    pub metrics: Arc<Metrics>,
}

// A node retries the same compressed payload after a timeout. Remember only
// successfully admitted bodies, never rejected requests or their raw contents.
#[derive(Default)]
pub struct AcceptedBatches {
    fingerprints: HashSet<[u8; 32]>,
    order: VecDeque<(Instant, [u8; 32])>,
}

impl AcceptedBatches {
    fn contains(&mut self, fingerprint: &[u8; 32], now: Instant) -> bool {
        while self
            .order
            .front()
            .is_some_and(|(ts, _)| now.saturating_duration_since(*ts) >= Duration::from_secs(600))
        {
            self.fingerprints.remove(&self.order.pop_front().unwrap().1);
        }
        self.fingerprints.contains(fingerprint)
    }

    fn remember(&mut self, fingerprint: [u8; 32], now: Instant) {
        if self.order.len() >= 65_536 {
            self.fingerprints.remove(&self.order.pop_front().unwrap().1);
        }
        self.fingerprints.insert(fingerprint);
        self.order.push_back((now, fingerprint));
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let body_limit = state
        .cfg
        .max_compressed_body_bytes
        .clamp(1024 * 1024, 128 * 1024 * 1024);
    Router::new()
        .route("/", get(serve_index))
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route(
            "/api/v1/ingest",
            post(ingest_handler).layer(DefaultBodyLimit::max(body_limit)),
        )
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/logout", post(logout_handler))
        .route("/api/v1/auth/me", get(me_handler))
        .route("/api/v1/health", get(admin_health_handler))
        .route("/api/v1/dashboard", get(dashboard_handler))
        .route("/api/v1/regular-accounts", get(regular_accounts_handler))
        .route("/api/v1/logs", get(logs_handler))
        .route("/api/v1/logs/export", get(export_logs_handler))
        .route("/api/v1/forensics", get(forensics_handler))
        .route("/api/v1/anomalies", get(anomalies_handler))
        .with_state(state)
}

async fn serve_index(State(st): State<Arc<AppState>>) -> Response {
    if !st.cfg.web.enable {
        return (StatusCode::NOT_FOUND, "Web UI disabled").into_response();
    }
    Html(INDEX_HTML).into_response()
}

async fn healthz(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let ch_ok = st.ch.ping().await;
    let status = if ch_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "ok": ch_ok,
            "clickhouse": ch_ok,
            "wal_segments": st.metrics.wal_segments.load(Ordering::Relaxed),
        })),
    )
}

async fn metrics_handler(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !st.auth.verify_admin_headers(&headers) && !st.auth.verify_ingest_headers(&headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        st.metrics.render_prometheus(),
    )
        .into_response()
}

async fn ingest_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !st.auth.verify_ingest_headers(&headers) {
        return (StatusCode::UNAUTHORIZED, "invalid ingest token").into_response();
    }
    if body.is_empty() {
        return StatusCode::ACCEPTED.into_response();
    }

    let encoding = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let max_dec = st.cfg.max_decompressed_body_bytes.max(1024 * 1024);

    let decoded = tokio::task::spawn_blocking(move || {
        let fingerprint: [u8; 32] = Sha256::digest(&body).into();
        let decoded = match encoding.as_str() {
            "zstd" => decode_batch_zstd(&body, max_dec),
            "gzip" => {
                let dec = flate2::read::GzDecoder::new(body.as_ref());
                let mut limited = dec.take((max_dec as u64).saturating_add(1));
                let mut raw = Vec::new();
                limited.read_to_end(&mut raw)?;
                if raw.len() > max_dec {
                    anyhow::bail!("gzip decompressed batch exceeds limit");
                }
                decode_batch_msgpack(&raw)
            }
            "" => {
                if body.len() > max_dec {
                    anyhow::bail!("raw batch exceeds limit");
                }
                decode_batch_msgpack(&body)
            }
            other => anyhow::bail!("unsupported Content-Encoding: {other}"),
        }?;
        Ok::<_, anyhow::Error>((fingerprint, decoded))
    })
    .await;

    let (fingerprint, (batch, mut records)) = match decoded {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return (StatusCode::BAD_REQUEST, format!("invalid batch: {e}")).into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("decode task failed: {e}"),
            )
                .into_response();
        }
    };

    st.metrics.ingest_requests.fetch_add(1, Ordering::Relaxed);
    // Even if the queue has since filled, acknowledge any previous success.
    // A rejected batch must not alter detector or accounting state.
    let persist = records.iter().any(|r| r.kind != RecordKind::Interval);
    let permit = {
        let mut accepted = st.accepted.lock();
        let now = Instant::now();
        if accepted.contains(&fingerprint, now) {
            return StatusCode::ACCEPTED.into_response();
        }
        let permit = if persist {
            match st.batch_tx.try_reserve() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    return (StatusCode::SERVICE_UNAVAILABLE, "ingest buffer full").into_response();
                }
            }
        } else {
            None
        };
        accepted.remember(fingerprint, now);
        permit
    };
    if batch.dropped > 0 {
        st.metrics
            .node_dropped
            .fetch_add(batch.dropped, Ordering::Relaxed);
    }

    if !records.is_empty() {
        let alerts = st.anomaly.observe(&records);
        if alerts > 0 {
            st.metrics
                .anomalies_total
                .fetch_add(alerts, Ordering::Relaxed);
        }
        if let Some(permit) = permit {
            // Periodic deltas are for live risk analysis only. The final row
            // remains the single source of truth for access logs and rollups.
            records.retain(|r| r.kind != RecordKind::Interval);
            let rows = records.len() as u64;
            let conns: u64 = records.iter().map(|r| r.conns.max(1) as u64).sum();
            permit.send(records);
            st.metrics.ingest_rows.fetch_add(rows, Ordering::Relaxed);
            st.metrics.ingest_conns.fetch_add(conns, Ordering::Relaxed);
        }
    }

    StatusCode::ACCEPTED.into_response()
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn login_handler(State(st): State<Arc<AppState>>, Json(req): Json<LoginReq>) -> Response {
    if !st.auth.verify_login(&req.username, &req.password) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "用户名或密码错误" })),
        )
            .into_response();
    }
    let cookie = st.auth.issue_session_cookie();
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "ok": true, "username": req.username })),
    )
        .into_response()
}

async fn logout_handler() -> Response {
    (
        StatusCode::OK,
        [(header::SET_COOKIE, AuthGuard::clear_session_cookie())],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

async fn me_handler(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !st.auth.verify_admin_headers(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "authenticated": false })),
        )
            .into_response();
    }
    Json(serde_json::json!({
        "authenticated": true,
        "username": st.cfg.web.username,
    }))
    .into_response()
}

fn require_admin(st: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if st.auth.verify_admin_headers(headers) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "未登录或鉴权失败" })),
        )
            .into_response())
    }
}

async fn admin_health_handler(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    let ch_ok = st.ch.ping().await;
    Json(serde_json::json!({
        "clickhouse_ok": ch_ok,
        "metrics": st.metrics.snapshot(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DashboardParams {
    hours: Option<u32>,
    site: Option<String>,
}

async fn regular_accounts_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(p): Query<crate::regular::Filter>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    match st.regular.query(&st.ch, p).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

async fn dashboard_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(p): Query<DashboardParams>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    let hours = p.hours.unwrap_or(24);
    let live = st.anomaly.recent_alerts();
    match st.ch.query_dashboard(hours, p.site.as_deref(), live).await {
        Ok(dash) => Json(serde_json::json!({
            "dashboard": dash,
            "health": st.metrics.snapshot(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

async fn logs_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogQuery>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    match st.ch.query_logs(&q).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

async fn export_logs_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogQuery>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    match st.ch.export_logs_csv(&q, st.cfg.web.max_export_rows).await {
        Ok(csv) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"r2bx-access-logs.csv\"",
                ),
            ],
            csv,
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

async fn forensics_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ForensicsQuery>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    match st.ch.query_forensics(&q).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct AnomalyParams {
    hours: Option<u32>,
    site: Option<String>,
    limit: Option<u32>,
}

async fn anomalies_handler(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(p): Query<AnomalyParams>,
) -> Response {
    if let Err(r) = require_admin(&st, &headers) {
        return r;
    }
    let hours = p.hours.unwrap_or(24);
    let limit = p.limit.unwrap_or(100);
    match st.ch.query_anomalies(hours, p.site.as_deref(), limit).await {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": format!("{e:#}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2bx_common::audit_proto::{NET_TCP, OUT_DIRECT, encode_batch_zstd, now_unix_ms};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn queue_refusal_retry_and_live_deltas_cannot_inflate_counts() {
        let mut cfg = AuditdConfig {
            ingest_tokens: vec!["node".into()],
            ..Default::default()
        };
        cfg.anomaly.cc_conn_threshold = 50;
        let (batch_tx, mut rx) = mpsc::channel(1);
        batch_tx.try_send(vec![]).unwrap();
        let (sink, _events) = mpsc::channel(8);
        let state = Arc::new(AppState {
            auth: AuthGuard::from_config(&cfg),
            ch: ClickHouseClient::new(reqwest::Client::new(), cfg.clickhouse.clone()),
            anomaly: AnomalyDetector::new(cfg.anomaly.clone(), sink),
            metrics: Default::default(),
            accepted: Default::default(),
            regular: Default::default(),
            cfg,
            batch_tx,
        });
        let upload = |body: Bytes| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, "Bearer node".parse().unwrap());
            headers.insert(header::CONTENT_ENCODING, "zstd".parse().unwrap());
            ingest_handler(State(state.clone()), headers, body)
        };
        let record = AuditRecord {
            kind: RecordKind::Legacy,
            site: "test".into(),
            uid: 1,
            node_id: 2,
            started_at_ms: now_unix_ms() - 100,
            duration_ms: 25,
            net: NET_TCP,
            proto: "tls".into(),
            client_ip: "192.0.2.1".parse().unwrap(),
            host: "target.example".into(),
            port: 443,
            target_ip: None,
            up: 10000,
            down: 20000,
            conns: 30,
            out: OUT_DIRECT,
        };
        let delta = AuditRecord {
            kind: RecordKind::Interval,
            conns: 0,
            ..record.clone()
        };
        let body: Bytes = encode_batch_zstd("agent", 3, &[record.clone(), delta.clone()])
            .unwrap()
            .into();
        assert_eq!(
            upload(body.clone()).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(state.metrics.node_dropped.load(Ordering::Relaxed), 0);
        assert!(rx.try_recv().unwrap().is_empty());
        // First delivery succeeds, ACK gets lost and the queue is now full.
        for _ in 0..2 {
            assert_eq!(upload(body.clone()).await.status(), StatusCode::ACCEPTED);
        }
        let deltas = encode_batch_zstd("agent", 0, &[delta]).unwrap();
        assert_eq!(upload(deltas.into()).await.status(), StatusCode::ACCEPTED);
        assert!(state.anomaly.recent_alerts().is_empty());
        assert_eq!(rx.try_recv().unwrap(), vec![record]);
        assert!(rx.try_recv().is_err());
        let snapshot = state.metrics.snapshot();
        assert_eq!(
            (
                snapshot.ingest_rows,
                snapshot.ingest_conns,
                snapshot.node_dropped
            ),
            (1, 30, 3)
        );
    }

    /// Full end-to-end pipeline test:
    /// R2bX Zstd+MessagePack batch -> r2bx-auditd /api/v1/ingest -> AnomalyDetector ->
    /// RowBinary+Zstd fan-in batcher -> mock ClickHouse server (+ WAL fallback on failure).
    #[tokio::test]
    async fn end_to_end_ingest_to_clickhouse_and_anomaly_alert() {
        // 1. Mock ClickHouse HTTP server capturing RowBinary+Zstd inserts
        let ch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ch_addr = ch_listener.local_addr().unwrap();
        let (ch_tx, mut ch_rx) = mpsc::channel::<(String, Vec<u8>)>(16);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = ch_listener.accept().await {
                let ch_tx = ch_tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut hdr_end = None;
                    let mut cl = 0usize;
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if hdr_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                hdr_end = Some(pos + 4);
                                let hdr = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.eq_ignore_ascii_case("content-length") {
                                            cl = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(he) = hdr_end {
                            if buf.len() >= he + cl {
                                break;
                            }
                        }
                    }
                    let Some(he) = hdr_end else { return };
                    let first_line = String::from_utf8_lossy(&buf[..he])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let body = buf[he..he + cl].to_vec();
                    let _ = ch_tx.send((first_line, body)).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        // 2. Boot real r2bx-auditd router
        let wal_dir = std::env::temp_dir().join(format!("r2bx-e2e-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&wal_dir);

        let mut cfg = AuditdConfig::default();
        cfg.ingest_tokens = vec!["node-tok".into()];
        cfg.web.password = "admin-pw".into();
        cfg.web.admin_token = "panel-tok".into();
        cfg.clickhouse.url = format!("http://{ch_addr}");
        cfg.clickhouse.flush_interval_ms = 200;
        cfg.clickhouse.auto_init_schema = false;
        cfg.wal.dir = wal_dir.to_string_lossy().into_owned();
        cfg.anomaly.cc_conn_threshold = 50;

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let wal = Arc::new(crate::wal::DiskWal::open(&cfg.wal.dir, cfg.wal.max_bytes).unwrap());
        let metrics = Arc::new(Metrics::default());
        let (batch_tx, batch_rx) = mpsc::channel(64);
        let (anom_tx, anom_rx) = mpsc::channel(64);
        let anomaly = AnomalyDetector::new(cfg.anomaly.clone(), anom_tx);

        tokio::spawn(crate::ingest::run_batch_writer(
            http.clone(),
            cfg.clickhouse.clone(),
            batch_rx,
            wal.clone(),
            metrics.clone(),
        ));
        tokio::spawn(crate::ingest::run_anomaly_sink(
            http.clone(),
            cfg.clickhouse.clone(),
            cfg.anomaly.clone(),
            anom_rx,
        ));

        let state = Arc::new(AppState {
            accepted: Default::default(),
            regular: Default::default(),
            auth: AuthGuard::from_config(&cfg),
            ch: ClickHouseClient::new(http.clone(), cfg.clickhouse.clone()),
            cfg,
            batch_tx,
            anomaly: anomaly.clone(),
            metrics: metrics.clone(),
        });
        let app = build_router(state);
        let audit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let audit_addr = audit_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(audit_listener, app).await;
        });

        // 3. Push a Zstd+MessagePack batch containing a CC burst (conns=80)
        let rec = AuditRecord {
            kind: RecordKind::Legacy,
            started_at_ms: now_unix_ms(),
            duration_ms: 120,
            site: Arc::from("https://panel.test"),
            node_id: 2,
            uid: 999,
            client_ip: "39.144.156.103".parse().unwrap(),
            net: NET_TCP,
            proto: Arc::from("tls"),
            host: "victim.example".into(),
            port: 443,
            target_ip: Some("104.16.132.229".parse().unwrap()),
            up: 4096,
            down: 8192,
            conns: 80,
            out: OUT_DIRECT,
        };
        let payload = encode_batch_zstd("hk-node-1", 2, &[rec]).unwrap();

        // Unauthorized token rejected
        let bad = http
            .post(format!("http://{audit_addr}/api/v1/ingest"))
            .bearer_auth("wrong")
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        // Authorized ingest accepted
        let ok = http
            .post(format!("http://{audit_addr}/api/v1/ingest"))
            .bearer_auth("node-tok")
            .header("Content-Type", "application/msgpack")
            .header("Content-Encoding", "zstd")
            .body(payload)
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::ACCEPTED);

        // Expect both `anomalies` and `access_logs` RowBinary+Zstd inserts at mock ClickHouse
        let mut tables = Vec::new();
        for _ in 0..2 {
            let (req_line, zbody) = tokio::time::timeout(Duration::from_secs(3), ch_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let raw = zstd::stream::decode_all(zbody.as_slice()).unwrap();
            assert!(!raw.is_empty());
            tables.push(req_line);
        }
        assert!(tables.iter().any(|l| l.contains("access_logs")));
        assert!(tables.iter().any(|l| l.contains("anomalies")));
        assert_eq!(metrics.ingest_rows.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.ingest_conns.load(Ordering::Relaxed), 80);
        assert_eq!(metrics.node_dropped.load(Ordering::Relaxed), 2);
        assert_eq!(anomaly.recent_alerts().len(), 1);

        // Verify /metrics with X-Admin-Token
        let m = http
            .get(format!("http://{audit_addr}/metrics"))
            .header("X-Admin-Token", "panel-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(m.status(), StatusCode::OK);
        assert!(
            m.text()
                .await
                .unwrap()
                .contains("auditd_ingest_conns_total 80")
        );

        let _ = std::fs::remove_dir_all(&wal_dir);
    }
}

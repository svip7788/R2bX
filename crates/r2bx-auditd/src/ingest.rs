//! Fan-in ClickHouse batcher, WAL replay loop, anomaly sink, and runtime metrics.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use parking_lot::Mutex;
use r2bx_common::audit_proto::AuditRecord;
use serde::Serialize;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::anomaly::send_external_notifications;
use crate::config::{AnomalyConfig, ClickHouseConfig};
use crate::rowbinary::{encode_access_logs_zstd, encode_anomalies_zstd, AnomalyRow};
use crate::wal::DiskWal;

#[derive(Default)]
pub struct Metrics {
    pub ingest_requests: AtomicU64,
    pub ingest_rows: AtomicU64,
    pub ingest_conns: AtomicU64,
    pub node_dropped: AtomicU64,
    pub ch_flushes: AtomicU64,
    pub ch_flush_rows: AtomicU64,
    pub ch_flush_errors: AtomicU64,
    pub ch_last_flush_ms: AtomicU64,
    pub wal_bytes: AtomicU64,
    pub wal_segments: AtomicU64,
    pub wal_replayed: AtomicU64,
    pub wal_dropped_segments: AtomicU64,
    pub anomalies_total: AtomicU64,
    rate: Mutex<RateWindow>,
}

struct RateWindow {
    last_ts: Instant,
    last_rows: u64,
    rows_per_sec: f64,
}

impl Default for RateWindow {
    fn default() -> Self {
        Self {
            last_ts: Instant::now(),
            last_rows: 0,
            rows_per_sec: 0.0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthSnapshot {
    pub rows_per_sec: f64,
    pub ingest_requests: u64,
    pub ingest_rows: u64,
    pub ingest_conns: u64,
    pub node_dropped: u64,
    pub ch_flushes: u64,
    pub ch_flush_errors: u64,
    pub ch_last_flush_ms: u64,
    pub wal_bytes: u64,
    pub wal_segments: u64,
    pub wal_replayed: u64,
    pub wal_dropped_segments: u64,
    pub anomalies_total: u64,
}

impl Metrics {
    pub fn snapshot(&self) -> HealthSnapshot {
        let total_rows = self.ingest_rows.load(Ordering::Relaxed);
        let rps = {
            let mut r = self.rate.lock();
            let elapsed = r.last_ts.elapsed().as_secs_f64();
            if elapsed >= 1.0 {
                let delta = total_rows.saturating_sub(r.last_rows);
                r.rows_per_sec = delta as f64 / elapsed;
                r.last_rows = total_rows;
                r.last_ts = Instant::now();
            }
            (r.rows_per_sec * 10.0).round() / 10.0
        };
        HealthSnapshot {
            rows_per_sec: rps,
            ingest_requests: self.ingest_requests.load(Ordering::Relaxed),
            ingest_rows: total_rows,
            ingest_conns: self.ingest_conns.load(Ordering::Relaxed),
            node_dropped: self.node_dropped.load(Ordering::Relaxed),
            ch_flushes: self.ch_flushes.load(Ordering::Relaxed),
            ch_flush_errors: self.ch_flush_errors.load(Ordering::Relaxed),
            ch_last_flush_ms: self.ch_last_flush_ms.load(Ordering::Relaxed),
            wal_bytes: self.wal_bytes.load(Ordering::Relaxed),
            wal_segments: self.wal_segments.load(Ordering::Relaxed),
            wal_replayed: self.wal_replayed.load(Ordering::Relaxed),
            wal_dropped_segments: self.wal_dropped_segments.load(Ordering::Relaxed),
            anomalies_total: self.anomalies_total.load(Ordering::Relaxed),
        }
    }

    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        format!(
            "# TYPE auditd_ingest_requests_total counter\n\
             auditd_ingest_requests_total {}\n\
             # TYPE auditd_ingest_rows_total counter\n\
             auditd_ingest_rows_total {}\n\
             # TYPE auditd_ingest_conns_total counter\n\
             auditd_ingest_conns_total {}\n\
             # TYPE auditd_ingest_rows_per_sec gauge\n\
             auditd_ingest_rows_per_sec {}\n\
             # TYPE auditd_node_dropped_total counter\n\
             auditd_node_dropped_total {}\n\
             # TYPE auditd_ch_flushes_total counter\n\
             auditd_ch_flushes_total {}\n\
             # TYPE auditd_ch_flush_errors_total counter\n\
             auditd_ch_flush_errors_total {}\n\
             # TYPE auditd_ch_last_flush_ms gauge\n\
             auditd_ch_last_flush_ms {}\n\
             # TYPE auditd_wal_bytes gauge\n\
             auditd_wal_bytes {}\n\
             # TYPE auditd_wal_segments gauge\n\
             auditd_wal_segments {}\n\
             # TYPE auditd_wal_replayed_total counter\n\
             auditd_wal_replayed_total {}\n\
             # TYPE auditd_wal_dropped_segments_total counter\n\
             auditd_wal_dropped_segments_total {}\n\
             # TYPE auditd_anomalies_total counter\n\
             auditd_anomalies_total {}\n",
            s.ingest_requests,
            s.ingest_rows,
            s.ingest_conns,
            s.rows_per_sec,
            s.node_dropped,
            s.ch_flushes,
            s.ch_flush_errors,
            s.ch_last_flush_ms,
            s.wal_bytes,
            s.wal_segments,
            s.wal_replayed,
            s.wal_dropped_segments,
            s.anomalies_total,
        )
    }
}

pub async fn post_rowbinary_zstd(
    client: &reqwest::Client,
    cfg: &ClickHouseConfig,
    table: &str,
    body: Bytes,
) -> Result<()> {
    let base = cfg.url.trim_end_matches('/');
    let query = format!("INSERT INTO {}.{} FORMAT RowBinary", cfg.database, table);
    let mut req = client
        .post(format!("{base}/"))
        .query(&[("query", query.as_str())])
        .header("Content-Encoding", "zstd")
        .header("Content-Type", "application/octet-stream")
        .body(body);
    if !cfg.user.is_empty() {
        req = req.header("X-ClickHouse-User", &cfg.user);
    }
    if !cfg.password.is_empty() {
        req = req.header("X-ClickHouse-Key", &cfg.password);
    }
    let resp = req.send().await.context("send ClickHouse RowBinary insert")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("ClickHouse insert HTTP {status}: {}", text.trim());
    }
    Ok(())
}

async fn flush_batch(
    batch: Vec<AuditRecord>,
    client: &reqwest::Client,
    cfg: &ClickHouseConfig,
    wal: &DiskWal,
    metrics: &Metrics,
) {
    if batch.is_empty() {
        return;
    }
    let rows_n = batch.len() as u64;
    let compressed = match tokio::task::spawn_blocking(move || encode_access_logs_zstd(&batch)).await {
        Ok(Ok(b)) => Bytes::from(b),
        Ok(Err(e)) => {
            error!("encode RowBinary batch failed: {e}");
            return;
        }
        Err(e) => {
            error!("encode RowBinary join error: {e}");
            return;
        }
    };

    let t0 = Instant::now();
    match post_rowbinary_zstd(client, cfg, "access_logs", compressed.clone()).await {
        Ok(()) => {
            metrics.ch_flushes.fetch_add(1, Ordering::Relaxed);
            metrics.ch_flush_rows.fetch_add(rows_n, Ordering::Relaxed);
            metrics
                .ch_last_flush_ms
                .store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
        Err(e) => {
            metrics.ch_flush_errors.fetch_add(1, Ordering::Relaxed);
            warn!(rows = rows_n, "ClickHouse flush failed; spilling to WAL: {e}");
            match wal.append(&compressed) {
                Ok((evicted, st)) => {
                    if evicted > 0 {
                        metrics
                            .wal_dropped_segments
                            .fetch_add(evicted, Ordering::Relaxed);
                    }
                    metrics.wal_segments.store(st.segments, Ordering::Relaxed);
                    metrics.wal_bytes.store(st.bytes, Ordering::Relaxed);
                }
                Err(we) => error!("WAL spill failed (batch lost): {we}"),
            }
        }
    }
}

/// Fan-in batch writer: merges concurrent node uploads into large ClickHouse
/// RowBinary+Zstd blocks (`flush_interval_ms` or `max_batch_rows`), spilling
/// transparently to local NVMe WAL if ClickHouse is temporarily unavailable.
pub async fn run_batch_writer(
    client: reqwest::Client,
    cfg: ClickHouseConfig,
    mut rx: mpsc::Receiver<Vec<AuditRecord>>,
    wal: Arc<DiskWal>,
    metrics: Arc<Metrics>,
) {
    let flush_interval = Duration::from_millis(cfg.flush_interval_ms.clamp(200, 30_000));
    let max_rows = cfg.max_batch_rows.clamp(1_000, 1_000_000);
    let mut buf: Vec<AuditRecord> = Vec::with_capacity(max_rows.min(16_384));
    let mut tick = tokio::time::interval(flush_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(mut recs) => {
                        buf.append(&mut recs);
                        while buf.len() < max_rows {
                            match rx.try_recv() {
                                Ok(mut more) => buf.append(&mut more),
                                Err(_) => break,
                            }
                        }
                        if buf.len() >= max_rows {
                            let batch = std::mem::take(&mut buf);
                            flush_batch(batch, &client, &cfg, &wal, &metrics).await;
                        }
                    }
                    None => {
                        let batch = std::mem::take(&mut buf);
                        flush_batch(batch, &client, &cfg, &wal, &metrics).await;
                        return;
                    }
                }
            }
            _ = tick.tick() => {
                if !buf.is_empty() {
                    let batch = std::mem::take(&mut buf);
                    flush_batch(batch, &client, &cfg, &wal, &metrics).await;
                }
            }
        }
    }
}

/// Replays spilled WAL segments oldest-first once ClickHouse is healthy again.
pub async fn run_wal_replayer(
    client: reqwest::Client,
    cfg: ClickHouseConfig,
    wal: Arc<DiskWal>,
    metrics: Arc<Metrics>,
) {
    let init = wal.stats();
    metrics.wal_segments.store(init.segments, Ordering::Relaxed);
    metrics.wal_bytes.store(init.bytes, Ordering::Relaxed);
    if init.segments > 0 {
        info!(segments = init.segments, bytes = init.bytes, "found pending WAL segments to replay");
    }

    let mut interval = tokio::time::interval(Duration::from_secs(3));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        while let Some(path) = wal.peek_oldest() {
            let Ok(data) = tokio::fs::read(&path).await else {
                break;
            };
            match post_rowbinary_zstd(&client, &cfg, "access_logs", Bytes::from(data)).await {
                Ok(()) => {
                    let st = wal.remove(&path);
                    metrics.wal_replayed.fetch_add(1, Ordering::Relaxed);
                    metrics.wal_segments.store(st.segments, Ordering::Relaxed);
                    metrics.wal_bytes.store(st.bytes, Ordering::Relaxed);
                }
                Err(e) => {
                    warn!(segment = %path.display(), "WAL replay deferred: {e}");
                    break;
                }
            }
        }
    }
}

/// Persists triggered anomalies into ClickHouse `anomalies` table and fires external webhooks.
pub async fn run_anomaly_sink(
    client: reqwest::Client,
    ch_cfg: ClickHouseConfig,
    anomaly_cfg: AnomalyConfig,
    mut rx: mpsc::Receiver<AnomalyRow>,
) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < 64 {
            match rx.try_recv() {
                Ok(more) => batch.push(more),
                Err(_) => break,
            }
        }
        if let Ok(z) = encode_anomalies_zstd(&batch) {
            if let Err(e) = post_rowbinary_zstd(&client, &ch_cfg, "anomalies", Bytes::from(z)).await {
                warn!("write anomalies to ClickHouse failed: {e}");
            }
        }
        for row in &batch {
            if matches!(row.rule, "probe_watch" | "other_watch") {
                continue;
            }
            send_external_notifications(&client, &anomaly_cfg, row).await;
        }
    }
}

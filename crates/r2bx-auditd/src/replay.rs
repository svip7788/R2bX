//! Streaming replay of ClickHouse access_logs RowBinary in session-end order.
//! No database writes, HTTP client, WAL, live clock or external notification sink.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use clap::Args;
use r2bx_common::audit_proto::{AuditRecord, RecordKind, normalize_ip};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::anomaly::AnomalyDetector;
use crate::config::{AnomalyConfig, AuditdConfig};
use crate::risk::{level_for, risk_score, window_id};

#[derive(Args)]
pub struct Options {
    /// Optional auditd.json. Only its anomaly thresholds are used.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Inclusive Unix ms. Earlier rows warm up the window and cooldown.
    #[arg(long)]
    from_ms: i64,
    /// Exclusive Unix ms.
    #[arg(long)]
    to_ms: i64,
    /// Include per-account scores. Use an anonymized input if sharing the result.
    #[arg(long)]
    accounts: bool,
}

fn read_bytes<const N: usize>(src: &mut impl Read) -> Result<[u8; N]> {
    let mut value = [0; N];
    src.read_exact(&mut value)?;
    Ok(value)
}

fn read_str(src: &mut impl Read) -> Result<String> {
    let mut size = 0;
    for shift in [0, 7, 14] {
        let [b] = read_bytes(src)?;
        size |= ((b & 127) as usize) << shift;
        if b < 128 {
            ensure!(size <= 65536, "string too long");
            let mut bytes = vec![0; size];
            src.read_exact(&mut bytes)?;
            return Ok(String::from_utf8(bytes)?);
        }
    }
    anyhow::bail!("invalid RowBinary string size")
}

fn read_row(src: &mut impl Read) -> Result<AuditRecord> {
    let ip = |src: [u8; 16]| normalize_ip(IpAddr::V6(Ipv6Addr::from(src)));
    let row = AuditRecord {
        kind: RecordKind::Legacy,
        started_at_ms: i64::from_le_bytes(read_bytes(src)?),
        duration_ms: u32::from_le_bytes(read_bytes(src)?),
        site: Arc::from(read_str(src)?),
        node_id: u32::from_le_bytes(read_bytes(src)?),
        uid: u32::from_le_bytes(read_bytes(src)?),
        client_ip: ip(read_bytes(src)?),
        net: read_bytes::<1>(src)?[0],
        proto: Arc::from(read_str(src)?),
        host: read_str(src)?,
        port: u16::from_le_bytes(read_bytes(src)?),
        target_ip: Some(ip(read_bytes(src)?)).filter(|ip| !ip.is_unspecified()),
        up: u64::from_le_bytes(read_bytes(src)?),
        down: u64::from_le_bytes(read_bytes(src)?),
        conns: u32::from_le_bytes(read_bytes(src)?),
        out: read_bytes::<1>(src)?[0],
    };
    ensure!(
        matches!(row.net, 1 | 2) && matches!(row.out, 1 | 2) && row.conns > 0,
        "expected access_logs column order and types"
    );
    Ok(row)
}

#[derive(Default, Serialize)]
struct Summary {
    rows: u64,
    warmup_rows: u64,
    active_users: usize,
    alerts: u64,
    alerted_users: usize,
    by_rule: BTreeMap<&'static str, u64>,
    users_by_level: BTreeMap<&'static str, u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    accounts: Vec<Account>,
}

#[derive(Serialize)]
struct Account {
    site: String,
    uid: u32,
    score: u32,
    level: &'static str,
    windows: BTreeMap<&'static str, u64>,
}

pub fn run(opts: Options) -> Result<()> {
    let cfg = match &opts.config {
        Some(path) => AuditdConfig::load(path)?.anomaly,
        None => AnomalyConfig::default(),
    };
    let stdin = io::stdin();
    let summary = replay(
        io::BufReader::with_capacity(256 * 1024, stdin.lock()),
        cfg,
        &opts,
    )?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn replay(mut input: impl BufRead, cfg: AnomalyConfig, opts: &Options) -> Result<Summary> {
    ensure!(
        opts.from_ms >= 0 && opts.to_ms > opts.from_ms,
        "invalid replay interval"
    );
    ensure!(cfg.enable, "anomaly detector is disabled");
    let (sink, _) = mpsc::channel(1);
    let detector = AnomalyDetector::new(cfg, sink);
    let mut report = Summary::default();
    let mut active = rustc_hash::FxHashSet::default();
    let mut windows = BTreeMap::<(String, u32), BTreeMap<&str, BTreeSet<i64>>>::new();
    let mut pending = Vec::with_capacity(4096);
    let epoch = Instant::now();
    let mut last = 0;
    let mut batch_start = 0;
    let mut consume = |batch: &[AuditRecord], ts: i64, report: &mut Summary| {
        let now = epoch + Duration::from_millis(ts as u64);
        for event in detector.observe_at(batch, now, ts) {
            if ts < opts.from_ms {
                continue;
            }
            report.alerts += 1;
            *report.by_rule.entry(event.rule).or_default() += 1;
            windows
                .entry((event.site, event.uid))
                .or_default()
                .entry(event.rule)
                .or_default()
                .insert(window_id(ts, event.window_sec));
        }
    };
    while !input.fill_buf()?.is_empty() {
        let row = read_row(&mut input).context("invalid access_logs RowBinary input")?;
        let end = row.started_at_ms.saturating_add(i64::from(row.duration_ms));
        ensure!(
            end >= last && end < opts.to_ms,
            "rows must be sorted by end time and before --to-ms"
        );
        if !pending.is_empty()
            && (end - batch_start >= 1000
                || pending.len() == 8192
                || (last < opts.from_ms && end >= opts.from_ms))
        {
            consume(&pending, last, &mut report);
            pending.clear();
        }
        if pending.is_empty() {
            batch_start = end;
        }
        if end >= opts.from_ms {
            report.rows += 1;
            active.insert((row.site.clone(), row.uid));
        } else {
            report.warmup_rows += 1;
        }
        pending.push(row);
        last = end;
    }
    consume(&pending, last, &mut report);
    report.active_users = active.len();
    report.alerted_users = windows.len();
    for ((site, uid), signals) in windows {
        let windows: BTreeMap<_, _> = signals
            .into_iter()
            .map(|(rule, signals)| (rule, signals.len() as u64))
            .collect();
        let score = risk_score(windows.iter().map(|(key, &n)| (*key, n)));
        let level = level_for(score);
        *report.users_by_level.entry(level).or_default() += 1;
        if opts.accounts {
            report.accounts.push(Account {
                site,
                uid,
                score,
                level,
                windows,
            });
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rowbinary::encode_access_logs;

    #[test]
    fn replay_roundtrip_and_order() {
        let r = AuditRecord {
            kind: RecordKind::Legacy,
            started_at_ms: 1_700_000_000_000,
            duration_ms: 20,
            site: Arc::from("example"),
            uid: 42,
            node_id: 12,
            client_ip: "192.0.2.3".parse().unwrap(),
            net: 1,
            proto: Arc::from("tls"),
            host: "target.example".into(),
            port: 443,
            target_ip: None,
            up: 320000,
            down: 8400000,
            conns: 3500,
            out: 1,
        };
        let mut buf = vec![];
        encode_access_logs(std::slice::from_ref(&r), &mut buf);
        assert_eq!(read_row(&mut buf.as_slice()).unwrap(), r);
        let opts = Options {
            config: None,
            from_ms: r.started_at_ms,
            to_ms: r.started_at_ms + 1000,
            accounts: true,
        };
        let report = replay(buf.as_slice(), AnomalyConfig::default(), &opts).unwrap();
        assert_eq!((report.rows, report.active_users, report.alerts), (1, 1, 1));
        assert_eq!(report.accounts[0].level, "medium");
        assert!(replay(&buf[..buf.len() - 1], AnomalyConfig::default(), &opts).is_err());
        encode_access_logs(
            &[AuditRecord {
                duration_ms: 5,
                ..r
            }],
            &mut buf,
        );
        assert!(replay(buf.as_slice(), AnomalyConfig::default(), &opts).is_err());
    }
}

use super::*;
use r2bx_common::audit_proto::{NET_TCP, NET_UDP, OUT_DIRECT, RecordKind};
use std::time::Duration;

const NOW: i64 = 1_700_000_000_000;
const MIB: u64 = 1 << 20;

fn record(host: &str, port: u16, conns: u32) -> AuditRecord {
    AuditRecord {
        kind: RecordKind::Legacy,
        started_at_ms: NOW - 1_000,
        duration_ms: 200,
        site: Arc::from("https://site.test"),
        node_id: 2,
        uid: 10,
        client_ip: "192.0.2.4".parse().unwrap(),
        net: NET_TCP,
        proto: Arc::from("tls"),
        host: host.into(),
        port,
        target_ip: Some("203.0.113.9".parse().unwrap()),
        up: u64::from(conns) * 1809,
        down: u64::from(conns) * 5742,
        conns,
        out: OUT_DIRECT,
    }
}

fn replay(rows: &[AuditRecord]) -> Vec<AnomalyRow> {
    let (tx, mut rx) = mpsc::channel(16);
    let detector = AnomalyDetector::new(AnomalyConfig::default(), tx);
    let fired = detector.observe_at(rows, Instant::now(), NOW);
    assert!(rx.try_recv().is_err());
    assert!(detector.recent_alerts().is_empty());
    fired
}

#[test]
fn false_positive_guards_and_live_cooldown() {
    let (tx, mut rx) = mpsc::channel(16);
    let cfg = AnomalyConfig {
        cc_conn_threshold: 50,
        scan_target_threshold: 5,
        up_spike_bytes: 1000,
        ..Default::default()
    };
    let det = AnomalyDetector::new(cfg, tx);
    let mut r = record("victim.test", 443, 60);
    r.started_at_ms = now_unix_ms() - 500;
    assert_eq!(det.observe(&[r.clone()]), 1);
    assert_eq!(rx.try_recv().unwrap().rule, "cc_burst");
    assert_eq!(det.observe(&[r.clone()]), 0);
    assert_eq!(det.recent_alerts().len(), 1);
    for (i, host) in [
        "8.8.8.8",
        "uslax2.icloud-content.com",
        "video.test",
        "steam.test",
    ]
    .iter()
    .enumerate()
    {
        let mut sample = r.clone();
        sample.uid += i as u32 + 1;
        sample.host = host.to_string();
        sample.up = 10 * MIB;
        if i == 2 {
            sample.down = 128 * 1024 * 60;
        }
        if i == 3 {
            sample.net = NET_UDP;
            sample.target_ip = Some("155.133.252.52".parse().unwrap());
        }
        assert_eq!(det.observe(&[sample]), 0);
    }
}

#[test]
fn distributed_latency_checks_are_silent_but_concentrated_connections_remain() {
    for host in ["cp.cloudflare.com", "speed-check.test"] {
        let rows: Vec<_> = (0..88)
            .map(|i| {
                let mut r = record(host, 443, if i == 0 { 138 } else { 41 });
                r.node_id = i;
                r
            })
            .collect();
        assert!(replay(&rows).is_empty());
    }
    let mut rows: Vec<_> = (0..3)
        .map(|i| {
            let mut r = record("service.test", 443, [3900, 7152, 2000][i]);
            r.node_id = i as u32 + 1;
            r.client_ip = format!("192.0.2.{}", i + 1).parse().unwrap();
            r.target_ip = Some(format!("203.0.113.{}", i + 1).parse().unwrap());
            r
        })
        .collect();
    rows.push(record("service.test", 8443, 1500));
    let result = replay(&rows);
    assert_eq!(result.len(), 1);
    let a = &result[0];
    assert_eq!(
        (a.rule, a.port, a.metric_val, a.node_id),
        ("cc_burst", 443, 13_052, 2)
    );
    assert_eq!(a.client_ip, Some(rows[1].client_ip));
    assert_eq!(a.target_ip, rows[1].target_ip);
    assert!(a.detail.contains("3 个节点"));
    assert_eq!(
        replay(&[record("CP.Cloudflare.com.", 443, 3000)])[0].rule,
        "probe_watch"
    );
}

#[test]
fn real_short_connections_cross_threshold_across_batches_and_expire_by_event_time() {
    let (tx, _) = mpsc::channel(8);
    let detector = AnomalyDetector::new(AnomalyConfig::default(), tx);
    let now = Instant::now();
    let mut first = record("service.test", 443, 1);
    first.started_at_ms -= 35_000;
    let mut last = record("service.test", 443, 1);
    last.node_id = 3;
    let before = vec![first.clone(); 2200];
    let after = vec![last.clone(); 801];
    assert!(detector.observe_at(&before, now, NOW - 35_000).is_empty());
    let result = detector.observe_at(&after, now + Duration::from_secs(35), NOW);
    assert_eq!(
        (result[0].rule, result[0].metric_val, result[0].node_id),
        ("cc_burst", 3001, 2)
    );
    let mut late = record("delayed.test", 443, 5000);
    late.started_at_ms -= 80_000;
    assert!(replay(&[late]).is_empty());
    let mut long = record("long.test", 443, 5000);
    long.started_at_ms -= 30_000;
    long.duration_ms = 30_000;
    assert!(replay(&[long]).is_empty());
    first.started_at_ms = NOW - 60_001;
    assert!(
        replay(&[
            AuditRecord {
                conns: 2999,
                ..first
            },
            last
        ])
        .is_empty()
    );
}

#[test]
fn retry_watch_does_not_repeat_with_each_host_and_window() {
    let (tx, _) = mpsc::channel(8);
    let detector = AnomalyDetector::new(AnomalyConfig::default(), tx);
    let now = Instant::now();
    let mut r = record("timeout.test", 443, 4000);
    r.down = 0;
    let first = detector.observe_at(&[r.clone()], now, NOW);
    assert_eq!(first[0].rule, "other_watch");
    r.host = "retry.test".into();
    r.started_at_ms += 600_000;
    assert!(
        detector
            .observe_at(&[r], now + Duration::from_secs(600), NOW + 600_000)
            .is_empty()
    );
}

fn many_ips(port: u16) -> Vec<AuditRecord> {
    (0..320)
        .map(|i| {
            let mut r = record("", port, 1);
            r.target_ip = Some(
                format!("198.51.{}.{}", i / 250, i % 250 + 1)
                    .parse()
                    .unwrap(),
            );
            r.up = 16;
            r.down = 10;
            r
        })
        .collect()
}

#[test]
fn preserves_single_host_and_service_sweeps_without_counting_browsing_or_p2p() {
    let host: Vec<_> = (30_000..30_123)
        .map(|p| {
            let mut r = record("single.test", p, 1);
            r.down = 1024;
            r
        })
        .collect();
    let alerts = replay(&host);
    assert_eq!((alerts[0].rule, alerts[0].metric_val), ("scan_host", 123));
    let mut scan = many_ips(22);
    for row in &mut scan[50..] {
        row.node_id = 77;
    }
    scan.insert(0, record("unrelated.test", 443, 5));
    let alerts = replay(&scan);
    assert_eq!(alerts[0].node_id, 77);
    assert_eq!(
        (alerts[0].rule, alerts[0].metric_val, alerts[0].port),
        ("scan_sweep", 320, 22)
    );
    assert!(replay(&many_ips(4001)).is_empty());
    let mut web = many_ips(443);
    assert_eq!(replay(&web)[0].rule, "scan_sweep");
    for r in &mut web {
        r.up = 1300;
        r.down = 2200;
    }
    assert!(replay(&web).is_empty());
    for (i, r) in web.iter_mut().enumerate() {
        r.up = 20;
        r.down = 20;
        r.host = format!("s{i}.test");
    }
    assert!(replay(&web).is_empty());
    for (i, r) in web.iter_mut().enumerate() {
        r.host.clear();
        r.target_ip = Some(format!("2001:db8:{i:x}::1").parse().unwrap());
    }
    assert!(replay(&web).is_empty());
}

#[test]
fn lifetime_totals_are_never_treated_as_a_burst_but_measured_intervals_can_trigger() {
    let mut r = record("stream.test", 443, 1);
    r.net = NET_UDP;
    r.up = 350 * MIB;
    r.down = 20 * MIB;
    r.started_at_ms = NOW - 1_800_000;
    r.duration_ms = 1_800_000;
    assert!(replay(&[r.clone()]).is_empty());
    r.kind = RecordKind::Final;
    r.started_at_ms = NOW - 30_000;
    r.duration_ms = 30_000;
    assert!(replay(&[r.clone()]).is_empty());
    let mut rows = vec![record("unrelated.test", 443, 1), r.clone()];
    for i in 0..3 {
        let mut part = r.clone();
        part.kind = RecordKind::Interval;
        part.started_at_ms = NOW - (3 - i) * 10_000;
        part.duration_ms = 10_000;
        part.conns = u32::from(i == 0);
        part.node_id = 7;
        part.up = 100 * MIB;
        part.down = 2 * MIB;
        rows.push(part);
    }
    assert!(replay(&rows[..4]).is_empty());
    let alerts = replay(&rows);
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        (alerts[0].rule, alerts[0].metric_val, alerts[0].node_id),
        ("udp_upload", 300 * MIB, 7)
    );
    assert_eq!(alerts[0].host, "stream.test");
}

#[test]
fn tcp_intervals_do_not_create_connections_or_duplicate_final_records() {
    let mut delta = record("upload.test", 443, 0);
    delta.kind = RecordKind::Interval;
    delta.up = 512 * MIB;
    delta.down = 1024;
    assert!(replay(&vec![delta.clone(); 101]).is_empty());
    let mut final_row = record("upload.test", 443, 100);
    final_row.kind = RecordKind::Final;
    final_row.up = 512 * MIB;
    assert!(replay(&[delta.clone(), final_row.clone()]).is_empty());
    delta.conns = 100;
    let result = replay(&[delta, final_row]);
    assert_eq!(result.len(), 1);
    assert_eq!(
        (result[0].rule, result[0].metric_val),
        ("tcp_upload", 512 * MIB)
    );
}

#[test]
fn mail_reconnects_and_sparse_folded_replies_only_warrant_review() {
    for n in [3, 15] {
        let rows: Vec<_> = (0..n)
            .map(|id| {
                let mut r = record("mail.test", 993, 1200);
                r.node_id = id;
                r.up = 580 * 1200;
                r.down = 4650 * 1200;
                r
            })
            .collect();
        let alerts = replay(&rows);
        assert_eq!(alerts[0].rule, "other_watch");
        assert!(alerts[0].detail.contains("邮件"));
    }
    let mut folded = record("web.test", 443, 3500);
    folded.down = 1024 * 1024; // one larger reply can dominate the mean
    assert_eq!(replay(&[folded.clone()])[0].rule, "other_watch");
    folded.up = 320_000;
    folded.down = 8_400_000;
    assert_eq!(replay(&[folded])[0].rule, "cc_burst");
}

#[test]
fn spread_is_relative_but_a_single_node_crossing_the_threshold_still_counts() {
    let mut rows: Vec<_> = (0..10)
        .map(|i| {
            let mut r = record("probe.test", 443, 800);
            r.node_id = i;
            r
        })
        .collect();
    assert!(replay(&rows).is_empty());
    for r in &mut rows {
        r.conns = 3_000;
        r.up = 3_000 * 1809;
        r.down = 3_000 * 5742;
    }
    assert_eq!(replay(&rows)[0].rule, "cc_burst");
}

#[test]
fn partial_boundary_slice_cannot_inflate_upload_ratio() {
    for net in [NET_TCP, NET_UDP] {
        let (tx, _) = mpsc::channel(8);
        let detector = AnomalyDetector::new(AnomalyConfig::default(), tx);
        let now = Instant::now();
        let mut old = record("old.test", 443, 1);
        old.net = net;
        old.down = 90 * MIB;
        old.started_at_ms = NOW - 59_000;
        assert!(detector.observe_at(&[old], now, NOW - 58_000).is_empty());
        let mut recent = record("new.test", 443, 100);
        recent.net = net;
        recent.up = 512 * MIB;
        // The earliest slice straddles the start of the window.
        assert!(
            detector
                .observe_at(
                    &[recent.clone()],
                    now + Duration::from_secs(63),
                    NOW + 5_000
                )
                .is_empty()
        );
        recent.up = 1;
        recent.started_at_ms = NOW + 10_000;
        let alert = detector.observe_at(&[recent], now + Duration::from_secs(69), NOW + 11_000);
        assert_eq!(alert[0].metric_val, 512 * MIB + 1);
        assert!(alert[0].detail.contains("含边界时间片"));
    }
}

//! Shared dashboard and replay policy. Scores are review priorities, not probabilities.

/// Match the Unix-time buckets used in ClickHouse. A burst against several targets
/// in the same window can produce several notifications but only one risk signal.
pub fn window_id(detected_at_ms: i64, window_sec: u16) -> i64 {
    detected_at_ms.div_euclid(i64::from(window_sec.max(1)) * 1_000)
}

/// Input is (rule, distinct windows) per site and account. Keep the strongest
/// evidence only. Repeated weak signals cannot push a stronger rule over a cutoff.
pub fn risk_score<'a>(rules: impl IntoIterator<Item = (&'a str, u64)>) -> u32 {
    rules
        .into_iter()
        .map(|(rule, windows)| {
            if windows == 0 {
                return 0;
            }
            let scores = match rule {
                "scan_host" => [55, 75, 85, 95],
                "scan_sweep" | "cc_burst" => [40, 55, 70, 80],
                "tcp_upload" | "udp_upload" => [20, 35, 45, 50],
                "probe_watch" | "other_watch" => return 15,
                // Earlier detectors mixed whole-session totals into short windows.
                // Never carry their historical hit counts into the new score.
                _ => return 0,
            };
            scores[(windows.min(4) - 1) as usize]
        })
        .max()
        .unwrap_or(0)
}

pub fn level_for(score: u32) -> &'static str {
    match score {
        70.. => "high",
        35.. => "medium",
        _ => "watch",
    }
}

pub fn rule_label(rule: &str) -> &'static str {
    match rule {
        "cc_burst" => "集中高频短连接",
        "scan_host" => "单目标多端口探测",
        "scan_sweep" => "批量服务探测",
        "tcp_upload" => "TCP 高上行",
        "udp_upload" => "UDP 高上行",
        "probe_watch" => "疑似连通性检测",
        "other_watch" => "其他待复核行为",
        "cc_flood" => "旧版高频连接 · 待复核",
        "port_scan" => "旧版扫描告警 · 待复核",
        "up_spike" => "旧版上传告警 · 待复核",
        _ => "未知规则 · 待复核",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_or_legacy_signals_never_escalate_to_high() {
        assert_eq!(risk_score([]), 0);
        for rule in ["cc_flood", "port_scan", "up_spike", "unknown"] {
            assert_eq!(risk_score([(rule, u64::MAX)]), 0);
            assert!(rule_label(rule).contains("待复核"));
        }
        for rule in ["probe_watch", "other_watch", "tcp_upload", "udp_upload"] {
            assert_eq!(level_for(risk_score([(rule, 1)])), "watch");
        }
        assert_eq!(level_for(risk_score([("probe_watch", 228)])), "watch");
        let score = risk_score([("cc_burst", 1), ("up_spike", 1000), ("udp_upload", 200)]);
        assert_eq!(level_for(score), "medium");
    }

    #[test]
    fn repeated_strong_evidence_required_for_high() {
        for (rule, threshold) in [("scan_host", 2), ("scan_sweep", 3), ("cc_burst", 3)] {
            assert_eq!(level_for(risk_score([(rule, threshold - 1)])), "medium");
            assert_eq!(level_for(risk_score([(rule, threshold)])), "high");
        }
        assert_eq!(window_id(59_999, 60), window_id(1, 60));
        assert_eq!(window_id(60_000, 60), 1);
        assert_eq!(window_id(1_000, 0), 1);
    }
}

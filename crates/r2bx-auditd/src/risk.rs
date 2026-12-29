//! Shared dashboard and replay policy. Scores are review priorities, not probabilities.

// The dashboard queries only these rules, even when older rows are still retained.
// Each entry contains the rule id, display name and scores for 1, 2, 3, 4+ windows.
const RULES: &[(&str, &str, [u32; 4])] = &[
    ("cc_burst", "集中高频短连接", [40, 55, 70, 80]),
    ("scan_host", "单目标多端口探测", [55, 75, 85, 95]),
    ("scan_sweep", "批量服务探测", [40, 55, 70, 80]),
    ("tcp_upload", "TCP 高上行", [20, 35, 45, 50]),
    ("udp_upload", "UDP 高上行", [20, 35, 45, 50]),
    ("probe_watch", "疑似连通性检测", [15; 4]),
    ("other_watch", "其他待复核行为", [15; 4]),
];

pub fn current_rule_ids() -> impl Iterator<Item = &'static str> {
    RULES.iter().map(|&(id, _, _)| id)
}

pub fn rule_label(rule: &str) -> Option<&'static str> {
    RULES.iter().find(|r| r.0 == rule).map(|r| r.1)
}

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
        .filter_map(|(rule, windows)| {
            if windows == 0 {
                return None;
            }
            let (_, _, scores) = RULES.iter().find(|r| r.0 == rule)?;
            Some(scores[(windows.min(4) - 1) as usize])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_or_legacy_signals_never_escalate_to_high() {
        assert_eq!(risk_score([]), 0);
        for rule in ["cc_flood", "port_scan", "up_spike", "unknown"] {
            assert_eq!(risk_score([(rule, u64::MAX)]), 0);
            assert!(rule_label(rule).is_none());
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

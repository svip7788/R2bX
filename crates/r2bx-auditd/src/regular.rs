//! Daily low-volume review is an on-demand admin report, separate from abuse
//! alerts. Use only completed UTC+8 days, not a moving partial day.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::Result;
use r2bx_common::audit_proto::now_unix_ms;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::clickhouse::ClickHouseClient;

const DAY_MS: i64 = 86_400_000;
const OFFSET_MS: i64 = 8 * 3_600_000;
const MIB: u64 = 1 << 20;

#[derive(Deserialize, Default)]
pub struct Filter {
    pub site: Option<String>,
    pub days: Option<u8>,
    pub max_mib: Option<u64>,
}

#[derive(Deserialize)]
struct Coverage {
    site: String,
    complete_days: u8,
}

#[derive(Deserialize)]
struct Observation {
    site: String,
    uid: u32,
    day: String,
    bytes: u64,
    connections: u64,
    nodes: Vec<u32>,
    probe_conns: u64,
    minutes: Vec<u16>,
}

#[derive(Serialize, Clone)]
struct Day {
    day: String,
    bytes: u64,
    connections: u64,
    nodes: usize,
    minutes: usize,
}

#[derive(Serialize, Clone)]
struct Candidate {
    site: String,
    uid: u32,
    pattern: &'static str,
    regularity: String,
    min_nodes: usize,
    max_nodes: usize,
    repeated_nodes: usize,
    probe_conns: u64,
    connections: u64,
    total_bytes: u64,
    peak_bytes: u64,
    daily: Vec<Day>,
}

#[derive(Serialize)]
pub struct Report {
    start_ms: i64,
    end_ms: i64,
    days: u8,
    max_mib: u64,
    covered_days: u8,
    items: Vec<Candidate>,
}

struct Snapshot {
    loaded: Instant,
    end_ms: i64,
    coverage: Vec<Coverage>,
    items: Vec<Candidate>,
}

// Two fixed periods. Serialize refreshes and reuse results for all site/volume
// filters. Raw minutes are discarded as soon as patterns are computed.
#[derive(Default)]
pub struct Cache(Mutex<BTreeMap<u8, Snapshot>>);

impl Cache {
    pub async fn query(&self, ch: &ClickHouseClient, filter: Filter) -> Result<Report> {
        let days = if filter.days == Some(7) { 7 } else { 3 };
        let max_mib = filter
            .max_mib
            .filter(|n| matches!(n, 1 | 5 | 10))
            .unwrap_or(5);
        let now = now_unix_ms();
        let end_ms = (now + OFFSET_MS).div_euclid(DAY_MS) * DAY_MS - OFFSET_MS;
        let start_ms = end_ms - i64::from(days) * DAY_MS;
        let site = filter.site.as_deref().unwrap_or("").trim();
        let applies = |s: &str| site.is_empty() || site == s;
        let mut cache = self.0.lock().await;
        if cache
            .get(&days)
            .is_none_or(|e| e.end_ms != end_ms || e.loaded.elapsed() > Duration::from_secs(1800))
        {
            let params = vec![
                ("start_ms".into(), start_ms.to_string()),
                ("end_ms".into(), end_ms.to_string()),
                ("days".into(), days.to_string()),
            ];
            let db = &ch.cfg.database;
            let coverage_sql = format!(
                "SELECT site, toUInt8(countIf(hours = 24)) AS complete_days FROM
                (SELECT site, toDate(hour,'Asia/Shanghai') AS day, uniqExact(hour) AS hours
                 FROM {db}.user_hourly
                 WHERE hour >= fromUnixTimestamp64Milli({{start_ms:Int64}})
                   AND hour < fromUnixTimestamp64Milli({{end_ms:Int64}})
                 GROUP BY site,day) GROUP BY site"
            );
            let coverage = ch.query_rows::<Coverage>(&coverage_sql, &params).await?;
            let items = if coverage.iter().any(|s| s.complete_days == days) {
                // Use the hourly rollup to eliminate normal-volume accounts
                // before reading node IDs and active minutes from access_logs.
                let sql = format!(
                    "WITH daily AS
                        (SELECT site,uid,toDate(hour,'Asia/Shanghai') AS dt,
                                sum(up+down) AS traffic, sum(conns) AS cnt
                         FROM {db}.user_hourly
                         WHERE hour >= fromUnixTimestamp64Milli({{start_ms:Int64}})
                           AND hour < fromUnixTimestamp64Milli({{end_ms:Int64}}) AND uid > 0
                         GROUP BY site,uid,dt),
                     small AS (SELECT site, uid FROM daily
                      GROUP BY site,uid HAVING count()={{days:UInt8}} AND max(traffic)<=10485760),
                     detail AS (SELECT site,uid,toDate(started_at,'Asia/Shanghai') AS day,
                            sum(up+down) AS bytes,sum(conns) AS connections,
                            arraySort(groupUniqArray(node_id)) AS nodes,
                            sumIf(conns, port IN (80,443,8080,8443) AND
                              lower(trim(TRAILING '.' FROM host)) IN
                              ('cp.cloudflare.com','connectivitycheck.gstatic.com',
                               'connectivitycheck.android.com','captive.apple.com',
                               'detectportal.firefox.com','www.msftconnecttest.com',
                               'www.msftncsi.com','nmcheck.gnome.org','network-test.debian.org',
                               'www.gstatic.com','www.google.com')) AS probe_conns,
                            arraySort(groupUniqArray(toHour(started_at,'Asia/Shanghai')*60
                                +toMinute(started_at,'Asia/Shanghai'))) AS minutes
                     FROM {db}.access_logs
                     PREWHERE uid IN (SELECT uid FROM small)
                     WHERE started_at>=fromUnixTimestamp64Milli({{start_ms:Int64}})
                       AND started_at<fromUnixTimestamp64Milli({{end_ms:Int64}})
                       AND (site,uid) IN (SELECT site,uid FROM small)
                     GROUP BY site,uid,day)
                     SELECT r.site AS site, r.uid AS uid, r.day AS day, r.bytes AS bytes,
                            r.connections AS connections, r.nodes AS nodes, r.minutes AS minutes,
                            r.probe_conns AS probe_conns
                     FROM detail AS r INNER JOIN daily AS h
                       ON r.site=h.site AND r.uid=h.uid AND r.day=h.dt
                     WHERE h.traffic=r.bytes AND h.cnt=r.connections
                     SETTINGS max_threads=8"
                );
                // Discard partial days (e.g. access_logs has shorter retention
                // than user_hourly). A missing day disqualifies the account.
                let rows = ch.query_rows::<Observation>(&sql, &params).await?;
                classify(rows, &coverage, days)
            } else {
                Vec::new()
            };
            cache.insert(
                days,
                Snapshot {
                    loaded: Instant::now(),
                    end_ms,
                    coverage,
                    items,
                },
            );
        }
        let snapshot = &cache[&days];
        Ok(Report {
            start_ms,
            end_ms,
            days,
            max_mib,
            covered_days: snapshot
                .coverage
                .iter()
                .filter(|s| applies(&s.site))
                .map(|s| s.complete_days)
                .max()
                .unwrap_or(0),
            items: snapshot
                .items
                .iter()
                .filter(|c| applies(&c.site) && c.peak_bytes <= max_mib * MIB)
                .cloned()
                .collect(),
        })
    }
}

fn classify(rows: Vec<Observation>, coverage: &[Coverage], days: u8) -> Vec<Candidate> {
    let mut accounts = BTreeMap::<(String, u32), Vec<Observation>>::new();
    for row in rows {
        accounts
            .entry((row.site.clone(), row.uid))
            .or_default()
            .push(row);
    }
    let mut result = Vec::new();
    for ((site, uid), mut rows) in accounts {
        if rows.len() != usize::from(days)
            || !coverage
                .iter()
                .any(|c| c.site == site && c.complete_days == days)
            || rows
                .iter()
                .any(|r| r.minutes.is_empty() || r.connections == 0 || r.bytes > 10 * MIB)
        {
            continue;
        }
        rows.sort_unstable_by(|a, b| a.day.cmp(&b.day));
        if rows.windows(2).any(|w| w[0].day == w[1].day) {
            continue;
        }
        let Some((pattern, regularity)) = detect(&rows) else {
            continue;
        };
        let repeated_nodes = rows[0]
            .nodes
            .iter()
            .filter(|id| rows[1..].iter().all(|r| r.nodes.binary_search(id).is_ok()))
            .count();
        result.push(Candidate {
            site,
            uid,
            pattern,
            regularity,
            min_nodes: rows.iter().map(|r| r.nodes.len()).min().unwrap_or_default(),
            max_nodes: rows.iter().map(|r| r.nodes.len()).max().unwrap_or_default(),
            repeated_nodes,
            probe_conns: rows.iter().map(|r| r.probe_conns).sum(),
            connections: rows.iter().map(|r| r.connections).sum(),
            total_bytes: rows.iter().map(|r| r.bytes).sum(),
            peak_bytes: rows.iter().map(|r| r.bytes).max().unwrap_or_default(),
            daily: rows
                .into_iter()
                .map(|r| Day {
                    day: r.day,
                    bytes: r.bytes,
                    connections: r.connections,
                    nodes: r.nodes.len(),
                    minutes: r.minutes.len(),
                })
                .collect(),
        });
    }
    // Show consistent multi-node access first, never assign a risk score.
    result.sort_by(|a, b| {
        b.repeated_nodes
            .cmp(&a.repeated_nodes)
            .then(b.min_nodes.cmp(&a.min_nodes))
            .then(b.connections.cmp(&a.connections))
            .then(a.site.cmp(&b.site))
            .then(a.uid.cmp(&b.uid))
    });
    result
}

fn clock(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn detect(rows: &[Observation]) -> Option<(&'static str, String)> {
    // A daily short visit must recur in the same 15-minute band, including
    // across midnight. Test the smallest circular arc containing ALL active minutes.
    let mut minutes: Vec<_> = rows
        .iter()
        .flat_map(|d| d.minutes.iter().copied())
        .collect();
    minutes.sort_unstable();
    let start = *minutes.first()?;
    let end = *minutes.last()?;
    let mut arc = (end - start, start, end);
    for pair in minutes.windows(2) {
        arc = arc.min((1440 - (pair[1] - pair[0]), pair[1], pair[0]));
    }
    if arc.0 <= 15 {
        return Some((
            "固定时段",
            if arc.0 == 0 {
                format!("每天仅在 {} 建连（北京时间）", clock(arc.1))
            } else {
                format!("每天建连均在 {}–{}（北京时间）", clock(arc.1), clock(arc.2))
            },
        ));
    }
    // A scheduler can also run at two or more fixed times each day.
    let bands: Vec<_> = minutes.chunk_by(|a, b| b - a < 60).collect();
    if (2..=4).contains(&bands.len())
        && bands.iter().all(|band| {
            let (lo, hi) = (band[0], band[band.len() - 1]);
            hi - lo <= 15
                && rows
                    .iter()
                    .all(|r| r.minutes.iter().any(|m| (lo..=hi).contains(m)))
        })
    {
        let times = bands
            .iter()
            .map(|b| clock(b[b.len() / 2]))
            .collect::<Vec<_>>();
        return Some((
            "固定时段",
            format!("每天约 {} 建连（北京时间）", times.join("、")),
        ));
    }
    // Collapse activity within a minute. Require the same dominant interval
    // every day with >=4 gaps, allowing small scheduler drift. Ignore dense
    // continuous activity, which naturally creates many one-minute gaps.
    if rows.iter().any(|r| r.minutes.len() < 5) {
        return None;
    }
    let gaps: Vec<Vec<_>> = rows
        .iter()
        .map(|r| r.minutes.windows(2).map(|p| p[1] - p[0]).collect())
        .collect();
    let mut medians: Vec<_> = gaps
        .iter()
        .map(|g| {
            let mut sorted = g.clone();
            sorted.sort_unstable();
            sorted[sorted.len() / 2]
        })
        .collect();
    medians.sort_unstable();
    let period = medians[medians.len() / 2];
    if period < 5 {
        return None;
    }
    let tolerance = (period / 20).clamp(1, 3);
    let min_pct = gaps
        .iter()
        .map(|g| {
            100 * g
                .iter()
                .filter(|&&m| m.abs_diff(period) <= tolerance)
                .count()
                / g.len()
        })
        .min()?;
    if min_pct < 80 {
        return None;
    }
    Some((
        "周期访问",
        format!("每天至少 {min_pct}% 的访问间隔为 {period}±{tolerance} 分钟"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(day: u8, minutes: &[u16]) -> Observation {
        Observation {
            site: "one".into(),
            uid: 10,
            day: format!("2026-12-{day:02}"),
            bytes: 512,
            connections: 5,
            nodes: vec![1, 2, u32::from(day) + 3],
            probe_conns: 2,
            minutes: minutes.to_vec(),
        }
    }

    #[test]
    fn same_slot_can_straddle_midnight_but_a_missing_band_is_not_daily() {
        let mut days = [row(1, &[1438]), row(2, &[0, 1]), row(3, &[3])];
        let (_, timing) = detect(&days).unwrap();
        assert!(timing.contains("23:58–00:03"));
        days[0].minutes = vec![12, 620];
        days[1].minutes = vec![10, 622];
        days[2].minutes = vec![14, 618];
        assert_eq!(detect(&days).unwrap().0, "固定时段");
        days[1].minutes.pop();
        assert!(detect(&days).is_none());
    }

    #[test]
    fn intervals_require_the_same_period_every_day() {
        let mut days = [
            row(1, &[0, 10, 21, 30, 40, 50]),
            row(2, &[11, 21, 31, 41, 51, 61]),
            row(3, &[60, 70, 80, 90, 100, 130]),
        ];
        let (kind, timing) = detect(&days).unwrap();
        assert_eq!(kind, "周期访问");
        assert!(timing.contains("80%"));
        days[2].minutes = vec![60, 62, 80, 90, 95, 140];
        assert!(detect(&days).is_none());
        let dense = [
            row(1, &[0, 1, 2, 3, 4, 20]),
            row(2, &[45, 46, 47, 48, 49]),
            row(3, &[40, 41, 42, 43, 44]),
        ];
        assert!(detect(&dense).is_none());
    }

    #[test]
    fn incomplete_coverage_different_site_or_heavy_day_are_excluded() {
        let mut coverage = [Coverage {
            site: "one".into(),
            complete_days: 2,
        }];
        let make = || vec![row(3, &[300]), row(1, &[302]), row(2, &[301])];
        assert!(classify(make(), &coverage, 3).is_empty());
        coverage[0].complete_days = 3;
        let mut rows = make();
        rows[0].site = "two".into();
        assert!(classify(rows, &coverage, 3).is_empty());
        let mut rows = make();
        rows[1].bytes = 10 * MIB + 1;
        assert!(classify(rows, &coverage, 3).is_empty());
        let result = classify(make(), &coverage, 3);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].daily[0].day, "2026-12-01");
        assert_eq!(result[0].total_bytes, 1536);
        assert_eq!(result[0].repeated_nodes, 2);
        assert_eq!(result[0].probe_conns, 6);
    }
}

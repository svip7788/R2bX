use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;

/// Port 22 SSH scan/brute-force guard (started from Go `common/sshguard`):
/// - Exempts major Git hosting providers, private/loopback/CGNAT IPs, and local hostnames.
/// - Single-host bursts (>60 conns to one host in 1m, or >300 in 10m) trigger a 2-minute
///   per-host cooldown. One cooldown is not punished; the [`BRUTE_COOLDOWNS`]th within
///   [`BRUTE_WINDOW`] is sustained brute force and bans like a scan (V2bX-pro only ever
///   cooled down, so a steady single-target brute force ran forever).
/// - Multi-host scanning (>15 distinct hosts in 10m, or >120 conns across >=3 hosts in 1m)
///   bans the user's port 22 for 1h (24h on repeat) and reports repeat/severe (>30 hosts) scans.
/// - Brute-force bans follow the same 1h / 24h ladder and are reported on repeat.
pub const SSH_PORT: u16 = 22;

const BURST_WINDOW: Duration = Duration::from_secs(60);
const TARGET_WINDOW: Duration = Duration::from_secs(600);
const PER_HOST_BURST_LIMIT: usize = 60;
const SCAN_BURST_LIMIT: usize = 120;
const SCAN_BURST_MIN_HOSTS: usize = 3;
const PER_HOST_LIMIT: usize = 300;
const HOSTS_LIMIT: usize = 15;
const SEVERE_HOSTS: usize = 30;
const REPORT_MIN_HOSTS: usize = 5;
const HOST_COOLDOWN: Duration = Duration::from_secs(120);
/// Per-host cooldowns within [`BRUTE_WINDOW`] that make a brute-force ban.
const BRUTE_COOLDOWNS: usize = 3;
const BRUTE_WINDOW: Duration = Duration::from_secs(3600);
const FIRST_BAN: Duration = Duration::from_secs(3600);
const REPEAT_BAN: Duration = Duration::from_secs(24 * 3600);
const REPEAT_WINDOW: Duration = Duration::from_secs(24 * 3600);
const MAX_ENTRIES: usize = 2048;

const EXEMPT_DOMAINS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "gitee.com",
    "codeberg.org",
    "coding.net",
    "codeup.aliyun.com",
];

const LOCAL_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".internal",
    ".localdomain",
    ".home",
    ".home.arpa",
    ".corp",
];

#[derive(Debug, Default)]
pub struct SshCheckResult {
    pub reject: bool,
    pub report: bool,
    pub reason: &'static str,
}

struct Hit {
    at: Instant,
    host: String,
}

struct UserSshState {
    hits: Vec<Hit>,
    host_cooldowns: HashMap<String, Instant>,
    /// When per-host cooldowns started, within [`BRUTE_WINDOW`].
    cooldowns: Vec<Instant>,
    ban_until: Option<Instant>,
    last_ban: Option<Instant>,
    reported: bool,
    ban_hosts: HashMap<String, Instant>,
}

impl UserSshState {
    /// Ban port 22 for 1h (24h when banned within the last 24h). `report_repeat`:
    /// whether a repeat ban is reported to the panel right away.
    fn ban(
        &mut self,
        now: Instant,
        host: String,
        report_repeat: bool,
        (first_reason, repeat_reason): (&'static str, &'static str),
    ) -> SshCheckResult {
        let is_repeat = self
            .last_ban
            .is_some_and(|lb| now.duration_since(lb) < REPEAT_WINDOW);
        let dur = if is_repeat { REPEAT_BAN } else { FIRST_BAN };
        // As V2bX-pro: a first ban is only reported once the user goes on to
        // more than SEVERE_HOSTS distinct targets in total, counting the
        // targets that caused the ban (seeded below) — not SEVERE_HOSTS more.
        let report = is_repeat && report_repeat;
        self.ban_until = Some(now + dur);
        self.last_ban = Some(now);
        self.reported = report;
        self.ban_hosts.clear();
        if !report {
            for h in &self.hits {
                self.ban_hosts.insert(h.host.clone(), h.at);
            }
            self.ban_hosts.insert(host, now);
        }
        self.hits.clear();
        self.host_cooldowns.clear();
        self.cooldowns.clear();
        SshCheckResult {
            reject: true,
            report,
            reason: if is_repeat { repeat_reason } else { first_reason },
        }
    }
}

impl Default for UserSshState {
    fn default() -> Self {
        Self {
            hits: Vec::new(),
            host_cooldowns: HashMap::new(),
            cooldowns: Vec::new(),
            ban_until: None,
            last_ban: None,
            reported: false,
            ban_hosts: HashMap::new(),
        }
    }
}

pub struct SshGuard {
    users: Mutex<FxHashMap<i64, UserSshState>>,
}

impl SshGuard {
    pub fn new() -> Self {
        Self {
            users: Mutex::new(FxHashMap::default()),
        }
    }

    pub fn check(&self, uid: i64, raw_host: &str) -> SshCheckResult {
        self.check_at(uid, raw_host, Instant::now())
    }

    fn check_at(&self, uid: i64, raw_host: &str, now: Instant) -> SshCheckResult {
        let host = normalize_host(raw_host);
        if host.is_empty() || is_exempt(&host) {
            return SshCheckResult::default();
        }
        let mut users = self.users.lock();
        if users.len() > MAX_ENTRIES {
            users.retain(|_, s| {
                s.ban_until.map(|u| now < u).unwrap_or(false)
                    || s.hits
                        .last()
                        .map(|h| now.duration_since(h.at) < TARGET_WINDOW)
                        .unwrap_or(false)
                    || s.cooldowns
                        .last()
                        .is_some_and(|at| now.duration_since(*at) < BRUTE_WINDOW)
            });
        }
        let st = users.entry(uid).or_default();

        // Active ban
        if let Some(until) = st.ban_until {
            if now < until {
                if !st.reported {
                    st.ban_hosts
                        .retain(|_, at| now.duration_since(*at) < TARGET_WINDOW);
                    st.ban_hosts.insert(host, now);
                    if st.ban_hosts.len() > SEVERE_HOSTS {
                        st.reported = true;
                        st.ban_hosts.clear();
                        return SshCheckResult {
                            reject: true,
                            report: true,
                            reason: "10 分钟内扫描过多不同 SSH 目标",
                        };
                    }
                }
                return SshCheckResult {
                    reject: true,
                    report: false,
                    reason: "SSH 封禁中",
                };
            }
        }

        st.host_cooldowns.retain(|_, u| now < *u);
        if st.host_cooldowns.contains_key(&host) {
            return SshCheckResult {
                reject: true,
                report: false,
                reason: "SSH 单目标冷却中",
            };
        }

        st.hits
            .retain(|h| now.duration_since(h.at) < TARGET_WINDOW);
        st.hits.push(Hit {
            at: now,
            host: host.clone(),
        });
        if st.hits.len() > MAX_ENTRIES {
            let excess = st.hits.len() - MAX_ENTRIES;
            st.hits.drain(..excess);
        }

        let mut per_host_burst = 0usize;
        let mut per_host_total = 0usize;
        let mut burst_total = 0usize;
        let mut burst_hosts: HashSet<&str> = HashSet::new();
        let mut window_hosts: HashSet<&str> = HashSet::new();

        for h in &st.hits {
            window_hosts.insert(&h.host);
            if h.host == host {
                per_host_total += 1;
            }
            if now.duration_since(h.at) < BURST_WINDOW {
                burst_total += 1;
                burst_hosts.insert(&h.host);
                if h.host == host {
                    per_host_burst += 1;
                }
            }
        }

        let hosts = window_hosts.len();
        let scan_reason = if hosts > HOSTS_LIMIT {
            Some(("10 分钟内连接过多不同 SSH 目标", "24 小时内再次触发：10 分钟内连接过多不同 SSH 目标"))
        } else if burst_total > SCAN_BURST_LIMIT && burst_hosts.len() >= SCAN_BURST_MIN_HOSTS {
            Some(("1 分钟内多目标新建 SSH 连接过多", "24 小时内再次触发：1 分钟内多目标新建 SSH 连接过多"))
        } else {
            None
        };
        drop(burst_hosts);
        drop(window_hosts);

        if let Some(reasons) = scan_reason {
            return st.ban(now, host, hosts >= REPORT_MIN_HOSTS, reasons);
        }

        if per_host_burst > PER_HOST_BURST_LIMIT || per_host_total > PER_HOST_LIMIT {
            st.cooldowns
                .retain(|at| now.duration_since(*at) < BRUTE_WINDOW);
            st.cooldowns.push(now);
            if st.cooldowns.len() >= BRUTE_COOLDOWNS {
                // Brute force targets one host: report a repeat regardless of host count.
                return st.ban(
                    now,
                    host,
                    true,
                    (
                        "1 小时内多次单目标高频 SSH 连接（疑似爆破）",
                        "24 小时内再次触发：1 小时内多次单目标高频 SSH 连接（疑似爆破）",
                    ),
                );
            }
            // Keep one record of this target (it still counts toward the distinct
            // host total) but drop its history, or the cooldown fires again the
            // moment it ends.
            st.hits.retain(|h| h.host != host);
            st.hits.push(Hit {
                at: now,
                host: host.clone(),
            });
            st.host_cooldowns.insert(host, now + HOST_COOLDOWN);
            return SshCheckResult {
                reject: true,
                report: false,
                reason: "SSH 单目标高频冷却",
            };
        }

        SshCheckResult::default()
    }
}

impl Default for SshGuard {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return crate::addr::normalize_ip(ip).to_string();
    }
    trimmed
}

fn is_exempt(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match crate::addr::normalize_ip(ip) {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
            }
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        };
    }
    if !host.contains('.') {
        return true;
    }
    if LOCAL_SUFFIXES.iter().any(|s| host.ends_with(s)) {
        return true;
    }
    EXEMPT_DOMAINS
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshguard_exempts_github_and_bans_multi_host_scan() {
        let g = SshGuard::new();
        for _ in 0..100 {
            assert!(!g.check(1, "github.com").reject);
            assert!(!g.check(1, "10.0.0.1").reject);
        }
        for i in 1..=15 {
            assert!(!g.check(2, &format!("1.2.3.{i}")).reject);
        }
        let res = g.check(2, "1.2.3.16");
        assert!(res.reject);
        assert!(!res.report, "a first ban is not reported by itself");
    }

    #[test]
    fn first_ban_reports_once_total_distinct_hosts_exceed_severe() {
        let g = SshGuard::new();
        // 16 distinct hosts trigger the ban; they seed the severe counter.
        for i in 1..=16 {
            g.check(1, &format!("1.2.3.{i}"));
        }
        let mut reported = 0;
        for i in 17..=31 {
            if g.check(1, &format!("1.2.3.{i}")).report {
                reported += 1;
            }
        }
        // Host 31 is the 31st distinct target (> 30): reported exactly once.
        assert_eq!(reported, 1);
        assert!(!g.check(1, "1.2.3.99").report);
    }

    const BRUTE_FIRST: &str = "1 小时内多次单目标高频 SSH 连接（疑似爆破）";
    const BRUTE_REPEAT: &str = "24 小时内再次触发：1 小时内多次单目标高频 SSH 连接（疑似爆破）";

    /// Connect to `host` every 100 ms from `at` until refused; returns the refusal
    /// and its time.
    fn burst(g: &SshGuard, uid: i64, host: &str, mut at: Instant) -> (SshCheckResult, Instant) {
        for _ in 0..1000 {
            let r = g.check_at(uid, host, at);
            if r.reject {
                return (r, at);
            }
            at += Duration::from_millis(100);
        }
        panic!("never refused");
    }

    #[test]
    fn one_cooldown_is_not_punished() {
        let g = SshGuard::new();
        let (r, at) = burst(&g, 1, "8.8.8.8", Instant::now());
        assert_eq!(r.reason, "SSH 单目标高频冷却");
        assert!(!r.report);
        assert!(g.check_at(1, "8.8.8.8", at + Duration::from_secs(1)).reject, "cooling down");
        let after = at + HOST_COOLDOWN + Duration::from_secs(1);
        assert!(!g.check_at(1, "8.8.8.8", after).reject, "cooldown over");
        assert!(!g.check_at(1, "9.9.9.9", after).reject, "other hosts unaffected");
    }

    #[test]
    fn sustained_single_host_brute_force_is_banned_and_reported_on_repeat() {
        let g = SshGuard::new();
        let mut at = Instant::now();
        for _ in 1..BRUTE_COOLDOWNS {
            let (r, t) = burst(&g, 1, "8.8.8.8", at);
            assert_eq!(r.reason, "SSH 单目标高频冷却");
            at = t + HOST_COOLDOWN + Duration::from_secs(1);
        }
        let (r, t) = burst(&g, 1, "8.8.8.8", at);
        assert_eq!(r.reason, BRUTE_FIRST);
        assert!(!r.report, "a first ban is not reported");
        // The ban covers every SSH target, for the whole first-ban hour.
        let r = g.check_at(1, "9.9.9.9", t + FIRST_BAN - Duration::from_secs(1));
        assert!(r.reject);
        assert_eq!(r.reason, "SSH 封禁中");

        // Back at it within 24h: banned again and reported, even with one target.
        at = t + FIRST_BAN + Duration::from_secs(1);
        assert!(!g.check_at(1, "8.8.8.8", at).reject, "first ban over");
        for _ in 1..BRUTE_COOLDOWNS {
            let (_, t) = burst(&g, 1, "8.8.8.8", at);
            at = t + HOST_COOLDOWN + Duration::from_secs(1);
        }
        let (r, t) = burst(&g, 1, "8.8.8.8", at);
        assert_eq!(r.reason, BRUTE_REPEAT);
        assert!(r.report);
        assert!(g.check_at(1, "8.8.8.8", t + FIRST_BAN + Duration::from_secs(1)).reject, "24h ban");
    }

    #[test]
    fn cooldowns_spread_over_more_than_an_hour_are_not_brute_force() {
        let g = SshGuard::new();
        let start = Instant::now();
        // Three cooldowns, but the first is over an hour old by the third.
        for offset_min in [0u64, 40, 70] {
            let (r, _) = burst(&g, 1, "8.8.8.8", start + Duration::from_secs(offset_min * 60));
            assert_eq!(r.reason, "SSH 单目标高频冷却", "at +{offset_min} min");
        }
    }

    #[test]
    fn cooldown_drops_same_host_history() {
        let g = SshGuard::new();
        for _ in 0..=PER_HOST_BURST_LIMIT {
            g.check(1, "8.8.8.8");
        }
        let st = g.users.lock();
        let hits = &st.get(&1).unwrap().hits;
        assert_eq!(hits.iter().filter(|h| h.host == "8.8.8.8").count(), 1);
    }
}

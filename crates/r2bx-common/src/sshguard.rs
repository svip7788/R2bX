use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;

/// Port 22 SSH scan/brute-force guard matching Go `common/sshguard`:
/// - Exempts major Git hosting providers, private/loopback/CGNAT IPs, and local hostnames.
/// - Single-host bursts only trigger a 2-minute per-host cooldown (no ban, no panel report).
/// - Multi-host scanning (>15 distinct hosts in 10m, or >120 conns across >=3 hosts in 1m)
///   bans the user's port 22 for 1h (24h on repeat) and reports repeat/severe (>30 hosts) scans.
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
    ban_until: Option<Instant>,
    last_ban: Option<Instant>,
    reported: bool,
    ban_hosts: HashMap<String, Instant>,
}

impl Default for UserSshState {
    fn default() -> Self {
        Self {
            hits: Vec::new(),
            host_cooldowns: HashMap::new(),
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
        let host = normalize_host(raw_host);
        if host.is_empty() || is_exempt(&host) {
            return SshCheckResult::default();
        }
        let now = Instant::now();
        let mut users = self.users.lock();
        if users.len() > MAX_ENTRIES {
            users.retain(|_, s| {
                s.ban_until.map(|u| now < u).unwrap_or(false)
                    || s.hits
                        .last()
                        .map(|h| now.duration_since(h.at) < TARGET_WINDOW)
                        .unwrap_or(false)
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
                            reason: "SSH 多目标扫描（严重）",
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

        let multi_scan = window_hosts.len() > HOSTS_LIMIT
            || (burst_total > SCAN_BURST_LIMIT && burst_hosts.len() >= SCAN_BURST_MIN_HOSTS);

        if multi_scan {
            let is_repeat = st
                .last_ban
                .map(|lb| now.duration_since(lb) < REPEAT_WINDOW)
                .unwrap_or(false);
            let dur = if is_repeat { REPEAT_BAN } else { FIRST_BAN };
            let report = window_hosts.len() > SEVERE_HOSTS
                || (is_repeat && window_hosts.len() >= REPORT_MIN_HOSTS);
            st.ban_until = Some(now + dur);
            st.last_ban = Some(now);
            st.reported = report;
            st.ban_hosts.clear();
            return SshCheckResult {
                reject: true,
                report,
                reason: "SSH 多目标扫描/爆破",
            };
        }

        if per_host_burst > PER_HOST_BURST_LIMIT || per_host_total > PER_HOST_LIMIT {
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
    }
}

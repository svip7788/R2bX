use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::addr::normalize_ip;
use crate::types::IPWatch;

const WINDOW: Duration = Duration::from_secs(600); // 10 minutes
const MAX_TRACKED_USERS: usize = 65_536;

/// Compact IPv4/IPv6 CIDR prefix matcher (zero external dependencies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPrefix {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpPrefix {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().trim_matches(|c| c == '[' || c == ']');
        if let Some((ip_part, len_part)) = s.split_once('/') {
            let ip = normalize_ip(ip_part.trim().parse::<IpAddr>().ok()?);
            let bits: u32 = len_part.trim().parse().ok()?;
            match ip {
                IpAddr::V4(v4) if bits <= 32 => {
                    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                    Some(Self::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) if bits <= 128 => {
                    let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                    Some(Self::V6 {
                        net: u128::from(v6) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            let ip = normalize_ip(s.parse::<IpAddr>().ok()?);
            match ip {
                IpAddr::V4(v4) => Some(Self::V4 {
                    net: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    net: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, normalize_ip(ip)) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

/// Returns true for private, loopback, link-local, multicast, or unspecified IPs.
#[inline]
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_v4_cgnat(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_v6_local(v6)
        }
    }
}

#[inline]
fn is_v4_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64 // 100.64.0.0/10
}

#[inline]
fn is_v6_local(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 // fc00::/7 ULA, fe80::/10 link-local
}

/// Per-node access monitoring (`ip_watch` / `ipquery`) matcher & 10-minute sliding counter.
pub struct IpWatchMonitor {
    domains: Vec<(String, String)>, // (domain, ".domain")
    prefixes: Vec<IpPrefix>,
    threshold: usize,
    hits: Mutex<FxHashMap<i64, Vec<Instant>>>,
}

impl IpWatchMonitor {
    /// Build a monitor from panel `IPWatch` config. Returns `None` when disabled or empty.
    pub fn from_config(cfg: &IPWatch) -> Option<Self> {
        if !cfg.enable || cfg.threshold == 0 {
            return None;
        }
        let mut domains = Vec::new();
        let mut prefixes = Vec::new();
        for raw in &cfg.targets {
            // Support targets accidentally pasted with commas/newlines inside one item too.
            for part in raw.split([',', '\n', '\r']) {
                let t = part.trim().trim_end_matches('.').to_ascii_lowercase();
                if t.is_empty() {
                    continue;
                }
                if let Some(p) = IpPrefix::parse(&t) {
                    prefixes.push(p);
                } else {
                    let d = t.strip_prefix("*.").unwrap_or(&t).trim_matches('.').to_string();
                    if !d.is_empty() {
                        let dotted = format!(".{d}");
                        domains.push((d, dotted));
                    }
                }
            }
        }
        if domains.is_empty() && prefixes.is_empty() {
            return None;
        }
        Some(Self {
            domains,
            prefixes,
            threshold: cfg.threshold,
            hits: Mutex::new(FxHashMap::default()),
        })
    }

    pub fn matches_host(&self, raw_host: &str) -> bool {
        let host = raw_host
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.prefixes.iter().any(|p| p.contains(ip));
        }
        let lower = host.to_ascii_lowercase();
        self.domains
            .iter()
            .any(|(d, dotted)| lower == *d || lower.ends_with(dotted.as_str()))
    }

    /// Record a connection attempt to `(dest_host, sniffed_domain)` for `uid`.
    /// Returns `Some((matched_target, hit_count))` when the 10-minute window reaches `threshold`
    /// (and resets the user's counter so the next burst reports again).
    pub fn check(&self, uid: i64, dest_host: &str, sniffed_domain: &str) -> Option<(String, usize)> {
        let matched = if !dest_host.is_empty() && self.matches_host(dest_host) {
            dest_host.to_string()
        } else if !sniffed_domain.is_empty()
            && sniffed_domain != dest_host
            && self.matches_host(sniffed_domain)
        {
            sniffed_domain.to_string()
        } else {
            return None;
        };

        let now = Instant::now();
        let mut map = self.hits.lock();
        if map.len() >= MAX_TRACKED_USERS && !map.contains_key(&uid) {
            map.retain(|_, v| v.last().is_some_and(|t| now.duration_since(*t) < WINDOW));
        }
        let entries = map.entry(uid).or_default();
        entries.retain(|t| now.duration_since(*t) < WINDOW);
        entries.push(now);
        if entries.len() >= self.threshold {
            let count = entries.len();
            entries.clear();
            Some((matched, count))
        } else {
            None
        }
    }
}

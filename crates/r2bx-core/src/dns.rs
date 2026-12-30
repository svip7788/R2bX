//! Process-wide DNS cache in front of the system resolver.
//!
//! `tokio::net::lookup_host` runs a blocking `getaddrinfo` on tokio's blocking
//! pool for every call. Without a cache every TCP dial, and for UDP every
//! *packet* to a domain, costs a thread hop plus a resolver round trip; under a
//! slow resolver the blocking pool grows toward 512 threads (RSS + CPU).
//!
//! This cache:
//! - shares one in-flight lookup per name (no thundering herd),
//! - keeps positive answers for `POSITIVE_TTL`, failures for `NEGATIVE_TTL`,
//! - bounds each lookup with `LOOKUP_TIMEOUT` and the table with `MAX_ENTRIES`.

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::sync::OnceCell;

/// getaddrinfo does not expose record TTLs; 60s is short enough for CDN/GeoDNS
/// rotation and long enough to absorb per-packet / per-connection lookups.
const POSITIVE_TTL: Duration = Duration::from_secs(60);
const NEGATIVE_TTL: Duration = Duration::from_secs(5);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ENTRIES: usize = 8192;

type Answer = Result<Arc<[IpAddr]>, Arc<str>>;

struct Entry {
    cell: Arc<OnceCell<(Answer, Instant)>>,
}

static CACHE: LazyLock<Mutex<FxHashMap<Box<str>, Entry>>> =
    LazyLock::new(|| Mutex::new(FxHashMap::default()));

fn ttl(a: &Answer) -> Duration {
    if a.is_ok() { POSITIVE_TTL } else { NEGATIVE_TTL }
}

/// Resolve `domain` to all of its addresses (cached).
pub async fn resolve(domain: &str) -> Answer {
    let key = domain.trim_end_matches('.').to_ascii_lowercase();
    let cell = {
        let mut map = CACHE.lock();
        let now = Instant::now();
        let fresh = map.get(key.as_str()).and_then(|e| match e.cell.get() {
            // In flight: join it.
            None => Some(e.cell.clone()),
            Some((a, at)) if now.duration_since(*at) < ttl(a) => Some(e.cell.clone()),
            Some(_) => None,
        });
        match fresh {
            Some(c) => c,
            None => {
                if map.len() >= MAX_ENTRIES {
                    map.retain(|_, e| match e.cell.get() {
                        None => true,
                        Some((a, at)) => now.duration_since(*at) < ttl(a),
                    });
                    if map.len() >= MAX_ENTRIES {
                        map.clear();
                    }
                }
                let c = Arc::new(OnceCell::new());
                map.insert(key.clone().into_boxed_str(), Entry { cell: c.clone() });
                c
            }
        }
    };
    let (answer, _) = cell
        .get_or_init(|| async {
            let a = lookup(&key).await;
            (a, Instant::now())
        })
        .await;
    answer.clone()
}

async fn lookup(domain: &str) -> Answer {
    match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((domain, 0))).await {
        Ok(Ok(it)) => {
            let mut ips: Vec<IpAddr> = Vec::new();
            for sa in it {
                if !ips.contains(&sa.ip()) {
                    ips.push(sa.ip());
                }
            }
            if ips.is_empty() {
                Err(Arc::from(format!("no DNS records for {domain}")))
            } else {
                Ok(ips.into())
            }
        }
        Ok(Err(e)) => Err(Arc::from(format!("resolve {domain}: {e}"))),
        Err(_) => Err(Arc::from(format!("resolve {domain}: timed out"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn caches_and_shares_lookups() {
        let a = resolve("localhost").await.expect("localhost resolves");
        assert!(a.iter().any(|ip| ip.is_loopback()));
        let b = resolve("LOCALHOST.").await.unwrap();
        assert!(Arc::ptr_eq(&a, &b), "second lookup must hit the cache");
    }

    #[tokio::test]
    async fn concurrent_lookups_share_one_cell() {
        let name = "localhost";
        let (a, b) = tokio::join!(resolve(name), resolve(name));
        assert!(Arc::ptr_eq(&a.unwrap(), &b.unwrap()));
    }

    #[tokio::test]
    async fn failures_are_cached_briefly() {
        // Some system resolvers return a synthetic IP even for .invalid.
        // An embedded NUL makes the system lookup fail without relying on DNS.
        let name = "invalid\0host";
        let e1 = resolve(name).await;
        assert!(e1.is_err());
        assert_eq!(ttl(&e1), NEGATIVE_TTL);
        let e2 = resolve(name).await;
        assert!(Arc::ptr_eq(&e1.unwrap_err(), &e2.unwrap_err()));
    }
}

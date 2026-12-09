use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;

/// High-throughput lock-free GCRA / virtual-time token bucket.
/// Zero mutexes on the hot path; tracks the next-available timestamp in nanoseconds
/// relative to `epoch` using a single `AtomicU64` CAS loop.
pub struct TokenBucket {
    epoch: Instant,
    /// Bytes per second.
    rate_bps: u64,
    /// Burst capacity expressed in nanoseconds of traffic.
    burst_ns: u64,
    /// Theoretical arrival time (nanoseconds since `epoch`).
    tat_ns: AtomicU64,
    /// Optional unix-seconds expiry for temporary dynamic / shared limits.
    expire_at: AtomicI64,
}

impl TokenBucket {
    /// Create a smooth token bucket for `limit_mbps` (decimal Mbps, matching Go `limitMbps * 1_000_000 / 8`).
    pub fn from_mbps(limit_mbps: u64, expire_at: i64) -> Option<Arc<Self>> {
        if limit_mbps == 0 {
            return None;
        }
        let rate_bps = (limit_mbps.saturating_mul(1_000_000) / 8).max(1);
        Some(Arc::new(Self {
            epoch: Instant::now(),
            rate_bps,
            burst_ns: 1_000_000_000,
            tat_ns: AtomicU64::new(0),
            expire_at: AtomicI64::new(expire_at),
        }))
    }

    #[inline]
    pub fn expire_at(&self) -> i64 {
        self.expire_at.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_expired(&self) -> bool {
        let exp = self.expire_at.load(Ordering::Relaxed);
        if exp <= 0 {
            return false;
        }
        now_unix() >= exp
    }

    /// Consume `bytes` tokens and return how long the caller must wait before proceeding.
    /// Returns `Duration::ZERO` when tokens are immediately available.
    #[inline]
    pub fn take(&self, bytes: usize) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let cost_ns = ((bytes as u128) * 1_000_000_000 / (self.rate_bps as u128)).max(1) as u64;
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let allow_at = now_ns.saturating_add(self.burst_ns);

        let mut cur = self.tat_ns.load(Ordering::Relaxed);
        loop {
            let base = cur.max(now_ns);
            let new_tat = base.saturating_add(cost_ns);
            match self.tat_ns.compare_exchange_weak(
                cur,
                new_tat,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if new_tat > allow_at {
                        return Duration::from_nanos(new_tat - allow_at);
                    }
                    return Duration::ZERO;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

#[derive(Default)]
struct BucketPair {
    /// Permanent baseline speed limit (min of node limit & user fixed limit).
    base: Option<Arc<TokenBucket>>,
    /// Temporary stricter limit (dynamic speed limit or multi-node speed share).
    override_bucket: Option<Arc<TokenBucket>>,
}

/// Hot-swappable holder for a user's active rate-limit buckets.
/// Existing connections observe dynamic/shared speed changes immediately, and
/// automatically fall back to `base` when a temporary limit expires.
pub struct BucketHolder {
    pair: ArcSwap<BucketPair>,
}

impl BucketHolder {
    pub fn new(base: Option<Arc<TokenBucket>>, override_bucket: Option<Arc<TokenBucket>>) -> Self {
        Self {
            pair: ArcSwap::from_pointee(BucketPair {
                base,
                override_bucket,
            }),
        }
    }

    #[inline]
    pub fn update(&self, base: Option<Arc<TokenBucket>>, override_bucket: Option<Arc<TokenBucket>>) {
        self.pair.store(Arc::new(BucketPair {
            base,
            override_bucket,
        }));
    }

    #[inline]
    pub fn active(&self) -> Option<Arc<TokenBucket>> {
        let p = self.pair.load();
        if let Some(ov) = &p.override_bucket {
            if !ov.is_expired() {
                return Some(ov.clone());
            }
        }
        p.base.clone()
    }

    /// Hot path (called per read): no `Arc` clone, and the expiry check (a
    /// `SystemTime` read) only runs when an override bucket exists.
    #[inline]
    pub async fn wait(&self, bytes: usize) {
        let d = {
            let p = self.pair.load();
            let bucket = match &p.override_bucket {
                Some(ov) if !ov.is_expired() => Some(ov),
                _ => p.base.as_ref(),
            };
            match bucket {
                Some(b) => b.take(bytes),
                None => return,
            }
        };
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }
}

#[inline]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_paces_burst() {
        let b = TokenBucket::from_mbps(8, 0).unwrap(); // 1 MB/s
        assert_eq!(b.take(500_000), Duration::ZERO);
        assert_eq!(b.take(500_000), Duration::ZERO);
        let d = b.take(500_000);
        assert!(d >= Duration::from_millis(400) && d <= Duration::from_millis(600));
    }

    #[test]
    fn holder_falls_back_to_base_after_override_expires() {
        let base = TokenBucket::from_mbps(100, 0);
        let expired = TokenBucket::from_mbps(10, 1); // unix ts 1 = already expired
        let holder = BucketHolder::new(base.clone(), expired);
        let active = holder.active().expect("should fall back to base bucket");
        assert!(Arc::ptr_eq(&active, base.as_ref().unwrap()));
    }
}

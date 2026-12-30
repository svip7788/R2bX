use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::sync::Notify;

// Once the one-second burst is spent, a bulk sender may reserve at most
// 8 ms of future capacity at a time. The minimum grant is one byte.
const QUANTUM_NS: u64 = 8_000_000;
const BIT_NS_PER_BYTE: u128 = 8_000_000_000;

/// High-throughput lock-free GCRA / virtual-time token bucket.
/// Zero mutexes on the hot path; tracks the next-available timestamp in nanoseconds
/// relative to `epoch` using a single `AtomicU64` CAS loop.
pub struct TokenBucket {
    epoch: Instant,
    /// Bits per second, including fractional Mbps when sharing across nodes.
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
        Self::from_bps(limit_mbps.saturating_mul(1_000_000), expire_at)
    }

    fn from_bps(rate_bps: u64, expire_at: i64) -> Option<Arc<Self>> {
        if rate_bps == 0 {
            return None;
        }
        Some(Arc::new(Self {
            epoch: Instant::now(),
            rate_bps,
            burst_ns: 1_000_000_000,
            tat_ns: AtomicU64::new(0),
            expire_at: AtomicI64::new(expire_at),
        }))
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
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
        self.reserve(bytes, false).1
    }

    #[inline]
    fn reserve(&self, bytes: usize, partial: bool) -> (usize, Duration) {
        if bytes == 0 {
            return (0, Duration::ZERO);
        }
        let cost = |n: usize| {
            ((n as u128) * BIT_NS_PER_BYTE / self.rate_bps as u128).clamp(1, u64::MAX as u128)
                as u64
        };
        let cost_ns = cost(bytes);
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let allow_at = now_ns.saturating_add(self.burst_ns);

        let mut cur = self.tat_ns.load(Ordering::Relaxed);
        loop {
            let base = cur.max(now_ns);
            let mut new_tat = base.saturating_add(cost_ns);
            let mut grant = bytes;
            if partial && new_tat > allow_at && cost_ns > QUANTUM_NS {
                let ns = allow_at.saturating_sub(base).max(QUANTUM_NS);
                grant = (ns as u128 * self.rate_bps as u128 / BIT_NS_PER_BYTE)
                    .clamp(1, bytes as u128) as usize;
                new_tat = base.saturating_add(cost(grant));
            }
            match self.tat_ns.compare_exchange_weak(
                cur,
                new_tat,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return (
                        grant,
                        Duration::from_nanos(new_tat.saturating_sub(allow_at)),
                    );
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Speeds in bits/s, expiries in Unix seconds. Only a permanent base has
/// expiry 0. Both temporary limits must survive even if one hides the other.
#[derive(Clone, Copy, Default)]
pub(crate) struct SpeedPlan {
    pub base_bps: u64,
    pub share: (u64, i64),
    pub dynamic: (u64, i64),
}

impl SpeedPlan {
    pub fn effective_bps(self, now: i64) -> u64 {
        [self.share, self.dynamic]
            .into_iter()
            .filter(|&(bps, until)| bps > 0 && until > now)
            .fold(
                self.base_bps,
                |base, (bps, _)| {
                    if base == 0 { bps } else { bps.min(base) }
                },
            )
    }
}

#[derive(Default)]
struct Buckets {
    base: Option<Arc<TokenBucket>>,
    // Both are stricter than the base and sorted by increasing rate.
    first: Option<Arc<TokenBucket>>,
    second: Option<Arc<TokenBucket>>,
}

impl Buckets {
    #[inline]
    fn active(&self) -> Option<&Arc<TokenBucket>> {
        if self.first.is_none() {
            return self.base.as_ref();
        }
        self.active_at(now_unix())
    }

    #[inline]
    fn active_at(&self, now: i64) -> Option<&Arc<TokenBucket>> {
        if let Some(first) = &self.first {
            let exp = first.expire_at();
            if exp == 0 || exp > now {
                return Some(first);
            }
            if let Some(second) = &self.second
                && second.expire_at() > now
            {
                return Some(second);
            }
        }
        self.base.as_ref()
    }

    fn build(plan: SpeedPlan, old: Option<&Self>, now: i64) -> Self {
        let mut rates = [plan.share, plan.dynamic];
        for (bps, until) in &mut rates {
            if *until <= now || (plan.base_bps > 0 && *bps >= plan.base_bps) {
                *bps = 0;
            }
        }
        if rates[0].0 == rates[1].0 {
            rates[0].1 = rates[0].1.max(rates[1].1);
            rates[1].0 = 0;
        }
        if rates[0].0 == 0 || (rates[1].0 > 0 && rates[1].0 < rates[0].0) {
            rates.swap(0, 1);
        }
        // A change in the winning rate wakes and requeues sleepers. Don't keep
        // their reservations in a dormant bucket that could later re-activate.
        let reuse = old
            .filter(|set| set.active_at(now).map_or(0, |b| b.rate_bps) == plan.effective_bps(now));
        let bucket = |(bps, until)| {
            if bps == 0 {
                return None;
            }
            if let Some(set) = reuse {
                for b in [&set.base, &set.first, &set.second].into_iter().flatten() {
                    if b.rate_bps == bps {
                        b.expire_at.store(until, Ordering::Relaxed);
                        return Some(b.clone());
                    }
                }
            }
            TokenBucket::from_bps(bps, until)
        };
        Self {
            base: bucket((plan.base_bps, 0)),
            first: bucket(rates[0]),
            second: bucket(rates[1]),
        }
    }
}

/// Shared by every stream of a UID on this node. The fast path is one
/// ArcSwap load and an atomic reservation, without a mutex or Arc clone.
pub struct BucketHolder {
    buckets: ArcSwap<Buckets>,
    changed: Notify,
}

impl BucketHolder {
    pub fn new(base: Option<Arc<TokenBucket>>, override_bucket: Option<Arc<TokenBucket>>) -> Self {
        Self::with_buckets(Buckets {
            base,
            first: override_bucket,
            second: None,
        })
    }

    fn with_buckets(buckets: Buckets) -> Self {
        Self {
            buckets: ArcSwap::from_pointee(buckets),
            changed: Notify::new(),
        }
    }

    pub(crate) fn from_plan(plan: SpeedPlan, now: i64) -> Self {
        Self::with_buckets(Buckets::build(plan, None, now))
    }

    pub(crate) fn set_plan(&self, plan: SpeedPlan, now: i64) {
        let old = self.buckets.load();
        let previous = old.active_at(now);
        let previous_expiry = previous.map(|b| b.expire_at());
        let next = Buckets::build(plan, Some(&old), now);
        let wake = match (previous, next.active_at(now)) {
            (None, None) => false,
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => {
                let exp = b.expire_at();
                exp > 0 && previous_expiry.is_none_or(|prev| prev == 0 || exp < prev)
            }
            (Some(a), Some(b)) => {
                // Preserve the fraction of burst already consumed on a rate
                // change. Do not copy queued debt: sleepers re-reserve on b.
                let spent = a
                    .tat_ns
                    .load(Ordering::Relaxed)
                    .saturating_sub(a.epoch.elapsed().as_nanos() as u64)
                    .min(b.burst_ns);
                b.tat_ns.store(spent, Ordering::Relaxed);
                true
            }
            _ => true,
        };
        self.buckets.store(Arc::new(next));
        if wake {
            self.changed.notify_waiters();
        }
    }

    pub fn update(
        &self,
        base: Option<Arc<TokenBucket>>,
        override_bucket: Option<Arc<TokenBucket>>,
    ) {
        self.set_plan(
            SpeedPlan {
                base_bps: base.as_ref().map_or(0, |b| b.rate_bps),
                dynamic: override_bucket.as_ref().map_or((0, 0), |b| {
                    let exp = b.expire_at();
                    (b.rate_bps, if exp == 0 { i64::MAX } else { exp })
                }),
                ..SpeedPlan::default()
            },
            now_unix(),
        );
    }

    #[inline]
    pub fn active(&self) -> Option<Arc<TokenBucket>> {
        self.buckets.load().active().cloned()
    }

    #[inline]
    pub async fn wait(&self, mut bytes: usize) {
        while bytes > 0 {
            bytes -= self.wait_up_to(bytes).await.0;
        }
    }

    /// Return a writable prefix and the rate in bits/s (0 means unlimited).
    /// TCP senders can size the next batch without another bucket lookup.
    /// Indivisible packets use `wait` above to reserve the entire payload.
    #[inline]
    pub async fn wait_up_to(&self, bytes: usize) -> (usize, u64) {
        let (bucket, granted, delay) = {
            let set = self.buckets.load();
            let Some(bucket) = set.active() else {
                return (bytes, 0);
            };
            let (granted, delay) = bucket.reserve(bytes, true);
            if delay.is_zero() {
                return (granted, bucket.rate_bps);
            }
            (bucket.clone(), granted, delay)
        };
        self.wait_reserved(bucket, delay, granted, bytes).await
    }

    async fn wait_reserved(
        &self,
        mut bucket: Arc<TokenBucket>,
        delay: Duration,
        mut granted: usize,
        bytes: usize,
    ) -> (usize, u64) {
        let mut deadline = tokio::time::Instant::now() + delay;
        loop {
            // Register before rechecking, so a swap just before the first poll
            // cannot strand a sleeper. Same-rate renewals retain the reservation.
            let changed = self.changed.notified();
            let Some(current) = self.active() else {
                return (bytes, 0);
            };
            if !Arc::ptr_eq(&current, &bucket) {
                bucket = current;
                let (n, delay) = bucket.reserve(bytes, true);
                granted = n;
                if delay.is_zero() {
                    return (granted, bucket.rate_bps);
                }
                deadline = tokio::time::Instant::now() + delay;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return (granted, bucket.rate_bps);
            }
            let exp = bucket.expire_at();
            let wake = if exp > 0 {
                let wall = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                let left = Duration::from_secs(exp as u64).saturating_sub(wall);
                now + left.min(deadline - now)
            } else {
                deadline
            };
            tokio::select! {
                _ = changed => {}
                _ = tokio::time::sleep_until(wake) => {}
            }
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

    #[test]
    fn independent_expiries_restore_the_remaining_limit_in_either_order() {
        for (share, dynamic, first, next) in [
            ((50, 180), (30, 120), 30, 50),
            ((50, 120), (60, 180), 50, 60),
            ((50, 120), (50, 180), 50, 50),
            ((50, 180), (50, 120), 50, 50),
            ((50, 180), (120, 120), 50, 50),
        ] {
            let plan = SpeedPlan {
                base_bps: 100,
                share,
                dynamic,
            };
            let set = Buckets::build(plan, None, 100);
            assert_eq!(set.active_at(100).unwrap().rate_bps(), first);
            assert_eq!(set.active_at(120).unwrap().rate_bps(), next);
            assert_eq!(set.active_at(180).unwrap().rate_bps(), 100);
        }
    }

    #[test]
    fn same_rate_renewals_keep_the_old_reservation() {
        let now = now_unix();
        let plan = SpeedPlan {
            base_bps: 1_000_000,
            share: (333_333, now + 10),
            dynamic: (400_000, now + 20),
        };
        let holder = BucketHolder::from_plan(plan, now);
        let first = holder.active().unwrap();
        assert!(first.take(83_333) > Duration::from_millis(950));
        let tat = first.tat_ns.load(Ordering::Relaxed);
        holder.set_plan(
            SpeedPlan {
                share: (333_333, now + 30),
                ..plan
            },
            now,
        );
        let renewed = holder.active().unwrap();
        assert!(Arc::ptr_eq(&first, &renewed));
        assert_eq!(renewed.expire_at(), now + 30);
        assert_eq!(renewed.tat_ns.load(Ordering::Relaxed), tat);
    }

    #[test]
    fn redistributing_shares_cannot_refill_a_busy_bucket_or_copy_queued_debt() {
        let now = now_unix();
        let plan = SpeedPlan {
            base_bps: 8_000_000,
            ..Default::default()
        };
        let holder = BucketHolder::from_plan(plan, now);
        assert!(holder.active().unwrap().take(9_000_000) > Duration::from_secs(7));
        for bps in [4_000_000, 6_000_000, 2_000_000] {
            holder.set_plan(
                SpeedPlan {
                    dynamic: (bps, now + 600),
                    ..plan
                },
                now,
            );
            let wait = holder.active().unwrap().take((bps / 16) as usize);
            assert!((Duration::from_millis(400)..=Duration::from_millis(500)).contains(&wait));
        }
    }

    #[tokio::test]
    async fn parked_waiters_wake_on_release_or_rate_change() {
        for base_bps in [0, 100_000_000] {
            let now = now_unix();
            let holder = Arc::new(BucketHolder::from_plan(
                SpeedPlan {
                    base_bps,
                    dynamic: (8, now + 600),
                    ..Default::default()
                },
                now,
            ));
            let old = holder.active().unwrap();
            let worker = holder.clone();
            let task = tokio::spawn(async move { worker.wait(256 * 1024).await });
            tokio::time::timeout(Duration::from_secs(1), async {
                while old.tat_ns.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(!task.is_finished());
            holder.set_plan(
                SpeedPlan {
                    base_bps,
                    ..Default::default()
                },
                now,
            );
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn expiry_interrupts_an_already_queued_large_wait() {
        let now = now_unix();
        let holder = BucketHolder::from_plan(
            SpeedPlan {
                dynamic: (8, now + 1),
                ..Default::default()
            },
            now,
        );
        tokio::time::timeout(Duration::from_secs(2), holder.wait(256 * 1024))
            .await
            .unwrap();
        assert!(holder.active().is_none());
    }

    #[tokio::test]
    async fn concurrent_bulk_reads_leave_room_for_small_requests() {
        let bucket = TokenBucket::from_mbps(1, 0).unwrap();
        let holder = BucketHolder::new(Some(bucket.clone()), None);
        let mut bulk: Vec<_> = (0..16).map(|_| Box::pin(holder.wait(256 * 1024))).collect();
        for writer in &mut bulk {
            tokio::select! {
                biased;
                _ = writer => panic!("a 256 KiB request cannot fit the 125 kB burst"),
                _ = std::future::ready(()) => {}
            }
        }
        // Each writer can queue one 8 ms slice. Reserving all 4 MiB in one
        // round used to charge a 128-byte request over 32 seconds of debt.
        assert!(bucket.take(128) <= Duration::from_millis(130));
        holder.update(None, None);
        for writer in bulk {
            writer.await;
        }
    }

    #[test]
    fn partial_grants_keep_burst_and_high_speed_chunks_intact() {
        let slow = TokenBucket::from_mbps(1, 0).unwrap();
        assert_eq!(slow.reserve(256 * 1024, true), (125_000, Duration::ZERO));
        let fast = TokenBucket::from_mbps(1000, 0).unwrap();
        let n = 256 * 1024;
        // At 1 Gbps even after spending the burst each 256 KiB read needs
        // only ~2.1 ms and should still use one atomic reservation.
        for _ in 0..1024 {
            assert_eq!(fast.reserve(n, true).0, n);
        }
    }
}

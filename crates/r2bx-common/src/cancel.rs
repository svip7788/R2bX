//! Sticky one-shot cancellation signal.
//!
//! `tokio::sync::Notify::notify_waiters()` only wakes futures that are already
//! registered: a task that is busy writing, waiting on a rate limiter, or dialing
//! when the signal fires never sees it, and loops that create a fresh
//! `notified()` per iteration lose it entirely. `Cancel` latches a flag before
//! waking waiters, so `cancelled()` resolves immediately for anyone who checks
//! later. Same cost as a bare `Notify` plus one atomic load.

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

#[derive(Debug, Default)]
pub struct Cancel {
    flag: AtomicBool,
    notify: Notify,
}

impl Cancel {
    pub const fn new() -> Self {
        Self {
            flag: AtomicBool::new(false),
            notify: Notify::const_new(),
        }
    }

    /// Latch the signal and wake every current waiter. Idempotent.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Resolves once `cancel()` has been called, including before this call.
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.notify.notified();
        tokio::pin!(notified);
        // Register before re-checking so a concurrent `cancel()` cannot slip between.
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn cancel_before_wait_is_not_lost() {
        let c = Cancel::new();
        c.cancel();
        tokio::time::timeout(Duration::from_millis(50), c.cancelled())
            .await
            .expect("sticky cancel must resolve immediately");
    }

    #[tokio::test]
    async fn cancel_wakes_waiter() {
        let c = Arc::new(Cancel::new());
        let c2 = c.clone();
        let h = tokio::spawn(async move { c2.cancelled().await });
        tokio::task::yield_now().await;
        c.cancel();
        tokio::time::timeout(Duration::from_millis(200), h)
            .await
            .expect("waiter must wake")
            .unwrap();
    }

    #[tokio::test]
    async fn not_cancelled_stays_pending() {
        let c = Cancel::new();
        assert!(tokio::time::timeout(Duration::from_millis(20), c.cancelled()).await.is_err());
    }
}

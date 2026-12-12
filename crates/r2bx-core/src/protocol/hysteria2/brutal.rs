use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

const PKT_INFO_SLOTS: usize = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
/// Reference Hysteria (quic-go) enforces the rate with its own pacer at
/// `bps / ack_rate` and uses `2 × BDP` only as headroom. Quinn has no pluggable
/// pacer: it paces at `1.25 × cwnd / srtt` and caps in-flight at `cwnd`, so the
/// window *is* the rate limit. Using `2.0` caused a 2.5× oversend spiral on
/// lossy links; using `rtt.get()` (smoothed RTT, avoiding single-ACK jitter
/// bursts on mobile/WiFi) with a 1.03× protocol-overhead factor respects the
/// negotiated rate on WAN links, while clamping RTT to `MIN_BRUTAL_RTT` prevents
/// sub-ms LAN GSO/scheduling jitter from starving the window.
const CWND_MULTIPLIER: f64 = 1.03;
const MIN_BRUTAL_RTT: Duration = Duration::from_micros(1200);

#[derive(Clone, Copy, Default)]
struct PktSlot {
    sec: u64,
    ack: u64,
    loss: u64,
}

/// Factory that creates a per-connection `AdaptiveBrutalController` bound to an `Arc<AtomicU64>`.
/// While `target_bps == 0` (pre-auth or BBR mode), delegates to Quinn's BBR controller.
/// Once `/auth` negotiates bandwidth and stores `bps > 0`, switches seamlessly to Hysteria2 Brutal.
pub struct BrutalFactory {
    target_bps: Arc<AtomicU64>,
    bbr: Arc<BbrConfig>,
}

impl BrutalFactory {
    pub fn new(target_bps: Arc<AtomicU64>) -> Self {
        Self {
            target_bps,
            bbr: Arc::new(BbrConfig::default()),
        }
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr = self.bbr.clone().build(now, current_mtu);
        Box::new(AdaptiveBrutalController {
            target_bps: self.target_bps.clone(),
            bbr,
            epoch: now,
            mtu: current_mtu as u64,
            slots: [PktSlot::default(); PKT_INFO_SLOTS],
            ack_rate: 1.0,
            last_rtt: Duration::from_millis(50),
        })
    }
}

struct AdaptiveBrutalController {
    target_bps: Arc<AtomicU64>,
    bbr: Box<dyn Controller>,
    epoch: Instant,
    mtu: u64,
    slots: [PktSlot; PKT_INFO_SLOTS],
    ack_rate: f64,
    last_rtt: Duration,
}

impl AdaptiveBrutalController {
    #[inline]
    fn bps(&self) -> u64 {
        self.target_bps.load(Ordering::Acquire)
    }

    fn record_slot(&mut self, now: Instant, ack: u64, loss: u64) {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let idx = (sec as usize) % PKT_INFO_SLOTS;
        if self.slots[idx].sec == sec {
            self.slots[idx].ack = self.slots[idx].ack.saturating_add(ack);
            self.slots[idx].loss = self.slots[idx].loss.saturating_add(loss);
        } else {
            self.slots[idx] = PktSlot { sec, ack, loss };
        }
        self.recompute_ack_rate(sec);
    }

    fn recompute_ack_rate(&mut self, cur_sec: u64) {
        let min_sec = cur_sec.saturating_sub(PKT_INFO_SLOTS as u64);
        let mut total_ack = 0u64;
        let mut total_loss = 0u64;
        for s in &self.slots {
            if s.sec >= min_sec {
                total_ack = total_ack.saturating_add(s.ack);
                total_loss = total_loss.saturating_add(s.loss);
            }
        }
        let total = total_ack + total_loss;
        if total < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
        } else {
            let rate = (total_ack as f64) / (total as f64);
            self.ack_rate = rate.clamp(MIN_ACK_RATE, 1.0);
        }
    }

    fn brutal_cwnd(&self, bps: u64) -> u64 {
        let rtt_secs = self.last_rtt.max(MIN_BRUTAL_RTT).as_secs_f64();
        let cwnd = (bps as f64) * rtt_secs * CWND_MULTIPLIER / self.ack_rate;
        (cwnd.round() as u64).max(self.mtu * 4)
    }
}

impl Controller for AdaptiveBrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.bps() == 0 {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        // Smoothed RTT (`get()`) matches reference Hysteria and avoids cwnd
        // spikes from single-ACK WiFi/mobile jitter; `MIN_BRUTAL_RTT` covers sub-ms LANs.
        self.last_rtt = rtt.get();
        let pkts = (bytes / self.mtu.max(1)).max(1);
        self.record_slot(now, pkts, 0);
        if self.bps() == 0 {
            self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.bps() == 0 {
            self.bbr
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // `lost_bytes` is one aggregate per loss-detection pass, so round up: two
        // lost packets just under the MTU are two losses. It is 0 for an ECN-CE
        // mark, which is not a loss and which Brutal ignores.
        if lost_bytes > 0 {
            self.record_slot(now, 0, lost_bytes.div_ceil(self.mtu.max(1)));
        }
        if self.bps() == 0 {
            self.bbr
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.bbr.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let bps = self.bps();
        if bps == 0 {
            self.bbr.window()
        } else {
            self.brutal_cwnd(bps)
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            target_bps: self.target_bps.clone(),
            bbr: self.bbr.clone_box(),
            epoch: self.epoch,
            mtu: self.mtu,
            slots: self.slots,
            ack_rate: self.ack_rate,
            last_rtt: self.last_rtt,
        })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_rounds_up_and_ecn_marks_are_not_loss() {
        let now = Instant::now();
        let mut ctrl = AdaptiveBrutalController {
            target_bps: Arc::new(AtomicU64::new(10_000_000)),
            bbr: Arc::new(BbrConfig::default()).build(now, 1452),
            epoch: now,
            mtu: 1452,
            slots: [PktSlot::default(); PKT_INFO_SLOTS],
            ack_rate: 1.0,
            last_rtt: Duration::from_millis(100),
        };
        // An ECN-CE mark arrives as a congestion event with no lost bytes.
        ctrl.on_congestion_event(now, now, false, 0);
        assert_eq!(ctrl.slots.iter().map(|s| s.loss).sum::<u64>(), 0);
        // Two lost 1400-byte packets at MTU 1452 are two losses, not one.
        ctrl.on_congestion_event(now, now, false, 2800);
        assert_eq!(ctrl.slots.iter().map(|s| s.loss).sum::<u64>(), 2);
    }

    #[test]
    fn brutal_window_scales_with_loss_and_clamps() {
        let target = Arc::new(AtomicU64::new(10_000_000)); // 10 MB/s
        let now = Instant::now();
        let mut ctrl = AdaptiveBrutalController {
            target_bps: target,
            bbr: Arc::new(BbrConfig::default()).build(now, 1200),
            epoch: now,
            mtu: 1200,
            slots: [PktSlot::default(); PKT_INFO_SLOTS],
            ack_rate: 1.0,
            last_rtt: Duration::from_millis(100),
        };
        // 10 MB/s * 0.1s * 1.03 / 1.0 = 1_030_000
        assert_eq!(ctrl.window(), 1_030_000);
        // 20% loss -> ack_rate = 0.8 -> cwnd = 1_287_500
        ctrl.record_slot(now, 80, 20);
        assert!((ctrl.ack_rate - 0.8).abs() < 1e-6);
        assert_eq!(ctrl.window(), 1_287_500);
        // 50% loss -> clamped to 0.8
        ctrl.record_slot(now + Duration::from_secs(1), 50, 50);
        assert!((ctrl.ack_rate - 0.8).abs() < 1e-6);
        // Sub-ms LAN RTT clamps to MIN_BRUTAL_RTT (1.2ms) so GSO bursts don't starve.
        ctrl.last_rtt = Duration::from_micros(300);
        ctrl.ack_rate = 1.0;
        assert_eq!(ctrl.window(), 12_360);
    }
}

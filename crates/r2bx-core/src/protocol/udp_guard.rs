//! Per-datagram policy for multiplexed UDP sessions (VLESS XUDP, Hysteria2 UDP,
//! AnyTLS UoT): BitTorrent detection, domain block rules and `ip_watch` counting.
//!
//! V2bX-pro counts `ip_watch` once per dispatched connection and checks block rules
//! first (`dispatcher/default.go` routedDispatch). A UDP session here carries many
//! datagrams to possibly many destinations, so [`SeenDests`] remembers which
//! destinations the session already used: `ip_watch` and the weak uTP signal are
//! evaluated only on the first datagram to each destination, never per packet.

use r2bx_common::addr::{Destination, Host};
use r2bx_common::limiter::{BtAction, NodeLimiter};
use r2bx_common::sniffer::sniff_udp;
use rustc_hash::FxHashSet;

/// Upper bound on destinations remembered per UDP session. On overflow the set is
/// reset, so memory stays bounded and a destination is recounted at most once per
/// `MAX_SEEN_DESTS` distinct destinations (never per packet).
pub(crate) const MAX_SEEN_DESTS: usize = 4096;

/// Destinations already seen in one UDP session.
#[derive(Default)]
pub(crate) struct SeenDests {
    set: FxHashSet<Destination>,
}

impl SeenDests {
    /// True the first time `dest` is used in this session.
    pub(crate) fn first_sight(&mut self, dest: &Destination) -> bool {
        if self.set.contains(dest) {
            return false;
        }
        if self.set.len() >= MAX_SEEN_DESTS {
            self.set.clear();
        }
        self.set.insert(dest.clone());
        true
    }
}

/// Apply BitTorrent policy to one UDP datagram for `uid`.
/// Idle DHT (`ping` / `find_node` / responses) and unconfirmed active BT hits are
/// dropped without banning; weak uTP SYN is forwarded until 3 distinct destinations
/// confirm within 60s.
pub(crate) fn check_udp_bt(
    limiter: &NodeLimiter,
    uid: i64,
    client_ip: &str,
    dest: &Destination,
    payload: &[u8],
    first_of_flow: bool,
) -> BtAction {
    if limiter.allow_bt() {
        return BtAction::Allow;
    }
    let Some(bt) = sniff_udp(payload).and_then(|r| r.bt) else {
        return BtAction::Allow;
    };
    limiter.handle_bittorrent(uid, client_ip, &dest.to_string(), bt, first_of_flow)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpVerdict {
    /// Relay the datagram.
    Forward,
    /// Drop this datagram (blocked destination), keep the session.
    Drop,
    /// QUIC to a client-resolved IP blocked by `AllowQUIC = false`: drop and
    /// answer Initial packets with a GREASE Version Negotiation so the client
    /// falls back to TCP immediately instead of waiting out its QUIC timeout.
    RejectQuic,
    /// BitTorrent detected: the user was banned and reported; end the session.
    Ban,
}

/// QUIC to an IP the client resolved itself: dropped unless `AllowQUIC`, so the
/// client falls back to TCP and the node's (unlock) DNS decides the address.
pub(crate) fn blocked_quic(dest: &Destination, allow_quic: bool) -> bool {
    !allow_quic && dest.port == crate::dns_hijack::QUIC_PORT && matches!(dest.host, Host::Ip(_))
}

/// Policy for one uplink datagram of a multi-destination UDP session, in V2bX-pro
/// order: BitTorrent → QUIC to an IP → domain block rule → `ip_watch` (once per
/// new destination, and only when the destination is not blocked).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_udp_packet(
    limiter: &NodeLimiter,
    sniffing: bool,
    allow_quic: bool,
    seen: &mut SeenDests,
    uid: i64,
    client_ip: &str,
    dest: &Destination,
    payload: &[u8],
) -> UdpVerdict {
    let first = seen.first_sight(dest);
    if sniffing {
        match check_udp_bt(limiter, uid, client_ip, dest, payload, first) {
            BtAction::Allow => {}
            BtAction::Drop => return UdpVerdict::Drop,
            BtAction::Ban => return UdpVerdict::Ban,
        }
    }
    if blocked_quic(dest, allow_quic) {
        return UdpVerdict::RejectQuic;
    }
    let rules = limiter.has_domain_rules();
    let watch = first && limiter.has_ip_watch();
    if !rules && !watch {
        return UdpVerdict::Forward;
    }
    let host = dest.host_str();
    if rules && limiter.check_domain_rule(&host) {
        return UdpVerdict::Drop;
    }
    if watch {
        limiter.check_ip_watch(uid, client_ip, &host, &host);
    }
    UdpVerdict::Forward
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2bx_common::addr::Host;
    use r2bx_common::config::LimitConfig;
    use r2bx_common::sniffer::BtSignature;
    use r2bx_common::types::{IPWatch, NodeRules};
    use std::sync::Arc;

    fn dest(ip: &str, port: u16) -> Destination {
        Destination::udp(Host::Ip(ip.parse().unwrap()), port)
    }

    fn limiter(threshold: usize) -> Arc<NodeLimiter> {
        let l = NodeLimiter::new(&LimitConfig::default());
        l.update_ip_watch(Some(&IPWatch {
            enable: true,
            targets: vec!["203.0.113.0/24".into(), "blocked.example".into()],
            threshold,
        }));
        l
    }

    fn utp_syn() -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0] = 0x41;
        b[12..16].copy_from_slice(&0x0010_0000u32.to_be_bytes());
        b
    }

    #[test]
    fn ip_watch_counts_once_per_destination_not_per_packet() {
        // threshold 2: two hits on the watched target raise exactly one report.
        let l = limiter(2);
        let mut seen = SeenDests::default();
        let watched = dest("203.0.113.7", 53);
        for _ in 0..100 {
            let v = check_udp_packet(&l, true, true, &mut seen, 1, "1.2.3.4", &watched, b"q");
            assert_eq!(v, UdpVerdict::Forward);
        }
        assert!(
            l.drain_violations().is_empty(),
            "100 datagrams to one dest = 1 hit"
        );

        // A second distinct watched destination is the second hit.
        let other = dest("203.0.113.8", 53);
        for _ in 0..10 {
            check_udp_packet(&l, true, true, &mut seen, 1, "1.2.3.4", &other, b"q");
        }
        let v = l.drain_violations();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].kind, "ipquery");
    }

    #[test]
    fn blocked_destination_is_dropped_and_not_counted() {
        let l = limiter(1);
        l.update_rules(&NodeRules {
            dns: Vec::new(),
            allow_bt: false,
            regexp: vec![r"(\.|^)blocked\.example$".into()],
            protocol: Vec::new(),
            relay: Vec::new(),
        });
        let mut seen = SeenDests::default();
        let blocked = Destination::udp(Host::Domain("blocked.example".into()), 443);
        for _ in 0..5 {
            let v = check_udp_packet(&l, true, true, &mut seen, 1, "1.2.3.4", &blocked, b"x");
            assert_eq!(v, UdpVerdict::Drop);
        }
        assert!(
            l.drain_violations().is_empty(),
            "blocked attempts must not hit ip_watch"
        );
    }

    #[test]
    fn idle_dht_is_dropped_silently_and_never_bans() {
        let l = limiter(10);
        let mut seen = SeenDests::default();
        let id = "abcdefghij0123456789";
        let ping = format!("d1:ad2:id20:{id}e1:q4:ping1:t2:aa1:y1:qe");
        let find_node = format!("d1:ad2:id20:{id}6:target20:{id}e1:q9:find_node1:t2:aa1:y1:qe");
        let resp = format!("d1:rd2:id20:{id}5:token8:aoeusnthe1:t2:aa1:y1:re");
        for (i, pkt) in [ping, find_node, resp].iter().enumerate() {
            let d = dest(&format!("198.51.100.{}", 20 + i), 42585);
            assert_eq!(
                check_udp_packet(&l, true, true, &mut seen, 2, "1.2.3.4", &d, pkt.as_bytes()),
                UdpVerdict::Drop
            );
        }
        assert!(
            l.drain_violations().is_empty(),
            "idle DHT housekeeping must not report BT violations"
        );
    }

    #[test]
    fn active_bt_drops_first_and_bans_after_three_distinct_targets() {
        let l = limiter(10);
        let mut seen = SeenDests::default();
        let tracker = b"\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x12\x34\x56\x78";
        let d1 = dest("198.51.100.1", 6969);
        let d2 = dest("198.51.100.2", 6969);
        let d3 = dest("198.51.100.3", 6969);

        // Retrying the same destination never escalates to a ban, while every packet is dropped.
        for _ in 0..5 {
            assert_eq!(
                check_udp_packet(&l, true, true, &mut seen, 2, "1.2.3.4", &d1, tracker),
                UdpVerdict::Drop
            );
        }
        assert_eq!(
            check_udp_packet(&l, true, true, &mut seen, 2, "1.2.3.4", &d2, tracker),
            UdpVerdict::Drop
        );
        assert!(l.drain_violations().is_empty());

        // Third distinct active BT target confirms and bans.
        let v = check_udp_packet(&l, true, true, &mut seen, 2, "1.2.3.4", &d3, tracker);
        assert_eq!(v, UdpVerdict::Ban);
        let v = l.drain_violations();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].kind, "bt");
        assert_eq!(v[0].detail, BtSignature::UdpTracker.detail());

        // Sniffing disabled or BT allowed: forwarded.
        let mut seen = SeenDests::default();
        let d = dest("198.51.100.4", 6969);
        assert_eq!(
            check_udp_packet(&l, false, true, &mut seen, 2, "1.2.3.4", &d, tracker),
            UdpVerdict::Forward
        );
        l.set_allow_bt(true);
        assert_eq!(
            check_udp_packet(&l, true, true, &mut seen, 2, "1.2.3.4", &d, tracker),
            UdpVerdict::Forward
        );
    }

    #[test]
    fn quic_to_client_resolved_ip_is_dropped_unless_allowed() {
        let l = limiter(10);
        let mut seen = SeenDests::default();
        let ip443 = dest("203.0.113.9", 443);
        let named443 = Destination::udp(Host::Domain("www.youtube.com".into()), 443);
        let q = |allow, d: &Destination, seen: &mut SeenDests| {
            check_udp_packet(&l, true, allow, seen, 3, "1.2.3.4", d, b"\xc0quic")
        };
        assert_eq!(q(false, &ip443, &mut seen), UdpVerdict::RejectQuic);
        // A name is resolved on the node: its QUIC is fine.
        assert_eq!(q(false, &named443, &mut seen), UdpVerdict::Forward);
        assert_eq!(q(false, &dest("203.0.113.9", 4433), &mut seen), UdpVerdict::Forward);
        assert_eq!(q(true, &ip443, &mut seen), UdpVerdict::Forward, "AllowQUIC");
        assert!(blocked_quic(&ip443, false) && !blocked_quic(&ip443, true));
    }

    #[test]
    fn utp_needs_three_new_flows_not_three_packets() {
        // Distinct uid so the process-wide uTP confirmer state is not shared with other tests.
        let uid = 0x7e57_0001;
        let l = limiter(10);
        let mut seen = SeenDests::default();
        let syn = utp_syn();
        let peer = dest("198.51.100.10", 51413);
        // SYN retransmits to the same peer (even across fresh UDP sessions) count as one target.
        for _ in 0..10 {
            assert_eq!(
                check_udp_packet(&l, true, true, &mut seen, uid, "1.2.3.4", &peer, &syn),
                UdpVerdict::Forward
            );
        }
        for _ in 0..3 {
            let mut fresh = SeenDests::default();
            assert_eq!(
                check_udp_packet(&l, true, true, &mut fresh, uid, "1.2.3.4", &peer, &syn),
                UdpVerdict::Forward
            );
        }
        assert_eq!(
            check_udp_packet(
                &l,
                true,
                true,
                &mut seen,
                uid,
                "1.2.3.4",
                &dest("198.51.100.11", 51413),
                &syn
            ),
            UdpVerdict::Forward
        );
        assert!(l.drain_violations().is_empty());
        // Third distinct peer within the minute confirms.
        assert_eq!(
            check_udp_packet(
                &l,
                true,
                true,
                &mut seen,
                uid,
                "1.2.3.4",
                &dest("198.51.100.12", 51413),
                &syn
            ),
            UdpVerdict::Ban
        );
        let v = l.drain_violations();
        assert_eq!(v[0].kind, "bt");
        assert_eq!(v[0].detail, BtSignature::Utp.detail());
    }

    #[test]
    fn seen_dests_is_bounded() {
        let mut seen = SeenDests::default();
        for p in 0..(MAX_SEEN_DESTS as u16 + 10) {
            assert!(seen.first_sight(&dest("192.0.2.1", p)));
        }
        assert!(seen.set.len() <= MAX_SEEN_DESTS);
        assert!(!seen.first_sight(&dest("192.0.2.1", MAX_SEEN_DESTS as u16 + 9)));
    }
}

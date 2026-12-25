//! Inbound-side helpers for the admin live view (`r2bx_common::livelog`).
//!
//! Every inbound does the same three things per proxied stream / UDP session:
//! `user.track_live(tag)` right after authentication, [`route`] to pick the
//! outbound (which also yields the `out` label), and `user.live_open(..)` once
//! the target is final. The close event is emitted when the connection's
//! `UserSlot` copy is dropped.

use std::net::{IpAddr, SocketAddr};

use r2bx_common::addr::{Destination, Host};
use r2bx_common::auditlog::SharedUdpAudit;
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::outbound::ParsedOutbound;
use r2bx_common::user_table::UserSlot;

/// Same labels as V2bX-pro: a per-user egress counts as `direct`, a panel
/// `proxy` route as `relay`.
pub(crate) const OUT_DIRECT: &str = "direct";
pub(crate) const OUT_RELAY: &str = "relay";

fn relay_label(ob: Option<&ParsedOutbound>) -> &'static str {
    match ob {
        // A `dns` route only picks the resolver; the traffic still goes out directly.
        None | Some(ParsedOutbound::Dns(_)) => OUT_DIRECT,
        Some(_) => OUT_RELAY,
    }
}

/// Outbound for one TCP target: the user's egress, else a matching relay route.
/// `Err(())` means the connection must be dropped (strict egress).
pub(crate) fn route(
    limiter: &NodeLimiter,
    uid: i64,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
) -> Result<(Option<ParsedOutbound>, &'static str), ()> {
    match limiter.resolve_user_egress(uid)? {
        Some(ob) => Ok((Some(ob), OUT_DIRECT)),
        None => {
            let ob = limiter.match_relay_outbound(host, ip, port);
            let label = relay_label(ob.as_ref());
            Ok((ob, label))
        }
    }
}

/// Emit `open` for a UDP session on its first forwarded datagram. `egress`: the
/// session is pinned to the user's egress (no per-destination relay routing).
#[inline]
pub(crate) fn open_udp(
    user: &UserSlot,
    limiter: &NodeLimiter,
    egress: bool,
    dest: &Destination,
    payload: &[u8],
) {
    if user.live_pending() {
        open_udp_slow(user, limiter, egress, dest, payload);
    }
}

#[cold]
fn open_udp_slow(
    user: &UserSlot,
    limiter: &NodeLimiter,
    egress: bool,
    dest: &Destination,
    payload: &[u8],
) {
    let out = if egress {
        OUT_DIRECT
    } else {
        let ip = match dest.host {
            Host::Ip(ip) => Some(ip),
            Host::Domain(_) => None,
        };
        relay_label(
            limiter
                .match_relay_outbound(&dest.host_str(), ip, dest.port)
                .as_ref(),
        )
    };
    user.live_open("udp", dest, udp_proto(payload), out);
}

/// Whether `live_out` represents a panel relay route.
#[inline]
pub(crate) fn is_relay_label(live_out: &str) -> bool {
    live_out == OUT_RELAY
}

/// Resolve the real remote destination IP for an established TCP stream.
/// For proxy relays (SOCKS5/HTTP/Shadowsocks), `stream.peer_addr()` is the relay
/// server IP, so only `orig_ip` (when client dialed an IP directly) is returned.
#[inline]
pub(crate) fn tcp_target_ip(
    stream: &tokio::net::TcpStream,
    ob: Option<&ParsedOutbound>,
    orig_ip: Option<IpAddr>,
) -> Option<IpAddr> {
    if matches!(
        ob,
        Some(
            ParsedOutbound::Socks5 { .. }
                | ParsedOutbound::Http { .. }
                | ParsedOutbound::Shadowsocks { .. }
        )
    ) {
        return orig_ip;
    }
    stream.peer_addr().ok().map(|a| a.ip()).or(orig_ip)
}

/// Record an uplink UDP packet for multi-dest or single-dest UDP audit tracking.
#[inline]
pub(crate) fn udp_audit_up(
    audit: &Option<SharedUdpAudit>,
    limiter: &NodeLimiter,
    egress: bool,
    dest: &Destination,
    peer: Option<SocketAddr>,
    bytes: u64,
    payload: &[u8],
) {
    if let Some(a) = audit {
        udp_audit_up_slow(a, limiter, egress, dest, peer, bytes, payload);
    }
}

#[cold]
fn udp_audit_up_slow(
    audit: &SharedUdpAudit,
    limiter: &NodeLimiter,
    egress: bool,
    dest: &Destination,
    peer: Option<SocketAddr>,
    bytes: u64,
    payload: &[u8],
) {
    let dest_ip = match dest.host {
        Host::Ip(ip) => Some(ip),
        Host::Domain(_) => None,
    };
    let is_relay = if egress {
        false
    } else {
        relay_label(
            limiter
                .match_relay_outbound(&dest.host_str(), dest_ip, dest.port)
                .as_ref(),
        ) == OUT_RELAY
    };
    let target_ip = peer.map(|s| s.ip()).or(dest_ip);
    audit
        .lock()
        .record_up(dest, target_ip, bytes, udp_proto(payload), is_relay);
}

#[inline]
pub(crate) fn udp_audit_up_direct(
    audit: &Option<SharedUdpAudit>,
    dest: &Destination,
    peer: Option<SocketAddr>,
    bytes: u64,
    payload: &[u8],
    is_relay: bool,
) {
    if let Some(a) = audit {
        let dest_ip = match dest.host {
            Host::Ip(ip) => Some(ip),
            Host::Domain(_) => None,
        };
        let target_ip = peer.map(|s| s.ip()).or(dest_ip);
        a.lock()
            .record_up(dest, target_ip, bytes, udp_proto(payload), is_relay);
    }
}

#[inline]
pub(crate) fn udp_audit_down(audit: &Option<SharedUdpAudit>, from: &Destination, bytes: u64) {
    if let Some(a) = audit {
        a.lock().record_down(from, bytes);
    }
}

#[inline]
pub(crate) fn udp_audit_sni(audit: &Option<SharedUdpAudit>, dest: &Destination, sni: &str) {
    if let Some(a) = audit {
        a.lock().update_sni(dest, sni);
    }
}

/// Protocol label for a UDP session's first datagram.
pub(crate) fn udp_proto(payload: &[u8]) -> &'static str {
    if is_quic_initial(payload) { "quic" } else { "" }
}

/// QUIC v1 / v2 long-header Initial packet.
fn is_quic_initial(p: &[u8]) -> bool {
    if p.len() < 7 || p[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    match version {
        // v1: Initial is long-header type 0
        0x0000_0001 => (p[0] >> 4) & 0x3 == 0,
        // v2 (RFC 9369): Initial is type 1
        0x6b33_43cf => (p[0] >> 4) & 0x3 == 1,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_initial_detection() {
        let mut v1 = vec![0xc3, 0, 0, 0, 1, 8, 0];
        v1.extend_from_slice(&[0; 20]);
        assert!(is_quic_initial(&v1));
        let mut handshake = v1.clone();
        handshake[0] = 0xe3; // type 2
        assert!(!is_quic_initial(&handshake));
        assert!(!is_quic_initial(b"\x00\x01dns query.."));
    }

    #[test]
    fn labels() {
        assert_eq!(relay_label(None), OUT_DIRECT);
        assert_eq!(
            relay_label(Some(&ParsedOutbound::Dns("1.1.1.1".into()))),
            OUT_DIRECT
        );
        assert_eq!(
            relay_label(Some(&ParsedOutbound::BindIp("10.0.0.1".parse().unwrap()))),
            OUT_RELAY
        );
    }
}

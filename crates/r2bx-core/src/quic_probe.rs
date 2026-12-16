//! Whether an address answers QUIC, and a fast "no" for clients when it does not.
//!
//! Unlock DNS (the datacenter resolver in `/etc/resolv.conf`) points names such
//! as www.youtube.com at an SNI proxy that only relays TCP. QUIC sent there is
//! never answered: the client waits out its handshake timeout before trying TCP
//! (Cronet, used by the YouTube and Play Store apps, waits seconds when it
//! remembers QUIC working). Clients reach such addresses both ways: the node
//! re-resolves the SNI with that DNS, and client DNS is answered by it.
//!
//! So before a client Initial goes to a new address, the address is probed once
//! with a QUIC packet of an unknown version, which every QUIC server must answer
//! with Version Negotiation (RFC 9000 §6). The verdict is cached node-wide. The
//! client's packets are not held for it: for an address that answers nothing
//! changes. For one that does not, the client gets a Version Negotiation that
//! offers no version it speaks, which makes it drop QUIC at once (RFC 9000 §6.2)
//! and use TCP, where the SNI proxy works.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::net::UdpSocket;
use tokio::sync::OnceCell;

/// Port whose QUIC is checked (HTTP/3).
pub const QUIC_PORT: u16 = 443;
/// Longest wait for an address to answer the probe.
const PROBE_TIMEOUT: Duration = Duration::from_millis(800);
/// The probe is sent again after this, in case one datagram is lost.
const PROBE_RESEND: Duration = Duration::from_millis(250);
const ALIVE_TTL: Duration = Duration::from_secs(30 * 60);
/// Unlock SNI proxies take no QUIC for good: rechecking them often only
/// delays a client now and then. A restart checks again at once.
const DEAD_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const MAX_ENTRIES: usize = 8192;
/// Reserved version (RFC 9000 §15, 0x?a?a?a?a): no endpoint speaks it.
const GREASE_VERSION: [u8; 4] = [0x1a, 0x2a, 0x3a, 0x4a];
/// A server ignores a client Initial shorter than this (RFC 9000 §14.1).
const MIN_INITIAL: usize = 1200;

type Verdict = (bool, Instant);

static CACHE: LazyLock<Mutex<FxHashMap<SocketAddr, Arc<OnceCell<Verdict>>>>> =
    LazyLock::new(|| Mutex::new(FxHashMap::default()));

#[cfg(test)]
static TEST_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

/// Check QUIC to `port` too (tests use local servers on ephemeral ports).
#[cfg(test)]
pub(crate) fn check_port_in_tests(port: u16) {
    TEST_PORTS.lock().push(port);
}

/// Whether QUIC sent to `port` is checked.
pub fn checked_port(port: u16) -> bool {
    #[cfg(test)]
    if TEST_PORTS.lock().contains(&port) {
        return true;
    }
    port == QUIC_PORT
}

fn ttl(alive: bool) -> Duration {
    if alive { ALIVE_TTL } else { DEAD_TTL }
}

/// What is known about QUIC at an address.
pub enum Known {
    Alive,
    Dead,
    /// Not known yet: [`Probe::wait`] has the answer.
    Unknown(Probe),
}

/// A probe of one address, shared by everyone asking while it runs.
pub struct Probe {
    target: SocketAddr,
    cell: Arc<OnceCell<Verdict>>,
}

impl Probe {
    /// Whether the address answers QUIC (probing it if nobody has yet).
    pub async fn wait(self, src: Option<IpAddr>) -> bool {
        let target = self.target;
        self.cell
            .get_or_init(|| async move { (probe(target, src).await, Instant::now()) })
            .await
            .0
    }
}

/// Whether `target` is already cached as not answering QUIC (never inserts or probes).
pub fn is_known_dead(target: SocketAddr) -> bool {
    let target = SocketAddr::new(r2bx_common::addr::normalize_ip(target.ip()), target.port());
    let map = CACHE.lock();
    let now = Instant::now();
    matches!(
        map.get(&target).and_then(|c| c.get()),
        Some(&(false, at)) if now.duration_since(at) < DEAD_TTL
    )
}

/// The cached verdict for `target`, or the probe that will give it.
pub fn known(target: SocketAddr) -> Known {
    let mut map = CACHE.lock();
    let now = Instant::now();
    if let Some(cell) = map.get(&target) {
        match cell.get() {
            Some(&(alive, at)) if now.duration_since(at) < ttl(alive) => {
                return if alive { Known::Alive } else { Known::Dead };
            }
            Some(_) => {}
            None => return Known::Unknown(Probe { target, cell: cell.clone() }),
        }
    }
    if map.len() >= MAX_ENTRIES {
        map.retain(|_, c| c.get().is_none_or(|&(alive, at)| now.duration_since(at) < ttl(alive)));
        if map.len() >= MAX_ENTRIES {
            map.clear();
        }
    }
    let cell = Arc::new(OnceCell::new());
    map.insert(target, cell.clone());
    Known::Unknown(Probe { target, cell })
}

/// Send `target` a QUIC packet of an unknown version and wait for its Version
/// Negotiation. No answer, or an error such as an unreachable network, is a no.
async fn probe(target: SocketAddr, src: Option<IpAddr>) -> bool {
    let local: SocketAddr = match src {
        Some(ip) if ip.is_ipv4() == target.is_ipv4() && !ip.is_unspecified() => (ip, 0).into(),
        _ if target.is_ipv4() => (Ipv4Addr::UNSPECIFIED, 0).into(),
        _ => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    // Unable to probe at all: do not hold QUIC back on that.
    let Ok(sock) = UdpSocket::bind(local).await else { return true };
    if sock.connect(target).await.is_err() {
        return false;
    }
    let dcid: [u8; 8] = rand::random();
    let scid: [u8; 8] = rand::random();
    let mut pkt = Vec::with_capacity(MIN_INITIAL);
    pkt.push(0xc0);
    pkt.extend_from_slice(&GREASE_VERSION);
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(&dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(&scid);
    pkt.resize(MIN_INITIAL, 0);

    let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
    let mut buf = [0u8; 1500];
    loop {
        if sock.send(&pkt).await.is_err() {
            return false;
        }
        let until = (tokio::time::Instant::now() + PROBE_RESEND).min(deadline);
        loop {
            match tokio::time::timeout_at(until, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if answers(&buf[..n], &scid) => return true,
                Ok(Ok(_)) => continue,
                // ICMP unreachable reported on the connected socket.
                Ok(Err(_)) => return false,
                Err(_) => break,
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
    }
}

/// Whether `d` is a Version Negotiation addressed to our probe.
fn answers(d: &[u8], scid: &[u8]) -> bool {
    d.len() >= 7
        && d[0] & 0x80 != 0
        && d[1..5] == [0, 0, 0, 0]
        && usize::from(d[5]) == scid.len()
        && d.get(6..6 + scid.len()) == Some(scid)
}

/// A Version Negotiation answering the client Initial that `datagram` starts
/// with, listing only a reserved version: the client abandons the attempt
/// (RFC 9000 §6.2) and falls back to TCP. `None` if it is not a v1/v2 Initial.
pub fn version_negotiation(datagram: &[u8]) -> Option<Vec<u8>> {
    if !crate::quic_sniff::QuicHello::is_initial(datagram) {
        return None;
    }
    let dcid_len = usize::from(*datagram.get(5)?);
    let dcid = datagram.get(6..6 + dcid_len)?;
    let scid_len = usize::from(*datagram.get(6 + dcid_len)?);
    let scid = datagram.get(7 + dcid_len..7 + dcid_len + scid_len)?;
    if dcid_len > 20 || scid_len > 20 {
        return None;
    }
    let mut vn = Vec::with_capacity(11 + dcid_len + scid_len);
    // Unused bits are arbitrary; the second is set like a QUIC header's fixed bit.
    vn.push(0xc0 | (rand::random::<u8>() & 0x3f));
    vn.extend_from_slice(&[0, 0, 0, 0]);
    // The client's source ID is our destination ID and vice versa.
    vn.push(scid_len as u8);
    vn.extend_from_slice(scid);
    vn.push(dcid_len as u8);
    vn.extend_from_slice(dcid);
    vn.extend_from_slice(&GREASE_VERSION);
    Some(vn)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A QUIC server stand-in: answers anything with a Version Negotiation.
    async fn vn_server() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let d = &buf[..n];
                let dl = d[5] as usize;
                let sl = d[6 + dl] as usize;
                let mut vn = vec![0x80, 0, 0, 0, 0, sl as u8];
                vn.extend_from_slice(&d[7 + dl..7 + dl + sl]);
                vn.push(dl as u8);
                vn.extend_from_slice(&d[6..6 + dl]);
                vn.extend_from_slice(&1u32.to_be_bytes());
                let _ = s.send_to(&vn, from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn probe_tells_quic_servers_from_silent_addresses() {
        let server = vn_server().await;
        // Bound but never answering: an SNI proxy that only relays TCP.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        assert!(probe(server, None).await);
        let t = Instant::now();
        assert!(!probe(silent_addr, None).await);
        assert!(t.elapsed() >= PROBE_TIMEOUT - Duration::from_millis(50));
        drop(silent);
    }

    #[tokio::test]
    async fn verdicts_are_shared_and_cached() {
        let server = vn_server().await;
        let Known::Unknown(p) = known(server) else { panic!("first ask probes") };
        // A second ask while probing joins the same probe.
        let Known::Unknown(p2) = known(server) else { panic!("probe still running") };
        assert!(Arc::ptr_eq(&p.cell, &p2.cell));
        assert!(p.wait(None).await);
        assert!(p2.wait(None).await);
        assert!(matches!(known(server), Known::Alive));
    }

    #[tokio::test]
    async fn a_real_client_gives_up_on_it_at_once() {
        // "Server": answers the client's first datagram with our Version Negotiation.
        let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = fake.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let (n, from) = fake.recv_from(&mut buf).await.unwrap();
            let vn = version_negotiation(&buf[..n]).unwrap();
            fake.send_to(&vn, from).await.unwrap();
            // Keep the socket open: the client must stop by itself.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let t = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(3), ep.connect(addr, "www.youtube.com").unwrap())
            .await
            .expect("the client stops without waiting for a timeout");
        assert!(matches!(res, Err(quinn::ConnectionError::VersionMismatch)), "{res:?}");
        assert!(t.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn version_negotiation_mirrors_the_client_ids() {
        let initials = crate::quic_sniff::test_client_initials("www.youtube.com", 1).await;
        let first = &initials[0];
        let dl = first[5] as usize;
        let dcid = &first[6..6 + dl];
        let sl = first[6 + dl] as usize;
        let scid = &first[7 + dl..7 + dl + sl];

        let vn = version_negotiation(first).expect("an Initial gets one");
        assert!(vn[0] & 0x80 != 0);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        assert_eq!(vn[5] as usize, sl);
        assert_eq!(&vn[6..6 + sl], scid);
        assert_eq!(vn[6 + sl] as usize, dl);
        assert_eq!(&vn[7 + sl..7 + sl + dl], dcid);
        assert_eq!(&vn[7 + sl + dl..], &GREASE_VERSION);
        // The client must find none of its versions offered.
        assert_ne!(&vn[7 + sl + dl..], &1u32.to_be_bytes());

        assert!(version_negotiation(b"not quic at all").is_none());
        assert!(version_negotiation(&[0x40; 1200]).is_none(), "short header");
    }
}

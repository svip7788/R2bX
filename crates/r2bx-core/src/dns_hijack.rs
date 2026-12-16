//! Client DNS goes to the node's own resolver.
//!
//! Streaming / region unlocks live in the datacenter's DNS (`/etc/resolv.conf`).
//! Names the node resolves itself already use it, but a client that sends its
//! own queries through the proxy (`8.8.8.8:53`, common in Clash / sing-box
//! "remote DNS" setups) would get the public answers and then connect straight
//! to those IPs. Queries to port 53 (UDP and TCP) are therefore sent to the
//! first `nameserver` of `/etc/resolv.conf` instead of where the client aimed
//! them; UDP replies are handed back as if they came from that original server.
//!
//! Only direct traffic is redirected: a user with a pinned egress or a panel
//! relay route matching the DNS server keeps resolving where that exit is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::net::UdpSocket;

use r2bx_common::addr::{Destination, Host};

pub const DNS_PORT: u16 = 53;
/// HTTP/3 (QUIC). Sent to an IP the client resolved with its own DNS it
/// bypasses the node's unlock DNS; with `AllowQUIC` off it is dropped and the
/// client falls back to TCP, whose TLS SNI is re-resolved on the node.
pub const QUIC_PORT: u16 = 443;

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// How long a parsed `/etc/resolv.conf` is reused before it is read again.
const RELOAD_AFTER: Duration = Duration::from_secs(30);
/// Outstanding query ids remembered per hijack socket (reply → original server).
const MAX_PENDING: usize = 1024;

/// When `/etc/resolv.conf` was read, and what it named.
type Cached = Option<(Instant, Option<SocketAddr>)>;

static NAMESERVER: LazyLock<Mutex<Cached>> = LazyLock::new(Mutex::default);

#[cfg(test)]
static TEST_NAMESERVER: Mutex<Option<SocketAddr>> = Mutex::new(None);

/// Held by tests that set the nameserver, which is shared.
#[cfg(test)]
pub(crate) static TEST_NAMESERVER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Point hijacked queries at `ns` instead of `/etc/resolv.conf` (tests).
#[cfg(test)]
pub(crate) fn set_test_nameserver(ns: Option<SocketAddr>) {
    *TEST_NAMESERVER.lock() = ns;
}

/// The node's resolver: first usable `nameserver` of `/etc/resolv.conf`, port 53.
/// `None` when there is none (queries then go where the client sent them).
pub fn nameserver() -> Option<SocketAddr> {
    #[cfg(test)]
    {
        return *TEST_NAMESERVER.lock();
    }
    #[allow(unreachable_code)]
    {
        let now = Instant::now();
        let mut cached = NAMESERVER.lock();
        if let Some((at, ns)) = *cached
            && now.duration_since(at) < RELOAD_AFTER
        {
            return ns;
        }
        let ns = std::fs::read_to_string(RESOLV_CONF)
            .ok()
            .and_then(|text| parse_resolv_conf(&text));
        *cached = Some((now, ns));
        ns
    }
}

/// First `nameserver` line with a plain IP address. Scoped IPv6 (`fe80::1%eth0`)
/// is skipped: it cannot be reached without the interface.
pub fn parse_resolv_conf(text: &str) -> Option<SocketAddr> {
    text.lines()
        .map(|l| l.split(['#', ';']).next().unwrap_or(""))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            (it.next() == Some("nameserver")).then(|| it.next()).flatten()
        })
        .find_map(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, DNS_PORT))
}

/// How the node's resolver is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    Udp,
    Tcp,
}

/// Longest wait for the node's resolver to answer a health query.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// A resolver that answered is checked again after this (in the background,
/// still used meanwhile).
const GOOD_FOR: Duration = Duration::from_secs(5 * 60);
/// A resolver that did not answer is checked again after this (not used meanwhile).
const BAD_FOR: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Health {
    good: bool,
    until: Instant,
    /// A background check is running.
    checking: bool,
}

static HEALTH: LazyLock<Mutex<FxHashMap<(SocketAddr, Proto), Health>>> = LazyLock::new(Mutex::default);

struct CheckingGuard {
    key: (SocketAddr, Proto),
    done: bool,
}

impl CheckingGuard {
    fn disarm(mut self) {
        self.done = true;
    }
}

impl Drop for CheckingGuard {
    fn drop(&mut self) {
        if !self.done
            && let Some(h) = HEALTH.lock().get_mut(&self.key)
        {
            h.checking = false;
        }
    }
}

/// The node's resolver if client DNS over `proto` should go to it: it answers
/// over `proto`. Some unlock resolvers answer UDP only: TCP queries hijacked
/// there (sing-box `tcp://8.8.8.8`, our own client's default) hung until the
/// dial timed out. When it does not answer, queries go where the client sent
/// them, as without the hijack.
///
/// Never waits: the verdict comes from a background check, refreshed while the
/// last one is used. Until the first check is done the resolver is not used.
pub fn usable_nameserver(proto: Proto) -> Option<SocketAddr> {
    let ns = nameserver()?;
    let now = Instant::now();
    let (good, should_spawn) = {
        let mut map = HEALTH.lock();
        let h = map.entry((ns, proto)).or_insert(Health { good: false, until: now, checking: false });
        let spawn = now >= h.until && !h.checking;
        if spawn {
            h.checking = true;
        }
        (h.good, spawn)
    };
    if should_spawn {
        let guard = CheckingGuard { key: (ns, proto), done: false };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let guard = guard;
                check(ns, proto).await;
                guard.disarm();
            });
        }
    }
    good.then_some(ns)
}

/// Kick off UDP and TCP health checks for `/etc/resolv.conf` (and pre-probe its
/// port 443 QUIC liveness, since datacenter DNS unlockers commonly host the
/// TCP-only SNI proxy on the same IP) so the very first client query hits the
/// node's unlock DNS and gets 0ms QUIC-to-TCP downgrade.
pub fn warmup() {
    let _ = usable_nameserver(Proto::Udp);
    let _ = usable_nameserver(Proto::Tcp);
    if !cfg!(test)
        && let Some(ns) = nameserver()
        && let crate::quic_probe::Known::Unknown(p) =
            crate::quic_probe::known(SocketAddr::new(ns.ip(), QUIC_PORT))
        && let Ok(rt) = tokio::runtime::Handle::try_current()
    {
        rt.spawn(async move {
            let _ = p.wait(None).await;
        });
    }
}

/// Record that `ns` failed a client's query over `proto` (stop using it now).
pub fn mark_bad(ns: SocketAddr, proto: Proto) {
    let mut map = HEALTH.lock();
    let h = map.entry((ns, proto)).or_insert(Health { good: false, until: Instant::now(), checking: false });
    if h.good {
        tracing::warn!("node resolver {ns} stopped answering DNS over {proto:?}: client queries go to the servers they chose");
    }
    h.good = false;
    h.until = Instant::now() + BAD_FOR;
}

/// Check `ns` over `proto` now and record the verdict.
pub(crate) async fn check(ns: SocketAddr, proto: Proto) -> bool {
    let good = match proto {
        Proto::Udp => probe_udp(ns).await,
        Proto::Tcp => probe_tcp(ns).await,
    };
    let mut map = HEALTH.lock();
    let h = map.entry((ns, proto)).or_insert(Health { good, until: Instant::now(), checking: false });
    if h.good != good {
        if good {
            tracing::info!("node resolver {ns} answers DNS over {proto:?}: client queries over it go there");
        } else {
            tracing::warn!("node resolver {ns} does not answer DNS over {proto:?}: client queries go to the servers they chose");
        }
    }
    h.good = good;
    h.checking = false;
    h.until = Instant::now() + if good { GOOD_FOR } else { BAD_FOR };
    good
}

/// A recursive A query for a name that always exists.
fn health_query(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD; one question
    for label in ["dns", "google"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // root, A, IN
    q
}

/// A reply to query `id` that a resolver in service gives (NOERROR / NXDOMAIN).
fn is_answer(msg: &[u8], id: u16) -> bool {
    msg.len() >= 12 && dns_id(msg) == Some(id) && msg[2] & 0x80 != 0 && matches!(msg[3] & 0x0f, 0 | 3)
}

async fn probe_udp(ns: SocketAddr) -> bool {
    let local: SocketAddr =
        if ns.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let Ok(sock) = UdpSocket::bind(local).await else { return true };
    if sock.connect(ns).await.is_err() {
        return false;
    }
    let id: u16 = rand::random();
    let q = health_query(id);
    let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
    let mut buf = [0u8; 1500];
    // Sent twice in case one datagram is lost.
    for wait in [PROBE_TIMEOUT / 3, PROBE_TIMEOUT] {
        if sock.send(&q).await.is_err() {
            return false;
        }
        let until = (tokio::time::Instant::now() + wait).min(deadline);
        loop {
            match tokio::time::timeout_at(until, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if is_answer(&buf[..n], id) => return true,
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => return false,
                Err(_) => break,
            }
        }
    }
    false
}

async fn probe_tcp(ns: SocketAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let id: u16 = rand::random();
    let q = health_query(id);
    let exchange = async {
        let mut conn = crate::outbound::dial_tcp_addr(ns, None).await.ok()?;
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        conn.write_all(&msg).await.ok()?;
        let len = conn.read_u16().await.ok()? as usize;
        let mut reply = vec![0u8; len];
        conn.read_exact(&mut reply).await.ok()?;
        Some(is_answer(&reply, id))
    };
    matches!(tokio::time::timeout(PROBE_TIMEOUT, exchange).await, Ok(Some(true)))
}

/// A connection that answers a client's DNS over TCP from the node's resolver,
/// or `None` when the query should go where the client sent it.
///
/// Unlocks need the node's answers, for AI services and streaming above all.
/// A resolver that takes TCP is dialed. One that answers UDP only (common for
/// unlock DNS) is reached through [`bridge`]: the client's TCP queries are
/// carried to it over UDP. Only a resolver that answers neither is bypassed.
pub async fn dial_tcp() -> Option<tokio::net::TcpStream> {
    if let Some(ns) = usable_nameserver(Proto::Tcp) {
        match tokio::time::timeout(PROBE_TIMEOUT, crate::outbound::dial_tcp_addr(ns, None)).await {
            Ok(Ok(conn)) => return Some(conn),
            _ => mark_bad(ns, Proto::Tcp),
        }
    }
    usable_nameserver(Proto::Udp)?;
    for _ in 0..2 {
        let addr = bridge().await?;
        if let Ok(conn) = tokio::net::TcpStream::connect(addr).await {
            let _ = conn.set_nodelay(true);
            return Some(conn);
        }
        // Gone with the runtime that started it (tests): start another.
        BRIDGE.lock().take_if(|a| *a == addr);
    }
    None
}

/// A TCP connection to the bridge that waits longer than this for a query is closed.
const BRIDGE_IDLE: Duration = Duration::from_secs(30);
/// Longest wait for the resolver's answer to one query.
const BRIDGE_ANSWER: Duration = Duration::from_secs(5);

static BRIDGE: Mutex<Option<SocketAddr>> = Mutex::new(None);

/// Loopback DNS-over-TCP server that asks the node's resolver over UDP.
async fn bridge() -> Option<SocketAddr> {
    if let Some(addr) = *BRIDGE.lock() {
        return Some(addr);
    }
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
    let addr = listener.local_addr().ok()?;
    {
        let mut slot = BRIDGE.lock();
        if let Some(other) = *slot {
            return Some(other); // another task started one meanwhile
        }
        *slot = Some(addr);
    }
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(bridge_conn(conn));
        }
    });
    Some(addr)
}

/// Serve one client connection: each length-prefixed query is sent over UDP,
/// its answer written back in the same framing. Queries are answered in turn.
async fn bridge_conn(conn: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut rd, mut wr) = conn.into_split();
    let mut sock: Option<(SocketAddr, UdpSocket)> = None;
    let mut buf = vec![0u8; 65535];
    loop {
        let Ok(Ok(len)) = tokio::time::timeout(BRIDGE_IDLE, rd.read_u16()).await else { return };
        let mut q = vec![0u8; len as usize];
        if q.len() < 12 || rd.read_exact(&mut q).await.is_err() {
            return;
        }
        let Some(ns) = nameserver() else { return };
        if sock.as_ref().is_none_or(|(a, _)| *a != ns) {
            let local: SocketAddr =
                if ns.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
            let Ok(s) = UdpSocket::bind(local).await else { return };
            if s.connect(ns).await.is_err() {
                return;
            }
            sock = Some((ns, s));
        }
        let (_, udp) = sock.as_ref().unwrap();
        let id = dns_id(&q);
        let ask = async {
            // Sent again once in case a datagram is lost.
            for wait in [BRIDGE_ANSWER / 3, BRIDGE_ANSWER] {
                udp.send(&q).await.ok()?;
                let until = tokio::time::Instant::now() + wait;
                while let Ok(r) = tokio::time::timeout_at(until, udp.recv(&mut buf)).await {
                    let n = r.ok()?;
                    if n >= 12 && dns_id(&buf[..n]) == id {
                        return Some(n);
                    }
                }
            }
            None
        };
        let Some(n) = ask.await else {
            mark_bad(ns, Proto::Udp);
            return;
        };
        let mut out = Vec::with_capacity(n + 2);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&buf[..n]);
        if wr.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// Transaction id of a DNS message (`None` when too short to be one).
fn dns_id(msg: &[u8]) -> Option<u16> {
    (msg.len() >= 12).then(|| u16::from_be_bytes([msg[0], msg[1]]))
}

/// A UDP socket connected to the node's resolver. Queries are sent there; each
/// reply is reported as coming from the server its query was addressed to.
pub struct DnsHijack {
    sock: UdpSocket,
    server: SocketAddr,
    pending: Mutex<FxHashMap<u16, Destination>>,
}

impl DnsHijack {
    pub async fn bind(server: SocketAddr) -> std::io::Result<Self> {
        let local: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let sock = UdpSocket::bind(local).await?;
        // Connected: only the resolver's replies are accepted.
        sock.connect(server).await?;
        Ok(Self {
            sock,
            server,
            pending: Mutex::default(),
        })
    }

    pub async fn send_dest(&self, dest: &Destination, payload: &[u8]) -> std::io::Result<usize> {
        if let Some(id) = dns_id(payload) {
            let mut pending = self.pending.lock();
            if pending.len() >= MAX_PENDING {
                pending.clear();
            }
            pending.insert(id, dest.clone());
        }
        self.sock.send(payload).await
    }

    pub async fn readable(&self) -> std::io::Result<()> {
        self.sock.readable().await
    }

    pub fn try_recv_dest(&self, buf: &mut [u8]) -> std::io::Result<(Destination, usize)> {
        let n = self.sock.try_recv(buf)?;
        Ok((self.origin(&buf[..n]), n))
    }

    pub async fn recv_dest(&self, buf: &mut [u8]) -> std::io::Result<(Destination, usize)> {
        let n = self.sock.recv(buf).await?;
        Ok((self.origin(&buf[..n]), n))
    }

    /// The server the client sent this reply's query to.
    fn origin(&self, reply: &[u8]) -> Destination {
        dns_id(reply)
            .and_then(|id| self.pending.lock().remove(&id))
            .unwrap_or_else(|| Destination::udp(Host::Ip(self.server.ip()), self.server.port()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_first_plain_nameserver() {
        let text = "# generated\nsearch example.com\nnameserver fe80::1%eth0\n\
                    nameserver 10.0.0.2 # unlock dns\nnameserver 8.8.8.8\n";
        assert_eq!(parse_resolv_conf(text), Some("10.0.0.2:53".parse().unwrap()));
        assert_eq!(
            parse_resolv_conf("nameserver 2001:db8::53\n"),
            Some("[2001:db8::53]:53".parse().unwrap())
        );
        assert_eq!(
            parse_resolv_conf("nameserver 127.0.0.53\noptions edns0\n"),
            Some("127.0.0.53:53".parse().unwrap())
        );
        assert_eq!(parse_resolv_conf(";nameserver 1.1.1.1\nsearch lan\n"), None);
        assert_eq!(parse_resolv_conf(""), None);
    }

    /// A resolver stand-in: answers UDP and/or TCP queries like a real one.
    async fn resolver(udp: bool, tcp: bool) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (u, t, addr) = loop {
            let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let a = u.local_addr().unwrap();
            if let Ok(t) = tokio::net::TcpListener::bind(a).await {
                break (u, t, a);
            }
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = u.recv_from(&mut buf).await {
                if udp {
                    let mut r = buf[..n].to_vec();
                    r[2] |= 0x80;
                    let _ = u.send_to(&r, from).await;
                }
            }
        });
        tokio::spawn(async move {
            while let Ok((mut s, _)) = t.accept().await {
                if !tcp {
                    // Accepted, never answered.
                    tokio::spawn(async move { tokio::time::sleep(Duration::from_secs(5)).await; drop(s) });
                    continue;
                }
                tokio::spawn(async move {
                    let len = s.read_u16().await.unwrap() as usize;
                    let mut q = vec![0u8; len];
                    s.read_exact(&mut q).await.unwrap();
                    q[2] |= 0x80;
                    let _ = s.write_all(&(q.len() as u16).to_be_bytes()).await;
                    let _ = s.write_all(&q).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn health_checks_tell_what_the_resolver_answers() {
        let both = resolver(true, true).await;
        assert!(check(both, Proto::Udp).await);
        assert!(check(both, Proto::Tcp).await);

        // An unlock resolver that answers UDP only.
        let udp_only = resolver(true, false).await;
        assert!(check(udp_only, Proto::Udp).await);
        let t = Instant::now();
        assert!(!check(udp_only, Proto::Tcp).await);
        assert!(t.elapsed() < PROBE_TIMEOUT + Duration::from_millis(200));

        // Nothing at all.
        let silent = resolver(false, false).await;
        assert!(!check(silent, Proto::Udp).await);

        // A failure seen in use stops it at once.
        mark_bad(both, Proto::Tcp);
        assert!(!HEALTH.lock()[&(both, Proto::Tcp)].good);
    }

    #[tokio::test]
    async fn warmup_populates_health_before_first_query() {
        let _lock = TEST_NAMESERVER_LOCK.lock().await;
        let ns = resolver(true, true).await;
        set_test_nameserver(Some(ns));
        warmup();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while usable_nameserver(Proto::Udp).is_none() || usable_nameserver(Proto::Tcp).is_none() {
            assert!(tokio::time::Instant::now() < deadline, "warmup did not complete");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(usable_nameserver(Proto::Udp), Some(ns));
        assert_eq!(usable_nameserver(Proto::Tcp), Some(ns));
        set_test_nameserver(None);
    }

    #[tokio::test]
    async fn tcp_queries_reach_a_udp_only_resolver_over_udp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _lock = TEST_NAMESERVER_LOCK.lock().await;
        let ns = resolver(true, false).await;
        set_test_nameserver(Some(ns));
        assert!(check(ns, Proto::Udp).await);
        assert!(!check(ns, Proto::Tcp).await);
        let mut conn = dial_tcp().await.expect("bridged to the resolver");
        // Two queries on one connection, answered in turn.
        for id in [0x1111u16, 0x2222] {
            let q = health_query(id);
            conn.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
            conn.write_all(&q).await.unwrap();
            let len = conn.read_u16().await.unwrap() as usize;
            let mut r = vec![0u8; len];
            conn.read_exact(&mut r).await.unwrap();
            assert!(is_answer(&r, id));
        }
        // Answers neither: the client's own server is used.
        let silent = resolver(false, false).await;
        set_test_nameserver(Some(silent));
        assert!(!check(silent, Proto::Udp).await);
        assert!(!check(silent, Proto::Tcp).await);
        assert!(dial_tcp().await.is_none());
        set_test_nameserver(None);
    }

    #[tokio::test]
    async fn replies_come_back_from_the_server_the_client_asked() {
        // Stand-in resolver: answers every query with its id and a marker.
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns = resolver.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = resolver.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80; // QR: response
                reply.extend_from_slice(b"node");
                let _ = resolver.send_to(&reply, from).await;
            }
        });

        let h = DnsHijack::bind(ns).await.unwrap();
        let google = Destination::udp(Host::Ip("8.8.8.8".parse().unwrap()), 53);
        let cf = Destination::udp(Host::Ip("1.1.1.1".parse().unwrap()), 53);
        let mut q1 = vec![0u8; 12];
        q1[..2].copy_from_slice(&0x1234u16.to_be_bytes());
        let mut q2 = vec![0u8; 12];
        q2[..2].copy_from_slice(&0xabcdu16.to_be_bytes());
        h.send_dest(&google, &q1).await.unwrap();
        h.send_dest(&cf, &q2).await.unwrap();

        let mut seen = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (from, n) = tokio::time::timeout(Duration::from_secs(5), h.recv_dest(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(buf[..n].ends_with(b"node"), "answered by the node's resolver");
            seen.push((u16::from_be_bytes([buf[0], buf[1]]), from));
        }
        seen.sort_by_key(|(id, _)| *id);
        assert_eq!(seen, vec![(0x1234, google), (0xabcd, cf)]);
    }
}

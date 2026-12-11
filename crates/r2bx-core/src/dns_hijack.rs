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
/// HTTP/3 (QUIC). Sent to an IP the client resolved with its own DNS it would
/// bypass the node's unlock DNS, so it is dropped (see `AllowQUIC`): the client
/// falls back to TCP, whose TLS SNI is re-resolved on the node.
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

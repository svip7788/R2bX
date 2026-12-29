use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use r2bx_common::addr::{
    is_internal_ip, normalize_ip, parse_socksaddr, write_socksaddr, Destination, Host,
};
use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::cancel::Cancel;
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::outbound::ParsedOutbound;

use crate::copy::Activity;

mod ss;
pub use ss::ShadowsocksUdpRelay;

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Connect + negotiation with an upstream SOCKS5/HTTP proxy (it also has to dial the target).
const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStrategy {
    ForceIPv4,
    UseIPv4,
    ForceIPv6,
    AsIs,
}

impl DnsStrategy {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "forceipv4" | "" => Self::ForceIPv4,
            "useipv4" => Self::UseIPv4,
            "forceipv6" => Self::ForceIPv6,
            _ => Self::AsIs,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DialConfig {
    pub send_ip: Option<IpAddr>,
    pub dns_strategy: DnsStrategy,
    /// Refuse user destinations that are (or resolve to) internal addresses.
    pub block_private: bool,
    /// Relay QUIC (UDP 443) to IP targets (node option `AllowQUIC`, off by
    /// default in `NodeOptions`): see [`crate::dns_hijack::QUIC_PORT`].
    pub allow_quic: bool,
}

impl Default for DialConfig {
    fn default() -> Self {
        Self {
            send_ip: None,
            dns_strategy: DnsStrategy::ForceIPv4,
            block_private: false,
            allow_quic: true,
        }
    }
}

/// Resolve a user-supplied `Destination`, applying the node's DNS strategy and
/// its internal-address policy. The check runs on the *resolved* address, so a
/// public name pointing at 127.0.0.1 / 169.254.169.254 is refused too.
pub async fn resolve_dest(dest: &Destination, cfg: &DialConfig) -> Result<SocketAddr> {
    resolve_dest_via(dest, cfg, None).await
}

/// [`resolve_dest`], resolving a domain through the panel `dns` route server
/// `dns` instead of the system resolver when one matched.
pub async fn resolve_dest_via(
    dest: &Destination,
    cfg: &DialConfig,
    dns: Option<&str>,
) -> Result<SocketAddr> {
    let addr = match (dns, &dest.host) {
        (Some(server), Host::Domain(domain)) => {
            let ips = crate::dns_upstream::resolve(server, domain, cfg.dns_strategy).await?;
            let pick = match cfg.dns_strategy {
                DnsStrategy::ForceIPv4 => ips.iter().find(|ip| ip.is_ipv4()),
                DnsStrategy::ForceIPv6 => ips.iter().find(|ip| ip.is_ipv6()),
                DnsStrategy::UseIPv4 => ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()),
                DnsStrategy::AsIs => ips.first(),
            };
            let ip = pick.ok_or_else(|| anyhow!("no usable address for {domain} from {server}"))?;
            SocketAddr::new(*ip, dest.port)
        }
        _ => resolve_with(dest, cfg.dns_strategy).await?,
    };
    if cfg.block_private && r2bx_common::addr::is_internal_ip(addr.ip()) {
        bail!("destination {addr} is an internal address (blocked)");
    }
    Ok(addr)
}

/// Resolve via the system resolver (`/etc/resolv.conf`) respecting `DnsStrategy`.
async fn resolve_with(dest: &Destination, strategy: DnsStrategy) -> Result<SocketAddr> {
    match &dest.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, dest.port)),
        Host::Domain(domain) => {
            let ips = crate::dns::resolve(domain)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let mut addrs: Vec<SocketAddr> =
                ips.iter().map(|ip| SocketAddr::new(*ip, dest.port)).collect();
            match strategy {
                DnsStrategy::ForceIPv4 => addrs
                    .into_iter()
                    .find(|a| a.is_ipv4())
                    .ok_or_else(|| anyhow!("no IPv4 record for {domain} (ForceIPv4)")),
                DnsStrategy::ForceIPv6 => addrs
                    .into_iter()
                    .find(|a| a.is_ipv6())
                    .ok_or_else(|| anyhow!("no IPv6 record for {domain} (ForceIPv6)")),
                DnsStrategy::UseIPv4 => {
                    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
                    Ok(addrs[0])
                }
                DnsStrategy::AsIs => Ok(addrs[0]),
            }
        }
    }
}

/// `DialConfig` for a `bind:IP` exit: source pinned to `ip`, names resolved to
/// `ip`'s family only.
fn bound_dial_config(ip: IpAddr, block_private: bool) -> DialConfig {
    DialConfig {
        send_ip: Some(ip),
        dns_strategy: if ip.is_ipv6() {
            DnsStrategy::ForceIPv6
        } else {
            DnsStrategy::ForceIPv4
        },
        block_private,
        // Only dialing uses this config; the UDP policy stays the node's.
        allow_quic: false,
    }
}

/// A `bind:IP` exit can only reach targets of its own family; anything else
/// would have to leave from another (the node's default) address.
fn check_bind_family(bind_ip: IpAddr, target: SocketAddr) -> Result<()> {
    if bind_ip.is_ipv4() != target.is_ipv4() {
        bail!("destination {target} is not reachable from bound exit {bind_ip} (address family mismatch)");
    }
    Ok(())
}

/// Dial TCP to `dest`, optionally routed through a `ParsedOutbound`
/// (bind:IP / socks5 / http / shadowsocks). An `Invalid` outbound is an error:
/// the connection is refused, never sent direct.
pub async fn dial_tcp(
    dest: &Destination,
    cfg: &DialConfig,
    override_outbound: Option<&ParsedOutbound>,
) -> Result<TcpStream> {
    match override_outbound {
        None => {
            // DNS over TCP goes to the node's resolver (see `dns_hijack`). It is
            // the node's own choice, so the internal-address policy (a local
            // 127.0.0.53 stub) and the user-facing send IP do not apply.
            if dest.port == crate::dns_hijack::DNS_PORT
                && let Some(conn) = crate::dns_hijack::dial_tcp().await
            {
                return Ok(conn);
            }
            let target = resolve_dest(dest, cfg).await?;
            dial_tcp_addr(target, cfg.send_ip).await
        }
        Some(ParsedOutbound::Dns(server)) => {
            let target = resolve_dest_via(dest, cfg, Some(server)).await?;
            dial_tcp_addr(target, cfg.send_ip).await
        }
        Some(ParsedOutbound::Invalid(reason)) => {
            bail!("relay outbound is unusable ({reason}); connection refused")
        }
        Some(ParsedOutbound::BindIp(ip)) => {
            let bound = bound_dial_config(*ip, cfg.block_private);
            let target = resolve_dest(dest, &bound).await?;
            check_bind_family(*ip, target)?;
            dial_tcp_addr_bound(target, *ip).await
        }
        Some(ParsedOutbound::Socks5 {
            server,
            port,
            username,
            password,
        }) => {
            // Bounds the whole proxy handshake, not just the TCP connect: an upstream
            // that accepts and then stalls would pin the task and its device slot.
            tokio::time::timeout(
                PROXY_HANDSHAKE_TIMEOUT,
                dial_socks5_tcp(
                    server,
                    *port,
                    username.as_deref(),
                    password.as_deref(),
                    dest,
                    cfg,
                ),
            )
            .await
            .map_err(|_| anyhow!("socks5 upstream {server}:{port} handshake timed out"))?
        }
        Some(ParsedOutbound::Http {
            server,
            port,
            username,
            password,
        }) => {
            tokio::time::timeout(
                PROXY_HANDSHAKE_TIMEOUT,
                dial_http_connect_tcp(
                    server,
                    *port,
                    username.as_deref(),
                    password.as_deref(),
                    dest,
                    cfg,
                ),
            )
            .await
            .map_err(|_| anyhow!("http upstream {server}:{port} handshake timed out"))?
        }
        Some(ParsedOutbound::Shadowsocks {
            server,
            port,
            method,
            password,
        }) => tokio::time::timeout(
            PROXY_HANDSHAKE_TIMEOUT,
            ss::dial_tcp(server, *port, method, password, dest, cfg),
        )
        .await
        .map_err(|_| anyhow!("shadowsocks upstream {server}:{port} handshake timed out"))?,
    }
}

/// Dial an operator-configured endpoint (REALITY dest, upstream proxy server):
/// never subject to the internal-address policy, these are often local.
pub async fn dial_direct_tcp(
    dest: &Destination,
    send_ip: Option<IpAddr>,
    strategy: DnsStrategy,
) -> Result<TcpStream> {
    let target = resolve_with(dest, strategy).await?;
    dial_tcp_addr(target, send_ip).await
}

pub async fn dial_tcp_addr(target: SocketAddr, send_ip: Option<IpAddr>) -> Result<TcpStream> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(ip) = send_ip {
        if !ip.is_unspecified() && (ip.is_ipv4() == target.is_ipv4()) {
            socket.bind(SocketAddr::new(ip, 0))?;
        }
    }
    connect_socket(socket, target).await
}

/// Dial `target` from exactly `bind_ip`: unlike [`dial_tcp_addr`], never falls
/// back to the kernel-chosen source address.
async fn dial_tcp_addr_bound(target: SocketAddr, bind_ip: IpAddr) -> Result<TcpStream> {
    check_bind_family(bind_ip, target)?;
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket
        .bind(SocketAddr::new(bind_ip, 0))
        .map_err(|e| anyhow!("bind exit ip {bind_ip}: {e}"))?;
    connect_socket(socket, target).await
}

/// TCP keepalive on every outbound connection, as xray-core dials (Chrome's
/// 45 s / 45 s). Without it a connection the client keeps idle in a pool (an
/// HTTP/2 connection to an API, say) sends nothing for minutes, and a NAT or
/// firewall on the way (typical in front of a SOCKS5 / residential egress)
/// forgets it silently: the next request on it goes nowhere and the client
/// hangs until its own timeout. The probes keep such state alive and detect a
/// dead peer.
const TCP_KEEPALIVE: Duration = Duration::from_secs(45);

async fn connect_socket(socket: TcpSocket, target: SocketAddr) -> Result<TcpStream> {
    let stream = tokio::time::timeout(DIAL_TIMEOUT, socket.connect(target))
        .await
        .map_err(|_| anyhow!("dial {target} timed out"))??;
    let _ = stream.set_nodelay(true);
    set_keepalive(&stream);
    Ok(stream)
}

pub(crate) fn set_keepalive(stream: &TcpStream) {
    let ka = socket2::TcpKeepalive::new().with_time(TCP_KEEPALIVE);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let ka = ka.with_interval(TCP_KEEPALIVE);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
}

async fn dial_socks5_tcp(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    dest: &Destination,
    cfg: &DialConfig,
) -> Result<TcpStream> {
    let proxy_dest = Destination::tcp(Host::Domain(server.to_string()), port);
    let mut stream = dial_direct_tcp(&proxy_dest, cfg.send_ip, DnsStrategy::AsIs).await?;

    let has_auth = username.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut rep = [0u8; 2];
    stream.read_exact(&mut rep).await?;
    if rep[0] != 0x05 {
        bail!("socks5 invalid version {}", rep[0]);
    }
    match rep[1] {
        0x00 => {}
        0x02 => {
            let u = username.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            let mut buf = Vec::with_capacity(3 + u.len() + p.len());
            buf.push(0x01);
            buf.push(u.len() as u8);
            buf.extend_from_slice(u);
            buf.push(p.len() as u8);
            buf.extend_from_slice(p);
            stream.write_all(&buf).await?;
            let mut auth_rep = [0u8; 2];
            stream.read_exact(&mut auth_rep).await?;
            if auth_rep[1] != 0x00 {
                bail!("socks5 auth rejected");
            }
        }
        other => bail!("socks5 unsupported auth method {other}"),
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    r2bx_common::addr::write_socksaddr(&dest.host, dest.port, &mut req)?;
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        bail!("socks5 connect failed code={}", hdr[1]);
    }
    match hdr[3] {
        1 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        3 => {
            let len = stream.read_u8().await? as usize;
            let mut skip = vec![0u8; len + 2];
            stream.read_exact(&mut skip).await?;
        }
        4 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => bail!("socks5 invalid bind atyp"),
    }
    Ok(stream)
}

async fn dial_http_connect_tcp(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    dest: &Destination,
    cfg: &DialConfig,
) -> Result<TcpStream> {
    let proxy_dest = Destination::tcp(Host::Domain(server.to_string()), port);
    let mut stream = dial_direct_tcp(&proxy_dest, cfg.send_ip, DnsStrategy::AsIs).await?;

    let target = dest.to_string();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(u) = username {
        let cred = format!("{u}:{}", password.unwrap_or(""));
        let b64 = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while resp.len() < 4096 {
        stream.read_exact(&mut byte).await?;
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let first_line = std::str::from_utf8(&resp)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    if !first_line.contains(" 200") {
        bail!("http connect failed: {first_line}");
    }
    Ok(stream)
}

/// Bind an outbound UDP socket matching `send_ip`, or dual-stack `[::]:0` (with `only_v6(false)`)
/// when `send_ip` is unspecified so both IPv4 and IPv6 targets work on the same session socket.
pub async fn bind_udp(send_ip: Option<IpAddr>, ipv6: bool) -> io::Result<OutUdp> {
    let sock = bind_udp_raw(send_ip, ipv6).await?;
    let v6 = sock.local_addr()?.is_ipv6();
    Ok(OutUdp { sock, v6, injected: Arc::default() })
}

/// Outbound UDP socket that remembers its address family, so sending a packet
/// does not need a `getsockname` syscall to decide on IPv4-mapped addressing.
///
/// Its receive side also yields datagrams the node answers on a target's
/// behalf ([`Injected`]); the inherent `readable` / `try_recv_from` /
/// `recv_from` take precedence over the socket's, so every reader sees them.
pub struct OutUdp {
    sock: UdpSocket,
    v6: bool,
    injected: Arc<Injected>,
}

/// Datagrams to hand the client as if `from` had sent them.
#[derive(Default)]
struct Injected {
    queue: parking_lot::Mutex<std::collections::VecDeque<(SocketAddr, Vec<u8>)>>,
    notify: tokio::sync::Notify,
}

impl Injected {
    fn push(&self, from: SocketAddr, pkt: Vec<u8>) {
        let mut q = self.queue.lock();
        if q.len() < 64 {
            q.push_back((from, pkt));
        }
        drop(q);
        self.notify.notify_one();
    }

    fn pop(&self, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
        let (from, pkt) = self.queue.lock().pop_front()?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Some((n, from))
    }
}

impl OutUdp {
    pub async fn readable(&self) -> io::Result<()> {
        if !self.injected.queue.lock().is_empty() {
            return Ok(());
        }
        tokio::select! {
            r = self.sock.readable() => r,
            _ = self.injected.notify.notified() => Ok(()),
        }
    }

    pub fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if let Some(got) = self.injected.pop(buf) {
            return Ok(got);
        }
        self.sock.try_recv_from(buf)
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            if let Some(got) = self.injected.pop(buf) {
                return Ok(got);
            }
            tokio::select! {
                r = self.sock.recv_from(buf) => return r,
                _ = self.injected.notify.notified() => {}
            }
        }
    }

    /// Answer the client as `from` with `pkt` (read back like any reply).
    pub fn inject(&self, from: SocketAddr, pkt: Vec<u8>) {
        self.injected.push(from, pkt);
    }

    /// Send a datagram straight to `target`. A client QUIC Initial for an
    /// address that does not answer QUIC is answered with a Version
    /// Negotiation instead, so the client moves to TCP at once (see
    /// [`crate::quic_probe`]).
    pub async fn send_direct(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        use crate::quic_probe::{self as probe, Known};
        if probe::checked_port(target.port()) && crate::quic_sniff::QuicHello::is_initial(payload) {
            let target = SocketAddr::new(normalize_ip(target.ip()), target.port());
            match probe::known(target) {
                Known::Alive => {}
                Known::Dead => {
                    if let Some(vn) = probe::version_negotiation(payload) {
                        self.inject(target, vn);
                    }
                    return Ok(payload.len());
                }
                Known::Unknown(p) => {
                    let vn = probe::version_negotiation(payload);
                    let injected = self.injected.clone();
                    let src = self.sock.local_addr().ok().map(|a| normalize_ip(a.ip()));
                    tokio::spawn(async move {
                        if !p.wait(src).await
                            && let Some(vn) = vn
                        {
                            tracing::debug!("no QUIC at {target}: client sent to TCP");
                            injected.push(target, vn);
                        }
                    });
                }
            }
        }
        send_udp_to(self, payload, target).await
    }
}

impl std::ops::Deref for OutUdp {
    type Target = UdpSocket;
    #[inline]
    fn deref(&self) -> &UdpSocket {
        &self.sock
    }
}

async fn bind_udp_raw(send_ip: Option<IpAddr>, ipv6: bool) -> io::Result<UdpSocket> {
    if let Some(ip) = send_ip {
        if !ip.is_unspecified() {
            return UdpSocket::bind(SocketAddr::new(ip, 0)).await;
        }
    }
    if !ipv6 {
        // Prefer dual-stack IPv6 socket (accepts IPv4 via ::ffff:a.b.c.d), fall back to IPv4-only.
        if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            if sock.set_only_v6(false).is_ok()
                && sock.set_nonblocking(true).is_ok()
                && sock
                    .bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into())
                    .is_ok()
            {
                let std_udp: std::net::UdpSocket = sock.into();
                if let Ok(tokio_udp) = UdpSocket::from_std(std_udp) {
                    return Ok(tokio_udp);
                }
            }
        }
        return UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await;
    }
    UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).await
}

/// Send a UDP datagram, automatically mapping IPv4 destinations to `::ffff:a.b.c.d`
/// when `sock` is a dual-stack IPv6 socket.
pub async fn send_udp_to(sock: &OutUdp, payload: &[u8], mut addr: SocketAddr) -> io::Result<usize> {
    if sock.v6
        && let SocketAddr::V4(v4) = addr
    {
        addr = SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port());
    }
    sock.sock.send_to(payload, addr).await
}

/// RFC 1928 SOCKS5 UDP ASSOCIATE (`CMD = 0x03`) relay handle.
/// Keeps the TCP control connection alive for the lifetime of the UDP association.
pub struct Socks5UdpRelay {
    _ctrl: TcpStream,
    udp: OutUdp,
    relay_addr: SocketAddr,
    block_private: bool,
}

/// Address to send SOCKS5 UDP datagrams to. RFC 1928 servers often answer
/// 0.0.0.0 / :: ("same host as the control connection"), and servers behind
/// NAT (most datacenter / dedicated-IP proxies) answer their private address,
/// which the node cannot reach: use the address we actually connected to.
fn socks5_relay_ip(relay_ip: IpAddr, peer_ip: IpAddr) -> IpAddr {
    if relay_ip.is_unspecified() || (is_internal_ip(relay_ip) && !is_internal_ip(peer_ip)) {
        peer_ip
    } else {
        relay_ip
    }
}

impl Socks5UdpRelay {
    pub async fn connect(
        server: &str,
        port: u16,
        username: Option<&str>,
        password: Option<&str>,
        cfg: &DialConfig,
    ) -> Result<Self> {
        tokio::time::timeout(
            PROXY_HANDSHAKE_TIMEOUT,
            Self::connect_inner(server, port, username, password, cfg),
        )
        .await
        .map_err(|_| anyhow!("socks5 udp associate {server}:{port} timed out"))?
    }

    async fn connect_inner(
        server: &str,
        port: u16,
        username: Option<&str>,
        password: Option<&str>,
        cfg: &DialConfig,
    ) -> Result<Self> {
        let proxy_dest = Destination::tcp(Host::Domain(server.to_string()), port);
        let mut ctrl = dial_direct_tcp(&proxy_dest, cfg.send_ip, DnsStrategy::AsIs).await?;
        let peer_ip = ctrl.peer_addr()?.ip();

        // Method negotiation
        if username.is_some() {
            ctrl.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            ctrl.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut rep = [0u8; 2];
        ctrl.read_exact(&mut rep).await?;
        if rep[0] != 0x05 {
            bail!("socks5 invalid version {}", rep[0]);
        }
        match rep[1] {
            0x00 => {}
            0x02 => {
                let u = username.unwrap_or("").as_bytes();
                let p = password.unwrap_or("").as_bytes();
                if u.len() > 255 || p.len() > 255 {
                    bail!("socks5 credentials too long");
                }
                let mut buf = Vec::with_capacity(3 + u.len() + p.len());
                buf.push(0x01);
                buf.push(u.len() as u8);
                buf.extend_from_slice(u);
                buf.push(p.len() as u8);
                buf.extend_from_slice(p);
                ctrl.write_all(&buf).await?;
                let mut auth_rep = [0u8; 2];
                ctrl.read_exact(&mut auth_rep).await?;
                if auth_rep[1] != 0x00 {
                    bail!("socks5 auth rejected");
                }
            }
            other => bail!("socks5 unsupported auth method {other}"),
        }

        // UDP ASSOCIATE request: VER=5, CMD=3, RSV=0, ATYP=1, 0.0.0.0:0
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut hdr = [0u8; 4];
        ctrl.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            bail!("socks5 udp associate failed rep={}", hdr[1]);
        }
        let relay_ip: IpAddr = match hdr[3] {
            1 => {
                let mut b = [0u8; 4];
                ctrl.read_exact(&mut b).await?;
                IpAddr::V4(Ipv4Addr::from(b))
            }
            4 => {
                let mut b = [0u8; 16];
                ctrl.read_exact(&mut b).await?;
                IpAddr::V6(Ipv6Addr::from(b))
            }
            3 => {
                let len = ctrl.read_u8().await? as usize;
                let mut host_bytes = vec![0u8; len];
                ctrl.read_exact(&mut host_bytes).await?;
                let host_str = String::from_utf8_lossy(&host_bytes);
                let resolved = resolve_with(
                    &Destination::udp(Host::Domain(host_str.into_owned()), 0),
                    DnsStrategy::AsIs,
                )
                .await?;
                resolved.ip()
            }
            other => bail!("socks5 udp associate invalid atyp {other}"),
        };
        let relay_port = ctrl.read_u16().await?;
        if relay_port == 0 {
            bail!("socks5 udp associate returned port 0");
        }
        let effective_ip = socks5_relay_ip(normalize_ip(relay_ip), normalize_ip(peer_ip));
        let relay_addr = SocketAddr::new(effective_ip, relay_port);
        let udp = bind_udp(cfg.send_ip, relay_addr.is_ipv6()).await?;
        Ok(Self {
            _ctrl: ctrl,
            udp,
            relay_addr,
            block_private: cfg.block_private,
        })
    }

    pub async fn send_dest(&self, dest: &Destination, payload: &[u8]) -> Result<usize> {
        if self.block_private {
            if let Host::Ip(ip) = dest.host {
                if is_internal_ip(ip) {
                    bail!("refusing to relay UDP to internal address {ip}");
                }
            }
        }
        let mut pkt = Vec::with_capacity(3 + 32 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
        write_socksaddr(&dest.host, dest.port, &mut pkt)?;
        pkt.extend_from_slice(payload);
        send_udp_to(&self.udp, &pkt, self.relay_addr).await?;
        Ok(payload.len())
    }

    pub async fn readable(&self) -> io::Result<()> {
        self.udp.readable().await
    }

    /// Non-blocking receive & decapsulation into `buf` in-place (zero allocation;
    /// lets idle UDP sessions hold 0 bytes of buffer via `PooledBuf::acquire()`).
    pub fn try_recv_dest(&self, buf: &mut [u8]) -> io::Result<(Destination, usize)> {
        loop {
            let (n, _) = self.udp.try_recv_from(buf)?;
            if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                continue;
            }
            let Ok((host, port, consumed)) = parse_socksaddr(&buf[3..n]) else {
                continue;
            };
            let hdr_len = 3 + consumed;
            let payload_len = n.saturating_sub(hdr_len);
            buf.copy_within(hdr_len..hdr_len + payload_len, 0);
            return Ok((Destination::udp(host, port), payload_len));
        }
    }

    /// Receive one encapsulated UDP reply, writing the decapsulated payload into `buf[..n]`.
    pub async fn recv_dest(&self, buf: &mut [u8]) -> Result<(Destination, usize)> {
        loop {
            self.udp.readable().await?;
            match self.try_recv_dest(buf) {
                Ok(v) => return Ok(v),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Unified outbound UDP transport: Direct (`bind:IP` / default), RFC 1928 SOCKS5
/// UDP ASSOCIATE and Shadowsocks UDP. Outbounds that can't carry UDP (`http://`)
/// or can't be used at all (`Invalid`) explicitly error instead of silently
/// leaking the host IP.
pub enum OutUdpTransport {
    Direct {
        sock: OutUdp,
        dial_cfg: DialConfig,
        /// Set for a `bind:IP` exit: targets of the other family are refused.
        bind_ip: Option<IpAddr>,
        /// Panel `dns` route server for domain targets (None: system resolver).
        dns: Option<String>,
    },
    Socks5(Socks5UdpRelay),
    Shadowsocks(ShadowsocksUdpRelay),
    /// Client DNS queries answered by the node's resolver (see `dns_hijack`).
    DnsHijack(crate::dns_hijack::DnsHijack),
    /// QUIC sent to the address the node resolved for its SNI rather than the
    /// one the client resolved; replies are reported as coming from the
    /// client's address (`back`: node address → client address).
    QuicRemap {
        sock: OutUdp,
        back: parking_lot::Mutex<rustc_hash::FxHashMap<SocketAddr, SocketAddr>>,
    },
}

impl OutUdpTransport {
    /// Transport for a single-destination UDP session to `dest`: a direct
    /// session to port 53 talks to the node's resolver, anything else is
    /// [`Self::bind_for`].
    pub async fn bind_single(
        dest: &Destination,
        override_outbound: Option<&ParsedOutbound>,
        base_cfg: &DialConfig,
    ) -> Result<Self> {
        if override_outbound.is_none()
            && dest.port == crate::dns_hijack::DNS_PORT
            && let Some(t) = Self::bind_dns_hijack().await
        {
            return Ok(t);
        }
        Self::bind_for(override_outbound, base_cfg).await
    }

    /// Socket to the node's resolver, `None` without a usable `/etc/resolv.conf`.
    pub async fn bind_dns_hijack() -> Option<Self> {
        let ns = crate::dns_hijack::usable_nameserver(crate::dns_hijack::Proto::Udp)?;
        match crate::dns_hijack::DnsHijack::bind(ns).await {
            Ok(h) => Some(Self::DnsHijack(h)),
            Err(e) => {
                tracing::debug!("DNS hijack socket to {ns} unavailable: {e}");
                None
            }
        }
    }

    pub async fn bind_for(
        override_outbound: Option<&ParsedOutbound>,
        base_cfg: &DialConfig,
    ) -> Result<Self> {
        match override_outbound {
            None => {
                let ipv6 = base_cfg.send_ip.map(|ip| ip.is_ipv6()).unwrap_or(false);
                let sock = bind_udp(base_cfg.send_ip, ipv6).await?;
                Ok(Self::Direct {
                    sock,
                    dial_cfg: base_cfg.clone(),
                    bind_ip: None,
                    dns: None,
                })
            }
            Some(ParsedOutbound::Dns(server)) => {
                let ipv6 = base_cfg.send_ip.map(|ip| ip.is_ipv6()).unwrap_or(false);
                let sock = bind_udp(base_cfg.send_ip, ipv6).await?;
                Ok(Self::Direct {
                    sock,
                    dial_cfg: base_cfg.clone(),
                    bind_ip: None,
                    dns: Some(server.clone()),
                })
            }
            Some(ParsedOutbound::Invalid(reason)) => {
                bail!("relay outbound is unusable ({reason}); UDP refused")
            }
            Some(ParsedOutbound::BindIp(ip)) => {
                let sock = bind_udp(Some(*ip), ip.is_ipv6()).await?;
                Ok(Self::Direct {
                    sock,
                    dial_cfg: bound_dial_config(*ip, base_cfg.block_private),
                    bind_ip: Some(*ip),
                    dns: None,
                })
            }
            Some(ParsedOutbound::Socks5 {
                server,
                port,
                username,
                password,
            }) => {
                let relay = Socks5UdpRelay::connect(
                    server,
                    *port,
                    username.as_deref(),
                    password.as_deref(),
                    base_cfg,
                )
                .await?;
                Ok(Self::Socks5(relay))
            }
            Some(ParsedOutbound::Http { .. }) => {
                bail!("http proxy outbound does not support UDP (blocked to prevent IP leak)")
            }
            Some(ParsedOutbound::Shadowsocks {
                server,
                port,
                method,
                password,
            }) => {
                let relay = tokio::time::timeout(
                    PROXY_HANDSHAKE_TIMEOUT,
                    ShadowsocksUdpRelay::connect(server, *port, method, password, base_cfg),
                )
                .await
                .map_err(|_| anyhow!("shadowsocks udp {server}:{port} setup timed out"))??;
                Ok(Self::Shadowsocks(relay))
            }
        }
    }

    pub(crate) async fn send_dest_target(
        &self,
        dest: &Destination,
        payload: &[u8],
    ) -> Result<(usize, Option<SocketAddr>)> {
        match self {
            Self::Direct {
                sock,
                dial_cfg,
                bind_ip,
                dns,
            } => {
                let target = resolve_dest_via(dest, dial_cfg, dns.as_deref()).await?;
                if let Some(ip) = bind_ip {
                    check_bind_family(*ip, target)?;
                }
                let n = sock.send_direct(payload, target).await?;
                Ok((
                    n,
                    Some(SocketAddr::new(normalize_ip(target.ip()), target.port())),
                ))
            }
            Self::Socks5(relay) => Ok((relay.send_dest(dest, payload).await?, None)),
            Self::Shadowsocks(relay) => Ok((relay.send_dest(dest, payload).await?, None)),
            Self::DnsHijack(h) => Ok((h.send_dest(dest, payload).await?, None)),
            Self::QuicRemap { sock, .. } => match dest.host {
                Host::Ip(ip) => {
                    let target = SocketAddr::new(ip, dest.port);
                    let n = sock.send_direct(payload, target).await?;
                    Ok((n, Some(SocketAddr::new(normalize_ip(ip), dest.port))))
                }
                Host::Domain(_) => bail!("QUIC remap target must be an address"),
            },
        }
    }

    pub async fn send_dest(&self, dest: &Destination, payload: &[u8]) -> Result<usize> {
        self.send_dest_target(dest, payload).await.map(|(n, _)| n)
    }

    /// Answer the client as `from` with `pkt`, read back like any reply.
    /// Only direct sockets can; others drop it.
    pub fn inject(&self, from: SocketAddr, pkt: Vec<u8>) {
        match self {
            Self::Direct { sock, .. } | Self::QuicRemap { sock, .. } => sock.inject(from, pkt),
            _ => {}
        }
    }

    /// Map replies from `node` (the address the node resolved) to `client`
    /// (the address the client sent to). `false` if `node` already stands for
    /// another client address: replies could not be told apart.
    fn quic_remap(&self, node: SocketAddr, client: SocketAddr) -> bool {
        let Self::QuicRemap { back, .. } = self else { return false };
        let node = SocketAddr::new(normalize_ip(node.ip()), node.port());
        let client = SocketAddr::new(normalize_ip(client.ip()), client.port());
        let mut back = back.lock();
        *back.entry(node).or_insert(client) == client
    }

    fn quic_unmap(&self, src: Destination) -> Destination {
        let Self::QuicRemap { back, .. } = self else { return src };
        match src.host {
            Host::Ip(ip) => match back.lock().get(&SocketAddr::new(ip, src.port)) {
                Some(client) => Destination::udp(Host::Ip(normalize_ip(client.ip())), client.port()),
                None => src,
            },
            Host::Domain(_) => src,
        }
    }

    pub async fn readable(&self) -> io::Result<()> {
        match self {
            Self::Direct { sock, .. } => sock.readable().await,
            Self::Socks5(relay) => relay.readable().await,
            Self::Shadowsocks(relay) => relay.readable().await,
            Self::DnsHijack(h) => h.readable().await,
            Self::QuicRemap { sock, .. } => sock.readable().await,
        }
    }

    pub fn try_recv_dest(&self, buf: &mut [u8]) -> io::Result<(Destination, usize)> {
        match self {
            Self::Direct { sock, .. } => {
                let (n, src) = sock.try_recv_from(buf)?;
                let ip = normalize_ip(src.ip());
                Ok((Destination::udp(Host::Ip(ip), src.port()), n))
            }
            Self::Socks5(relay) => relay.try_recv_dest(buf),
            Self::Shadowsocks(relay) => relay.try_recv_dest(buf),
            Self::DnsHijack(h) => h.try_recv_dest(buf),
            Self::QuicRemap { sock, .. } => {
                let (n, src) = sock.try_recv_from(buf)?;
                let src = Destination::udp(Host::Ip(normalize_ip(src.ip())), src.port());
                Ok((self.quic_unmap(src), n))
            }
        }
    }

    pub async fn recv_dest(&self, buf: &mut [u8]) -> Result<(Destination, usize)> {
        match self {
            Self::Direct { sock, .. } => {
                let (n, src) = sock.recv_from(buf).await?;
                let ip = normalize_ip(src.ip());
                Ok((Destination::udp(Host::Ip(ip), src.port()), n))
            }
            Self::Socks5(relay) => relay.recv_dest(buf).await,
            Self::Shadowsocks(relay) => relay.recv_dest(buf).await,
            Self::DnsHijack(h) => Ok(h.recv_dest(buf).await?),
            Self::QuicRemap { sock, .. } => {
                let (n, src) = sock.recv_from(buf).await?;
                let src = Destination::udp(Host::Ip(normalize_ip(src.ip())), src.port());
                Ok((self.quic_unmap(src), n))
            }
        }
    }
}

/// Per-session UDP router that handles both pinned per-user egress (`user_egress`)
/// and dynamic per-destination relay rules (`relay` routes matching domain/port/ip/cidr).
///
/// - When `user_egress` is assigned (e.g., `socks5://`, `ss://` or `bind:IP`), `primary` carries
///   all UDP packets directly with zero extra map lookups. (`http://` is rejected at `bind_for`
///   so the host's default IP is never leaked.)
/// - When `user_egress` is `None` and `limiter.has_relay_rules()` is true, matched destinations
///   lazily open a cached `OutUdpTransport` (SOCKS5 UDP ASSOCIATE, Shadowsocks UDP, bound
///   socket) and forward replies back via `relay_tx`; matched non-UDP proxies (`http://`) and
///   unusable outbounds (`Invalid`) drop the packet so QUIC cleanly falls back to TCP over the
///   proxy instead of leaking direct UDP.
/// How long a session drops UDP for a relay whose setup failed before retrying.
const RELAY_UDP_RETRY: Duration = Duration::from_secs(30);
/// `relay_cache` key of the session's socket to the node's resolver.
const DNS_HIJACK_KEY: &str = "dns-hijack";

pub struct SessionUdpRouter {
    primary: Arc<OutUdpTransport>,
    user_egress_pinned: bool,
    relay_cache: HashMap<String, Arc<OutUdpTransport>>,
    /// Relays that could not be set up (proxy down, no UDP support): packets
    /// for them are dropped until the retry time instead of re-dialling the
    /// proxy for every datagram.
    relay_failed: HashMap<String, std::time::Instant>,
    relay_tasks: Vec<JoinHandle<()>>,
    relay_tx: mpsc::Sender<(Destination, Vec<u8>)>,
    idle_timeout: Duration,
    /// Read the SNI of QUIC sent to an IP and route it by name (node sniffing).
    sniff_quic: bool,
    /// QUIC flows of this session by the address the client sent to.
    quic: rustc_hash::FxHashMap<SocketAddr, QuicFlow>,
    /// Further QUIC connections to a settled address, by (address, client
    /// connection ID): each is judged by its own ClientHello.
    quic_conns: rustc_hash::FxHashMap<(SocketAddr, crate::quic_sniff::ConnId), ConnCheck>,
    quic_port: u16,
}

/// Verdict on one QUIC connection to an address whose flow is already settled.
enum ConnCheck {
    /// Its ClientHello is being read; its packets wait.
    Reading {
        hello: crate::quic_sniff::QuicHello,
        held: Vec<Vec<u8>>,
        since: std::time::Instant,
    },
    /// It may take the flow's route.
    Pass(std::time::Instant),
    /// Denied (blocked name, or it needs a route the flow cannot give it): every
    /// packet of it, 0-RTT data included, gets a Version Negotiation or is dropped.
    Deny(std::time::Instant),
}

/// What [`SessionUdpRouter::recheck`] decided for a packet of a settled flow.
enum Recheck {
    Route,
    Hold,
    Deny(Vec<Vec<u8>>),
    Release(Vec<Vec<u8>>),
}

/// Route of one QUIC flow (client → address) in a UDP session.
enum QuicFlow {
    /// Reading the ClientHello of the connection `dcid`; its long-header packets
    /// (and any other connection's to the same address) wait in `held`.
    Pending {
        hello: crate::quic_sniff::QuicHello,
        held: Vec<Vec<u8>>,
        since: std::time::Instant,
        dcid: Option<crate::quic_sniff::ConnId>,
    },
    /// Routed as addressed (no SNI, or the node resolves it the same).
    AsIs,
    /// Sent to the address the node resolved for the plain SNI `sni`.
    Remap { to: SocketAddr, sni: String },
}

/// Where QUIC that a client sent to `client_addr` should go, now that its
/// ClientHello names `sni`.
pub(crate) enum QuicSniRoute {
    /// Matched a proxy relay rule: drop, so the client retries over TCP.
    Drop,
    /// No better address (the node resolves it the same, or not at all).
    AsIs,
    /// The node's (or a `dns` rule's) answer for `sni`.
    To(SocketAddr),
}

pub(crate) async fn quic_sni_route(
    sni: &str,
    client_addr: SocketAddr,
    limiter: &NodeLimiter,
    dial_cfg: &DialConfig,
) -> QuicSniRoute {
    // A plain (non-ECH) SNI names the flow as on TCP, where it re-addresses the
    // request and meets the block rules: QUIC must not bypass them.
    if limiter.has_domain_rules() && limiter.check_domain_rule(sni) {
        return QuicSniRoute::Drop;
    }
    let mut dns = None;
    if limiter.has_relay_rules() {
        match limiter.match_relay_outbound(sni, None, client_addr.port()) {
            None => {}
            Some(ParsedOutbound::Dns(server)) => dns = Some(server),
            Some(_) => return QuicSniRoute::Drop,
        }
    }
    let named = Destination::udp(Host::Domain(sni.to_string()), client_addr.port());
    let node = resolve_dest_via(&named, dial_cfg, dns.as_deref()).await.ok();
    let route = |addr: SocketAddr| {
        if normalize_ip(addr.ip()) == normalize_ip(client_addr.ip()) {
            QuicSniRoute::AsIs
        } else {
            QuicSniRoute::To(addr)
        }
    };
    // Always the node's answer, even when an unlock SNI proxy there takes no
    // QUIC: sent anywhere else, QUIC leaves from the node's own IP and loses
    // the unlock (Google rates some node IPs as China: Gemini / Antigravity
    // refuse them). A dead address gets the client a Version Negotiation
    // instead ([`OutUdp::send_direct`]), so it moves to TCP, which the proxy
    // carries.
    node.map_or(QuicSniRoute::AsIs, route)
}

/// Route of QUIC to a client-resolved IP whose ClientHello carries ECH (or could
/// not be read whole). GREASE ECH (SNI = real name) and real ECH (SNI = outer
/// cover name) cannot be told apart, and no DNS evidence (shared IPs, stale or
/// other clients' answers) authenticates the inner name, so the address the
/// client chose stays the identity: the flow is never re-addressed, sent through
/// a relay or resolved with an unlock DNS because of `sni`; the relay rules of
/// its IP still apply as addressed ([`SessionUdpRouter::send_routed`]). The name
/// may only deny: if it matches a block rule the flow is dropped (with a Version
/// Negotiation; its TCP retry meets the same block). That can over-block real ECH
/// whose cover name is blocked, and cannot block a real-ECH inner name.
pub(crate) fn quic_ech_route(sni: &str, limiter: &NodeLimiter) -> QuicSniRoute {
    if limiter.has_domain_rules() && limiter.check_domain_rule(sni) {
        return QuicSniRoute::Drop;
    }
    QuicSniRoute::AsIs
}

/// QUIC sniffing for a single-destination UDP session (plain VLESS UDP): the
/// first packets wait until the SNI is read, then the session goes on to the
/// address [`quic_sni_route`] picks. Replies carry no source address there, so
/// nothing needs mapping back.
#[derive(Default)]
pub(crate) struct QuicSingle {
    hello: crate::quic_sniff::QuicHello,
    held: Vec<Vec<u8>>,
    since: Option<std::time::Instant>,
    dropped: bool,
}

pub(crate) enum QuicSingleStep {
    /// Packet held; wait for the next one.
    Hold,
    /// Send these (held packets, in order) and stop sniffing; `to` replaces the
    /// destination for the rest of the session.
    Flush {
        packets: Vec<Vec<u8>>,
        to: Option<Destination>,
        sni: Option<String>,
    },
    /// The SNI matched a proxy rule: the packet is dropped, and the client is
    /// answered with this Version Negotiation (if any) so it retries over TCP
    /// at once. Every later packet of the session is dropped too.
    Drop(Option<Vec<u8>>),
}

/// Whether a QUIC sniff verdict (or partial ClientHello SNI) hits a domain block
/// rule. Skips `sni_so_far()` when no block rules exist or `verdict` already has
/// the SNI, avoiding redundant reassembly on the hot path.
fn verdict_blocked(
    verdict: &crate::quic_sniff::QuicSniff,
    hello: &mut crate::quic_sniff::QuicHello,
    limiter: &NodeLimiter,
) -> bool {
    use crate::quic_sniff::QuicSniff;
    if !limiter.has_domain_rules() {
        return false;
    }
    match verdict {
        QuicSniff::Sni(s) | QuicSniff::EchSni(s) => limiter.check_domain_rule(s),
        QuicSniff::NeedMore | QuicSniff::Incomplete => {
            hello.sni_so_far().as_deref().is_some_and(|n| limiter.check_domain_rule(n))
        }
        QuicSniff::Unknown => false,
    }
}

/// Max packets / bytes held per pending QUIC handshake before failing closed to TCP.
const MAX_HELD_PACKETS: usize = 16;
const MAX_HELD_BYTES: usize = 32 * 1024;

fn push_held(held: &mut Vec<Vec<u8>>, payload: &[u8]) -> bool {
    if held.len() >= MAX_HELD_PACKETS {
        return false;
    }
    let bytes: usize = held.iter().map(Vec::len).sum();
    if bytes.saturating_add(payload.len()) > MAX_HELD_BYTES {
        return false;
    }
    held.push(payload.to_vec());
    true
}

impl QuicSingle {
    fn drop_with_vn(&mut self) -> QuicSingleStep {
        self.dropped = true;
        let held = std::mem::take(&mut self.held);
        let vn = held.iter().find_map(|p| crate::quic_probe::version_negotiation(p));
        QuicSingleStep::Drop(vn)
    }

    pub(crate) async fn feed(
        &mut self,
        payload: &[u8],
        dest: &Destination,
        limiter: &NodeLimiter,
        dial_cfg: &DialConfig,
    ) -> QuicSingleStep {
        use crate::quic_sniff::{QuicHello, QuicSniff};
        if self.dropped {
            return QuicSingleStep::Drop(crate::quic_probe::version_negotiation(payload));
        }
        let initial = QuicHello::is_initial(payload);
        let since = *self.since.get_or_insert_with(std::time::Instant::now);
        let Host::Ip(ip) = dest.host else {
            return QuicSingleStep::Flush { packets: vec![payload.to_vec()], to: None, sni: None };
        };
        if self.held.is_empty() && !initial {
            return QuicSingleStep::Flush { packets: vec![payload.to_vec()], to: None, sni: None };
        }
        let verdict = if initial { self.hello.feed(payload) } else { QuicSniff::NeedMore };
        if !push_held(&mut self.held, payload) {
            return self.drop_with_vn();
        }
        if matches!(verdict, QuicSniff::NeedMore | QuicSniff::Incomplete)
            && verdict_blocked(&verdict, &mut self.hello, limiter)
        {
            return self.drop_with_vn();
        }
        let (to, sniffed_sni) = match verdict {
            QuicSniff::NeedMore if since.elapsed() < QUIC_SNIFF_WAIT => return QuicSingleStep::Hold,
            QuicSniff::EchSni(sni) => match quic_ech_route(&sni, limiter) {
                QuicSniRoute::Drop => return self.drop_with_vn(),
                _ => (None, None),
            },
            QuicSniff::Sni(sni) => {
                match quic_sni_route(&sni, SocketAddr::new(ip, dest.port), limiter, dial_cfg).await {
                    QuicSniRoute::Drop => return self.drop_with_vn(),
                    QuicSniRoute::AsIs => (None, Some(sni)),
                    QuicSniRoute::To(a) => (Some(Destination::udp(Host::Ip(normalize_ip(a.ip())), a.port())), Some(sni)),
                }
            }
            // ClientHello incomplete (timed out, packet limit, or oversized): move to TCP.
            QuicSniff::NeedMore | QuicSniff::Incomplete => return self.drop_with_vn(),
            QuicSniff::Unknown => (None, None),
        };
        QuicSingleStep::Flush { packets: std::mem::take(&mut self.held), to, sni: sniffed_sni }
    }
}

/// Longest a QUIC flow's first packets are held while its ClientHello arrives.
pub(crate) const QUIC_SNIFF_WAIT: Duration = Duration::from_millis(300);
/// QUIC flows tracked per UDP session. When full after reclaiming settled flows,
/// a new QUIC flow gets a Version Negotiation (TCP fallback), never blind relay.
const MAX_QUIC_FLOWS: usize = 64;
/// Per-connection QUIC checks a session remembers (see [`ConnCheck`]); when full,
/// a new connection to a settled address is sent to TCP.
const MAX_QUIC_CONNS: usize = 256;
/// How long a connection verdict is kept: Initial retransmits and 0-RTT come
/// within the handshake, long before this.
const QUIC_CONN_MEMORY: Duration = Duration::from_secs(30);
/// `relay_cache` key of the session's socket for re-addressed QUIC.
const QUIC_REMAP_KEY: &str = "quic-remap";
pub(crate) const QUIC_PORT: u16 = 443;

impl SessionUdpRouter {
    pub fn new(
        primary: Arc<OutUdpTransport>,
        user_egress_pinned: bool,
        idle_timeout: Duration,
    ) -> (Self, mpsc::Receiver<(Destination, Vec<u8>)>) {
        let (relay_tx, relay_rx) = mpsc::channel(64);
        (
            Self {
                primary,
                user_egress_pinned,
                relay_cache: HashMap::new(),
                relay_failed: HashMap::new(),
                relay_tasks: Vec::new(),
                relay_tx,
                idle_timeout,
                sniff_quic: false,
                quic: Default::default(),
                quic_conns: Default::default(),
                quic_port: QUIC_PORT,
            },
            relay_rx,
        )
    }

    /// Route QUIC sent to an IP by the SNI of its ClientHello, resolved with the
    /// node's DNS (unlocks) and matched against relay rules, as TCP is.
    pub fn sniff_quic(&mut self, on: bool) {
        self.sniff_quic = on;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &mut self,
        dest: &Destination,
        payload: &[u8],
        limiter: &NodeLimiter,
        dial_cfg: &DialConfig,
        done: &Arc<Cancel>,
        cancel: &Arc<Cancel>,
        act: &Arc<Activity>,
    ) -> Option<SocketAddr> {
        let quic_key = match dest.host {
            Host::Ip(ip) if self.sniff_quic && !self.user_egress_pinned && dest.port == self.quic_port => {
                Some(SocketAddr::new(ip, dest.port))
            }
            _ => None,
        };
        let Some(key) = quic_key else {
            return self.send_routed(dest, payload, limiter, dial_cfg, done, cancel, act).await;
        };
        // Hot path (99.9% of QUIC download/upload packets): short-header (1-RTT)
        // packets carry no Initial/DCID and cannot belong to an unestablished
        // Pending or denied connection. Forward directly with zero extra lookups
        // or buffering so live connections never stall or get blackholed.
        if payload.first().is_none_or(|&b| b & 0x80 == 0) {
            return match self.quic.get(&key) {
                Some(QuicFlow::Remap { to, .. }) => {
                    let to = *to;
                    if let Some(tr) = self.relay_cache.get(QUIC_REMAP_KEY) {
                        let _ = tr.send_dest(&Destination::udp(Host::Ip(to.ip()), to.port()), payload).await;
                    }
                    Some(SocketAddr::new(normalize_ip(key.ip()), key.port()))
                }
                _ => self.send_routed(dest, payload, limiter, dial_cfg, done, cancel, act).await,
            };
        }
        use crate::quic_sniff::{QuicHello, QuicSniff};
        let initial = QuicHello::is_initial(payload);
        let dcid = crate::quic_sniff::long_header_dcid(payload);
        // A denied connection gets nothing through: Initial retransmits are answered
        // again, 0-RTT data is dropped.
        if let Some(id) = dcid
            && matches!(self.quic_conns.get(&(key, id)), Some(ConnCheck::Deny(_)))
        {
            self.reject_quic(dest, payload);
            return None;
        }
        // Flows are keyed by destination, so later QUIC connections to a settled
        // address (shared IP: competing names, CDN fronts, ECH cover and unrelated
        // hosts) are judged one by one, by client connection ID: each must meet the
        // block rules, and one whose own name needs another route than the flow's
        // moves to TCP (routed per connection there) instead of inheriting it.
        if let Some(id) = dcid
            && matches!(self.quic.get(&key), Some(QuicFlow::AsIs | QuicFlow::Remap { .. }))
        {
            match self.recheck(key, id, initial, payload, limiter, dial_cfg).await {
                Recheck::Route => {}
                Recheck::Hold => return None,
                Recheck::Deny(held) => {
                    for pkt in held.iter().map(Vec::as_slice).chain(std::iter::once(payload)) {
                        self.reject_quic(dest, pkt);
                    }
                    return None;
                }
                Recheck::Release(held) => {
                    let mut sent = None;
                    for pkt in held.iter().map(Vec::as_slice).chain(std::iter::once(payload)) {
                        sent = Box::pin(self.send(dest, pkt, limiter, dial_cfg, done, cancel, act)).await.or(sent);
                    }
                    return sent;
                }
            }
        }
        let flow = match self.quic.get_mut(&key) {
            Some(flow) => flow,
            None => {
                if !initial {
                    return self.send_routed(dest, payload, limiter, dial_cfg, done, cancel, act).await;
                }
                if self.quic.len() >= MAX_QUIC_FLOWS {
                    // Reclaim settled AsIs flows and abandoned Pending handshakes that
                    // outlived QUIC_SNIFF_WAIT. Remapped flows hold reply mappings and
                    // active Pending flows hold in-flight ClientHellos, so they stay.
                    self.quic.retain(|_, f| {
                        matches!(f, QuicFlow::Remap { .. })
                            || matches!(f, QuicFlow::Pending { since, .. } if since.elapsed() < QUIC_SNIFF_WAIT)
                    });
                    if self.quic.len() >= MAX_QUIC_FLOWS {
                        // Unsniffed QUIC to a client-resolved IP could leave from the node's
                        // IP past the unlock DNS: send it to TCP (sniffed there) instead.
                        self.reject_quic(dest, payload);
                        return None;
                    }
                }
                self.quic.entry(key).or_insert(QuicFlow::Pending {
                    hello: Default::default(),
                    held: Vec::new(),
                    since: std::time::Instant::now(),
                    dcid,
                })
            }
        };
        match flow {
            QuicFlow::AsIs => self.send_routed(dest, payload, limiter, dial_cfg, done, cancel, act).await,
            QuicFlow::Remap { to, .. } => {
                let to = *to;
                if let Some(tr) = self.relay_cache.get(QUIC_REMAP_KEY) {
                    let _ = tr.send_dest(&Destination::udp(Host::Ip(to.ip()), to.port()), payload).await;
                }
                Some(SocketAddr::new(normalize_ip(key.ip()), key.port()))
            }
            QuicFlow::Pending { hello, held, since, dcid: first } => {
                // Only the first connection's Initials are read: another connection's
                // CRYPTO data at the same offsets would garble its ClientHello. Others
                // wait, then are judged on their own once the flow settles.
                if first.is_none() && initial {
                    *first = dcid;
                }
                let own = initial && dcid.is_some() && *first == dcid;
                let verdict = if own || (initial && dcid.is_none()) {
                    hello.feed(payload)
                } else {
                    QuicSniff::NeedMore
                };
                let fits = push_held(held, payload);
                let early_blocked = fits
                    && matches!(verdict, QuicSniff::NeedMore | QuicSniff::Incomplete)
                    && verdict_blocked(&verdict, hello, limiter);
                let route: Option<QuicFlow> = if !fits || early_blocked {
                    None
                } else {
                    match verdict {
                        QuicSniff::NeedMore if since.elapsed() < QUIC_SNIFF_WAIT => return None,
                        QuicSniff::Sni(sni) => {
                            self.quic_route(key, &sni, limiter, dial_cfg, done, cancel, act).await
                        }
                        QuicSniff::EchSni(sni) => match quic_ech_route(&sni, limiter) {
                            QuicSniRoute::Drop => None,
                            _ => Some(QuicFlow::AsIs),
                        },
                        // ClientHello incomplete (timed out, packet limit, or oversized):
                        // its SNI/ECH status is unknown; move the client to TCP.
                        QuicSniff::NeedMore | QuicSniff::Incomplete => None,
                        // Not a decryptable Initial, or a complete ClientHello without SNI.
                        QuicSniff::Unknown => Some(QuicFlow::AsIs),
                    }
                };
                let dropped = route.is_none();
                let old = match route {
                    Some(flow) => self.quic.insert(key, flow),
                    None => self.quic.remove(&key),
                };
                let Some(QuicFlow::Pending { held, dcid: first, .. }) = old else {
                    return None;
                };
                let now = std::time::Instant::now();
                if let Some(id) = first {
                    let verdict = if dropped { ConnCheck::Deny(now) } else { ConnCheck::Pass(now) };
                    self.remember_conn(key, id, verdict);
                }
                let mut sent = None;
                for pkt in held {
                    let mine = crate::quic_sniff::long_header_dcid(&pkt) == first;
                    if dropped && mine {
                        // Denied per connection via `quic_conns`, never left as a flow-wide
                        // Drop that would blackhole established connections on the same IP.
                        self.reject_quic(dest, &pkt);
                        continue;
                    }
                    // Other connections are judged on their own ClientHellos.
                    sent = Box::pin(self.send(dest, &pkt, limiter, dial_cfg, done, cancel, act)).await.or(sent);
                }
                if !fits && dropped {
                    self.reject_quic(dest, payload);
                }
                sent
            }
        }
    }

    /// Judge a packet of the QUIC connection `id` to `key`, whose flow is settled.
    #[allow(clippy::too_many_arguments)]
    async fn recheck(
        &mut self,
        key: SocketAddr,
        id: crate::quic_sniff::ConnId,
        initial: bool,
        payload: &[u8],
        limiter: &NodeLimiter,
        dial_cfg: &DialConfig,
    ) -> Recheck {
        use crate::quic_sniff::{QuicHello, QuicSniff};
        let ck = (key, id);
        let (verdict, blocked, since, overflowed) = match self.quic_conns.get_mut(&ck) {
            Some(ConnCheck::Pass(_)) => return Recheck::Route,
            Some(ConnCheck::Deny(_)) => return Recheck::Deny(Vec::new()),
            Some(ConnCheck::Reading { hello, held, since }) => {
                let verdict = if initial { hello.feed(payload) } else { QuicSniff::NeedMore };
                let overflowed = if !initial || verdict == QuicSniff::NeedMore {
                    !push_held(held, payload)
                } else {
                    false
                };
                let blocked = verdict_blocked(&verdict, hello, limiter);
                (verdict, blocked, *since, overflowed)
            }
            None => {
                // 0-RTT / Handshake of a connection whose Initial was not seen here
                // (the one that settled the flow, or one already past its handshake).
                if !initial {
                    return Recheck::Route;
                }
                let mut hello = QuicHello::default();
                let verdict = hello.feed(payload);
                // An Initial without a ClientHello (ACKs under the server-chosen ID
                // of a connection already accepted): nothing new to judge.
                if !hello.has_crypto() {
                    return Recheck::Route;
                }
                let blocked = verdict_blocked(&verdict, &mut hello, limiter);
                let since = std::time::Instant::now();
                if verdict == QuicSniff::NeedMore && !blocked {
                    if !self.conn_room() {
                        self.remember_conn(key, id, ConnCheck::Deny(since));
                        return Recheck::Deny(Vec::new());
                    }
                    self.quic_conns.insert(
                        ck,
                        ConnCheck::Reading { hello, held: vec![payload.to_vec()], since },
                    );
                }
                (verdict, blocked, since, false)
            }
        };
        let flow_sni = match self.quic.get(&key) {
            Some(QuicFlow::Remap { to, sni }) => Some((*to, sni.clone())),
            _ => None,
        };
        let pass = if blocked || overflowed {
            false
        } else {
            match verdict {
                QuicSniff::NeedMore if since.elapsed() < QUIC_SNIFF_WAIT => return Recheck::Hold,
                // Never completed: its name (and ECH) unknown, the route unprovable.
                QuicSniff::NeedMore | QuicSniff::Incomplete => false,
                // ECH or no SNI: identity is the address, which an as-addressed flow
                // keeps; a remapped flow would re-address it by another's name.
                QuicSniff::EchSni(_) | QuicSniff::Unknown => flow_sni.is_none(),
                QuicSniff::Sni(sni) => match &flow_sni {
                    Some((_, first)) if first.eq_ignore_ascii_case(&sni) => true,
                    Some((to, _)) => matches!(
                        quic_sni_route(&sni, key, limiter, dial_cfg).await,
                        QuicSniRoute::To(addr) if SocketAddr::new(normalize_ip(addr.ip()), addr.port()) == *to
                    ),
                    None => matches!(quic_sni_route(&sni, key, limiter, dial_cfg).await, QuicSniRoute::AsIs),
                },
            }
        };
        let now = std::time::Instant::now();
        let held = match self.quic_conns.remove(&ck) {
            Some(ConnCheck::Reading { mut held, .. }) => {
                // The current packet was pushed with the others; it is replayed
                // (or answered) by the caller.
                if !overflowed {
                    held.pop_if(|p| p.as_slice() == payload);
                }
                held
            }
            _ => Vec::new(),
        };
        if pass {
            self.remember_conn(key, id, ConnCheck::Pass(now));
            if held.is_empty() { Recheck::Route } else { Recheck::Release(held) }
        } else {
            self.remember_conn(key, id, ConnCheck::Deny(now));
            Recheck::Deny(held)
        }
    }

    /// Whether another connection check fits, after forgetting old ones.
    fn conn_room(&mut self) -> bool {
        if self.quic_conns.len() < MAX_QUIC_CONNS {
            return true;
        }
        self.quic_conns.retain(|_, c| match c {
            ConnCheck::Reading { since, .. } => since.elapsed() < QUIC_SNIFF_WAIT,
            ConnCheck::Pass(since) | ConnCheck::Deny(since) => since.elapsed() < QUIC_CONN_MEMORY,
        });
        self.quic_conns.len() < MAX_QUIC_CONNS
    }

    fn remember_conn(&mut self, key: SocketAddr, id: crate::quic_sniff::ConnId, verdict: ConnCheck) {
        let ck = (key, id);
        if self.quic_conns.contains_key(&ck) || self.conn_room() {
            self.quic_conns.insert(ck, verdict);
            return;
        }
        // Never silently discard a Deny verdict (0-RTT of a denied connection would
        // leak through the `None => !initial => Route` path): evict the oldest Pass
        // (or oldest entry) to guarantee room.
        if matches!(verdict, ConnCheck::Deny(_)) {
            let victim = self
                .quic_conns
                .iter()
                .filter_map(|(k, v)| match v {
                    ConnCheck::Pass(t) => Some((*k, *t)),
                    _ => None,
                })
                .min_by_key(|(_, t)| *t)
                .or_else(|| {
                    self.quic_conns
                        .iter()
                        .map(|(k, v)| {
                            let t = match v {
                                ConnCheck::Reading { since, .. }
                                | ConnCheck::Pass(since)
                                | ConnCheck::Deny(since) => *since,
                            };
                            (*k, t)
                        })
                        .min_by_key(|(_, t)| *t)
                })
                .map(|(k, _)| k);
            if let Some(v) = victim {
                self.quic_conns.remove(&v);
                self.quic_conns.insert(ck, verdict);
            }
        }
    }

    pub(crate) fn reject_quic(&self, dest: &Destination, payload: &[u8]) {
        if dest.port == self.quic_port
            && let Some(vn) = crate::quic_probe::version_negotiation(payload)
        {
            let _ = self.relay_tx.try_send((dest.clone(), vn));
        }
    }

    /// Route of a QUIC flow to `client_addr` whose ClientHello names `sni`.
    /// `None` drops the connection and answers its Initial with a Version Negotiation.
    #[allow(clippy::too_many_arguments)]
    async fn quic_route(
        &mut self,
        client_addr: SocketAddr,
        sni: &str,
        limiter: &NodeLimiter,
        dial_cfg: &DialConfig,
        done: &Arc<Cancel>,
        cancel: &Arc<Cancel>,
        act: &Arc<Activity>,
    ) -> Option<QuicFlow> {
        let node_addr = match quic_sni_route(sni, client_addr, limiter, dial_cfg).await {
            QuicSniRoute::Drop => return None,
            QuicSniRoute::AsIs => return Some(QuicFlow::AsIs),
            QuicSniRoute::To(addr) => SocketAddr::new(normalize_ip(addr.ip()), addr.port()),
        };
        // Unlock SNI proxies that are already known not to speak QUIC need no remap
        // socket at all: tell the client to move to TCP at once, with zero IP collision.
        if crate::quic_probe::checked_port(node_addr.port())
            && crate::quic_probe::is_known_dead(node_addr)
        {
            return None;
        }
        let make = async {
            match OutUdpTransport::bind_for(None, dial_cfg).await? {
                OutUdpTransport::Direct { sock, .. } => Ok(OutUdpTransport::QuicRemap {
                    sock,
                    back: Default::default(),
                }),
                _ => bail!("no direct UDP socket"),
            }
        };
        // Never fall back to AsIs when remap collides (e.g. multiple unlocked domains
        // sharing one SNI proxy IP): sending QUIC to client_addr leaks the node's own IP
        // and bypasses DNS unlock. Returning None sends a Version Negotiation so the client uses TCP.
        match self.cached_transport(QUIC_REMAP_KEY.to_string(), make, done, cancel, act).await {
            Some(tr) if tr.quic_remap(node_addr, client_addr) => Some(QuicFlow::Remap {
                to: node_addr,
                sni: sni.to_string(),
            }),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_routed(
        &mut self,
        dest: &Destination,
        payload: &[u8],
        limiter: &NodeLimiter,
        dial_cfg: &DialConfig,
        done: &Arc<Cancel>,
        cancel: &Arc<Cancel>,
        act: &Arc<Activity>,
    ) -> Option<SocketAddr> {
        let ob = if self.user_egress_pinned || !limiter.has_relay_rules() {
            None
        } else {
            let ip = match dest.host {
                Host::Ip(ip) => Some(ip),
                Host::Domain(_) => None,
            };
            limiter.match_relay_outbound(&dest.host_str(), ip, dest.port)
        };
        let Some(ob) = ob else {
            // Direct DNS query: answered by the node's resolver (see `dns_hijack`).
            if !self.user_egress_pinned && dest.port == crate::dns_hijack::DNS_PORT {
                let hijack = self
                    .cached_transport(
                        DNS_HIJACK_KEY.to_string(),
                        async {
                            OutUdpTransport::bind_dns_hijack()
                                .await
                                .ok_or_else(|| anyhow!("no usable nameserver in /etc/resolv.conf"))
                        },
                        done,
                        cancel,
                        act,
                    )
                    .await;
                if let Some(tr) = hijack {
                    let _ = tr.send_dest(dest, payload).await;
                    return None;
                }
            }
            return self
                .primary
                .send_dest_target(dest, payload)
                .await
                .ok()
                .and_then(|(_, addr)| addr);
        };
        let key = match &ob {
            ParsedOutbound::Socks5 {
                server,
                port,
                username,
                password,
            } => format!(
                "s5:{}:{}@{server}:{port}",
                username.as_deref().unwrap_or(""),
                password.as_deref().unwrap_or("")
            ),
            ParsedOutbound::BindIp(ip) => format!("bind:{ip}"),
            ParsedOutbound::Shadowsocks {
                server,
                port,
                method,
                password,
            } => format!("ss:{method}:{password}@{server}:{port}"),
            ParsedOutbound::Dns(server) => format!("dns:{server}"),
            // Non-UDP proxy (`http://`) or unusable outbound matched by a relay rule:
            // drop the packet so the host IP never leaks, and nudge QUIC to TCP at once.
            ParsedOutbound::Http { .. } | ParsedOutbound::Invalid(_) => {
                self.reject_quic(dest, payload);
                return None;
            }
        };
        // Unavailable: drop rather than leaking the node IP; QUIC falls back to
        // TCP, which the same rule sends through the proxy.
        if let Some(transport) = self
            .cached_transport(
                key,
                OutUdpTransport::bind_for(Some(&ob), dial_cfg),
                done,
                cancel,
                act,
            )
            .await
        {
            transport
                .send_dest_target(dest, payload)
                .await
                .ok()
                .and_then(|(_, addr)| addr)
        } else {
            self.reject_quic(dest, payload);
            None
        }
    }

    /// The session's transport for `key`, set up with `make` on first use, with
    /// a task forwarding its replies to `relay_tx`. `None` while a failed setup
    /// waits out [`RELAY_UDP_RETRY`].
    async fn cached_transport(
        &mut self,
        key: String,
        make: impl std::future::Future<Output = Result<OutUdpTransport>>,
        done: &Arc<Cancel>,
        cancel: &Arc<Cancel>,
        act: &Arc<Activity>,
    ) -> Option<Arc<OutUdpTransport>> {
        if let Some(existing) = self.relay_cache.get(&key) {
            return Some(existing.clone());
        }
        let now = std::time::Instant::now();
        if self.relay_failed.get(&key).is_some_and(|until| *until > now) {
            return None;
        }
        let tr = match make.await {
            Ok(tr) => tr,
            Err(e) => {
                tracing::debug!("UDP transport {key} unavailable for {RELAY_UDP_RETRY:?}: {e:#}");
                self.relay_failed.insert(key, now + RELAY_UDP_RETRY);
                return None;
            }
        };
        self.relay_failed.remove(&key);
        let tr = Arc::new(tr);
        let r_tr = tr.clone();
        let r_tx = self.relay_tx.clone();
        let r_done = done.clone();
        let r_cancel = cancel.clone();
        let r_act = act.clone();
        let idle_dur = self.idle_timeout;
        let handle = tokio::spawn(async move {
            let cancelled = r_cancel.cancelled();
            let finished = r_done.cancelled();
            let idle = r_act.idle(idle_dur);
            tokio::pin!(cancelled, finished, idle);
            loop {
                let ready = tokio::select! {
                    biased;
                    _ = &mut cancelled => break,
                    _ = &mut finished => break,
                    r = r_tr.readable() => r,
                    _ = &mut idle => break,
                };
                if ready.is_err() {
                    break;
                }
                let pkt = {
                    let mut rbuf = PooledBuf::acquire();
                    match r_tr.try_recv_dest(&mut rbuf) {
                        Ok((from, n)) => (from, rbuf[..n].to_vec()),
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                };
                r_act.touch();
                if r_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });
        self.relay_tasks.push(handle);
        self.relay_cache.insert(key, tr.clone());
        Some(tr)
    }

    pub async fn shutdown(self) {
        for h in self.relay_tasks {
            crate::copy::join_or_abort(h, crate::copy::RELAY_TASK_GRACE).await;
        }
    }
}

/// Create a high-performance UDP socket bound to `addr` with `SO_REUSEADDR`, `SO_REUSEPORT`,
/// and best-effort 4 MiB kernel send/receive buffers (essential for high-throughput QUIC/Hysteria2).
pub fn bind_quic_udp_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    set_udp_buffers(&sock, 4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// Request `bytes` of kernel send/receive buffer. The plain options are silently
/// clamped to `net.core.{r,w}mem_max` (208 KiB by default), which on an untuned
/// host leaves the one socket carrying every QUIC client with a buffer that
/// overflows — dropped datagrams, retransmits, collapsed throughput. As root the
/// `*FORCE` variants are not subject to that cap, so the node does not depend on
/// someone having run the sysctl tuning. Best effort: without CAP_NET_ADMIN
/// (unprivileged container) the clamped value stays.
fn set_udp_buffers(sock: &Socket, bytes: usize) {
    let _ = sock.set_recv_buffer_size(bytes);
    let _ = sock.set_send_buffer_size(bytes);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let val = bytes.min(libc::c_int::MAX as usize) as libc::c_int;
        for (opt, have) in [
            (libc::SO_RCVBUFFORCE, sock.recv_buffer_size().unwrap_or(0)),
            (libc::SO_SNDBUFFORCE, sock.send_buffer_size().unwrap_or(0)),
        ] {
            // getsockopt reports twice the usable size (kernel bookkeeping overhead).
            if have >= bytes.saturating_mul(2) {
                continue;
            }
            // SAFETY: `val` is a live c_int for the duration of the call and the
            // length passed is its size; the fd is owned by `sock`.
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    &val as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
}

/// Create a high-performance TCP listener with `SO_REUSEADDR` and `SO_REUSEPORT` (Linux).
pub fn bind_tcp_listener(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    let std_listener: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std_listener)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn outbound_tcp_has_keepalive() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = dial_tcp_addr(l.local_addr().unwrap(), None).await.unwrap();
        let sock = socket2::SockRef::from(&s);
        assert!(sock.keepalive().unwrap());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert_eq!(sock.keepalive_time().unwrap(), TCP_KEEPALIVE);
            assert_eq!(sock.keepalive_interval().unwrap(), TCP_KEEPALIVE);
        }
    }

    use super::*;

    #[tokio::test]
    async fn internal_destinations_are_blocked_after_resolution() {
        let block = DialConfig { block_private: true, dns_strategy: DnsStrategy::AsIs, ..DialConfig::default() };
        let allow = DialConfig { dns_strategy: DnsStrategy::AsIs, ..DialConfig::default() };
        let meta = Destination::tcp(Host::Ip("169.254.169.254".parse().unwrap()), 80);
        assert!(resolve_dest(&meta, &block).await.is_err());
        assert!(resolve_dest(&meta, &allow).await.is_ok());
        // A name that resolves to loopback is refused as well (DNS-based bypass).
        let local = Destination::tcp(Host::Domain("localhost".into()), 80);
        assert!(resolve_dest(&local, &block).await.is_err());
        assert!(resolve_dest(&local, &allow).await.is_ok());
        let public = Destination::tcp(Host::Ip("1.1.1.1".parse().unwrap()), 443);
        assert!(resolve_dest(&public, &block).await.is_ok());
        // Operator-configured endpoints are exempt.
        assert!(dial_tcp(&local, &block, None).await.is_err());
    }

    #[tokio::test]
    async fn bind_ip_never_falls_back_to_another_family() {
        let cfg = DialConfig::default();
        let v4 = ParsedOutbound::BindIp("127.0.0.1".parse().unwrap());
        let v6 = ParsedOutbound::BindIp("::1".parse().unwrap());

        // Same family: dials from exactly the bound address.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let dest = Destination::tcp(Host::Ip("127.0.0.1".parse().unwrap()), port);
        let s = dial_tcp(&dest, &cfg, Some(&v4)).await.unwrap();
        assert_eq!(s.local_addr().unwrap().ip(), "127.0.0.1".parse::<IpAddr>().unwrap());

        // IP literal of the other family: refused (it used to be dialed unbound,
        // i.e. from the host's default address).
        let dest6 = Destination::tcp(Host::Ip("::1".parse().unwrap()), port);
        let err = dial_tcp(&dest6, &cfg, Some(&v4)).await.unwrap_err().to_string();
        assert!(err.contains("family"), "{err}");
        let err = dial_tcp(&dest, &cfg, Some(&v6)).await.unwrap_err().to_string();
        assert!(err.contains("family"), "{err}");
        assert!(dial_tcp_addr_bound(SocketAddr::new("::1".parse().unwrap(), port), "127.0.0.1".parse().unwrap())
            .await
            .is_err());

        // UDP over the same exit.
        let udp = OutUdpTransport::bind_for(Some(&v4), &cfg).await.unwrap();
        let udp6 = Destination::udp(Host::Ip("::1".parse().unwrap()), 53);
        let err = udp.send_dest(&udp6, b"x").await.unwrap_err().to_string();
        assert!(err.contains("family"), "{err}");
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_dest = Destination::udp(Host::Ip("127.0.0.1".parse().unwrap()), echo.local_addr().unwrap().port());
        udp.send_dest(&echo_dest, b"ok").await.unwrap();
        let mut b = [0u8; 8];
        let (n, from) = echo.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"ok");
        assert_eq!(from.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn unusable_relay_outbounds_fail_closed() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::{NodeRules, RelayRule};

        let limiter = NodeLimiter::new(&LimitConfig::default());
        limiter.update_rules(&NodeRules {
            dns: Vec::new(),
            allow_bt: false,
            regexp: Vec::new(),
            protocol: Vec::new(),
            relay: vec![
                RelayRule { id: 1, matches: vec!["port:22".into()], outbound: "named-tag".into() },
                RelayRule {
                    id: 2,
                    matches: vec!["port:23".into()],
                    outbound: r#"{"protocol":"vmess","settings":{}}"#.into(),
                },
            ],
        });
        // The rules still match, as an outbound that refuses the connection...
        let cfg = DialConfig::default();
        for port in [22, 23] {
            let ob = limiter.match_relay_outbound("example.com", None, port).unwrap();
            assert!(matches!(ob, ParsedOutbound::Invalid(_)), "{ob:?}");
            let dest = Destination::tcp(Host::Domain("example.com".into()), port);
            assert!(dial_tcp(&dest, &cfg, Some(&ob)).await.is_err());
            assert!(OutUdpTransport::bind_for(Some(&ob), &cfg).await.is_err());
        }
        // ...and the UDP router drops the packet (no relay transport is opened, and
        // the match arm returns before the direct primary socket is used).
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut router, _rx) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        let pub_dest = Destination::udp(Host::Ip("1.1.1.1".parse().unwrap()), 22);
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        router.send(&pub_dest, b"x", &limiter, &cfg, &done, &cancel, &act).await;
        assert!(router.relay_cache.is_empty() && router.relay_tasks.is_empty());
        router.shutdown().await;
    }

    #[tokio::test]
    async fn client_dns_is_answered_by_the_node_resolver() {
        // Stand-in for the /etc/resolv.conf nameserver: UDP and TCP on one port.
        let (udp_ns, tcp_ns, ns) = {
            let mut bound = None;
            for _ in 0..16 {
                let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let a = u.local_addr().unwrap();
                if let Ok(t) = tokio::net::TcpListener::bind(a).await {
                    bound = Some((u, t, a));
                    break;
                }
            }
            bound.expect("UDP and TCP on one port")
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = udp_ns.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply.extend_from_slice(b"node");
                let _ = udp_ns.send_to(&reply, from).await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_ns.accept().await {
                tokio::spawn(async move {
                    let Ok(len) = s.read_u16().await else { return };
                    let mut q = vec![0u8; len as usize];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    q[2] |= 0x80;
                    q.extend_from_slice(b"tcp-node");
                    let _ = s.write_all(&(q.len() as u16).to_be_bytes()).await;
                    let _ = s.write_all(&q).await;
                });
            }
        });
        let _lock = crate::dns_hijack::TEST_NAMESERVER_LOCK.lock().await;
        crate::dns_hijack::set_test_nameserver(Some(ns));
        // Used once it has answered a health check.
        assert!(crate::dns_hijack::check(ns, crate::dns_hijack::Proto::Udp).await);
        assert!(crate::dns_hijack::check(ns, crate::dns_hijack::Proto::Tcp).await);

        use r2bx_common::config::LimitConfig;
        let limiter = NodeLimiter::new(&LimitConfig::default());
        // The node's own resolver is reached even when users may not reach loopback.
        let cfg = DialConfig { block_private: true, ..DialConfig::default() };
        let google = Destination::udp(Host::Ip("8.8.8.8".parse().unwrap()), 53);
        let mut query = vec![0u8; 12];
        query[..2].copy_from_slice(&0x4242u16.to_be_bytes());
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());

        // Multi-destination session: the reply comes back "from 8.8.8.8:53".
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut router, mut rx) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        router.send(&google, &query, &limiter, &cfg, &done, &cancel, &act).await;
        let (from, reply) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(from, google);
        assert!(reply.ends_with(b"node"), "answered by the node's resolver");
        assert!(router.relay_cache.contains_key(DNS_HIJACK_KEY));
        done.cancel();
        router.shutdown().await;

        // A pinned egress keeps resolving where that exit is.
        let unroutable = Destination::udp(Host::Ip("192.0.2.1".parse().unwrap()), 53);
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut pinned, _rx) = SessionUdpRouter::new(primary, true, Duration::from_secs(5));
        pinned.send(&unroutable, &query, &limiter, &cfg, &done, &cancel, &act).await;
        assert!(pinned.relay_cache.is_empty());
        pinned.shutdown().await;

        // Single-destination session to port 53.
        let single = OutUdpTransport::bind_single(&google, None, &cfg).await.unwrap();
        assert!(matches!(single, OutUdpTransport::DnsHijack(_)));
        single.send_dest(&google, &query).await.unwrap();
        let mut buf = [0u8; 64];
        let (from, n) = tokio::time::timeout(Duration::from_secs(5), single.recv_dest(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, google);
        assert!(buf[..n].ends_with(b"node"));
        let bound = ParsedOutbound::BindIp("127.0.0.1".parse().unwrap());
        let routed = OutUdpTransport::bind_single(&google, Some(&bound), &cfg).await.unwrap();
        assert!(matches!(routed, OutUdpTransport::Direct { .. }), "relay routes are not hijacked");

        // DNS over TCP.
        let mut s = dial_tcp(&Destination::tcp(Host::Ip("8.8.8.8".parse().unwrap()), 53), &cfg, None)
            .await
            .unwrap();
        let mut q = vec![0u8, 12];
        q.extend_from_slice(&query);
        s.write_all(&q).await.unwrap();
        let len = s.read_u16().await.unwrap() as usize;
        let mut got = vec![0u8; len];
        s.read_exact(&mut got).await.unwrap();
        assert!(got.ends_with(b"tcp-node"), "answered by the node's resolver");

        crate::dns_hijack::set_test_nameserver(None);
    }

    #[tokio::test]
    async fn socks5_udp_associate_roundtrip_and_http_blocks_udp() {
        // 1. HTTP outbound must refuse UDP (never silently leak host IP)
        let http_ob = ParsedOutbound::Http {
            server: "127.0.0.1".into(),
            port: 8080,
            username: None,
            password: None,
        };
        assert!(OutUdpTransport::bind_for(Some(&http_ob), &DialConfig::default())
            .await
            .is_err());

        // 2. Spin up a local RFC 1928 SOCKS5 server with auth + UDP ASSOCIATE
        let tcp_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_srv.local_addr().unwrap();
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_relay_addr = udp_relay.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut s, _) = tcp_srv.accept().await.unwrap();
            let mut m = [0u8; 4];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(&m, &[0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap(); // choose user/pass auth
            let mut ah = [0u8; 2];
            s.read_exact(&mut ah).await.unwrap();
            let mut uname = vec![0u8; ah[1] as usize];
            s.read_exact(&mut uname).await.unwrap();
            let plen = s.read_u8().await.unwrap() as usize;
            let mut pass = vec![0u8; plen];
            s.read_exact(&mut pass).await.unwrap();
            assert_eq!(uname, b"relay");
            assert_eq!(pass, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap(); // auth OK

            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], 0x03); // UDP ASSOCIATE
            let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0]; // 0.0.0.0 => peer IP
            rep.extend_from_slice(&udp_relay_addr.port().to_be_bytes());
            s.write_all(&rep).await.unwrap();
            // Keep control socket open while UDP echoes once
            let mut buf = [0u8; 2048];
            let (n, from) = udp_relay.recv_from(&mut buf).await.unwrap();
            udp_relay.send_to(&buf[..n], from).await.unwrap();
            let _ = s.read_u8().await;
        });

        let ob = ParsedOutbound::Socks5 {
            server: "127.0.0.1".into(),
            port: tcp_addr.port(),
            username: Some("relay".into()),
            password: Some("secret".into()),
        };
        let cfg = DialConfig {
            block_private: false,
            ..DialConfig::default()
        };
        let transport = OutUdpTransport::bind_for(Some(&ob), &cfg).await.unwrap();
        let dest = Destination::udp(Host::Domain("chat.abacus.ai".into()), 443);
        transport.send_dest(&dest, b"hello-quic-udp").await.unwrap();
        let mut rbuf = [0u8; 256];
        let (src, n) = transport.recv_dest(&mut rbuf).await.unwrap();
        assert_eq!(src.host.to_string(), "chat.abacus.ai");
        assert_eq!(src.port, 443);
        assert_eq!(&rbuf[..n], b"hello-quic-udp");
    }

    #[test]
    fn socks5_relay_ip_uses_peer_for_unspecified_or_natted_answers() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(socks5_relay_ip(ip("0.0.0.0"), ip("203.0.113.5")), ip("203.0.113.5"));
        assert_eq!(socks5_relay_ip(ip("10.0.0.7"), ip("203.0.113.5")), ip("203.0.113.5"));
        assert_eq!(socks5_relay_ip(ip("198.51.100.9"), ip("203.0.113.5")), ip("198.51.100.9"));
        // Proxy on a private network: its private answer is reachable.
        assert_eq!(socks5_relay_ip(ip("10.0.0.7"), ip("10.0.0.2")), ip("10.0.0.7"));
    }

    #[tokio::test]
    async fn failed_relay_udp_is_not_redialled_per_packet() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::{NodeRules, RelayRule};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // SOCKS5 server without UDP support: answers UDP ASSOCIATE with 0x07.
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let a2 = accepts.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = srv.accept().await.unwrap();
                a2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut m = [0u8; 3];
                    s.read_exact(&mut m).await.unwrap();
                    s.write_all(&[0x05, 0x00]).await.unwrap();
                    let mut req = [0u8; 10];
                    s.read_exact(&mut req).await.unwrap();
                    s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
                });
            }
        });
        let limiter = NodeLimiter::new(&LimitConfig::default());
        limiter.update_rules(&NodeRules {
            relay: vec![RelayRule {
                id: 1,
                matches: vec!["port:443".into()],
                outbound: format!("socks5://127.0.0.1:{port}"),
            }],
            ..NodeRules::default()
        });
        let cfg = DialConfig::default();
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut router, _rx) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        let dest = Destination::udp(Host::Ip("1.1.1.1".parse().unwrap()), 443);
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        for _ in 0..5 {
            router.send(&dest, b"x", &limiter, &cfg, &done, &cancel, &act).await;
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(router.relay_cache.is_empty());
        router.shutdown().await;
    }

    /// Router sniffing QUIC to `port`, the first flight of a real client for
    /// `sni` and the server socket it is sent to.
    async fn quic_setup(sni: &str) -> (SessionUdpRouter, mpsc::Receiver<(Destination, Vec<u8>)>, Vec<Vec<u8>>, UdpSocket) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = DialConfig::default();
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut router, rx) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        router.sniff_quic(true);
        router.quic_port = server.local_addr().unwrap().port();
        let flight = crate::quic_sniff::test_client_initials(sni, 120).await;
        assert!(flight.len() >= 2);
        (router, rx, flight, server)
    }

    #[tokio::test]
    async fn quic_to_an_ip_goes_where_the_node_resolves_its_sni() {
        use r2bx_common::config::LimitConfig;
        let (mut router, mut rx, flight, server) = quic_setup("localhost").await;
        let port = server.local_addr().unwrap().port();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let cfg = DialConfig::default();
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        // The client resolved the name to some other address (TEST-NET-3).
        let client_dest = Destination::udp(Host::Ip("203.0.113.7".parse().unwrap()), port);
        for d in &flight {
            router.send(&client_dest, d, &limiter, &cfg, &done, &cancel, &act).await;
        }
        router.send(&client_dest, b"\x40short-header", &limiter, &cfg, &done, &cancel, &act).await;
        // Everything reaches the node's answer for "localhost", in order.
        let mut buf = vec![0u8; 65536];
        let mut from = None;
        for want in flight.iter().map(Vec::as_slice).chain([&b"\x40short-header"[..]]) {
            let (n, f) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await
                .expect("packet re-addressed to the node's answer")
                .unwrap();
            assert_eq!(&buf[..n], want);
            from = Some(f);
        }
        // Replies look like they come from the address the client used.
        server.send_to(b"reply", from.unwrap()).await.unwrap();
        let (src, data) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(src, client_dest);
        assert_eq!(data, b"reply");
        router.shutdown().await;
    }

    #[tokio::test]
    async fn quic_stays_on_the_unlock_and_moves_to_tcp_when_it_takes_no_quic() {
        use r2bx_common::config::LimitConfig;
        // The node resolves the SNI to an unlock SNI proxy that takes no QUIC.
        // The client resolved it elsewhere (its own DNS): sending QUIC there
        // would leave from the node's IP and lose the unlock, so the client is
        // told to use TCP instead.
        let (mut router, mut rx, flight, server) = quic_setup("localhost").await;
        let port = server.local_addr().unwrap().port();
        crate::quic_probe::check_port_in_tests(port);
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let cfg = DialConfig::default();
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        let client_dest = Destination::udp(Host::Ip("203.0.113.9".parse().unwrap()), port);
        let initial = &flight[0];
        let dl = initial[5] as usize;
        let scid = initial[7 + dl..7 + dl + initial[6 + dl] as usize].to_vec();
        for d in &flight {
            router.send(&client_dest, d, &limiter, &cfg, &done, &cancel, &act).await;
        }
        let (src, vn) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("client told to drop QUIC")
            .unwrap();
        assert_eq!(src, client_dest, "from the address the client used");
        assert_eq!(&vn[1..5], &[0, 0, 0, 0], "Version Negotiation");
        assert_eq!(&vn[6..6 + scid.len()], scid.as_slice());
        router.shutdown().await;
    }

    #[tokio::test]
    async fn quic_whose_sni_is_proxied_falls_back_to_tcp() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::{NodeRules, RelayRule};
        let (mut router, mut _rx, flight, server) = quic_setup("gemini.google.com").await;
        let port = server.local_addr().unwrap().port();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        limiter.update_rules(&NodeRules {
            relay: vec![RelayRule {
                id: 1,
                matches: vec!["domain:google.com".into()],
                outbound: "socks5://127.0.0.1:9".into(),
            }],
            ..NodeRules::default()
        });
        let cfg = DialConfig::default();
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        // Sent to the server's own address: without sniffing it would go direct.
        let dest = Destination::udp(Host::Ip("127.0.0.1".parse().unwrap()), port);
        for d in &flight {
            router.send(&dest, d, &limiter, &cfg, &done, &cancel, &act).await;
        }
        let mut buf = [0u8; 2048];
        let got = tokio::time::timeout(Duration::from_millis(300), server.recv_from(&mut buf)).await;
        assert!(got.is_err(), "proxied SNI must not leave from the node's IP");
        assert!(router.relay_cache.is_empty());
        // The client is told at once (Version Negotiation), as if by the server.
        let (from, vn) = tokio::time::timeout(Duration::from_secs(1), _rx.recv()).await.unwrap().unwrap();
        assert_eq!(from, dest);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        router.shutdown().await;
    }

    /// A QUIC server stand-in on `port`-checked loopback: answers probes of an
    /// unknown version with Version Negotiation; other datagrams go to the channel.
    async fn quic_server() -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
        quic_server_on("127.0.0.1:0".parse().unwrap()).await
    }

    async fn quic_server_on(bind: SocketAddr) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
        let s = UdpSocket::bind(bind).await.unwrap();
        let addr = s.local_addr().unwrap();
        crate::quic_probe::check_port_in_tests(addr.port());
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let d = &buf[..n];
                if d[1..5] == [0x1a, 0x2a, 0x3a, 0x4a] {
                    let dl = d[5] as usize;
                    let sl = d[6 + dl] as usize;
                    let mut vn = vec![0x80, 0, 0, 0, 0, sl as u8];
                    vn.extend_from_slice(&d[7 + dl..7 + dl + sl]);
                    vn.push(dl as u8);
                    vn.extend_from_slice(&d[6..6 + dl]);
                    vn.extend_from_slice(&1u32.to_be_bytes());
                    let _ = s.send_to(&vn, from).await;
                } else if tx.send(d.to_vec()).await.is_err() {
                    break;
                }
            }
        });
        (addr, rx)
    }

    #[tokio::test]
    async fn quic_to_an_address_without_quic_goes_to_tcp_at_once() {
        // An SNI proxy of an unlock DNS: takes UDP 443, answers nothing.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = silent.local_addr().unwrap();
        crate::quic_probe::check_port_in_tests(target.port());
        let tr = OutUdpTransport::bind_for(None, &DialConfig::default()).await.unwrap();
        let dest = Destination::udp(Host::Ip(target.ip()), target.port());
        let flight = crate::quic_sniff::test_client_initials("www.youtube.com", 0).await;
        let initial = &flight[0];
        let dl = initial[5] as usize;
        let scid = &initial[7 + dl..7 + dl + initial[6 + dl] as usize];

        // First contact: sent (not held) while the address is probed; once the
        // probe goes unanswered the client gets a Version Negotiation.
        tr.send_dest(&dest, initial).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let (from, n) = tokio::time::timeout(Duration::from_secs(3), tr.recv_dest(&mut buf))
            .await
            .expect("client told to drop QUIC")
            .unwrap();
        assert_eq!(from, dest, "as if the address answered");
        assert_eq!(&buf[1..5], &[0, 0, 0, 0]);
        assert_eq!(&buf[6..6 + scid.len()], scid, "addressed to the client's connection");
        assert!(n > 6 + scid.len());

        // Known now: the next attempt is answered right away and not sent.
        let mut seen = [0u8; 2048];
        while tokio::time::timeout(Duration::from_millis(50), silent.recv_from(&mut seen)).await.is_ok() {}
        let t = std::time::Instant::now();
        tr.send_dest(&dest, initial).await.unwrap();
        let (from, _) = tokio::time::timeout(Duration::from_millis(200), tr.recv_dest(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, dest);
        assert!(t.elapsed() < Duration::from_millis(100));
        let got = tokio::time::timeout(Duration::from_millis(100), silent.recv_from(&mut seen)).await;
        assert!(got.is_err(), "nothing more sent to the dead address");

        // Not an Initial (e.g. a game on 443): never touched.
        tr.send_dest(&dest, b"\x40short-header").await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), silent.recv_from(&mut seen)).await.unwrap().unwrap();
        assert_eq!(&seen[..n], b"\x40short-header");
    }

    #[tokio::test]
    async fn quic_to_a_quic_server_is_untouched() {
        let (target, mut got) = quic_server().await;
        let tr = OutUdpTransport::bind_for(None, &DialConfig::default()).await.unwrap();
        let dest = Destination::udp(Host::Ip(target.ip()), target.port());
        let flight = crate::quic_sniff::test_client_initials("www.google.com", 120).await;
        for d in &flight {
            tr.send_dest(&dest, d).await.unwrap();
        }
        for d in &flight {
            let pkt = tokio::time::timeout(Duration::from_secs(1), got.recv()).await.unwrap().unwrap();
            assert_eq!(&pkt, d);
        }
        // Give the probe time to finish: nothing is injected for a live server.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(matches!(crate::quic_probe::known(target), crate::quic_probe::Known::Alive));
        let mut buf = [0u8; 2048];
        let r = tokio::time::timeout(Duration::from_millis(100), tr.recv_dest(&mut buf)).await;
        assert!(r.is_err(), "no Version Negotiation for a QUIC server");
    }

    #[tokio::test]
    async fn quic_resolved_alike_is_sent_as_addressed() {
        use r2bx_common::config::LimitConfig;
        let (mut router, _rx, flight, server) = quic_setup("localhost").await;
        let port = server.local_addr().unwrap().port();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let cfg = DialConfig::default();
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        let dest = Destination::udp(Host::Ip("127.0.0.1".parse().unwrap()), port);
        for d in &flight {
            router.send(&dest, d, &limiter, &cfg, &done, &cancel, &act).await;
        }
        let mut buf = vec![0u8; 65536];
        for d in &flight {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], d.as_slice());
        }
        assert!(router.relay_cache.is_empty(), "no remap socket for an unchanged address");
        router.shutdown().await;
    }

    #[tokio::test]
    async fn single_destination_quic_follows_its_sni() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::{NodeRules, RelayRule};
        let cfg = DialConfig::default();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let flight = crate::quic_sniff::test_client_initials("localhost", 120).await;
        let dest = Destination::udp(Host::Ip("203.0.113.7".parse().unwrap()), 443);
        let mut q = QuicSingle::default();
        let mut out = None;
        for d in &flight {
            match q.feed(d, &dest, &limiter, &cfg).await {
                QuicSingleStep::Hold => {}
                QuicSingleStep::Flush { packets, to, .. } => {
                    out = Some((packets, to));
                    break;
                }
                QuicSingleStep::Drop(_) => panic!("not proxied"),
            }
        }
        let (packets, to) = out.expect("SNI read from the flight");
        assert_eq!(packets, flight[..packets.len()].to_vec(), "held packets kept in order");
        assert_eq!(to, Some(Destination::udp(Host::Ip("127.0.0.1".parse().unwrap()), 443)));

        // Not QUIC: sent as is, right away.
        let mut q = QuicSingle::default();
        assert!(matches!(
            q.feed(b"dns?", &dest, &limiter, &cfg).await,
            QuicSingleStep::Flush { to: None, .. }
        ));

        // SNI under a proxy rule: dropped, the client told to use TCP.
        limiter.update_rules(&NodeRules {
            relay: vec![RelayRule { id: 1, matches: vec!["domain:google.com".into()], outbound: "socks5://127.0.0.1:9".into() }],
            ..NodeRules::default()
        });
        let flight = crate::quic_sniff::test_client_initials("gemini.google.com", 120).await;
        let mut q = QuicSingle::default();
        let mut dropped = false;
        for d in &flight {
            match q.feed(d, &dest, &limiter, &cfg).await {
                QuicSingleStep::Hold => {}
                QuicSingleStep::Drop(vn) => {
                    assert!(vn.is_some(), "the held Initial is answered");
                    dropped = true;
                    break;
                }
                QuicSingleStep::Flush { .. } => break,
            }
        }
        assert!(dropped);
        // Later packets of the session are dropped too; Initials answered again.
        assert!(matches!(q.feed(&flight[0], &dest, &limiter, &cfg).await, QuicSingleStep::Drop(Some(_))));
        assert!(matches!(q.feed(b"\x40x", &dest, &limiter, &cfg).await, QuicSingleStep::Drop(None)));
    }

    #[tokio::test]
    async fn domain_udp_reports_resolved_peer_and_http_relay_rejects_quic() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::{NodeRules, RelayRule};
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let cfg = DialConfig::default();
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut router, mut rx) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        router.quic_port = port;
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());

        // Direct domain target returns its resolved peer addr (used by VLESS XUDP reply routing).
        let named = Destination::udp(Host::Domain("localhost".into()), port);
        let peer = router.send(&named, b"ping", &limiter, &cfg, &done, &cancel, &act).await;
        assert_eq!(peer, Some(SocketAddr::new("127.0.0.1".parse().unwrap(), port)));

        // Domain-targeted QUIC hitting an HTTP-only relay gets an immediate Version Negotiation.
        limiter.update_rules(&NodeRules {
            relay: vec![RelayRule {
                id: 1,
                matches: vec!["domain:unlock.example".into()],
                outbound: "http://127.0.0.1:8080".into(),
            }],
            ..NodeRules::default()
        });
        let flight = crate::quic_sniff::test_client_initials("unlock.example", 1).await;
        let blocked = Destination::udp(Host::Domain("unlock.example".into()), port);
        let peer = router.send(&blocked, &flight[0], &limiter, &cfg, &done, &cancel, &act).await;
        assert_eq!(peer, None);
        let (from, vn) = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, blocked);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        router.shutdown().await;
    }

    #[tokio::test]
    async fn multiple_unlocked_domains_sharing_one_sni_proxy_all_move_to_tcp() {
        use r2bx_common::config::LimitConfig;
        // Two distinct client-resolved IPs whose SNIs both resolve to the same
        // silent SNI-proxy IP (127.0.0.1:port): the second flow collides in
        // QuicRemap's back map and MUST get a Version Negotiation instead of
        // falling back to AsIs (which would bypass DNS unlock).
        let (mut router, mut rx, flight1, server) = quic_setup("localhost").await;
        let port = server.local_addr().unwrap().port();
        crate::quic_probe::check_port_in_tests(port);
        let flight2 = crate::quic_sniff::test_client_initials("localhost", 120).await;
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let cfg = DialConfig::default();
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());

        let client1 = Destination::udp(Host::Ip("203.0.113.21".parse().unwrap()), port);
        let client2 = Destination::udp(Host::Ip("203.0.113.22".parse().unwrap()), port);

        for d in &flight1 {
            router.send(&client1, d, &limiter, &cfg, &done, &cancel, &act).await;
        }
        // Second flow arrives immediately while client1's probe is still running (or already Dead).
        for d in &flight2 {
            router.send(&client2, d, &limiter, &cfg, &done, &cancel, &act).await;
        }

        let mut got_c1 = false;
        let mut got_c2 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (!got_c1 || !got_c2) && tokio::time::Instant::now() < deadline {
            if let Ok(Some((src, vn))) =
                tokio::time::timeout_at(deadline, rx.recv()).await
            {
                assert_eq!(&vn[1..5], &[0, 0, 0, 0], "expected Version Negotiation");
                if src == client1 {
                    got_c1 = true;
                } else if src == client2 {
                    got_c2 = true;
                }
            }
        }
        assert!(got_c1, "first flow must receive Version Negotiation");
        assert!(got_c2, "colliding second flow must receive Version Negotiation, not fall back to AsIs");
        // Drain any additional Version Negotiations queued for multi-packet Initial flights.
        tokio::time::sleep(Duration::from_millis(20)).await;
        while rx.try_recv().is_ok() {}

        // Once the SNI proxy is cached Dead, a third flow gets instant 0ms VN without remapping.
        assert!(crate::quic_probe::is_known_dead(server.local_addr().unwrap()));
        let flight3 = crate::quic_sniff::test_client_initials("localhost", 0).await;
        let client3 = Destination::udp(Host::Ip("203.0.113.23".parse().unwrap()), port);
        let t = std::time::Instant::now();
        router.send(&client3, &flight3[0], &limiter, &cfg, &done, &cancel, &act).await;
        let (src, vn) = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .expect("cached dead SNI proxy must reply immediately")
            .unwrap();
        assert_eq!(src, client3);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        assert!(t.elapsed() < Duration::from_millis(100));
        router.shutdown().await;
    }

    // ---- ECH over QUIC: the plaintext SNI (GREASE real name or real-ECH cover
    // name, indistinguishable) never re-addresses, relays or picks a DNS; it may
    // only deny. Real client ClientHellos come from the shared fixtures.

    async fn ech_router(
        limiter_rules: Vec<String>,
    ) -> (SessionUdpRouter, mpsc::Receiver<(Destination, Vec<u8>)>, UdpSocket, Destination, Arc<NodeLimiter>) {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::{NodeRules, RelayRule};
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = DialConfig::default();
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut router, rx) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        router.sniff_quic(true);
        router.quic_port = server.local_addr().unwrap().port();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        // Relay rules naming both the GREASE real name and the real-ECH cover: an
        // unverified SNI must not route through them.
        limiter.update_rules(&NodeRules {
            regexp: limiter_rules,
            relay: vec![RelayRule {
                id: 9,
                matches: vec!["domain:www.netflix.com".into(), "domain:cloudflare-ech.com".into()],
                outbound: "http://127.0.0.1:9".into(),
            }],
            ..NodeRules::default()
        });
        let dest = Destination::udp(Host::Ip("127.0.0.1".parse().unwrap()), server.local_addr().unwrap().port());
        (router, rx, server, dest, limiter)
    }

    async fn feed_all(router: &mut SessionUdpRouter, dest: &Destination, pkts: &[Vec<u8>], limiter: &NodeLimiter) {
        let cfg = DialConfig::default();
        let (done, cancel, act) = (Arc::new(Cancel::new()), Arc::new(Cancel::new()), Activity::new());
        for p in pkts {
            router.send(dest, p, limiter, &cfg, &done, &cancel, &act).await;
        }
    }

    async fn received(server: &UdpSocket, want: usize) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        while got.len() < want {
            match tokio::time::timeout(Duration::from_millis(400), server.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => got.push(buf[..n].to_vec()),
                _ => break,
            }
        }
        got
    }

    fn initials(fx: &str, dcid: u8) -> Vec<Vec<u8>> {
        crate::quic_sniff::test_initials_from_hello(&crate::quic_sniff::test_fixture_hello(fx), &[], [dcid; 8])
    }

    #[tokio::test]
    async fn ech_quic_to_an_ip_keeps_its_address_despite_rules_on_its_sni() {
        for fx in ["chrome", "firefox", "real_ech"] {
            let (mut router, mut rx, server, dest, limiter) = ech_router(Vec::new()).await;
            let pkts = initials(fx, 11);
            feed_all(&mut router, &dest, &pkts, &limiter).await;
            // Sent as addressed and unchanged: not re-addressed by a DNS answer for
            // the SNI, not dropped toward the relay rule matching it.
            assert_eq!(received(&server, pkts.len()).await, pkts, "{fx}");
            assert!(rx.try_recv().is_err(), "{fx}: no Version Negotiation");
            router.shutdown().await;
        }
    }

    #[tokio::test]
    async fn ech_quic_sni_can_only_deny() {
        // GREASE real name blocked: denied.
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"(^|\.)netflix\.com$".into()]).await;
        feed_all(&mut router, &dest, &initials("chrome", 21), &limiter).await;
        let (from, vn) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
        assert_eq!((from, &vn[1..5]), (dest.clone(), &[0u8, 0, 0, 0][..]));
        assert!(received(&server, 1).await.is_empty());
        router.shutdown().await;
        // Real-ECH cover name blocked: denied too (over-block of every inner name
        // behind that cover; the unavoidable cost of deny-only matching).
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        feed_all(&mut router, &dest, &initials("real_ech", 22), &limiter).await;
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        assert!(received(&server, 1).await.is_empty());
        router.shutdown().await;
        // The real-ECH inner name is encrypted: a rule on it cannot match (limit).
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"chatgpt\.com$".into()]).await;
        let pkts = initials("real_ech", 23);
        feed_all(&mut router, &dest, &pkts, &limiter).await;
        assert_eq!(received(&server, pkts.len()).await, pkts);
        assert!(rx.try_recv().is_err());
        router.shutdown().await;
    }

    #[tokio::test]
    async fn shared_ip_competing_names_each_meet_the_block_rules() {
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        // 1st connection to the address: GREASE real name, allowed (flow settles as addressed).
        let a = initials("chrome", 31);
        feed_all(&mut router, &dest, &a, &limiter).await;
        assert_eq!(received(&server, a.len()).await, a);
        // 2nd connection to the same address, real ECH with a blocked cover name:
        // the settled flow's route is not inherited past the block rule.
        let b = initials("real_ech", 32);
        feed_all(&mut router, &dest, &b, &limiter).await;
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        assert!(received(&server, 1).await.is_empty(), "blocked cover name must not pass");
        // 3rd: another allowed connection still passes (no lingering decision).
        let c = initials("firefox", 33);
        feed_all(&mut router, &dest, &c, &limiter).await;
        assert_eq!(received(&server, c.len()).await, c);
        router.shutdown().await;
    }

    #[tokio::test]
    async fn quic_ech_decisions_do_not_leak_across_clients() {
        let (mut ra, mut rxa, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        let cfg = DialConfig::default();
        let primary = Arc::new(OutUdpTransport::bind_for(None, &cfg).await.unwrap());
        let (mut rb, mut rxb) = SessionUdpRouter::new(primary, false, Duration::from_secs(5));
        rb.sniff_quic(true);
        rb.quic_port = ra.quic_port;
        // Client A is denied on its cover name; client B to the same IP is not
        // affected, before or after, and nothing is remembered by name.
        feed_all(&mut ra, &dest, &initials("real_ech", 41), &limiter).await;
        assert!(tokio::time::timeout(Duration::from_secs(1), rxa.recv()).await.unwrap().is_some());
        let b = initials("chrome", 42);
        feed_all(&mut rb, &dest, &b, &limiter).await;
        assert_eq!(received(&server, b.len()).await, b);
        assert!(rxb.try_recv().is_err());
        let a2 = initials("chrome", 43);
        feed_all(&mut ra, &dest, &a2, &limiter).await;
        assert_eq!(received(&server, a2.len()).await, a2);
        ra.shutdown().await;
        rb.shutdown().await;
    }

    /// Initials of fixture `fx` cut just before its plaintext SNI `name`, so the
    /// first packet does not carry it (Chrome randomizes extension order, and a
    /// post-quantum ClientHello spans two Initials).
    fn initials_sni_in_second(fx: &str, name: &[u8], dcid: u8) -> Vec<Vec<u8>> {
        let hs = crate::quic_sniff::test_fixture_hello(fx);
        let at = hs.windows(name.len()).position(|w| w == name).unwrap() - 9;
        let pkts = crate::quic_sniff::test_initials_from_hello(&hs, &[at], [dcid; 8]);
        assert_eq!(pkts.len(), 2);
        pkts
    }

    /// A client 0-RTT packet (long header type 1) on connection ID `dcid`.
    fn zero_rtt(dcid: u8) -> Vec<u8> {
        let mut p = vec![0xd0, 0, 0, 0, 1, 8];
        p.extend_from_slice(&[dcid; 8]);
        p.push(0); // SCID length
        p.extend_from_slice(&[0x40, 40]); // length 40
        p.extend_from_slice(&[0xab; 40]);
        p
    }

    #[tokio::test]
    async fn settled_flow_rechecks_a_blocked_sni_in_a_later_initial() {
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        let a = initials("chrome", 61);
        feed_all(&mut router, &dest, &a, &limiter).await;
        assert_eq!(received(&server, a.len()).await, a);
        // 2nd connection to the settled address names a blocked cover in its 2nd Initial.
        let b = initials_sni_in_second("real_ech", b"cloudflare-ech.com", 62);
        feed_all(&mut router, &dest, &b, &limiter).await;
        // Its 0-RTT data must not reach the server either.
        feed_all(&mut router, &dest, &[zero_rtt(62)], &limiter).await;
        assert!(received(&server, 1).await.is_empty(), "blocked connection leaked to the server");
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some(), "VN expected");
        // The first connection keeps flowing.
        let more = zero_rtt(61);
        feed_all(&mut router, &dest, &[more.clone()], &limiter).await;
        assert_eq!(received(&server, 1).await, vec![more]);
        router.shutdown().await;
    }

    #[tokio::test]
    async fn settled_flow_does_not_hand_its_route_to_a_competing_plain_name() {
        // 1st: real ECH whose cover matches a relay rule: kept as addressed (AsIs).
        let (mut router, mut rx, server, dest, limiter) = ech_router(Vec::new()).await;
        let a = initials("real_ech", 71);
        feed_all(&mut router, &dest, &a, &limiter).await;
        assert_eq!(received(&server, a.len()).await, a);
        // 2nd: a plain SNI to the same IP that its own rules send through a relay:
        // it must not inherit the direct route (TCP retry routes it by name).
        let b = initials("safari", 72);
        feed_all(&mut router, &dest, &b, &limiter).await;
        assert!(received(&server, 1).await.is_empty(), "competing plain name inherited the route");
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        router.shutdown().await;
    }

    #[tokio::test]
    async fn pending_flow_reads_each_connection_by_its_own_connection_id() {
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        // A's ClientHello in two parts, B's whole Initial in between.
        let a = initials_sni_in_second("firefox", b"www.netflix.com", 81);
        let b = initials_sni_in_second("real_ech", b"cloudflare-ech.com", 82);
        feed_all(&mut router, &dest, &[a[0].clone(), b[0].clone(), b[1].clone(), a[1].clone()], &limiter).await;
        let got = received(&server, 4).await;
        let ids: Vec<u8> = got.iter().map(|p| p[6]).collect();
        assert_eq!(ids, vec![81, 81], "A passes whole, B (blocked cover) never reaches the server");
        assert_eq!(got, a);
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        router.shutdown().await;
    }

    #[tokio::test]
    async fn quic_whose_client_hello_never_completes_moves_to_tcp() {
        // SNI visible in the first packet, the rest (possibly carrying ECH) lost:
        // after the wait the flow gets a Version Negotiation instead of blind relay.
        let (mut router, mut rx, server, dest, limiter) = ech_router(Vec::new()).await;
        let hs = crate::quic_sniff::test_fixture_hello("safari");
        let cut = hs.windows(15).position(|w| w == b"www.netflix.com").unwrap() + 15;
        let pkts = crate::quic_sniff::test_initials_from_hello(&hs, &[cut], [51; 8]);
        feed_all(&mut router, &dest, &pkts[..1], &limiter).await;
        tokio::time::sleep(QUIC_SNIFF_WAIT + Duration::from_millis(50)).await;
        feed_all(&mut router, &dest, &pkts[..1], &limiter).await; // retransmit
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        assert!(received(&server, 1).await.is_empty());
        router.shutdown().await;
    }

    #[tokio::test]
    async fn single_destination_ech_quic_keeps_its_address_and_only_denies() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::NodeRules;
        let cfg = DialConfig::default();
        let dest = Destination::udp(Host::Ip("127.0.0.1".parse().unwrap()), 443);
        let limiter = NodeLimiter::new(&LimitConfig::default());
        let mut q = QuicSingle::default();
        let pkts = initials("chrome", 61);
        assert!(matches!(q.feed(&pkts[0], &dest, &limiter, &cfg).await, QuicSingleStep::Flush { to: None, .. }));
        limiter.update_rules(&NodeRules { regexp: vec![r"cloudflare-ech\.com$".into()], ..NodeRules::default() });
        let mut q = QuicSingle::default();
        let pkts = initials("real_ech", 62);
        assert!(matches!(q.feed(&pkts[0], &dest, &limiter, &cfg).await, QuicSingleStep::Drop(Some(_))));
    }

    #[tokio::test]
    async fn fragmented_and_retransmitted_blocked_quic_never_bypasses() {
        use r2bx_common::config::LimitConfig;
        use r2bx_common::types::NodeRules;
        let hs = crate::quic_sniff::test_fixture_hello("safari");

        // 1. 2-byte CRYPTO prefix [0x01, 0x00] followed by blocked SNI must not bypass.
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"(^|\.)netflix\.com$".into()]).await;
        let pkts = crate::quic_sniff::test_initials_from_hello(&hs, &[2], [91; 8]);
        feed_all(&mut router, &dest, &pkts, &limiter).await;
        assert!(received(&server, 1).await.is_empty(), "2-byte prefix bypassed block rule");
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        router.shutdown().await;

        // 2. Retransmitting an incomplete Initial > MAX_PACKETS times must not bypass (Pending).
        let cut = hs.windows(15).position(|w| w == b"www.netflix.com").unwrap() + 15;
        let partial = crate::quic_sniff::test_initials_from_hello(&hs, &[cut], [92; 8]);
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"(^|\.)netflix\.com$".into()]).await;
        for _ in 0..8 {
            feed_all(&mut router, &dest, &partial[..1], &limiter).await;
        }
        feed_all(&mut router, &dest, &partial[1..], &limiter).await;
        assert!(received(&server, 1).await.is_empty(), "MAX_PACKETS bypassed Pending block rule");
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        router.shutdown().await;

        // 3. Same 7+ partial packets on QuicSingle must drop, never flush through.
        let cfg = DialConfig::default();
        let limiter = NodeLimiter::new(&LimitConfig::default());
        limiter.update_rules(&NodeRules { regexp: vec![r"(^|\.)netflix\.com$".into()], ..NodeRules::default() });
        let mut q = QuicSingle::default();
        let mut dropped = false;
        for _ in 0..8 {
            match q.feed(&partial[0], &dest, &limiter, &cfg).await {
                QuicSingleStep::Hold => {}
                QuicSingleStep::Drop(_) => {
                    dropped = true;
                    break;
                }
                QuicSingleStep::Flush { .. } => panic!("QuicSingle flushed blocked partial flow"),
            }
        }
        assert!(dropped, "QuicSingle must drop blocked/incomplete flow");
    }

    #[tokio::test]
    async fn held_buffers_are_bounded_and_expired_pending_slots_reclaim() {
        // 1. Flooding 0-RTT packets during Pending must hit the held cap and drop, never buffer unbounded.
        let (mut router, mut rx, server, dest, limiter) = ech_router(Vec::new()).await;
        let partial = initials_sni_in_second("firefox", b"www.netflix.com", 93);
        feed_all(&mut router, &dest, &partial[..1], &limiter).await;
        for _ in 0..40 {
            feed_all(&mut router, &dest, &[zero_rtt(93)], &limiter).await;
        }
        assert!(received(&server, 1).await.is_empty());
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some(), "cap overflow sends VN");
        router.shutdown().await;

        // 2. 64 abandoned Pending flows must be reclaimed after QUIC_SNIFF_WAIT instead of jamming QUIC forever.
        let (mut router, _rx, server, dest, limiter) = ech_router(Vec::new()).await;
        for i in 0..MAX_QUIC_FLOWS {
            let fake = Destination::udp(Host::Ip(Ipv4Addr::new(198, 51, 100, (i + 1) as u8).into()), dest.port);
            feed_all(&mut router, &fake, &partial[..1], &limiter).await;
        }
        tokio::time::sleep(QUIC_SNIFF_WAIT + Duration::from_millis(50)).await;
        let live = initials("chrome", 94);
        feed_all(&mut router, &dest, &live, &limiter).await;
        assert_eq!(received(&server, live.len()).await, live, "expired Pending slots must be reclaimed");
        router.shutdown().await;
    }

    #[tokio::test]
    async fn denied_connection_does_not_blackhole_live_connection_on_same_ip() {
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        // 1. Live connection C1 settles as AsIs.
        let c1 = initials("chrome", 101);
        feed_all(&mut router, &dest, &c1, &limiter).await;
        assert_eq!(received(&server, c1.len()).await, c1);
        // 2. Visit MAX_QUIC_FLOWS other IPs so `dest`'s AsIs entry is evicted from `self.quic`.
        for i in 0..MAX_QUIC_FLOWS {
            let other = Destination::udp(Host::Ip(Ipv4Addr::new(198, 51, 101, (i + 1) as u8).into()), dest.port);
            feed_all(&mut router, &other, &initials("chrome", 102), &limiter).await;
        }
        // 3. A blocked connection C2 arrives to `dest` and is rejected.
        let c2 = initials("real_ech", 103);
        feed_all(&mut router, &dest, &c2, &limiter).await;
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        // 4. C1's established short-header (1-RTT) data packets must still flow!
        let short = b"\x40live-download-data".to_vec();
        feed_all(&mut router, &dest, std::slice::from_ref(&short), &limiter).await;
        assert_eq!(received(&server, 1).await, vec![short], "live 1-RTT connection was blackholed");
        router.shutdown().await;
    }

    #[tokio::test]
    async fn full_quic_conns_still_blocks_0rtt_of_denied_connection() {
        let (mut router, mut rx, server, dest, limiter) = ech_router(vec![r"cloudflare-ech\.com$".into()]).await;
        // Settle `dest` and fill `quic_conns` with MAX_QUIC_CONNS fresh Pass verdicts.
        let first = initials("chrome", 111);
        feed_all(&mut router, &dest, &first, &limiter).await;
        assert_eq!(received(&server, first.len()).await, first);
        let base_hs = crate::quic_sniff::test_fixture_hello("chrome");
        for i in 0..MAX_QUIC_CONNS {
            let mut id = [0u8; 8];
            id[..2].copy_from_slice(&(i as u16).to_be_bytes());
            id[7] = 0xee;
            let p = crate::quic_sniff::test_initials_from_hello(&base_hs, &[], id);
            feed_all(&mut router, &dest, &p, &limiter).await;
        }
        // Drain server packets from the Pass fill.
        let mut buf = [0u8; 2048];
        while tokio::time::timeout(Duration::from_millis(50), server.recv_from(&mut buf)).await.is_ok() {}
        // Now a blocked connection arrives while `quic_conns` is full, followed by its 0-RTT data.
        let blocked = initials("real_ech", 112);
        feed_all(&mut router, &dest, &blocked, &limiter).await;
        feed_all(&mut router, &dest, &[zero_rtt(112)], &limiter).await;
        assert!(received(&server, 1).await.is_empty(), "blocked 0-RTT leaked when quic_conns was full");
        assert!(tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().is_some());
        router.shutdown().await;
    }
}

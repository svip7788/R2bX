use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use r2bx_common::addr::{Destination, Host};
use r2bx_common::outbound::ParsedOutbound;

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
}

impl Default for DialConfig {
    fn default() -> Self {
        Self {
            send_ip: None,
            dns_strategy: DnsStrategy::ForceIPv4,
            block_private: false,
        }
    }
}

/// Resolve a user-supplied `Destination`, applying the node's DNS strategy and
/// its internal-address policy. The check runs on the *resolved* address, so a
/// public name pointing at 127.0.0.1 / 169.254.169.254 is refused too.
pub async fn resolve_dest(dest: &Destination, cfg: &DialConfig) -> Result<SocketAddr> {
    let addr = resolve_with(dest, cfg.dns_strategy).await?;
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

/// Dial TCP to `dest`, optionally routed through a `ParsedOutbound` (bind:IP / socks5 / http).
pub async fn dial_tcp(
    dest: &Destination,
    cfg: &DialConfig,
    override_outbound: Option<&ParsedOutbound>,
) -> Result<TcpStream> {
    match override_outbound {
        None | Some(ParsedOutbound::Ref(_)) => {
            let target = resolve_dest(dest, cfg).await?;
            dial_tcp_addr(target, cfg.send_ip).await
        }
        Some(ParsedOutbound::BindIp(ip)) => {
            let strat = if ip.is_ipv6() {
                DnsStrategy::ForceIPv6
            } else {
                DnsStrategy::ForceIPv4
            };
            let bound = DialConfig {
                send_ip: Some(*ip),
                dns_strategy: strat,
                block_private: cfg.block_private,
            };
            let target = resolve_dest(dest, &bound).await?;
            dial_tcp_addr(target, bound.send_ip).await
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
        Some(ParsedOutbound::Shadowsocks { .. }) => {
            bail!("shadowsocks relay outbound is not yet implemented in rust core")
        }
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
    let stream = tokio::time::timeout(DIAL_TIMEOUT, socket.connect(target))
        .await
        .map_err(|_| anyhow!("dial {target} timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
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
    Ok(OutUdp { sock, v6 })
}

/// Outbound UDP socket that remembers its address family, so sending a packet
/// does not need a `getsockname` syscall to decide on IPv4-mapped addressing.
pub struct OutUdp {
    sock: UdpSocket,
    v6: bool,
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
}

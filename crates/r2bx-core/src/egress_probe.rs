//! Admin "检测" for a dedicated-IP egress (panel `user_egress` outbound).
//!
//! Tests the exit from this machine in stages, so the panel can tell where a
//! user's "timeout" comes from:
//! - `proxy`: this machine → the proxy server (plain TCP connect). For a
//!   `bind:IP` exit: whether the IP is configured on this machine.
//! - `tunnel`: through the exit to a public "what is my IP" page over HTTP —
//!   covers the proxy handshake / auth, the proxy reaching the internet, and
//!   which IP the internet sees (`exit_ip`).
//! - `udp`: a DNS query through the exit (SOCKS5 UDP ASSOCIATE, Shadowsocks
//!   UDP, bound socket). Games, voice and QUIC need it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;

use r2bx_common::addr::{Destination, Host};
use r2bx_common::outbound::{parse_outbound, ParsedOutbound};

use crate::outbound::{dial_direct_tcp, dial_tcp, DialConfig, DnsStrategy, OutUdpTransport};

const PROXY_TIMEOUT: Duration = Duration::from_secs(6);
/// One "what is my IP" attempt through the exit: handshake + request + reply.
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(12);
const UDP_SETUP_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_REPLY_TIMEOUT: Duration = Duration::from_secs(4);

/// Result of one stage. `ms` is how long it took, failed or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    pub ok: bool,
    pub ms: u64,
    pub error: Option<String>,
}

impl Stage {
    fn ok(start: Instant) -> Self {
        Self { ok: true, ms: elapsed_ms(start), error: None }
    }

    fn fail(start: Instant, e: impl std::fmt::Display) -> Self {
        Self { ok: false, ms: elapsed_ms(start), error: Some(e.to_string()) }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeReport {
    /// `socks5` / `http` / `ss` / `bind`
    pub kind: &'static str,
    /// Proxy `host:port`, or the bound IP.
    pub server: String,
    pub proxy: Stage,
    /// `None`: skipped because `proxy` failed.
    pub tunnel: Option<Stage>,
    /// The address the internet sees through this exit.
    pub exit_ip: Option<String>,
    /// `None`: skipped because `proxy` failed.
    pub udp: Option<Stage>,
}

/// Where the probe goes; tests point it at local servers.
#[derive(Debug, Clone)]
pub struct ProbeTargets {
    /// `(host, port, path)` of pages answering with the caller's IP in the body.
    pub http_v4: Vec<(String, u16, String)>,
    pub http_v6: Vec<(String, u16, String)>,
    pub dns_v4: Vec<SocketAddr>,
    pub dns_v6: Vec<SocketAddr>,
}

impl Default for ProbeTargets {
    fn default() -> Self {
        let page = |h: &str, p: &str| (h.to_string(), 80, p.to_string());
        Self {
            http_v4: vec![page("api.ipify.org", "/"), page("ipv4.icanhazip.com", "/")],
            http_v6: vec![page("api6.ipify.org", "/"), page("ipv6.icanhazip.com", "/")],
            dns_v4: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            ],
            dns_v6: vec![
                SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)), 53),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)), 53),
            ],
        }
    }
}

/// Probe the panel outbound `raw` (`socks5://…`, `http://…`, `ss://…`,
/// `bind:IP`, JSON). `Err` only when it cannot be parsed.
pub async fn probe(raw: &str) -> Result<ProbeReport> {
    probe_with(raw, &ProbeTargets::default()).await
}

pub async fn probe_with(raw: &str, targets: &ProbeTargets) -> Result<ProbeReport> {
    let ob = parse_outbound(raw)?;
    let cfg = DialConfig::default();
    let (kind, server, v6) = match &ob {
        ParsedOutbound::Socks5 { server, port, .. } => ("socks5", host_port(server, *port), false),
        ParsedOutbound::Http { server, port, .. } => ("http", host_port(server, *port), false),
        ParsedOutbound::Shadowsocks { server, port, .. } => ("ss", host_port(server, *port), false),
        ParsedOutbound::BindIp(ip) => ("bind", ip.to_string(), ip.is_ipv6()),
        ParsedOutbound::Invalid(r) => bail!("unusable outbound: {r}"),
        ParsedOutbound::Dns(_) => bail!("not an exit"),
    };

    let proxy = check_proxy(&ob).await;
    if !proxy.ok {
        return Ok(ProbeReport { kind, server, proxy, tunnel: None, exit_ip: None, udp: None });
    }

    let (pages, dns) = if v6 {
        (&targets.http_v6, &targets.dns_v6)
    } else {
        (&targets.http_v4, &targets.dns_v4)
    };
    let ((tunnel, exit_ip), udp) = tokio::join!(check_tunnel(&ob, &cfg, pages), check_udp(&ob, &cfg, dns));
    Ok(ProbeReport { kind, server, proxy, tunnel: Some(tunnel), exit_ip, udp: Some(udp) })
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// This machine → proxy server, or the bind IP being local.
async fn check_proxy(ob: &ParsedOutbound) -> Stage {
    let start = Instant::now();
    let (server, port) = match ob {
        ParsedOutbound::Socks5 { server, port, .. }
        | ParsedOutbound::Http { server, port, .. }
        | ParsedOutbound::Shadowsocks { server, port, .. } => (server, *port),
        ParsedOutbound::BindIp(ip) => {
            let socket = if ip.is_ipv6() { TcpSocket::new_v6() } else { TcpSocket::new_v4() };
            return match socket.and_then(|s| s.bind(SocketAddr::new(*ip, 0))) {
                Ok(()) => Stage::ok(start),
                Err(e) => Stage::fail(start, format!("bind {ip}: {e}")),
            };
        }
        _ => return Stage::fail(start, "not an exit"),
    };
    let dest = Destination::tcp(Host::Domain(server.clone()), port);
    match tokio::time::timeout(PROXY_TIMEOUT, dial_direct_tcp(&dest, None, DnsStrategy::AsIs)).await {
        Ok(Ok(_)) => Stage::ok(start),
        Ok(Err(e)) => Stage::fail(start, format!("{e:#}")),
        Err(_) => Stage::fail(start, format!("dial {} timed out", host_port(server, port))),
    }
}

/// Fetch a "what is my IP" page through the exit; the first page that answers wins.
async fn check_tunnel(
    ob: &ParsedOutbound,
    cfg: &DialConfig,
    pages: &[(String, u16, String)],
) -> (Stage, Option<String>) {
    let mut last = None;
    for (host, port, path) in pages {
        let start = Instant::now();
        match tokio::time::timeout(TUNNEL_TIMEOUT, fetch_ip(ob, cfg, host, *port, path)).await {
            Ok(Ok(ip)) => return (Stage::ok(start), Some(ip)),
            Ok(Err(e)) => {
                let msg = format!("{e:#}");
                // The proxy itself said no: another page will not help.
                let fatal = msg.contains("auth") || msg.contains("407");
                last = Some(Stage::fail(start, msg));
                if fatal {
                    break;
                }
            }
            Err(_) => last = Some(Stage::fail(start, format!("{host}:{port} via exit timed out"))),
        }
    }
    (last.unwrap_or_else(|| Stage::fail(Instant::now(), "no test page")), None)
}

async fn fetch_ip(ob: &ParsedOutbound, cfg: &DialConfig, host: &str, port: u16, path: &str) -> Result<String> {
    let dest = Destination::tcp(Host::Domain(host.to_string()), port);
    let mut stream = dial_tcp(&dest, cfg, Some(ob)).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        // Stop early only once the reply is whole: a body cut mid-address
        // ("203.0.113.9" of "203.0.113.95") would still parse as an IP.
        if resp.len() >= 16 * 1024 || (reply_complete(&resp) && ip_in_reply(&resp).is_some()) {
            break;
        }
    }
    if resp.is_empty() {
        bail!("{host}: connection closed with no reply");
    }
    let text = String::from_utf8_lossy(&resp);
    let status = text.lines().next().unwrap_or("").trim().to_string();
    if !status.starts_with("HTTP/") {
        bail!("{host}: not an HTTP reply");
    }
    if !status.split_whitespace().nth(1).is_some_and(|c| c.starts_with('2')) {
        bail!("{host}: {status}");
    }
    ip_in_reply(&resp).ok_or_else(|| anyhow!("{host}: no IP in the reply"))
}

/// Whether the whole body has arrived: `Content-Length` bytes, the last chunk
/// of a chunked body, or (no length given) a body ending at a line break.
fn reply_complete(resp: &[u8]) -> bool {
    let Some(at) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&resp[..at]).to_ascii_lowercase();
    let body = &resp[at + 4..];
    let header = |name: &str| {
        head.lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == name).map(|(_, v)| v.trim().to_string()))
    };
    if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        return body.len() >= len;
    }
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return body.ends_with(b"0\r\n\r\n");
    }
    body.ends_with(b"\n")
}

/// The first IP address in the body of a complete enough HTTP reply.
fn ip_in_reply(resp: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(resp).ok()?;
    let (_, body) = text.split_once("\r\n\r\n")?;
    body.split(|c: char| c.is_whitespace() || c == '"' || c == ',' || c == '<' || c == '>')
        .find_map(|t| t.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
}

/// A DNS query (`example.com A`) through the exit's UDP path.
async fn check_udp(ob: &ParsedOutbound, cfg: &DialConfig, servers: &[SocketAddr]) -> Stage {
    let start = Instant::now();
    let transport = match tokio::time::timeout(UDP_SETUP_TIMEOUT, OutUdpTransport::bind_for(Some(ob), cfg)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Stage::fail(start, format!("{e:#}")),
        Err(_) => return Stage::fail(start, "udp setup timed out"),
    };
    let mut last = String::from("no DNS server");
    for (i, server) in servers.iter().enumerate() {
        let id = 0x5a00 | i as u16;
        let query = dns_query(id);
        let dest = Destination::udp(Host::Ip(server.ip()), server.port());
        if let Err(e) = transport.send_dest(&dest, &query).await {
            last = format!("send to {server}: {e:#}");
            continue;
        }
        let mut buf = [0u8; 1500];
        let got = tokio::time::timeout(UDP_REPLY_TIMEOUT, async {
            loop {
                let (_, n) = transport.recv_dest(&mut buf).await?;
                if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == id {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        })
        .await;
        match got {
            Ok(Ok(())) => return Stage::ok(start),
            Ok(Err(e)) => last = format!("recv from {server}: {e:#}"),
            Err(_) => last = format!("no UDP reply from {server}"),
        }
    }
    Stage::fail(start, last)
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // root, A, IN
    q
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::copy_bidirectional;
    use tokio::net::{TcpListener, UdpSocket};

    /// Local page answering `ip` to any request.
    async fn ip_page(ip: &'static str) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = format!("{ip}\n");
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        addr
    }

    /// Minimal SOCKS5 server (user/pass `u`/`p`, CONNECT only) forwarding to `real`.
    async fn socks5(real: SocketAddr) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    s.read_exact(&mut hdr).await?;
                    let mut methods = vec![0u8; hdr[1] as usize];
                    s.read_exact(&mut methods).await?;
                    s.write_all(&[5, 2]).await?;
                    let mut v = [0u8; 2];
                    s.read_exact(&mut v).await?;
                    let mut user = vec![0u8; v[1] as usize];
                    s.read_exact(&mut user).await?;
                    let plen = s.read_u8().await? as usize;
                    let mut pass = vec![0u8; plen];
                    s.read_exact(&mut pass).await?;
                    if user != b"u" || pass != b"p" {
                        s.write_all(&[1, 1]).await?;
                        return Ok::<_, std::io::Error>(());
                    }
                    s.write_all(&[1, 0]).await?;
                    let mut req = [0u8; 4];
                    s.read_exact(&mut req).await?;
                    if req[1] != 1 {
                        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                        return Ok(());
                    }
                    match req[3] {
                        1 => {
                            let mut a = [0u8; 6];
                            s.read_exact(&mut a).await?;
                        }
                        3 => {
                            let n = s.read_u8().await? as usize;
                            let mut a = vec![0u8; n + 2];
                            s.read_exact(&mut a).await?;
                        }
                        _ => return Ok(()),
                    }
                    let mut up = tokio::net::TcpStream::connect(real).await?;
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    copy_bidirectional(&mut s, &mut up).await?;
                    Ok(())
                });
            }
        });
        addr
    }

    fn targets(page: SocketAddr, dns: SocketAddr) -> ProbeTargets {
        let p = vec![("test.invalid".to_string(), page.port(), "/".to_string())];
        ProbeTargets { http_v4: p.clone(), http_v6: p, dns_v4: vec![dns], dns_v6: vec![dns] }
    }

    /// Unanswered UDP port: the UDP stage is not the point of these tests.
    async fn silent_dns() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    #[test]
    fn waits_for_the_whole_reply() {
        assert!(!reply_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0.113.9"));
        assert!(reply_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0.113.95"));
        assert!(!reply_complete(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n2001:db8::1"));
        assert!(reply_complete(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n2001:db8::1\r\n0\r\n\r\n"));
        assert!(!reply_complete(b"HTTP/1.1 200 OK\r\n\r\n203.0.113.9"));
        assert!(reply_complete(b"HTTP/1.1 200 OK\r\n\r\n203.0.113.95\n"));
        assert!(!reply_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 3"));
    }

    #[test]
    fn finds_the_ip_in_replies() {
        assert_eq!(ip_in_reply(b"HTTP/1.1 200 OK\r\n\r\n203.0.113.9\n").as_deref(), Some("203.0.113.9"));
        assert_eq!(ip_in_reply(b"HTTP/1.1 200 OK\r\n\r\nc\r\n2001:db8::1\r\n0\r\n\r\n").as_deref(), Some("2001:db8::1"));
        assert_eq!(ip_in_reply(b"HTTP/1.1 200 OK\r\n\r\n{\"ip\":\"198.51.100.7\"}").as_deref(), Some("198.51.100.7"));
        assert_eq!(ip_in_reply(b"HTTP/1.1 200 OK\r\nX: 1.2.3.4\r\n"), None);
    }

    #[tokio::test]
    async fn healthy_socks5_exit_reports_the_exit_ip() {
        // The page is asked for by name; the test proxy forwards every CONNECT to it.
        let page = ip_page("203.0.113.9").await;
        let proxy = socks5(page).await;
        let (_dns, dns) = silent_dns().await;
        let raw = format!("socks5://u:p@127.0.0.1:{}", proxy.port());
        let r = probe_with(&raw, &targets(page, dns)).await.unwrap();
        assert_eq!(r.kind, "socks5");
        assert!(r.proxy.ok, "{:?}", r.proxy);
        let tunnel = r.tunnel.unwrap();
        assert!(tunnel.ok, "{tunnel:?}");
        assert_eq!(r.exit_ip.as_deref(), Some("203.0.113.9"));
        assert!(!r.udp.unwrap().ok, "the test server has no UDP ASSOCIATE");
    }

    #[tokio::test]
    async fn wrong_password_fails_the_tunnel_not_the_proxy() {
        let page = ip_page("203.0.113.9").await;
        let proxy = socks5(page).await;
        let (_dns, dns) = silent_dns().await;
        let raw = format!("socks5://u:wrong@127.0.0.1:{}", proxy.port());
        let r = probe_with(&raw, &targets(page, dns)).await.unwrap();
        assert!(r.proxy.ok);
        let tunnel = r.tunnel.unwrap();
        assert!(!tunnel.ok);
        assert!(tunnel.error.unwrap().contains("auth rejected"));
        assert_eq!(r.exit_ip, None);
    }

    #[tokio::test]
    async fn unreachable_proxy_skips_the_rest() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let r = probe(&format!("socks5://u:p@127.0.0.1:{port}")).await.unwrap();
        assert!(!r.proxy.ok);
        assert!(r.proxy.error.is_some());
        assert!(r.tunnel.is_none() && r.udp.is_none());
    }

    #[tokio::test]
    async fn bind_ip_missing_from_this_machine() {
        let r = probe("bind:192.0.2.123").await.unwrap();
        assert_eq!(r.kind, "bind");
        assert!(!r.proxy.ok);
        assert!(r.proxy.error.unwrap().contains("192.0.2.123"));
    }

    #[tokio::test]
    async fn bind_ip_answers_udp_dns() {
        let page = ip_page("127.0.0.1").await;
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = dns.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                let _ = dns.send_to(&reply, from).await;
            }
        });
        let mut t = targets(page, dns_addr);
        t.http_v4 = vec![("127.0.0.1".to_string(), page.port(), "/".to_string())];
        let r = probe_with("bind:127.0.0.1", &t).await.unwrap();
        assert!(r.proxy.ok, "{:?}", r.proxy);
        assert!(r.tunnel.unwrap().ok);
        assert_eq!(r.exit_ip.as_deref(), Some("127.0.0.1"));
        assert!(r.udp.unwrap().ok);
    }

    #[tokio::test]
    async fn unparsable_outbound_is_an_error() {
        assert!(probe("nonsense").await.is_err());
    }
}

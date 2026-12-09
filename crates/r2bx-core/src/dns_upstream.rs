//! Upstream resolvers for panel `dns` routes (路由管理 → 指定 DNS), the same
//! server syntax as V2bX-pro `common/resolver`:
//!
//! - `https://host[:port]/path` (DoH; `https+local://` is a synonym, path defaults to `/dns-query`)
//! - `tls://host[:853]` (DoT)
//! - `tcp://host[:53]`
//! - `udp://host[:53]`, `host[:53]` or a bare IP
//!
//! Answers are cached per server and name (TTL clamped to 30s..10min, failures
//! for 30s). Only used when the node operator enabled `AllowCustomDNS`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::outbound::DnsStrategy;

const TIMEOUT: Duration = Duration::from_secs(5);
const MIN_TTL: u32 = 30;
const MAX_TTL: u32 = 600;
const NEGATIVE_TTL: Duration = Duration::from_secs(30);
const MAX_ENTRIES: usize = 20_000;
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Transport {
    Udp { host: String, port: u16 },
    Tcp { host: String, port: u16 },
    Tls { host: String, port: u16 },
    Https { url: String },
}

type Answer = Result<Arc<[IpAddr]>, Arc<str>>;
/// (name, qtype) -> (answer, expiry)
type Cache = FxHashMap<(Box<str>, u16), (Answer, Instant)>;

struct Upstream {
    transport: Transport,
    cache: Mutex<Cache>,
}

static POOL: LazyLock<Mutex<FxHashMap<String, Arc<Upstream>>>> =
    LazyLock::new(|| Mutex::new(FxHashMap::default()));

static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .build()
        .expect("build DoH client")
});

/// Check that `server` is a usable upstream (for logging bad panel rules).
pub fn validate(server: &str) -> Result<()> {
    parse(server).map(|_| ())
}

/// Resolve `domain` through `server`, honouring the node's DNS strategy.
pub async fn resolve(server: &str, domain: &str, strategy: DnsStrategy) -> Result<Arc<[IpAddr]>> {
    let up = upstream(server)?;
    let name = domain.trim_end_matches('.').to_ascii_lowercase();
    let order: &[u16] = match strategy {
        DnsStrategy::ForceIPv4 => &[QTYPE_A],
        DnsStrategy::ForceIPv6 => &[QTYPE_AAAA],
        DnsStrategy::UseIPv4 | DnsStrategy::AsIs => &[QTYPE_A, QTYPE_AAAA],
    };
    let mut last_err = None;
    for &qtype in order {
        match up.lookup(&name, qtype).await {
            Ok(ips) => return Ok(ips),
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow!(
        "{}",
        last_err.unwrap_or_else(|| Arc::from("no answer"))
    ))
}

fn upstream(server: &str) -> Result<Arc<Upstream>> {
    let key = server.trim().to_string();
    let mut pool = POOL.lock();
    if let Some(u) = pool.get(&key) {
        return Ok(u.clone());
    }
    let u = Arc::new(Upstream {
        transport: parse(&key)?,
        cache: Mutex::new(FxHashMap::default()),
    });
    if pool.len() >= 256 {
        pool.clear();
    }
    pool.insert(key, u.clone());
    Ok(u)
}

fn parse(server: &str) -> Result<Transport> {
    let s = server.trim();
    if s.is_empty() {
        bail!("empty DNS server");
    }
    let (scheme, rest) = match s.split_once("://") {
        Some((a, b)) => (a.to_ascii_lowercase(), b),
        None => ("udp".to_string(), s),
    };
    if scheme == "https" || scheme == "https+local" {
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if hostport.is_empty() {
            bail!("DoH server {s:?} has no host");
        }
        let path = if path.is_empty() || path == "/" {
            "/dns-query"
        } else {
            path
        };
        let url = format!("https://{hostport}{path}");
        reqwest::Url::parse(&url).with_context(|| format!("invalid DoH url {url:?}"))?;
        return Ok(Transport::Https { url });
    }
    let default_port = if scheme == "tls" { 853 } else { 53 };
    let (host, port) = split_host_port(rest.trim_end_matches('/'), default_port)?;
    Ok(match scheme.as_str() {
        "udp" => Transport::Udp { host, port },
        "tcp" | "tcp+local" => Transport::Tcp { host, port },
        "tls" => Transport::Tls { host, port },
        other => bail!("unsupported DNS scheme {other:?}"),
    })
}

fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16)> {
    if s.is_empty() {
        bail!("DNS server has no host");
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("bad IPv6 address {s:?}"))?;
        let ip: Ipv6Addr = ip.parse().map_err(|_| anyhow!("bad IPv6 address {s:?}"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| anyhow!("bad port in {s:?}"))?,
            None if tail.is_empty() => default_port,
            None => bail!("bad DNS server {s:?}"),
        };
        return Ok((ip.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| anyhow!("bad port in {s:?}"))?;
            if h.is_empty() || port == 0 {
                bail!("bad DNS server {s:?}");
            }
            Ok((h.to_string(), port))
        }
        None => Ok((s.to_string(), default_port)),
    }
}

impl Upstream {
    async fn lookup(&self, name: &str, qtype: u16) -> Answer {
        let key = (Box::<str>::from(name), qtype);
        let now = Instant::now();
        if let Some((a, exp)) = self.cache.lock().get(&key)
            && *exp > now
        {
            return a.clone();
        }
        let res = tokio::time::timeout(TIMEOUT, self.query(name, qtype))
            .await
            .unwrap_or_else(|_| Err(anyhow!("timed out")));
        let (answer, ttl) = match res {
            Ok((ips, ttl)) if !ips.is_empty() => (
                Ok(Arc::<[IpAddr]>::from(ips)),
                Duration::from_secs(ttl.clamp(MIN_TTL, MAX_TTL) as u64),
            ),
            Ok(_) => (
                Err(Arc::from(format!("no records for {name}"))),
                NEGATIVE_TTL,
            ),
            Err(e) => (
                Err(Arc::from(format!(
                    "resolve {name} via {:?}: {e:#}",
                    self.transport
                ))),
                NEGATIVE_TTL,
            ),
        };
        let mut cache = self.cache.lock();
        if cache.len() >= MAX_ENTRIES {
            cache.retain(|_, (_, exp)| *exp > now);
            if cache.len() >= MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (answer.clone(), Instant::now() + ttl));
        answer
    }

    async fn query(&self, name: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32)> {
        let id: u16 = rand::random();
        let msg = build_query(id, name, qtype)?;
        match &self.transport {
            Transport::Udp { host, port } => {
                let addr = server_addr(host, *port).await?;
                let resp = query_udp(addr, &msg).await?;
                if resp.len() > 2 && resp[2] & 0x02 != 0 {
                    // Truncated: retry over TCP as resolvers do.
                    let resp = query_tcp_stream(TcpStream::connect(addr).await?, &msg).await?;
                    return parse_response(&resp, id, qtype);
                }
                parse_response(&resp, id, qtype)
            }
            Transport::Tcp { host, port } => {
                let addr = server_addr(host, *port).await?;
                let resp = query_tcp_stream(TcpStream::connect(addr).await?, &msg).await?;
                parse_response(&resp, id, qtype)
            }
            Transport::Tls { host, port } => {
                let addr = server_addr(host, *port).await?;
                let tcp = TcpStream::connect(addr).await?;
                let server_name = match host.parse::<IpAddr>() {
                    Ok(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
                    Err(_) => rustls::pki_types::ServerName::try_from(host.clone())
                        .map_err(|_| anyhow!("invalid DoT server name {host:?}"))?,
                };
                let tls = tls_connector().connect(server_name, tcp).await?;
                let resp = query_tcp_stream(tls, &msg).await?;
                parse_response(&resp, id, qtype)
            }
            Transport::Https { url } => {
                // RFC 8484 recommends id 0 for cacheability.
                let msg = build_query(0, name, qtype)?;
                let resp = HTTP
                    .post(url)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(msg)
                    .send()
                    .await
                    .map_err(reqwest::Error::without_url)?;
                if !resp.status().is_success() {
                    bail!("DoH status {}", resp.status());
                }
                let body = resp.bytes().await.map_err(reqwest::Error::without_url)?;
                parse_response(&body, 0, qtype)
            }
        }
    }
}

async fn server_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let ips = crate::dns::resolve(host)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let ip = ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| ips.first())
        .copied()
        .ok_or_else(|| anyhow!("no address for DNS server {host}"))?;
    Ok(SocketAddr::new(ip, port))
}

fn tls_connector() -> tokio_rustls::TlsConnector {
    static CFG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Arc::new(cfg)
    });
    tokio_rustls::TlsConnector::from(CFG.clone())
}

async fn query_udp(addr: SocketAddr, msg: &[u8]) -> Result<Vec<u8>> {
    let bind: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(addr).await?;
    sock.send(msg).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await?;
        // Ignore stray datagrams with another id.
        if n >= 2 && buf[..2] == msg[..2] {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn query_tcp_stream<S>(mut s: S, msg: &[u8]) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut framed = Vec::with_capacity(msg.len() + 2);
    framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    framed.extend_from_slice(msg);
    s.write_all(&framed).await?;
    s.flush().await?;
    let len = s.read_u16().await? as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut m = Vec::with_capacity(18 + name.len());
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    m.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            bail!("DNS label too long in {name:?}");
        }
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    if m.len() > 12 + 255 {
        bail!("DNS name too long: {name:?}");
    }
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(m)
}

/// Addresses of type `qtype` in the answer section and their smallest TTL.
fn parse_response(m: &[u8], id: u16, qtype: u16) -> Result<(Vec<IpAddr>, u32)> {
    if m.len() < 12 {
        bail!("short DNS response");
    }
    if u16::from_be_bytes([m[0], m[1]]) != id {
        bail!("DNS response id mismatch");
    }
    if m[2] & 0x80 == 0 {
        bail!("not a DNS response");
    }
    let rcode = m[3] & 0x0f;
    if rcode != 0 {
        bail!("DNS rcode {rcode}");
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(m, pos)?;
        pos = pos
            .checked_add(4)
            .filter(|&p| p <= m.len())
            .ok_or_else(|| anyhow!("truncated question"))?;
    }
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..an {
        pos = skip_name(m, pos)?;
        if pos + 10 > m.len() {
            bail!("truncated answer");
        }
        let rtype = u16::from_be_bytes([m[pos], m[pos + 1]]);
        let rttl = u32::from_be_bytes([m[pos + 4], m[pos + 5], m[pos + 6], m[pos + 7]]);
        let rdlen = u16::from_be_bytes([m[pos + 8], m[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > m.len() {
            bail!("truncated rdata");
        }
        let rd = &m[pos..pos + rdlen];
        match (rtype, rdlen) {
            (QTYPE_A, 4) if qtype == QTYPE_A => {
                ips.push(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])));
                ttl = ttl.min(rttl);
            }
            (QTYPE_AAAA, 16) if qtype == QTYPE_AAAA => {
                let b: [u8; 16] = rd.try_into().expect("16 bytes");
                ips.push(IpAddr::V6(Ipv6Addr::from(b)));
                ttl = ttl.min(rttl);
            }
            _ => {}
        }
        pos += rdlen;
    }
    Ok((ips, if ttl == u32::MAX { MIN_TTL } else { ttl }))
}

fn skip_name(m: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        let len = *m.get(pos).ok_or_else(|| anyhow!("truncated name"))? as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            // Compression pointer: two bytes, ends the name here.
            if pos + 2 > m.len() {
                bail!("truncated name pointer");
            }
            return Ok(pos + 2);
        }
        if len & 0xc0 != 0 {
            bail!("bad label type");
        }
        pos += 1 + len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_server_syntax() {
        assert_eq!(
            parse("8.8.8.8").unwrap(),
            Transport::Udp {
                host: "8.8.8.8".into(),
                port: 53
            }
        );
        assert_eq!(
            parse("1.1.1.1:5353").unwrap(),
            Transport::Udp {
                host: "1.1.1.1".into(),
                port: 5353
            }
        );
        assert_eq!(
            parse("udp://[2001:db8::1]:53").unwrap(),
            Transport::Udp {
                host: "2001:db8::1".into(),
                port: 53
            }
        );
        assert_eq!(
            parse("2001:db8::1").unwrap(),
            Transport::Udp {
                host: "2001:db8::1".into(),
                port: 53
            }
        );
        assert_eq!(
            parse("tcp://dns.example").unwrap(),
            Transport::Tcp {
                host: "dns.example".into(),
                port: 53
            }
        );
        assert_eq!(
            parse("tls://1.1.1.1").unwrap(),
            Transport::Tls {
                host: "1.1.1.1".into(),
                port: 853
            }
        );
        assert_eq!(
            parse("https://dns.google").unwrap(),
            Transport::Https {
                url: "https://dns.google/dns-query".into()
            }
        );
        assert_eq!(
            parse("https+local://1.1.1.1/dns-query").unwrap(),
            Transport::Https {
                url: "https://1.1.1.1/dns-query".into()
            }
        );
        assert!(parse("quic://x").is_err());
        assert!(parse("").is_err());
    }

    /// Answer for `q` with a CNAME (compressed) followed by two A records.
    fn fake_answer(q: &[u8]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[6..8].copy_from_slice(&3u16.to_be_bytes());
        // CNAME → "a.b" (uncompressed), ttl 300
        r.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 1, 44, 0, 5, 1, b'a', 1, b'b', 0]);
        // A 1.2.3.4 ttl 120, A 5.6.7.8 ttl 60 (names as pointers)
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 1, 2, 3, 4]);
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8]);
        r
    }

    #[test]
    fn builds_and_parses_messages() {
        let q = build_query(0x1234, "Example.COM.", QTYPE_A).unwrap();
        let r = fake_answer(&q);
        let (ips, ttl) = parse_response(&r, 0x1234, QTYPE_A).unwrap();
        assert_eq!(
            ips,
            vec![
                "1.2.3.4".parse::<IpAddr>().unwrap(),
                "5.6.7.8".parse().unwrap()
            ]
        );
        assert_eq!(ttl, 60);
        assert!(parse_response(&r, 0x9999, QTYPE_A).is_err());
        let (none, _) = parse_response(&r, 0x1234, QTYPE_AAAA).unwrap();
        assert!(none.is_empty());
        let mut nx = r.clone();
        nx[3] = 0x83;
        assert!(parse_response(&nx, 0x1234, QTYPE_A).is_err());
        assert!(parse_response(&r[..20], 0x1234, QTYPE_A).is_err());
    }

    #[tokio::test]
    async fn resolves_over_udp_and_tcp_and_caches() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static HITS: AtomicUsize = AtomicUsize::new(0);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                HITS.fetch_add(1, Ordering::SeqCst);
                udp.send_to(&fake_answer(&buf[..n]), from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tcp.accept().await.unwrap();
                tokio::spawn(async move {
                    let len = s.read_u16().await.unwrap() as usize;
                    let mut q = vec![0u8; len];
                    s.read_exact(&mut q).await.unwrap();
                    let r = fake_answer(&q);
                    s.write_all(&(r.len() as u16).to_be_bytes()).await.unwrap();
                    s.write_all(&r).await.unwrap();
                });
            }
        });
        let server = format!("udp://{addr}");
        let a = resolve(&server, "cached.example", DnsStrategy::ForceIPv4)
            .await
            .unwrap();
        assert_eq!(a.len(), 2);
        let b = resolve(&server, "CACHED.example.", DnsStrategy::ForceIPv4)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(HITS.load(Ordering::SeqCst), 1);
        let t = resolve(&format!("tcp://{addr}"), "x.example", DnsStrategy::UseIPv4)
            .await
            .unwrap();
        assert_eq!(t[0], "1.2.3.4".parse::<IpAddr>().unwrap());
        // IPv6 only: the fake server has no AAAA records.
        assert!(
            resolve(&server, "v6.example", DnsStrategy::ForceIPv6)
                .await
                .is_err()
        );
    }
}

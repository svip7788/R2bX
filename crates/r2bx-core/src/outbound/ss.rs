//! Shadowsocks client outbound (`ss://` relay / dedicated-exit), built on the
//! `shadowsocks` crate (shadowsocks-rust) for the AEAD and AEAD-2022 framing.
//!
//! TCP: every protocol relay in the core consumes a plain `tokio::net::TcpStream`
//! (`into_split`, `readable()` / `try_read` zero-buffer pumps). Instead of
//! threading a stream abstraction through all of them, the encrypted upstream is
//! bridged to a connected loopback `TcpStream` pair by one pump task per
//! connection. Relayed shadowsocks traffic is a small minority, so the extra hop
//! is an acceptable price for leaving the hot paths untouched.
//!
//! UDP: datagrams are encrypted / decrypted in place around an ordinary
//! `OutUdp` socket, so the transport offers the same
//! `send_dest` / `readable` / `try_recv_dest` / `recv_dest` contract as the
//! direct and SOCKS5 transports.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{self, ready, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, BytesMut};
use rand::{Rng, RngCore};
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::{CipherCategory, CipherKind};
use shadowsocks::relay::tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType};
use shadowsocks::relay::udprelay::crypto_io::{decrypt_server_payload, encrypt_client_payload};
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::Address;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use r2bx_common::addr::{is_internal_ip, normalize_ip, Destination, Host};
use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::outbound::SHADOWSOCKS_METHODS;

use super::{bind_udp, dial_direct_tcp, resolve_with, send_udp_to, DialConfig, DnsStrategy, OutUdp};
use crate::copy::Activity;

/// The bridge ends once neither direction moved a byte for this long. It is the
/// backstop for a peer that half-closed and then vanished: a fully closed
/// loopback end is otherwise only noticed on the next write.
const BRIDGE_IDLE: Duration = crate::copy::DEFAULT_CONN_IDLE;

/// One client context for the process: it holds the AEAD-2022 salt replay
/// filter, which must be shared across connections to be useful.
static CONTEXT: LazyLock<SharedContext> = LazyLock::new(|| Context::new_shared(ServerType::Local));

/// Build the shadowsocks server config for `method` / `password` (for
/// 2022-blake3-aes-*-gcm, `iPSK:uPSK` selects a user through the extensible
/// identity header). The address is irrelevant: the core dials the server itself.
pub(super) fn server_config(method: &str, password: &str) -> Result<ServerConfig> {
    if !SHADOWSOCKS_METHODS.contains(&method) {
        bail!("unsupported shadowsocks method {method:?}");
    }
    let kind = CipherKind::from_str(method)
        .map_err(|_| anyhow!("unsupported shadowsocks method {method:?}"))?;
    if password.contains(':')
        && !matches!(
            kind,
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
        )
        && kind.category() == CipherCategory::Aead2022
    {
        bail!("shadowsocks {method}: multi-user iPSK:uPSK passwords need 2022-blake3-aes-*-gcm");
    }
    let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    ServerConfig::new(unspecified, password, kind)
        .map_err(|e| anyhow!("invalid shadowsocks {method} key: {e}"))
}

/// The shadowsocks server as a dial target (IP literals skip the resolver).
pub(super) fn server_dest(server: &str, port: u16) -> Destination {
    let trimmed = server.trim_matches(|c| c == '[' || c == ']');
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => Destination::tcp(Host::Ip(normalize_ip(ip)), port),
        Err(_) => Destination::tcp(Host::Domain(server.to_string()), port),
    }
}

fn to_ss_address(dest: &Destination) -> Address {
    match &dest.host {
        Host::Ip(ip) => Address::SocketAddress(SocketAddr::new(*ip, dest.port)),
        Host::Domain(d) => Address::DomainNameAddress(d.clone(), dest.port),
    }
}

fn from_ss_address(addr: Address) -> Destination {
    match addr {
        Address::SocketAddress(sa) => Destination::udp(Host::Ip(normalize_ip(sa.ip())), sa.port()),
        Address::DomainNameAddress(d, port) => Destination::udp(Host::Domain(d), port),
    }
}

fn refuse_internal(dest: &Destination, cfg: &DialConfig) -> Result<()> {
    if cfg.block_private
        && let Host::Ip(ip) = dest.host
        && is_internal_ip(ip)
    {
        bail!("refusing to relay to internal address {ip}");
    }
    Ok(())
}

/// Encrypted Shadowsocks client stream wrapping `CryptoStream` directly so we
/// build the request header ourselves: `shadowsocks` 1.25's `ProxyClientStream`
/// rolls AEAD-2022 padding in `0..=900` on an empty first write, causing strict
/// SS2022 servers to reject 1/901 connections ("padding is 0").
struct SsTcpStream {
    stream: CryptoStream<TcpStream>,
    check_request_nonce: bool,
}

impl AsyncRead for SsTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read_decrypted(cx, &CONTEXT, buf))
            .map_err(io::Error::from)?;
        if self.check_request_nonce {
            if let Some(got) = self.stream.received_request_nonce() {
                if got != self.stream.sent_nonce() {
                    return Poll::Ready(Err(io::Error::other(
                        "received TCP response header with unmatched salt",
                    )));
                }
                self.check_request_nonce = false;
            } else if buf.filled().len() > before {
                return Poll::Ready(Err(io::Error::other("missing TCP response header salt")));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SsTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream)
            .poll_write_encrypted(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx).map_err(io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx).map_err(io::Error::from)
    }
}

fn request_header(method: CipherKind, addr: &Address) -> BytesMut {
    let mut buf = BytesMut::new();
    addr.write_to_buf(&mut buf);
    if method.is_aead_2022() {
        // SIP022 requires 1..=900 bytes of random padding when the first chunk has no payload.
        let mut rng = rand::thread_rng();
        let pad_len: u16 = rng.gen_range(1..=900);
        buf.put_u16(pad_len);
        let start = buf.len();
        buf.resize(start + pad_len as usize, 0);
        rng.fill_bytes(&mut buf[start..]);
    }
    buf
}

/// Connect to `dest` through the shadowsocks server and return the local end of
/// a loopback pair whose other end is pumped to / from the encrypted stream.
/// The caller bounds this with the proxy handshake timeout.
pub(super) async fn dial_tcp(
    server: &str,
    port: u16,
    method: &str,
    password: &str,
    dest: &Destination,
    cfg: &DialConfig,
) -> Result<TcpStream> {
    refuse_internal(dest, cfg)?;
    let svr_cfg = server_config(method, password)?;
    let upstream = dial_direct_tcp(&server_dest(server, port), cfg.send_ip, DnsStrategy::AsIs).await?;
    let mut ss = SsTcpStream {
        stream: CryptoStream::from_stream_with_identity(
            &CONTEXT,
            upstream,
            StreamType::Client,
            svr_cfg.method(),
            svr_cfg.key(),
            svr_cfg.identity_keys(),
            None,
        ),
        check_request_nonce: svr_cfg.method().is_aead_2022(),
    };
    // Send the request header (target address) now instead of with the first
    // payload: server-speaks-first protocols (SSH, SMTP, FTP) would otherwise
    // wait forever for a banner the server never asked the target for.
    let header = request_header(svr_cfg.method(), &to_ss_address(dest));
    ss.write_all(&header).await?;
    ss.flush().await?;
    let (outer, inner) = loopback_pair().await?;
    tokio::spawn(bridge(inner, ss, BRIDGE_IDLE));
    Ok(outer)
}

/// A connected loopback `TcpStream` pair. The ephemeral listener lives only for
/// this call; a foreign local process racing to connect to it is ignored (only
/// the connection whose source is our own socket is accepted).
async fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = match TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await?,
    };
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let want = client.local_addr()?;
    loop {
        let (server, peer) = listener.accept().await?;
        if peer == want {
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            return Ok((client, server));
        }
    }
}

/// Pump `inner` <-> `ss` until both directions finished (EOF is propagated as a
/// half-close), either side errors, or the pair is idle for `idle`. Dropping
/// both streams on return closes the loopback end and the upstream connection.
async fn bridge(inner: TcpStream, ss: SsTcpStream, idle: Duration) {
    let (ir, mut iw) = inner.into_split();
    let (mut sr, mut sw) = tokio::io::split(ss);
    let act = Activity::new();

    let up = crate::copy::pump_tcp_half(&ir, &mut sw, &act, |_| {}, None);
    let down = async {
        let mut buf = PooledBuf::acquire();
        loop {
            let n = sr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            act.touch();
            iw.write_all(&buf[..n]).await?;
        }
        let _ = iw.shutdown().await;
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        _ = act.idle(idle) => {}
        res = async { tokio::try_join!(up, down) } => {
            if let Err(e) = res {
                tracing::debug!("shadowsocks relay closed: {e}");
            }
        }
    }
}

/// `shadowsocks` 1.25 keys its 30 s thread-local AEAD-2022 UDP `CIPHER_CACHE`
/// by raw pointer (`key.as_ptr() as usize`), assuming keys live in a long-lived
/// `ServerConfig`. A per-session `Box<[u8]>` gets freed and its address reused
/// for a different key, silently poisoning decryption. Intern each distinct key
/// at a stable address so a pointer always maps to the same bytes.
fn stable_key(key: &[u8]) -> &'static [u8] {
    static KEYS: LazyLock<parking_lot::Mutex<rustc_hash::FxHashSet<&'static [u8]>>> =
        LazyLock::new(Default::default);
    let mut set = KEYS.lock();
    if let Some(&existing) = set.get(key) {
        return existing;
    }
    let leaked: &'static [u8] = Box::leak(key.to_vec().into_boxed_slice());
    set.insert(leaked);
    leaked
}

/// Shadowsocks UDP association: one local socket talking to the server, one
/// AEAD-2022 client session per transport.
pub struct ShadowsocksUdpRelay {
    udp: OutUdp,
    server: SocketAddr,
    method: CipherKind,
    key: &'static [u8],
    identity_keys: Arc<Vec<bytes::Bytes>>,
    session_id: u64,
    packet_id: AtomicU64,
    block_private: bool,
}

impl ShadowsocksUdpRelay {
    pub async fn connect(
        server: &str,
        port: u16,
        method: &str,
        password: &str,
        cfg: &DialConfig,
    ) -> Result<Self> {
        let svr_cfg = server_config(method, password)?;
        let target = server_dest(server, port);
        let server_addr = resolve_with(&target, DnsStrategy::AsIs).await?;
        let server_addr = SocketAddr::new(normalize_ip(server_addr.ip()), server_addr.port());
        let udp = bind_udp(cfg.send_ip, server_addr.is_ipv6()).await?;
        Ok(Self {
            udp,
            server: server_addr,
            method: svr_cfg.method(),
            key: stable_key(svr_cfg.key()),
            identity_keys: svr_cfg.clone_identity_keys(),
            session_id: rand::random::<u64>(),
            packet_id: AtomicU64::new(1),
            block_private: cfg.block_private,
        })
    }

    pub async fn send_dest(&self, dest: &Destination, payload: &[u8]) -> Result<usize> {
        if self.block_private
            && let Host::Ip(ip) = dest.host
            && is_internal_ip(ip)
        {
            bail!("refusing to relay UDP to internal address {ip}");
        }
        let mut control = UdpSocketControlData::default();
        control.client_session_id = self.session_id;
        control.packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let mut pkt = BytesMut::new();
        encrypt_client_payload(
            &CONTEXT,
            self.method,
            self.key,
            &to_ss_address(dest),
            &control,
            &self.identity_keys,
            payload,
            &mut pkt,
        );
        send_udp_to(&self.udp, &pkt, self.server).await?;
        Ok(payload.len())
    }

    pub async fn readable(&self) -> io::Result<()> {
        self.udp.readable().await
    }

    /// Non-blocking receive; decrypts in place and moves the payload to `buf[..n]`.
    /// Datagrams not from the server, not decryptable or (AEAD-2022) addressed to
    /// another client session are skipped.
    pub fn try_recv_dest(&self, buf: &mut [u8]) -> io::Result<(Destination, usize)> {
        loop {
            let (n, src) = self.udp.try_recv_from(buf)?;
            if normalize_ip(src.ip()) != self.server.ip() || src.port() != self.server.port() {
                continue;
            }
            let Ok((len, addr, control)) =
                decrypt_server_payload(&CONTEXT, self.method, self.key, &mut buf[..n])
            else {
                continue;
            };
            if let Some(c) = control
                && c.client_session_id != self.session_id
            {
                continue;
            }
            return Ok((from_ss_address(addr), len));
        }
    }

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

/// End-to-end interop against the shadowsocks-rust *server* implementation
/// (`ProxyListener` / server-side `ProxySocket`), relaying to real local targets.
#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use r2bx_common::outbound::ParsedOutbound;
    use shadowsocks::config::{ServerUser, ServerUserManager};
    use shadowsocks::relay::tcprelay::proxy_listener::ProxyListener;
    use shadowsocks::relay::udprelay::proxy_socket::UdpSocketType;
    use shadowsocks::relay::udprelay::ProxySocket;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    use crate::outbound::{dial_tcp, OutUdpTransport};

    const T: Duration = Duration::from_secs(10);

    fn key(len: usize) -> String {
        let bytes: Vec<u8> = (0..len).map(|_| rand::random::<u8>()).collect();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn cfg() -> DialConfig {
        DialConfig {
            block_private: false,
            ..DialConfig::default()
        }
    }

    /// Reference shadowsocks server (TCP + UDP on the same port) relaying to
    /// whatever target the client asks for. `user` enables SS2022 EIH multi-user.
    async fn spawn_server(method: &str, password: &str, user: Option<&str>) -> u16 {
        let kind = CipherKind::from_str(method).unwrap();
        let ctx = Context::new_shared(ServerType::Server);
        let (listener, udp, addr) = {
            let mut last_err = None;
            let mut bound = None;
            for _ in 0..64 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                match UdpSocket::bind(addr).await {
                    Ok(udp) => {
                        bound = Some((listener, udp, addr));
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            bound.unwrap_or_else(|| panic!("bind matching TCP/UDP port: {last_err:?}"))
        };
        let mut svr = ServerConfig::new(addr, password, kind).unwrap();
        if let Some(upsk) = user {
            let mut um = ServerUserManager::new();
            um.add_user(ServerUser::with_encoded_key("user", upsk).unwrap());
            svr.set_user_manager(um);
        }

        let listener = shadowsocks::net::TcpListener::from_listener(listener, Default::default()).unwrap();
        let tcp = ProxyListener::from_listener(ctx.clone(), listener, &svr);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else { return };
                tokio::spawn(async move {
                    let Ok(target) = stream.handshake().await else { return };
                    let Address::SocketAddress(target) = target else { return };
                    let Ok(mut out) = TcpStream::connect(target).await else { return };
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
                });
            }
        });

        let udp = shadowsocks::net::UdpSocket::from(udp);
        let udp = ProxySocket::from_socket(UdpSocketType::Server, ctx, &svr, udp);
        tokio::spawn(async move {
            let out = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = vec![0u8; 65536];
            let mut reply = vec![0u8; 65536];
            let mut packet_id = 0u64;
            let server_session_id = rand::random::<u64>();
            loop {
                let Ok((n, peer, target, _, ctrl)) = udp.recv_from_with_ctrl(&mut buf).await else {
                    continue;
                };
                let Address::SocketAddress(target) = target else { continue };
                out.send_to(&buf[..n], target).await.unwrap();
                let Ok(Ok((m, from))) = tokio::time::timeout(T, out.recv_from(&mut reply)).await else {
                    continue;
                };
                packet_id += 1;
                let mut rc = UdpSocketControlData::default();
                if let Some(c) = ctrl {
                    rc.client_session_id = c.client_session_id;
                    rc.user = c.user;
                }
                rc.server_session_id = server_session_id;
                rc.packet_id = packet_id;
                let _ = udp
                    .send_to_with_ctrl(peer, &Address::SocketAddress(from), &rc, &reply[..m])
                    .await;
            }
        });
        addr.port()
    }

    /// TCP target that speaks first (like SSH), then answers `got:<all input>`
    /// once the client half-closes, then closes. Reports what it received.
    async fn spawn_tcp_target() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let tx = tx.clone();
                tokio::spawn(async move {
                    s.write_all(b"banner\n").await.unwrap();
                    let mut got = Vec::new();
                    let _ = s.read_to_end(&mut got).await;
                    let mut resp = b"got:".to_vec();
                    resp.extend_from_slice(&got);
                    let _ = s.write_all(&resp).await;
                    let _ = tx.send(got);
                });
            }
        });
        (addr, rx)
    }

    async fn spawn_udp_echo() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&buf[..n]);
                let _ = s.send_to(&out, from).await;
            }
        });
        addr
    }

    fn outbound(port: u16, method: &str, password: &str) -> ParsedOutbound {
        ParsedOutbound::Shadowsocks {
            server: "127.0.0.1".into(),
            port,
            method: method.into(),
            password: password.into(),
        }
    }

    async fn tcp_roundtrip(ob: &ParsedOutbound) {
        let (target, mut seen) = spawn_tcp_target().await;
        let dest = Destination::tcp(Host::Ip(target.ip()), target.port());
        let mut s = tokio::time::timeout(T, dial_tcp(&dest, &cfg(), Some(ob)))
            .await
            .unwrap()
            .unwrap();
        // Server-speaks-first: only works because the request header was sent eagerly.
        let mut banner = [0u8; 7];
        tokio::time::timeout(T, s.read_exact(&mut banner)).await.unwrap().unwrap();
        assert_eq!(&banner, b"banner\n");
        s.write_all(b"ping-").await.unwrap();
        s.write_all(&vec![b'x'; 100_000]).await.unwrap();
        // Half-close must travel to the target, and its close must come back.
        s.shutdown().await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(T, s.read_to_end(&mut resp)).await.unwrap().unwrap();
        assert_eq!(&resp[..9], b"got:ping-");
        assert_eq!(resp.len(), 4 + 5 + 100_000);
        let got = tokio::time::timeout(T, seen.recv()).await.unwrap().unwrap();
        assert_eq!(got.len(), 5 + 100_000);
    }

    async fn udp_roundtrip(ob: &ParsedOutbound) {
        let echo = spawn_udp_echo().await;
        let tr = OutUdpTransport::bind_for(Some(ob), &cfg()).await.unwrap();
        assert!(matches!(tr, OutUdpTransport::Shadowsocks(_)));
        let dest = Destination::udp(Host::Ip(echo.ip()), echo.port());
        for i in 0..3 {
            let msg = format!("quic-{i}");
            let want = format!("echo:{msg}");
            let mut buf = PooledBuf::acquire();
            // UDP may drop a datagram on a busy CI host: resend a few times, and skip
            // late replies to an earlier resend.
            let mut tries = 0;
            let (from, n) = 'got: loop {
                tries += 1;
                assert!(tries <= 5, "no UDP reply to {msg} after 5 sends");
                tr.send_dest(&dest, msg.as_bytes()).await.unwrap();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    let got = if i % 2 == 0 {
                        match tokio::time::timeout_at(deadline, tr.recv_dest(&mut buf)).await {
                            Ok(r) => r.unwrap(),
                            Err(_) => continue 'got,
                        }
                    } else {
                        // readable() + try_recv_dest(), as SessionUdpRouter does.
                        match tokio::time::timeout_at(deadline, tr.readable()).await {
                            Ok(r) => r.unwrap(),
                            Err(_) => continue 'got,
                        }
                        match tr.try_recv_dest(&mut buf) {
                            Ok(v) => v,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(e) => panic!("{e}"),
                        }
                    };
                    if &buf[..got.1] == want.as_bytes() {
                        break 'got got;
                    }
                }
            };
            assert_eq!(from.host, Host::Ip(echo.ip()));
            assert_eq!(from.port, echo.port());
            assert_eq!(&buf[..n], want.as_bytes());
        }
    }

    async fn roundtrip(method: &str, password: &str) {
        let port = spawn_server(method, password, None).await;
        let ob = outbound(port, method, password);
        tcp_roundtrip(&ob).await;
        udp_roundtrip(&ob).await;
    }

    #[tokio::test]
    async fn legacy_aead_tcp_udp() {
        for m in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            roundtrip(m, "legacy-password:with-colon").await;
        }
    }

    #[tokio::test]
    async fn aead_2022_tcp_udp() {
        roundtrip("2022-blake3-aes-128-gcm", &key(16)).await;
        roundtrip("2022-blake3-aes-256-gcm", &key(32)).await;
        roundtrip("2022-blake3-chacha20-poly1305", &key(32)).await;
    }

    #[tokio::test]
    async fn aead_2022_eih_multi_user_tcp_udp() {
        for (m, len) in [("2022-blake3-aes-128-gcm", 16), ("2022-blake3-aes-256-gcm", 32)] {
            let (ipsk, upsk) = (key(len), key(len));
            let port = spawn_server(m, &ipsk, Some(&upsk)).await;
            // Xboard hands SS2022 clients `serverKey:userKey`.
            let ob = outbound(port, m, &format!("{ipsk}:{upsk}"));
            tcp_roundtrip(&ob).await;
            udp_roundtrip(&ob).await;

            // An unknown user is refused by the server: nothing comes back.
            let other = outbound(port, m, &format!("{ipsk}:{}", key(len)));
            let (target, _seen) = spawn_tcp_target().await;
            let dest = Destination::tcp(Host::Ip(target.ip()), target.port());
            let mut s = dial_tcp(&dest, &cfg(), Some(&other)).await.unwrap();
            let mut buf = Vec::new();
            let r = tokio::time::timeout(T, s.read_to_end(&mut buf)).await.unwrap();
            assert!(r.is_err() || buf.is_empty(), "unknown EIH user got data: {buf:?}");
        }
    }

    #[tokio::test]
    async fn wrong_key_fails_closed() {
        let m = "aes-256-gcm";
        let port = spawn_server(m, "right", None).await;
        let (target, _seen) = spawn_tcp_target().await;
        let dest = Destination::tcp(Host::Ip(target.ip()), target.port());
        let mut s = dial_tcp(&dest, &cfg(), Some(&outbound(port, m, "wrong"))).await.unwrap();
        let mut buf = Vec::new();
        let r = tokio::time::timeout(T, s.read_to_end(&mut buf)).await.unwrap();
        assert!(r.is_err() || buf.is_empty(), "wrong key got data: {buf:?}");

        let k = key(32);
        let port = spawn_server("2022-blake3-aes-256-gcm", &k, None).await;
        let ob = outbound(port, "2022-blake3-aes-256-gcm", &key(32));
        let mut s = dial_tcp(&dest, &cfg(), Some(&ob)).await.unwrap();
        let mut buf = Vec::new();
        let r = tokio::time::timeout(T, s.read_to_end(&mut buf)).await.unwrap();
        assert!(r.is_err() || buf.is_empty(), "wrong 2022 key got data: {buf:?}");
    }

    #[tokio::test]
    async fn dropping_the_stream_tears_down_the_relay() {
        let m = "chacha20-ietf-poly1305";
        let port = spawn_server(m, "pw", None).await;
        let (target, mut seen) = spawn_tcp_target().await;
        let dest = Destination::tcp(Host::Ip(target.ip()), target.port());
        let mut s = dial_tcp(&dest, &cfg(), Some(&outbound(port, m, "pw"))).await.unwrap();
        let mut banner = [0u8; 7];
        s.read_exact(&mut banner).await.unwrap();
        s.write_all(b"partial").await.unwrap();
        drop(s);
        // The bridge must propagate the close upstream: the target sees EOF.
        let got = tokio::time::timeout(T, seen.recv()).await.unwrap().unwrap();
        assert_eq!(got, b"partial");
    }

    #[tokio::test]
    async fn config_errors() {
        assert!(server_config("rc4-md5", "x").is_err());
        assert!(server_config("2022-blake3-aes-128-gcm", "not-base64!").is_err());
        assert!(server_config("2022-blake3-aes-128-gcm", &key(32)).is_err()); // wrong length
        let err = server_config("2022-blake3-chacha20-poly1305", &format!("{}:{}", key(32), key(32)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("iPSK:uPSK"), "{err}");
        assert!(server_config("2022-blake3-aes-256-gcm", &format!("{}:{}", key(32), key(32))).is_ok());
        // Unusable config fails the connection instead of going anywhere else.
        let dest = Destination::tcp(Host::Ip("127.0.0.1".parse().unwrap()), 9);
        let bad = outbound(9, "2022-blake3-aes-128-gcm", "short");
        assert!(dial_tcp(&dest, &cfg(), Some(&bad)).await.is_err());
        assert!(OutUdpTransport::bind_for(Some(&bad), &cfg()).await.is_err());
        // Internal targets stay blocked through the relay.
        let block = DialConfig { block_private: true, ..cfg() };
        let ok_cfg = outbound(9, "aes-128-gcm", "pw");
        assert!(dial_tcp(&dest, &block, Some(&ok_cfg)).await.is_err());
    }

    #[test]
    fn aead_2022_request_header_padding_is_never_zero() {
        let addr = Address::SocketAddress("127.0.0.1:443".parse().unwrap());
        let addr_len = addr.serialized_len();
        for _ in 0..5_000 {
            let h = request_header(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, &addr);
            let pad_len = u16::from_be_bytes([h[addr_len], h[addr_len + 1]]) as usize;
            assert!((1..=900).contains(&pad_len), "invalid SS2022 padding {pad_len}");
            assert_eq!(h.len(), addr_len + 2 + pad_len);
        }
        let legacy = request_header(CipherKind::AES_256_GCM, &addr);
        assert_eq!(legacy.len(), addr_len);
    }
}

//! TCP routing of ECH-bearing TLS ClientHellos through a real AnyTLS node, with
//! local fake upstreams only (no network, no DNS beyond the fixtures' names never
//! being resolved).
//!
//! The ClientHellos are real client handshakes shared with nexpath's sing-box
//! sniff tests (`r2bx-common/testdata/client_hello`): uTLS Chrome 133 / Firefox
//! 120 (GREASE ECH, plaintext SNI = real name www.netflix.com), Safari 16 (no ECH)
//! and Go crypto/tls with a real ECHConfig (inner chatgpt.com encrypted, outer
//! cover cloudflare-ech.com).
//!
//! GREASE and real ECH cannot be told apart from the unauthenticated outer
//! ClientHello, so with ECH the requested host stays the identity: the plaintext
//! SNI never re-addresses the request (it would resolve www.netflix.com here,
//! which this offline test would notice) and never picks an outbound; it may only
//! add a block (deny-only), which can over-block real ECH whose cover name is
//! blocked and cannot block an inner name.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use r2bx_common::addr::{write_socksaddr, Host};
use r2bx_common::config::{CertConfig, LimitConfig, NodeOptions};
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{AnyTlsConfig, NodeInfo, NodeRules, ProtocolConfig, RelayRule, SecurityMode, UserInfo};
use r2bx_core::Engine;

const UUID_A: &str = "11111111-2222-3333-4444-555555555555";
const UUID_B: &str = "66666666-7777-8888-9999-000000000000";

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let text = match name {
        "chrome" => include_str!("../../r2bx-common/testdata/client_hello/chrome133_grease_ech_www.netflix.com.hex"),
        "firefox" => include_str!("../../r2bx-common/testdata/client_hello/firefox120_grease_ech_www.netflix.com.hex"),
        "safari" => include_str!("../../r2bx-common/testdata/client_hello/safari16_no_ech_www.netflix.com.hex"),
        "real_ech" => include_str!(
            "../../r2bx-common/testdata/client_hello/go_real_ech_inner_chatgpt.com_outer_cloudflare-ech.com.hex"
        ),
        _ => panic!("no fixture {name}"),
    };
    let t = text.trim();
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap()).collect()
}

/// Upstream that echoes what it receives (the "client-addressed server").
async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Fake HTTP-CONNECT relay that counts connections: an unverified SNI routing
/// through a relay rule would reach it.
async fn counting_relay() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(s);
        }
    });
    (addr, hits)
}

async fn start_node(engine: &Engine, tag: &str, regexp: Vec<String>, relay: Vec<RelayRule>) -> u16 {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let options = NodeOptions {
        allow_private_outbound: true,
        listen_ip: "127.0.0.1".to_string(),
        send_ip: "0.0.0.0".to_string(),
        cert_config: CertConfig {
            cert_mode: "self".to_string(),
            cert_domain: "localhost".to_string(),
            ..CertConfig::default()
        },
        ..NodeOptions::default()
    };
    let node_info = NodeInfo {
        id: 1,
        node_type: "anytls".to_string(),
        server_port: port,
        security: SecurityMode::Tls,
        push_interval: Duration::from_secs(60),
        pull_interval: Duration::from_secs(60),
        rules: NodeRules { regexp, relay, ..NodeRules::default() },
        cert_config: None,
        dynamic_speed_limit: None,
        ip_watch: None,
        conn_limit: None,
        user_egress: None,
        core_hash: "test".to_string(),
        protocol: ProtocolConfig::AnyTls(AnyTlsConfig {
            padding_scheme: vec!["stop=4".to_string()],
            fallback_addr: "127.0.0.1".to_string(),
            fallback_port: 9,
            server_name: "localhost".to_string(),
        }),
    };
    let limiter = NodeLimiter::new(&LimitConfig::default());
    // As the CLI does after fetching the node: rules live in the limiter.
    limiter.update_rules(&node_info.rules);
    engine.add_node(tag.to_string(), &node_info, &options, limiter).await.unwrap();
    engine
        .replace_users(
            tag,
            &[
                UserInfo { id: 1, uuid: UUID_A.into(), speed_limit: 0, device_limit: 0, conn_limit: 0 },
                UserInfo { id: 2, uuid: UUID_B.into(), speed_limit: 0, device_limit: 0, conn_limit: 0 },
            ],
        )
        .unwrap();
    port
}

fn frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut f = vec![cmd];
    f.extend_from_slice(&sid.to_be_bytes());
    f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    f.extend_from_slice(data);
    f
}

type Session = tokio_rustls::client::TlsStream<TcpStream>;

async fn session(port: u16, uuid: &str) -> Session {
    r2bx_core::cert::init_crypto_provider();
    let cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await.unwrap();
    let mut tls = TlsConnector::from(Arc::new(cfg)).connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let mut auth = Sha256::digest(uuid.as_bytes()).to_vec();
    auth.extend_from_slice(&0u16.to_be_bytes());
    tls.write_all(&auth).await.unwrap();
    tls.write_all(&frame(4, 0, b"v=2")).await.unwrap();
    tls
}

#[derive(Debug, PartialEq)]
enum Outcome {
    /// The upstream at the requested address echoed the ClientHello back.
    Echoed,
    /// The node closed the stream (blocked or failed).
    Closed,
}

/// Open stream `sid` to `host:port` with `hello` as its first bytes.
async fn request(tls: &mut Session, sid: u32, host: Host, port: u16, hello: &[u8]) -> Outcome {
    tls.write_all(&frame(1, sid, &[])).await.unwrap();
    let mut body = Vec::new();
    write_socksaddr(&host, port, &mut body).unwrap();
    tls.write_all(&frame(2, sid, &body)).await.unwrap();
    // The ClientHello in PSH frames after the address.
    for chunk in hello.chunks(8000) {
        tls.write_all(&frame(2, sid, chunk)).await.unwrap();
    }
    let mut echoed = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut hdr = [0u8; 7];
        match tokio::time::timeout_at(deadline, tls.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            _ => return Outcome::Closed,
        }
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut data = vec![0u8; len];
        if tls.read_exact(&mut data).await.is_err() {
            return Outcome::Closed;
        }
        let this = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) == sid;
        match hdr[0] {
            2 if this => {
                echoed.extend_from_slice(&data);
                if echoed.len() >= hello.len() {
                    assert_eq!(echoed, hello, "the requested upstream got the ClientHello unchanged");
                    return Outcome::Echoed;
                }
            }
            3 if this => return Outcome::Closed,
            _ => {}
        }
    }
}

fn ip(addr: SocketAddr) -> Host {
    Host::Ip(addr.ip())
}

#[tokio::test]
async fn ech_to_an_ip_keeps_its_address_and_its_sni_never_picks_a_relay() {
    let echo = echo_server().await;
    let (relay, hits) = counting_relay().await;
    let engine = Engine::new();
    // Relay rules naming both the GREASE real name and the real-ECH cover name.
    let port = start_node(
        &engine,
        "ech-keep",
        Vec::new(),
        vec![RelayRule {
            id: 1,
            matches: vec!["domain:www.netflix.com".into(), "domain:cloudflare-ech.com".into()],
            outbound: format!("http://{relay}"),
        }],
    )
    .await;
    let mut tls = session(port, UUID_A).await;
    for (sid, fx) in [(1, "chrome"), (3, "firefox"), (5, "real_ech")] {
        assert_eq!(request(&mut tls, sid, ip(echo), echo.port(), &fixture(fx)).await, Outcome::Echoed, "{fx}");
    }
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0, "no unverified name routed via the relay");
    engine.close_all().await;
}

#[tokio::test]
async fn ech_sni_only_denies_and_plain_sni_still_names_the_request() {
    let echo = echo_server().await;
    let engine = Engine::new();
    let netflix = start_node(&engine, "ech-deny-real", vec![r"(^|\.)netflix\.com$".into()], Vec::new()).await;
    let cover = start_node(&engine, "ech-deny-cover", vec![r"cloudflare-ech\.com$".into()], Vec::new()).await;
    let inner = start_node(&engine, "ech-deny-inner", vec![r"chatgpt\.com$".into()], Vec::new()).await;

    let mut t = session(netflix, UUID_A).await;
    // GREASE real name blocked: deny applies.
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("chrome")).await, Outcome::Closed);
    let mut t = session(netflix, UUID_A).await;
    // A plain SNI is the request's name (as before): blocked too.
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("safari")).await, Outcome::Closed);
    let mut t = session(netflix, UUID_A).await;
    // Real ECH with an unrelated cover: not blocked by a rule on another name.
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("real_ech")).await, Outcome::Echoed);

    // Cover name blocked: every inner name behind that cover is denied
    // (deny-only over-block), while GREASE traffic to the same IP passes.
    let mut t = session(cover, UUID_A).await;
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("real_ech")).await, Outcome::Closed);
    let mut t = session(cover, UUID_A).await;
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("chrome")).await, Outcome::Echoed);

    // Inner name of real ECH is encrypted: a rule on it cannot apply (limit).
    let mut t = session(inner, UUID_A).await;
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("real_ech")).await, Outcome::Echoed);
    engine.close_all().await;
}

/// Echo upstream reachable as `localhost:port` whichever family it resolves to.
async fn localhost_echo() -> u16 {
    for _ in 0..32 {
        let (l4, port) = echo_on("127.0.0.1:0").await;
        match TcpListener::bind(("::1", port)).await {
            Ok(l6) => {
                serve_echo(l6);
                serve_echo(l4);
                return port;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => {
                // IPv6 unavailable (e.g. IPv4-only container): ForceIPv4 resolves to 127.0.0.1.
                serve_echo(l4);
                return port;
            }
        }
    }
    let (l4, port) = echo_on("127.0.0.1:0").await;
    serve_echo(l4);
    port
}

async fn echo_on(addr: &str) -> (TcpListener, u16) {
    let l = TcpListener::bind(addr).await.unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

fn serve_echo(l: TcpListener) {
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
}

#[tokio::test]
async fn requested_name_stays_the_identity_under_ech() {
    let port = localhost_echo().await;
    let engine = Engine::new();
    // The client asked for a name (FakeDNS / domain request): the ECH cover in the
    // ClientHello does not replace it, so the request reaches that name.
    let open = start_node(&engine, "ech-name-open", Vec::new(), Vec::new()).await;
    let mut t = session(open, UUID_A).await;
    let req = || Host::Domain("localhost".into());
    assert_eq!(request(&mut t, 1, req(), port, &fixture("real_ech")).await, Outcome::Echoed);
    assert_eq!(request(&mut t, 3, req(), port, &fixture("chrome")).await, Outcome::Echoed);
    // A rule on the requested name blocks it, whatever the cover says.
    let named = start_node(&engine, "ech-name-block", vec![r"^localhost$".into()], Vec::new()).await;
    let mut t = session(named, UUID_A).await;
    assert_eq!(request(&mut t, 1, req(), port, &fixture("real_ech")).await, Outcome::Closed);
    // A rule on the cover also denies (deny-only over-block), never routes.
    let cover = start_node(&engine, "ech-name-cover", vec![r"cloudflare-ech\.com$".into()], Vec::new()).await;
    let mut t = session(cover, UUID_A).await;
    assert_eq!(request(&mut t, 1, req(), port, &fixture("real_ech")).await, Outcome::Closed);
    let mut t = session(cover, UUID_A).await;
    assert_eq!(request(&mut t, 1, req(), port, &fixture("chrome")).await, Outcome::Echoed);
    engine.close_all().await;
}

#[tokio::test]
async fn shared_ip_competing_names_and_clients_are_decided_per_connection() {
    let echo = echo_server().await;
    let engine = Engine::new();
    let port = start_node(&engine, "ech-shared", vec![r"cloudflare-ech\.com$".into()], Vec::new()).await;
    // One session, one IP, competing names: allowed, denied, allowed again.
    let mut a = session(port, UUID_A).await;
    assert_eq!(request(&mut a, 1, ip(echo), echo.port(), &fixture("chrome")).await, Outcome::Echoed);
    assert_eq!(request(&mut a, 3, ip(echo), echo.port(), &fixture("real_ech")).await, Outcome::Closed);
    assert_eq!(request(&mut a, 5, ip(echo), echo.port(), &fixture("firefox")).await, Outcome::Echoed);
    // Another client to the same IP: no decision carried over by name or address.
    let mut b = session(port, UUID_B).await;
    assert_eq!(request(&mut b, 1, ip(echo), echo.port(), &fixture("chrome")).await, Outcome::Echoed);
    let mut b2 = session(port, UUID_B).await;
    assert_eq!(request(&mut b2, 1, ip(echo), echo.port(), &fixture("real_ech")).await, Outcome::Closed);
    engine.close_all().await;
}

#[tokio::test]
async fn ech_ip_watch_sees_grease_sni_on_ip_destination() {
    use r2bx_common::types::IPWatch;
    let echo = echo_server().await;
    let engine = Engine::new();
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let options = NodeOptions {
        allow_private_outbound: true,
        listen_ip: "127.0.0.1".to_string(),
        send_ip: "0.0.0.0".to_string(),
        cert_config: CertConfig {
            cert_mode: "self".to_string(),
            cert_domain: "localhost".to_string(),
            ..CertConfig::default()
        },
        ..NodeOptions::default()
    };
    let node_info = NodeInfo {
        id: 2,
        node_type: "anytls".to_string(),
        server_port: port,
        security: SecurityMode::Tls,
        push_interval: Duration::from_secs(60),
        pull_interval: Duration::from_secs(60),
        rules: NodeRules::default(),
        cert_config: None,
        dynamic_speed_limit: None,
        ip_watch: None,
        conn_limit: None,
        user_egress: None,
        core_hash: "test".to_string(),
        protocol: ProtocolConfig::AnyTls(AnyTlsConfig {
            padding_scheme: vec!["stop=4".to_string()],
            fallback_addr: "127.0.0.1".to_string(),
            fallback_port: 9,
            server_name: "localhost".to_string(),
        }),
    };
    let limiter = NodeLimiter::new(&LimitConfig::default());
    limiter.update_ip_watch(Some(&IPWatch {
        enable: true,
        targets: vec!["www.netflix.com".into()],
        threshold: 1,
    }));
    engine.add_node("ech-ipwatch".to_string(), &node_info, &options, limiter.clone()).await.unwrap();
    engine
        .replace_users(
            "ech-ipwatch",
            &[UserInfo { id: 1, uuid: UUID_A.into(), speed_limit: 0, device_limit: 0, conn_limit: 0 }],
        )
        .unwrap();
    let mut t = session(port, UUID_A).await;
    assert_eq!(request(&mut t, 1, ip(echo), echo.port(), &fixture("chrome")).await, Outcome::Echoed);
    let vs = limiter.drain_violations();
    assert_eq!(vs.len(), 1, "ip_watch must count GREASE ECH SNI on raw-IP TCP");
    assert_eq!(vs[0].target, "www.netflix.com");
    engine.close_all().await;
}

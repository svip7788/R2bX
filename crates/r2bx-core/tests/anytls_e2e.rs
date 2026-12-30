use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use r2bx_common::addr::{parse_uot_addr, write_socksaddr, write_uot_addr, Host};
use r2bx_common::config::{CertConfig, LimitConfig, NodeOptions};
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{
    AnyTlsConfig, DynamicSpeedLimit, NodeInfo, NodeRules, ProtocolConfig, SecurityMode, SpeedLimitBatch,
    SpeedLimitItem, UserInfo,
};
use r2bx_core::Engine;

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
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn insecure_tls_connector() -> TlsConnector {
    r2bx_core::cert::init_crypto_provider();
    let cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

const USER_UUID: &str = "11111111-2222-3333-4444-555555555555";

async fn start_test_node(
    engine: &Engine,
    tag: &str,
    id: i64,
    fallback_port: u16,
    speed_limit: u64,
) -> (u16, Arc<NodeLimiter>) {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anytls_port = probe.local_addr().unwrap().port();
    drop(probe);

    let limiter = NodeLimiter::new(&LimitConfig::default());
    let options = NodeOptions {
        allow_private_outbound: true, // tests dial 127.0.0.1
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
        id,
        node_type: "anytls".to_string(),
        server_port: anytls_port,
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
            fallback_port,
            server_name: "localhost".to_string(),
        }),
    };

    engine
        .add_node(tag.into(), &node_info, &options, limiter.clone())
        .await
        .unwrap();
    engine
        .replace_users(
            tag,
            &[UserInfo {
                id: 42,
                uuid: USER_UUID.to_string(),
                speed_limit,
                device_limit: 0,
                conn_limit: 0,
            }],
        )
        .unwrap();
    (anytls_port, limiter)
}

#[tokio::test]
async fn anytls_v2_proxy_and_fallback_e2e() {
    // 1. Start an upstream echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Start a fake local fallback HTTP server
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = fb_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nFALLBACK")
                    .await;
            });
        }
    });

    // 3. Start a node with the fallback HTTP server.
    let engine = Engine::new();
    let tag = "test-anytls".to_string();
    let (anytls_port, limiter_for_kick) = start_test_node(&engine, &tag, 1, fb_addr.port(), 0).await;
    let user_uuid = USER_UUID;

    // Admin live view watching uid 42 on this node's "panel" (tag prefix).
    let live: Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Arc::default();
    let live_sink = live.clone();
    r2bx_common::livelog::watch(
        "e2e-live",
        "test-",
        42,
        Duration::from_secs(60),
        Arc::new(move |name: &str, data: serde_json::Value| {
            assert_eq!(name, "machine.live.event");
            assert_eq!(data["sid"], "e2e-live");
            let evs = data["events"].as_array().unwrap().clone();
            live_sink.lock().unwrap().extend(evs);
        }),
    );

    let connector = insecure_tls_connector();
    let server_name = ServerName::try_from("localhost").unwrap();

    // 4. Test valid AnyTLS v2 session + echo + traffic accounting
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();

        // Auth header: sha256(uuid) + padlen=4 + 4 waste bytes
        let hash = Sha256::digest(user_uuid.as_bytes());
        let mut auth = Vec::new();
        auth.extend_from_slice(&hash);
        auth.extend_from_slice(&4u16.to_be_bytes());
        auth.extend_from_slice(b"ABCD");
        tls.write_all(&auth).await.unwrap();

        // cmdSettings (4), sid=0, "v=2\npadding-md5=deadbeef"
        let settings = b"v=2\npadding-md5=deadbeef";
        let mut f = vec![4u8];
        f.extend_from_slice(&0u32.to_be_bytes());
        f.extend_from_slice(&(settings.len() as u16).to_be_bytes());
        f.extend_from_slice(settings);
        tls.write_all(&f).await.unwrap();

        // Expect cmdServerSettings (10) "v=2" and cmdUpdatePaddingScheme (6) "stop=4"
        let mut hdr = [0u8; 7];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 10);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"v=2");

        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 6);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"stop=4");

        // Open stream sid=1 via cmdSYN (1) + cmdPSH (2) with socksaddr + payload
        let mut syn = vec![1u8];
        syn.extend_from_slice(&1u32.to_be_bytes());
        syn.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&syn).await.unwrap();

        let mut psh_body = Vec::new();
        write_socksaddr(&Host::Ip(echo_addr.ip()), echo_addr.port(), &mut psh_body).unwrap();
        psh_body.extend_from_slice(b"hello-rust-anytls!");
        let mut psh = vec![2u8];
        psh.extend_from_slice(&1u32.to_be_bytes());
        psh.extend_from_slice(&(psh_body.len() as u16).to_be_bytes());
        psh.extend_from_slice(&psh_body);
        tls.write_all(&psh).await.unwrap();

        // Expect cmdSYNACK (7) with len=0
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 7);
        assert_eq!(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]), 1);
        assert_eq!(u16::from_be_bytes([hdr[5], hdr[6]]), 0);

        // Expect echoed cmdPSH (2)
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 2);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut echoed = vec![0u8; len];
        tls.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-rust-anytls!");
    }

    // Verify lock-free traffic counters recorded both upload and download
    let traffic = engine.take_traffic(&tag, 0);
    assert_eq!(traffic.len(), 1);
    assert_eq!(traffic[0].uid, 42);
    assert_eq!(traffic[0].upload, b"hello-rust-anytls!".len() as u64);
    assert_eq!(traffic[0].download, b"hello-rust-anytls!".len() as u64);

    // 5. Test 2-frame open (SYN + PSH(addr only) -> SYNACK -> PSH(HTTP probe)) + UoT v2 UDP echo
    let udp_addr_seen;
    {
        // Start local UDP echo server
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        udp_addr_seen = udp_addr;
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], from).await;
            }
        });

        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();

        let hash = Sha256::digest(user_uuid.as_bytes());
        let mut auth = Vec::new();
        auth.extend_from_slice(&hash);
        auth.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&auth).await.unwrap();

        let settings = b"v=2";
        let mut f = vec![4u8];
        f.extend_from_slice(&0u32.to_be_bytes());
        f.extend_from_slice(&(settings.len() as u16).to_be_bytes());
        f.extend_from_slice(settings);
        tls.write_all(&f).await.unwrap();

        // Read cmdServerSettings + cmdUpdatePaddingScheme
        let mut hdr = [0u8; 7];
        for _ in 0..2 {
            tls.read_exact(&mut hdr).await.unwrap();
            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
            let mut skip = vec![0u8; len];
            tls.read_exact(&mut skip).await.unwrap();
        }

        // Stream 1: 2-frame HTTP latency probe (port 80 cp.cloudflare.com)
        let mut syn = vec![1u8];
        syn.extend_from_slice(&1u32.to_be_bytes());
        syn.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&syn).await.unwrap();

        let mut addr_only = Vec::new();
        write_socksaddr(&Host::Domain("cp.cloudflare.com".to_string()), 80, &mut addr_only).unwrap();
        let mut psh1 = vec![2u8];
        psh1.extend_from_slice(&1u32.to_be_bytes());
        psh1.extend_from_slice(&(addr_only.len() as u16).to_be_bytes());
        psh1.extend_from_slice(&addr_only);
        tls.write_all(&psh1).await.unwrap();

        // Must get SYNACK immediately BEFORE sending HTTP request!
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 7);
        assert_eq!(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]), 1);
        assert_eq!(u16::from_be_bytes([hdr[5], hdr[6]]), 0);

        // Now send HTTP probe in PSH #2
        let http_req = b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n";
        let mut psh2 = vec![2u8];
        psh2.extend_from_slice(&1u32.to_be_bytes());
        psh2.extend_from_slice(&(http_req.len() as u16).to_be_bytes());
        psh2.extend_from_slice(http_req);
        tls.write_all(&psh2).await.unwrap();

        // Expect fast 204 response directly from Rust engine
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 2);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut probe_resp = vec![0u8; len];
        tls.read_exact(&mut probe_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&probe_resp);
        assert!(resp_str.starts_with("HTTP/1.1 204 No Content"), "got: {resp_str}");

        // Stream 2: UoT v2 non-connect UDP echo using exact sing-box uot.AddrParser (0x00=IPv4)
        let mut syn2 = vec![1u8];
        syn2.extend_from_slice(&2u32.to_be_bytes());
        syn2.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&syn2).await.unwrap();

        let mut uot_open = Vec::new();
        write_socksaddr(&Host::Domain("sp.v2.udp-over-tcp.arpa".to_string()), 0, &mut uot_open).unwrap();
        // UoT v2 request header: isConnect=0 + M.SocksaddrSerializer (0.0.0.0:0)
        uot_open.push(0);
        write_socksaddr(&Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 0, &mut uot_open).unwrap();
        // One framed UDP packet: uot_addr(udp_addr) + 2B len + payload
        let udp_payload = b"hello-uot-v2!";
        write_uot_addr(&Host::Ip(udp_addr.ip()), udp_addr.port(), &mut uot_open).unwrap();
        uot_open.extend_from_slice(&(udp_payload.len() as u16).to_be_bytes());
        uot_open.extend_from_slice(udp_payload);

        let mut uot_psh = vec![2u8];
        uot_psh.extend_from_slice(&2u32.to_be_bytes());
        uot_psh.extend_from_slice(&(uot_open.len() as u16).to_be_bytes());
        uot_psh.extend_from_slice(&uot_open);
        tls.write_all(&uot_psh).await.unwrap();

        // Expect SYNACK for sid=2
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 7);
        assert_eq!(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]), 2);

        // Expect UoT PSH echo for sid=2
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 2);
        assert_eq!(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]), 2);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut uot_resp = vec![0u8; len];
        tls.read_exact(&mut uot_resp).await.unwrap();
        let (from_host, from_port, consumed) = parse_uot_addr(&uot_resp).unwrap();
        assert_eq!(from_host, Host::Ip(udp_addr.ip()));
        assert_eq!(from_port, udp_addr.port());
        let rlen = u16::from_be_bytes([uot_resp[consumed], uot_resp[consumed + 1]]) as usize;
        assert_eq!(&uot_resp[consumed + 2..consumed + 2 + rlen], udp_payload);
    }

    // Live view: one open/close per proxied stream (TCP) and per UoT session (UDP);
    // the HTTP probe answered locally is not a connection.
    let closes = |net: &str| {
        live.lock()
            .unwrap()
            .iter()
            .filter(|e| e["k"] == "close" && e["net"] == net)
            .cloned()
            .collect::<Vec<_>>()
    };
    for _ in 0..50 {
        if !closes("tcp").is_empty() && !closes("udp").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    {
        let evs = live.lock().unwrap().clone();
        assert_eq!(evs.len(), 4, "{evs:#?}");
        let tcp = closes("tcp");
        assert_eq!(tcp.len(), 1, "{evs:#?}");
        assert_eq!(tcp[0]["host"], echo_addr.ip().to_string());
        assert_eq!(tcp[0]["port"], echo_addr.port());
        assert_eq!(tcp[0]["out"], "direct");
        assert_eq!(tcp[0]["up"], b"hello-rust-anytls!".len());
        assert_eq!(tcp[0]["down"], b"hello-rust-anytls!".len());
        let udp = closes("udp");
        assert_eq!(udp.len(), 1, "{evs:#?}");
        assert_eq!(udp[0]["host"], udp_addr_seen.ip().to_string());
        assert_eq!(udp[0]["port"], udp_addr_seen.port());
        assert_eq!(udp[0]["up"], b"hello-uot-v2!".len());
        let open_ids: Vec<_> = evs.iter().filter(|e| e["k"] == "open").map(|e| e["id"].clone()).collect();
        assert!(open_ids.contains(&tcp[0]["id"]) && open_ids.contains(&udp[0]["id"]));
    }
    r2bx_common::livelog::stop("e2e-live");

    // 6. Test unauthenticated probe -> transparently forwarded to fallback site
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = tls.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.contains("FALLBACK"), "expected fallback response, got: {text}");
    }

    // 6b. Bulk download: many full frames back to back, so the writer batches
    //     them. Every byte must arrive, in order. Prints the throughput
    //     (R2BX_BULK_MIB sets the size; compare runs with --release).
    {
        let total: usize = std::env::var("R2BX_BULK_MIB")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8)
            * 1024
            * 1024;
        let pattern = |i: usize| (i.wrapping_mul(31) ^ (i >> 8)) as u8;
        let src = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let src_addr = src.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = src.accept().await.unwrap();
            let mut sent = 0usize;
            let mut buf = vec![0u8; 256 * 1024];
            while sent < total {
                let n = buf.len().min(total - sent);
                for (k, b) in buf[..n].iter_mut().enumerate() {
                    *b = pattern(sent + k);
                }
                s.write_all(&buf[..n]).await.unwrap();
                sent += n;
            }
            let _ = s.shutdown().await;
        });

        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&Sha256::digest(user_uuid.as_bytes()));
        out.extend_from_slice(&0u16.to_be_bytes());
        let settings = b"v=2\npadding-md5=deadbeef";
        out.push(4);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(settings.len() as u16).to_be_bytes());
        out.extend_from_slice(settings);
        out.push(1); // SYN sid=1
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        let mut addr = Vec::new();
        write_socksaddr(&Host::Ip(src_addr.ip()), src_addr.port(), &mut addr).unwrap();
        out.push(2); // PSH sid=1: destination
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        out.extend_from_slice(&addr);
        tls.write_all(&out).await.unwrap();

        let started = std::time::Instant::now();
        let mut got = 0usize;
        let mut hdr = [0u8; 7];
        let mut body = vec![0u8; 65535];
        let read_all = async {
            loop {
                tls.read_exact(&mut hdr).await.unwrap();
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                tls.read_exact(&mut body[..len]).await.unwrap();
                match hdr[0] {
                    2 => {
                        for (k, b) in body[..len].iter().enumerate() {
                            assert_eq!(*b, pattern(got + k), "corrupt byte at {}", got + k);
                        }
                        got += len;
                    }
                    3 => break, // FIN
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(60), read_all)
            .await
            .expect("bulk download stalled");
        assert_eq!(got, total);
        let secs = started.elapsed().as_secs_f64();
        println!(
            "anytls bulk download: {} MiB in {:.2}s = {:.0} MiB/s",
            total >> 20,
            secs,
            (total >> 20) as f64 / secs
        );
    }

    // 6c. A client that sends the password hash and the padding length as two
    //     separate TLS records is still authenticated, not treated as a probe.
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        tls.write_all(&Sha256::digest(user_uuid.as_bytes())).await.unwrap();
        tls.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut rest = 0u16.to_be_bytes().to_vec();
        let settings = b"v=2\npadding-md5=deadbeef";
        rest.push(4);
        rest.extend_from_slice(&0u32.to_be_bytes());
        rest.extend_from_slice(&(settings.len() as u16).to_be_bytes());
        rest.extend_from_slice(settings);
        tls.write_all(&rest).await.unwrap();
        let mut hdr = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(3), tls.read_exact(&mut hdr))
            .await
            .expect("split auth header was not accepted")
            .unwrap();
        assert_eq!(hdr[0], 10, "expected cmdServerSettings");
    }

    // 6b. TCP to an IP the client resolved itself, carrying a post-quantum-sized
    //     ClientHello split across two frames with its SNI in the second part: the
    //     node reads on, takes the SNI ("localhost") and dials that name instead
    //     of the unroutable IP the client sent.
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        let hash = Sha256::digest(user_uuid.as_bytes());
        let mut auth = hash.to_vec();
        auth.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&auth).await.unwrap();
        tls.write_all(&frame(4, 0, b"v=2\npadding-md5=deadbeef")).await.unwrap();
        let mut hdr = [0u8; 7];
        for _ in 0..2 {
            tls.read_exact(&mut hdr).await.unwrap();
            let mut body = vec![0u8; u16::from_be_bytes([hdr[5], hdr[6]]) as usize];
            tls.read_exact(&mut body).await.unwrap();
        }

        let hello = big_client_hello("localhost");
        let (head, tail) = hello.split_at(1400);
        assert!(r2bx_common::sniffer::sniff_tls_sni(head).is_none(), "SNI only in the second part");
        tls.write_all(&frame(1, 1, b"")).await.unwrap();
        let mut first = Vec::new();
        write_socksaddr(&Host::Ip("192.0.2.1".parse().unwrap()), echo_addr.port(), &mut first).unwrap();
        first.extend_from_slice(head);
        tls.write_all(&frame(2, 1, &first)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tls.write_all(&frame(2, 1, tail)).await.unwrap();

        let mut echoed = Vec::new();
        while echoed.len() < hello.len() {
            tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut hdr))
                .await
                .expect("no reply: dialed the client's IP, not the SNI")
                .unwrap();
            let mut body = vec![0u8; u16::from_be_bytes([hdr[5], hdr[6]]) as usize];
            tls.read_exact(&mut body).await.unwrap();
            match hdr[0] {
                7 => assert!(body.is_empty(), "SYNACK error: {}", String::from_utf8_lossy(&body)),
                2 => echoed.extend_from_slice(&body),
                other => panic!("unexpected frame {other}"),
            }
        }
        assert_eq!(echoed, hello);
    }

    // 7. A probe shorter than the 34-byte auth header is forwarded as soon as it
    //    arrives, not after the handshake timeout.
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        tls.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut resp = vec![0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut resp))
            .await
            .expect("short probe waited for the handshake timeout")
            .unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.contains("FALLBACK"), "expected fallback response, got: {text}");
    }

    // 8. Single slow/throttled stream must not HOL-block other streams on the same AnyTLS session:
    //    bursting 20 frames into a slow-draining stream (far above old 8-frame cap) must not
    //    freeze stream 2 on the same session.
    {
        // User 43 has a 1 Mbps speed limit so stream 1's uplink pauses inside `bucket.wait()`,
        // filling its per-stream queue while stream 2 opens on the same TLS session.
        let slow_uuid = "22222222-3333-4444-5555-666666666666";
        engine
            .upsert_users(
                &tag,
                &[UserInfo {
                    id: 43,
                    uuid: slow_uuid.to_string(),
                    speed_limit: 1, // 1 Mbps (~125 KB/s): 20 * 16 KiB takes >2.5s to drain
                    device_limit: 0,
                    conn_limit: 0,
                }],
            )
            .unwrap();

        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = sink_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        });

        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        let mut init = Sha256::digest(slow_uuid.as_bytes()).to_vec();
        init.extend_from_slice(&0u16.to_be_bytes());
        init.extend_from_slice(&frame(4, 0, b"v=2\npadding-md5=deadbeef"));
        tls.write_all(&init).await.unwrap();
        let mut hdr = [0u8; 7];
        for _ in 0..2 {
            tls.read_exact(&mut hdr).await.unwrap();
            let mut skip = vec![0u8; u16::from_be_bytes([hdr[5], hdr[6]]) as usize];
            tls.read_exact(&mut skip).await.unwrap();
        }

        // Open stream 1 and burst 20 x 16 KiB frames (320 KiB -> >2.5s at 1 Mbps, >8-frame old cap).
        tls.write_all(&frame(1, 1, b"")).await.unwrap();
        let mut s1_addr = Vec::new();
        write_socksaddr(&Host::Ip(sink_addr.ip()), sink_addr.port(), &mut s1_addr).unwrap();
        tls.write_all(&frame(2, 1, &s1_addr)).await.unwrap();
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!((hdr[0], u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])), (7, 1));

        let payload = vec![b'x'; 16 * 1024];
        for _ in 0..20 {
            tls.write_all(&frame(2, 1, &payload)).await.unwrap();
        }

        // Immediately open stream 2 (port 80 local probe) on the SAME session:
        // must get SYNACK + 204 in well under 1s (not blocked behind stream 1's 2.5s drain!).
        tls.write_all(&frame(1, 2, b"")).await.unwrap();
        let mut s2 = Vec::new();
        write_socksaddr(&Host::Domain("cp.cloudflare.com".into()), 80, &mut s2).unwrap();
        s2.extend_from_slice(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n");
        tls.write_all(&frame(2, 2, &s2)).await.unwrap();

        let got_s2 = tokio::time::timeout(Duration::from_millis(800), async {
            loop {
                tls.read_exact(&mut hdr).await.unwrap();
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut body = vec![0u8; len];
                tls.read_exact(&mut body).await.unwrap();
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                if hdr[0] == 2 && sid == 2 {
                    return body;
                }
            }
        })
        .await
        .expect("stream 2 was HOL-blocked by burst on throttled stream 1");
        assert!(String::from_utf8_lossy(&got_s2).starts_with("HTTP/1.1 204 No Content"));
    }

    // 9. High-RTT (>200ms) 2-frame TLS open still sniffs SNI ("localhost") instead of dialing 192.0.2.1.
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        let mut init = Sha256::digest(user_uuid.as_bytes()).to_vec();
        init.extend_from_slice(&0u16.to_be_bytes());
        init.extend_from_slice(&frame(4, 0, b"v=2\npadding-md5=deadbeef"));
        tls.write_all(&init).await.unwrap();
        let mut hdr = [0u8; 7];
        for _ in 0..2 {
            tls.read_exact(&mut hdr).await.unwrap();
            let mut skip = vec![0u8; u16::from_be_bytes([hdr[5], hdr[6]]) as usize];
            tls.read_exact(&mut skip).await.unwrap();
        }

        // Send unroutable TEST-NET IP + echo_addr.port(); only SNI sniffing can redirect to localhost.
        tls.write_all(&frame(1, 1, b"")).await.unwrap();
        let mut addr_only = Vec::new();
        write_socksaddr(&Host::Ip("192.0.2.1".parse().unwrap()), echo_addr.port(), &mut addr_only)
            .unwrap();
        tls.write_all(&frame(2, 1, &addr_only)).await.unwrap();
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 7);

        // Simulate 260ms WAN RTT before ClientHello arrives (past old 200ms SNIFF_TIMEOUT).
        tokio::time::sleep(Duration::from_millis(260)).await;
        let hello = big_client_hello("localhost");
        tls.write_all(&frame(2, 1, &hello)).await.unwrap();

        let mut echoed = Vec::new();
        let read_echo = async {
            while echoed.len() < hello.len() {
                tls.read_exact(&mut hdr).await.unwrap();
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut body = vec![0u8; len];
                tls.read_exact(&mut body).await.unwrap();
                assert_eq!(hdr[0], 2, "expected echoed PSH, got cmd {}", hdr[0]);
                echoed.extend_from_slice(&body);
            }
        };
        tokio::time::timeout(Duration::from_secs(2), read_echo)
            .await
            .expect("high-RTT 2-frame open missed SNI sniff (dialed 192.0.2.1 instead of localhost)");
        assert_eq!(echoed, hello);
    }

    // 10. Cancelling a stream (e.g. limiter kick) while waiting in need_peek must send CMD_FIN
    //     so the client does not hang until its own timeout.
    {
        let tcp = TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), anytls_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        let mut init = Sha256::digest(user_uuid.as_bytes()).to_vec();
        init.extend_from_slice(&0u16.to_be_bytes());
        init.extend_from_slice(&frame(4, 0, b"v=2\npadding-md5=deadbeef"));
        tls.write_all(&init).await.unwrap();
        let mut hdr = [0u8; 7];
        for _ in 0..2 {
            tls.read_exact(&mut hdr).await.unwrap();
            let mut skip = vec![0u8; u16::from_be_bytes([hdr[5], hdr[6]]) as usize];
            tls.read_exact(&mut skip).await.unwrap();
        }

        // Open stream 1 with addr only; server enters need_peek waiting for first bytes.
        tls.write_all(&frame(1, 1, b"")).await.unwrap();
        let mut addr_only = Vec::new();
        write_socksaddr(&Host::Ip(echo_addr.ip()), echo_addr.port(), &mut addr_only).unwrap();
        tls.write_all(&frame(2, 1, &addr_only)).await.unwrap();
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 7);

        // Kick user's connections while stream 1 is still in need_peek.
        limiter_for_kick.close_user_conns(42);

        let got_fin = tokio::time::timeout(Duration::from_secs(1), async {
            tls.read_exact(&mut hdr).await.unwrap();
            (hdr[0], u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]))
        })
        .await
        .expect("cancelled stream never sent CMD_FIN; client would hang until timeout");
        assert_eq!(got_fin, (3, 1), "expected CMD_FIN for sid=1");
    }

    engine.close_all().await;
}

/// AnyTLS frame: cmd, stream id, length-prefixed data.
fn frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut f = vec![cmd];
    f.extend_from_slice(&sid.to_be_bytes());
    f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    f.extend_from_slice(data);
    f
}

/// One-record TLS ClientHello of Chrome's post-quantum size (~1.8 KiB) with the
/// SNI extension after the big key_share (Chrome shuffles extension order).
fn big_client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut exts = vec![0x00, 0x33];
    exts.extend_from_slice(&1700u16.to_be_bytes());
    exts.resize(4 + 1700, 0xab);
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
    exts.extend_from_slice(name);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.push(32);
    body.extend_from_slice(&[9u8; 32]);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let len = body.len();
    let mut hs = vec![0x01, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Start one real TLS connection and wait for an upstream byte. The data pump
/// starts only after all six sessions are open and the first snapshot is applied.
async fn open_download(
    port: u16,
    mut go: tokio::sync::watch::Receiver<bool>,
    tasks: &mut tokio::task::JoinSet<()>,
) -> Arc<AtomicU64> {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tasks.spawn(async move {
        let (mut socket, _) = server.accept().await.unwrap();
        let mut hello = [0; 5];
        socket.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        socket.write_all(b"K").await.unwrap();
        go.wait_for(|v| *v).await.unwrap();
        let payload = vec![42; 32 * 1024];
        while socket.write_all(&payload).await.is_ok() {}
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = insecure_tls_connector()
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut hello = Sha256::digest(USER_UUID.as_bytes()).to_vec();
    hello.extend_from_slice(&0u16.to_be_bytes());
    hello.extend_from_slice(&frame(4, 0, b"v=2\npadding-md5=deadbeef"));
    hello.extend_from_slice(&frame(1, 1, b""));
    let mut first = Vec::new();
    write_socksaddr(&Host::Ip(addr.ip()), addr.port(), &mut first).unwrap();
    first.extend_from_slice(b"hello");
    hello.extend_from_slice(&frame(2, 1, &first));
    tls.write_all(&hello).await.unwrap();

    let mut header = [0; 7];
    let mut data = vec![0; u16::MAX as usize];
    loop {
        tls.read_exact(&mut header).await.unwrap();
        let n = u16::from_be_bytes([header[5], header[6]]) as usize;
        tls.read_exact(&mut data[..n]).await.unwrap();
        if header[0] == 2 {
            assert_eq!(&data[..n], b"K");
            break;
        }
    }
    let received = Arc::new(AtomicU64::new(0));
    let count = received.clone();
    tasks.spawn(async move {
        while tls.read_exact(&mut header).await.is_ok() {
            let n = u16::from_be_bytes([header[5], header[6]]) as usize;
            if tls.read_exact(&mut data[..n]).await.is_err() {
                return;
            }
            // Count only delivered AnyTLS PSH payload, excluding TLS / frame overhead.
            if header[0] == 2 {
                count.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    });
    received
}

async fn check_download_rates(counters: &[Arc<AtomicU64>], phase: &str, expected: [f64; 3]) {
    // Discard the initial one-second burst and allow buffered frames to drain.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let snapshot = || {
        counters
            .iter()
            .map(|n| n.load(Ordering::Relaxed))
            .collect::<Vec<_>>()
    };
    let before = snapshot();
    let started = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let after = snapshot();
    let seconds = started.elapsed().as_secs_f64();
    let flows: Vec<_> = after
        .iter()
        .zip(before)
        .map(|(&end, start)| (end - start) as f64 * 8.0 / seconds / 1e6)
        .collect();
    let nodes: Vec<f64> = flows
        .chunks_exact(2)
        .map(|pair| pair.iter().sum())
        .collect();
    let total: f64 = nodes.iter().sum();
    eprintln!("{phase}: Mbps per session {flows:.3?}, per node {nodes:.3?}, total {total:.3}");
    assert!(
        flows.iter().all(|&v| v > 0.0),
        "{phase}: a connection stalled"
    );
    let target: f64 = expected.iter().sum();
    assert!(
        (total - target).abs() <= target * 0.08,
        "{phase}: {total} vs {target}"
    );
    for (actual, share) in nodes.iter().zip(expected) {
        assert!(
            (actual - share).abs() <= share * 0.15,
            "{phase}: {actual} vs {share}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anytls_dynamic_speed_across_live_nodes() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let engine = Engine::new();
        let (start, go) = tokio::sync::watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        let mut counters = Vec::new();
        let mut nodes = Vec::new();
        for id in 1..=3 {
            // A permanent per-node cap makes the post-revoke rate reproducible.
            let (port, limiter) = start_test_node(&engine, &format!("dsl-{id}"), id, 0, 24).await;
            limiter.update_dynamic_config(Some(DynamicSpeedLimit {
                enable: true,
                global: true,
                version: "policy".into(),
                ..Default::default()
            }));
            for _ in 0..2 {
                counters.push(open_download(port, go.clone(), &mut tasks).await);
            }
            nodes.push(limiter);
        }

        let expiry = r2bx_common::ratelimit::now_unix() + 120;
        let apply = |revision, full, rates: [u64; 3]| {
            for (limiter, limit_bps) in nodes.iter().zip(rates) {
                let users = if limit_bps == 0 {
                    vec![]
                } else {
                    vec![SpeedLimitItem {
                        id: 42,
                        limit_bps,
                        expires_at: expiry,
                        revision,
                        ..Default::default()
                    }]
                };
                assert!(limiter.apply_speed_batch(SpeedLimitBatch {
                    version: "policy".into(),
                    revision,
                    full,
                    users,
                }));
            }
        };
        apply(1, true, [10_000_000; 3]);
        start.send(true).unwrap();
        check_download_rates(&counters, "snapshot", [10.0; 3]).await;
        apply(2, false, [5_000_000, 8_750_000, 16_250_000]);
        check_download_rates(&counters, "redistributed", [5.0, 8.75, 16.25]).await;
        apply(3, true, [0; 3]);
        check_download_rates(&counters, "revoked", [24.0; 3]).await;
        tasks.shutdown().await;
        engine.close_all().await;
    })
    .await
    .expect("AnyTLS speed test timed out");
}

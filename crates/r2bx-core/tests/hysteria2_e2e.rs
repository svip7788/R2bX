use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, EndpointConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use r2bx_common::config::{CertConfig, LimitConfig, NodeOptions};
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{
    Hysteria2Config, NodeInfo, NodeRules, ProtocolConfig, SecurityMode, UserInfo,
};
use r2bx_core::protocol::hysteria2::h3_qpack::{
    decode_h3_headers_frame, encode_h3_request_headers,
};
use r2bx_core::protocol::hysteria2::salamander::{Salamander, SalamanderUdpSocket};
use r2bx_core::protocol::hysteria2::wire::{
    encode_varint, read_varint, Defragger, UdpMessage, FRAME_TYPE_TCP_REQUEST,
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

fn make_quinn_client_cfg() -> QuinnClientConfig {
    r2bx_core::cert::init_crypto_provider();
    let mut tls = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls).unwrap();
    let mut cfg = QuinnClientConfig::new(Arc::new(quic_crypto));
    let mut tc = TransportConfig::default();
    tc.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    tc.datagram_send_buffer_size(2 * 1024 * 1024);
    tc.max_idle_timeout(Some(VarInt::from_u32(15_000).into()));
    cfg.transport_config(Arc::new(tc));
    cfg
}

async fn send_h3_auth(conn: &quinn::Connection, password: &str, cc_rx: u64) -> String {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let cc_str = cc_rx.to_string();
    let req = encode_h3_request_headers(
        "POST",
        "https",
        "hysteria",
        "/auth",
        &[("Hysteria-Auth", password), ("Hysteria-CC-RX", &cc_str)],
    );
    send.write_all(&req).await.unwrap();
    send.finish().unwrap();

    let resp_bytes = recv.read_to_end(16 * 1024).await.unwrap();
    let headers = decode_h3_headers_frame(&resp_bytes).unwrap();
    headers.get(":status").cloned().unwrap_or_default()
}

async fn open_hy2_tcp(
    conn: &quinn::Connection,
    addr: &str,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut buf = Vec::new();
    encode_varint(FRAME_TYPE_TCP_REQUEST, &mut buf);
    encode_varint(addr.len() as u64, &mut buf);
    buf.extend_from_slice(addr.as_bytes());
    encode_varint(4, &mut buf);
    buf.extend_from_slice(b"PAD!");
    send.write_all(&buf).await.unwrap();

    // Read TCPResponse: status(1) + msg_len(varint) + msg + pad_len(varint) + pad
    let status = recv.read_u8().await.unwrap();
    assert_eq!(status, 0, "expected TCPResponse OK");
    let msg_len = read_varint(&mut recv).await.unwrap() as usize;
    if msg_len > 0 {
        let mut msg = vec![0u8; msg_len];
        recv.read_exact(&mut msg).await.unwrap();
    }
    let pad_len = read_varint(&mut recv).await.unwrap() as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        recv.read_exact(&mut pad).await.unwrap();
    }
    (send, recv)
}

#[tokio::test]
async fn hysteria2_auth_tcp_probe_and_fragmented_udp_e2e() {
    // 1. Upstream TCP echo server
    let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_tcp_addr = echo_tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_tcp.accept().await {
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

    // 2. Upstream UDP echo server
    let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_udp_addr = echo_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = echo_udp.recv_from(&mut buf).await {
            let _ = echo_udp.send_to(&buf[..n], from).await;
        }
    });

    // 3. Pick a free UDP port for Hysteria2
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hy2_port = probe.local_addr().unwrap().port();
    drop(probe);

    let engine = Engine::new();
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
        id: 2,
        node_type: "hysteria2".to_string(),
        server_port: hy2_port,
        security: SecurityMode::Tls,
        push_interval: Duration::from_secs(60),
        pull_interval: Duration::from_secs(60),
        rules: NodeRules::default(),
        cert_config: None,
        dynamic_speed_limit: None,
        ip_watch: None,
        conn_limit: None,
        user_egress: None,
        core_hash: "hy2-test".to_string(),
        protocol: ProtocolConfig::Hysteria2(Hysteria2Config {
            ignore_client_bandwidth: false,
            up_mbps: 100,
            down_mbps: 100,
            obfs_type: String::new(),
            obfs_password: String::new(),
            server_name: "localhost".to_string(),
        }),
    };

    let tag = "test-hy2".to_string();
    engine
        .add_node(tag.clone(), &node_info, &options, limiter)
        .await
        .unwrap();
    let user_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    engine
        .replace_users(
            &tag,
            &[UserInfo {
                id: 77,
                uuid: user_uuid.to_string(),
                speed_limit: 0,
                device_limit: 0,
                conn_limit: 0,
            }],
        )
        .unwrap();

    // 4. Connect QUIC client
    let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_ep.set_default_client_config(make_quinn_client_cfg());
    let conn = client_ep
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hy2_port),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();

    // 4a. Wrong auth -> 404 masquerade
    assert_eq!(send_h3_auth(&conn, "wrong-password", 0).await, "404");

    // 4b. Valid auth -> 233 + Brutal CC activation
    assert_eq!(send_h3_auth(&conn, user_uuid, 12_500_000).await, "233");

    // Admin live view watching uid 77 on this node's "panel" (tag prefix).
    let live: Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Arc::default();
    let live_sink = live.clone();
    r2bx_common::livelog::watch(
        "e2e-live",
        "test-",
        77,
        Duration::from_secs(60),
        Arc::new(move |_: &str, data: serde_json::Value| {
            let evs = data["events"].as_array().unwrap().clone();
            live_sink.lock().unwrap().extend(evs);
        }),
    );

    // 4c. TCP stream echo
    {
        let (mut send, mut recv) = open_hy2_tcp(&conn, &echo_tcp_addr.to_string()).await;
        let payload = b"hello-rust-hysteria2-tcp!";
        send.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        recv.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
        send.finish().unwrap();
    }

    // 4d. Plaintext HTTP latency probe fast-reply (2 keep-alive requests on same stream)
    {
        let (mut send, mut recv) = open_hy2_tcp(&conn, "cp.cloudflare.com:80").await;
        for _ in 0..2 {
            send.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n")
                .await
                .unwrap();
            let chunk = recv.read_chunk(1024, true).await.unwrap().unwrap();
            let text = String::from_utf8_lossy(&chunk.bytes);
            assert!(text.starts_with("HTTP/1.1 204 No Content"), "got: {text}");
        }
        send.finish().unwrap();
    }

    // 4e. Fragmented UDP echo (2400 bytes -> 3 datagrams up, 3 datagrams down)
    {
        let big_payload = vec![0x5a; 2400];
        let msg = UdpMessage {
            session_id: 101,
            packet_id: 1,
            frag_id: 0,
            frag_count: 1,
            addr: echo_udp_addr.to_string(),
            data: big_payload.clone(),
        };
        let frags = msg.fragment(1000);
        assert!(frags.len() >= 3);
        for f in frags {
            conn.send_datagram(Bytes::from(f.serialize())).unwrap();
        }

        let mut df = Defragger::default();
        let assembled = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let dgram = conn.read_datagram().await.unwrap();
                let m = UdpMessage::parse(&dgram).unwrap();
                if let Some(done) = df.feed(m) {
                    return done;
                }
            }
        })
        .await
        .expect("timed out waiting for fragmented UDP reply");

        assert_eq!(assembled.session_id, 101);
        assert_eq!(assembled.data, big_payload);
    }

    // Verify lock-free traffic counters recorded TCP + UDP traffic
    let traffic = engine.take_traffic(&tag, 0);
    assert_eq!(traffic.len(), 1);
    assert_eq!(traffic[0].uid, 77);
    assert!(traffic[0].upload >= 2425);
    assert!(traffic[0].download >= 2425);

    // 4f. Removing the user immediately kicks the live QUIC connection on next stream attempt
    engine.remove_uids(&tag, &[77]).unwrap();
    if let Ok((mut send, mut recv)) = conn.open_bi().await {
        let mut buf = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut buf);
        let addr = echo_tcp_addr.to_string();
        encode_varint(addr.len() as u64, &mut buf);
        buf.extend_from_slice(addr.as_bytes());
        encode_varint(0, &mut buf);
        let _ = send.write_all(&buf).await;
        // Expect error TCPResponse (status=1) or connection close
        if let Ok(status) = recv.read_u8().await {
            assert_eq!(status, 1, "removed user must be rejected");
        }
    }
    let closed = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    assert!(closed.is_ok(), "QUIC connection should be closed after user removal");

    // Live view saw the proxied TCP stream and UDP session, opened and closed.
    let has_close = |net: &str, port: u16| {
        live.lock()
            .unwrap()
            .iter()
            .any(|e| e["k"] == "close" && e["net"] == net && e["port"] == port && e["host"] == "127.0.0.1")
    };
    for _ in 0..50 {
        if has_close("tcp", echo_tcp_addr.port()) && has_close("udp", echo_udp_addr.port()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    {
        let evs = live.lock().unwrap().clone();
        assert!(has_close("tcp", echo_tcp_addr.port()), "{evs:#?}");
        assert!(has_close("udp", echo_udp_addr.port()), "{evs:#?}");
        for close in evs.iter().filter(|e| e["k"] == "close") {
            assert!(evs.iter().any(|o| o["k"] == "open" && o["id"] == close["id"]), "{evs:#?}");
            assert!(close["up"].as_u64().unwrap_or(0) > 0, "{close}");
        }
    }
    r2bx_common::livelog::stop("e2e-live");

    engine.close_all().await;
}

#[tokio::test]
async fn hysteria2_salamander_obfs_e2e() {
    let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_tcp_addr = echo_tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_tcp.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hy2_port = probe.local_addr().unwrap().port();
    drop(probe);

    let obfs_pw = "salamander-super-secret";
    let engine = Engine::new();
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
        id: 3,
        node_type: "hysteria2".to_string(),
        server_port: hy2_port,
        security: SecurityMode::Tls,
        push_interval: Duration::from_secs(60),
        pull_interval: Duration::from_secs(60),
        rules: NodeRules::default(),
        cert_config: None,
        dynamic_speed_limit: None,
        ip_watch: None,
        conn_limit: None,
        user_egress: None,
        core_hash: "hy2-obfs".to_string(),
        protocol: ProtocolConfig::Hysteria2(Hysteria2Config {
            ignore_client_bandwidth: true,
            up_mbps: 50,
            down_mbps: 50,
            obfs_type: "salamander".to_string(),
            obfs_password: obfs_pw.to_string(),
            server_name: "localhost".to_string(),
        }),
    };

    let tag = "test-hy2-obfs".to_string();
    engine
        .add_node(tag.clone(), &node_info, &options, limiter)
        .await
        .unwrap();
    let user_uuid = "99999999-8888-7777-6666-555555555555";
    engine
        .replace_users(
            &tag,
            &[UserInfo {
                id: 88,
                uuid: user_uuid.to_string(),
                speed_limit: 0,
                device_limit: 0,
                conn_limit: 0,
            }],
        )
        .unwrap();

    // Client endpoint wrapped with matching Salamander obfuscator
    let client_raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_sock = Arc::new(SalamanderUdpSocket::new(
        client_raw,
        Salamander::new(obfs_pw.as_bytes()).unwrap(),
    ).unwrap());
    let mut client_ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        client_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client_ep.set_default_client_config(make_quinn_client_cfg());

    let conn = client_ep
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hy2_port),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();

    assert_eq!(send_h3_auth(&conn, user_uuid, 0).await, "233");

    let (mut send, mut recv) = open_hy2_tcp(&conn, &echo_tcp_addr.to_string()).await;
    let payload = b"salamander-encrypted-ok!";
    send.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    recv.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    conn.close(VarInt::from_u32(0x100), b"done");
    engine.close_all().await;
}

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::agreement::{PrivateKey, X25519};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use r2bx_common::config::{LimitConfig, NodeOptions};
use r2bx_common::limiter::NodeLimiter;
use r2bx_common::types::{
    NodeInfo, NodeRules, ProtocolConfig, RealityExtraConfig, SecurityMode, TlsSettings, UserInfo,
    VlessConfig,
};
use r2bx_core::protocol::vless::reality::test_client::connect_reality_client;
use r2bx_core::protocol::vless::vision::{
    VisionPadder, VisionTlsFilter, VisionUnpadder, CMD_PADDING_DIRECT,
};
use r2bx_core::protocol::vless::wire::{
    try_parse_xudp_frame, CMD_MUX, CMD_TCP, CMD_UDP, MUX_NET_UDP, MUX_OPT_DATA, MUX_STATUS_KEEP,
    MUX_STATUS_NEW,
};
use r2bx_core::Engine;

fn build_vless_req(uuid: &[u8; 16], flow: &str, cmd: u8, dest: SocketAddr) -> Vec<u8> {
    let mut out = vec![0u8];
    out.extend_from_slice(uuid);
    if flow.is_empty() {
        out.push(0);
    } else {
        let mut addons = vec![0x0a, flow.len() as u8];
        addons.extend_from_slice(flow.as_bytes());
        out.push(addons.len() as u8);
        out.extend_from_slice(&addons);
    }
    out.push(cmd);
    out.extend_from_slice(&dest.port().to_be_bytes());
    match dest.ip() {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(3);
            out.extend_from_slice(&v6.octets());
        }
    }
    out
}

/// VLESS request with Vision flow whose first payload is padded and immediately
/// ends padding (what an xray client sends for non-TLS inner traffic).
fn build_vision_req(uuid: &[u8; 16], dest: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut req = build_vless_req(uuid, "xtls-rprx-vision", CMD_TCP, dest);
    let f = VisionTlsFilter {
        packets_remaining: 0,
        ..Default::default()
    };
    let mut padder = VisionPadder::new(*uuid);
    req.extend_from_slice(&padder.pad(payload, &f));
    req
}

/// Read exactly `n` unpadded bytes from a Vision downlink.
async fn read_vision_exact(
    rd: &mut r2bx_core::protocol::vless::reality::RealityReadHalf,
    unpadder: &mut VisionUnpadder,
    n: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    while out.len() < n {
        let k = rd.read_chunk(&mut tmp).await.unwrap();
        assert!(k > 0, "unexpected EOF");
        let (u, _) = unpadder.unpad(&tmp[..k]);
        out.extend_from_slice(&u);
    }
    assert_eq!(out.len(), n);
    out
}

#[tokio::test]
async fn vless_reality_x25519_mlkem768_vision_udp_and_fallback_e2e() {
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
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = echo_udp.recv_from(&mut buf).await {
            let _ = echo_udp.send_to(&buf[..n], from).await;
        }
    });

    // 3. Fake REALITY dest fallback server (replies "DEST-TARGET-OK" when active probe hits it)
    let dest_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_addr = dest_srv.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = dest_srv.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"DEST-TARGET-OK").await;
            });
        }
    });

    // 4. Generate REALITY X25519 server keypair
    let rng = SystemRandom::new();
    let mut srv_priv_bytes = [0u8; 32];
    rng.fill(&mut srv_priv_bytes).unwrap();
    srv_priv_bytes[0] &= 248;
    srv_priv_bytes[31] &= 127;
    srv_priv_bytes[31] |= 64;
    let srv_priv = PrivateKey::from_private_key(&X25519, &srv_priv_bytes).unwrap();
    let srv_pub: [u8; 32] = srv_priv
        .compute_public_key()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_priv_bytes);

    let short_id_hex = "0123456789abcdef";
    let short_id: [u8; 8] = hex::decode(short_id_hex).unwrap().try_into().unwrap();

    // 5. Start VLESS-REALITY node
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vless_port = probe.local_addr().unwrap().port();
    drop(probe);

    let engine = Engine::new();
    let limiter = NodeLimiter::new(&LimitConfig::default());
    let options = NodeOptions {
        allow_private_outbound: true, // tests dial 127.0.0.1
        listen_ip: "127.0.0.1".to_string(),
        send_ip: "0.0.0.0".to_string(),
        ..NodeOptions::default()
    };
    let node_info = NodeInfo {
        id: 10,
        node_type: "vless".to_string(),
        server_port: vless_port,
        security: SecurityMode::Reality,
        push_interval: Duration::from_secs(60),
        pull_interval: Duration::from_secs(60),
        rules: NodeRules::default(),
        cert_config: None,
        dynamic_speed_limit: None,
        ip_watch: None,
        conn_limit: None,
        user_egress: None,
        core_hash: "vless-reality".to_string(),
        protocol: ProtocolConfig::Vless(VlessConfig {
            flow: "xtls-rprx-vision".to_string(),
            network: "tcp".to_string(),
            tls_settings: TlsSettings {
                server_name: "www.example.com".to_string(),
                dest: "127.0.0.1".to_string(),
                server_port: dest_addr.port().to_string(),
                short_id: short_id_hex.to_string(),
                private_key: priv_b64,
                mldsa65_seed: String::new(),
                xver: 0,
            },
            reality_config: RealityExtraConfig::default(),
            accept_proxy_protocol: false,
        }),
    };

    let tag = "test-vless-reality".to_string();
    engine
        .add_node(tag.clone(), &node_info, &options, limiter)
        .await
        .unwrap();

    let user_uuid_str = "12345678-1234-5678-1234-567812345678";
    let user_uuid: [u8; 16] = *uuid::Uuid::parse_str(user_uuid_str).unwrap().as_bytes();
    engine
        .replace_users(
            &tag,
            &[UserInfo {
                id: 99,
                uuid: user_uuid_str.to_string(),
                speed_limit: 0,
                device_limit: 0,
                conn_limit: 0,
            }],
        )
        .unwrap();

    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), vless_port);

    // Admin live view watching uid 99 on this node's "panel" (tag prefix).
    let live: Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Arc::default();
    let live_sink = live.clone();
    r2bx_common::livelog::watch(
        "e2e-live",
        "test-",
        99,
        Duration::from_secs(60),
        Arc::new(move |_: &str, data: serde_json::Value| {
            let evs = data["events"].as_array().unwrap().clone();
            live_sink.lock().unwrap().extend(evs);
        }),
    );

    // Test A: REALITY with classic X25519 (mihomo / Shadowrocket compatibility)
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, false)
                .await
                .unwrap();

        let req = build_vision_req(&user_uuid, echo_tcp_addr, b"hello-reality-x25519!");
        wr.write_all_data(&req).await.unwrap();

        let mut resp_hdr = [0u8; 2];
        rd.read_exact_bytes(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut unpadder = VisionUnpadder::new(user_uuid);
        let echo = read_vision_exact(&mut rd, &mut unpadder, 21).await;
        assert_eq!(&echo, b"hello-reality-x25519!");
    }

    // Test B: REALITY with Post-Quantum X25519MLKEM768 hybrid (latest Xray / sing-box)
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, true)
                .await
                .unwrap();

        let req = build_vision_req(&user_uuid, echo_tcp_addr, b"hello-reality-mlkem768!");
        wr.write_all_data(&req).await.unwrap();

        let mut resp_hdr = [0u8; 2];
        rd.read_exact_bytes(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut unpadder = VisionUnpadder::new(user_uuid);
        let echo = read_vision_exact(&mut rd, &mut unpadder, 23).await;
        assert_eq!(&echo, b"hello-reality-mlkem768!");
    }

    // Test C: VLESS + REALITY + XTLS-Vision direct-copy unwrap (outer TLS bypassed after CMD_PADDING_DIRECT!)
    {
        // Simulated upstream inner-TLS-1.3 server: responds with a TLS 1.3 ServerHello + AppData record,
        // then echoes raw bytes directly.
        let fake_tls_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_tls_addr = fake_tls_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = fake_tls_srv.accept().await.unwrap();
            let mut ch = [0u8; 64];
            let _ = s.read(&mut ch).await;
            // Send synthetic TLS 1.3 ServerHello (0x16 0x03 0x03, len=0x55, type=0x02, cipher=0x1301, ext=002b00020304)
            let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x55, 0x02];
            sh.resize(43, 0);
            sh.push(32);
            sh.extend_from_slice(&[0u8; 32]);
            sh.extend_from_slice(&0x1301u16.to_be_bytes());
            sh.extend_from_slice(&[0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            s.write_all(&sh).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            // Send inner TLS 1.3 ApplicationData record -> triggers server Vision CMD_PADDING_DIRECT!
            let mut app1 = vec![0x17, 0x03, 0x03, 0x00, 0x05];
            app1.extend_from_slice(b"FIRST");
            s.write_all(&app1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            // Send second raw payload AFTER direct switch (must arrive unencrypted over raw TCP!)
            let mut app2 = vec![0x17, 0x03, 0x03, 0x00, 0x06];
            app2.extend_from_slice(b"DIRECT");
            s.write_all(&app2).await.unwrap();
            // Echo client's direct-mode uplink back
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        });

        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, true)
                .await
                .unwrap();

        // Send VLESS Vision request + padded synthetic inner ClientHello
        let mut req = build_vless_req(&user_uuid, "xtls-rprx-vision", CMD_TCP, fake_tls_addr);
        let mut cli_filter = VisionTlsFilter::default();
        let inner_ch = vec![0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0, 0, 1, 0];
        cli_filter.filter(&inner_ch);
        let mut cli_padder = VisionPadder::new(user_uuid);
        req.extend_from_slice(&cli_padder.pad(&inner_ch, &cli_filter));
        wr.write_all_data(&req).await.unwrap();

        // Read VLESS response header + ServerHello (padded) + AppData #1 (padded with CMD_PADDING_DIRECT)
        let mut resp_hdr = [0u8; 2];
        rd.read_exact_bytes(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut cli_unpadder = VisionUnpadder::new(user_uuid);
        let mut collected_inner = Vec::new();
        let mut tmp = [0u8; 4096];
        while !cli_unpadder.switch_to_direct {
            let n = rd.read_chunk(&mut tmp).await.unwrap();
            assert!(n > 0);
            let (plain, leftover) = cli_unpadder.unpad(&tmp[..n]);
            collected_inner.extend_from_slice(&plain);
            if cli_unpadder.switch_to_direct {
                // Server sent CMD_PADDING_DIRECT -> switch client reader to RAW TCP direct mode!
                rd.switch_to_direct();
                collected_inner.extend_from_slice(&leftover);
            }
        }
        assert!(collected_inner.windows(5).any(|w| w == b"FIRST"));

        // Read AppData #2 DIRECTLY over raw TCP (outer TLS completely bypassed!)
        let mut direct_buf = vec![0u8; 11];
        rd.read_exact_bytes(&mut direct_buf).await.unwrap();
        assert_eq!(&direct_buf[5..], b"DIRECT");

        // Now client switches its uplink to direct mode via CMD_PADDING_DIRECT and sends raw bytes
        let mut up_direct = vec![CMD_PADDING_DIRECT, 0, 0, 0, 0];
        wr.write_all_data(&up_direct).await.unwrap();
        up_direct.clear();
        wr.switch_to_direct();
        wr.write_all_data(b"RAW-UPLINK-OK").await.unwrap();

        let mut echoed = [0u8; 13];
        rd.read_exact_bytes(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"RAW-UPLINK-OK");
    }

    // Test D: VLESS + REALITY UDP echo
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, false)
                .await
                .unwrap();

        let mut req = build_vless_req(&user_uuid, "", CMD_UDP, echo_udp_addr);
        let pkt = b"hello-vless-udp!";
        req.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        req.extend_from_slice(pkt);
        wr.write_all_data(&req).await.unwrap();

        let mut hdr = [0u8; 4];
        rd.read_exact_bytes(&mut hdr).await.unwrap();
        assert_eq!(&hdr[0..2], &[0x00, 0x00]);
        let rlen = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut body = vec![0u8; rlen];
        rd.read_exact_bytes(&mut body).await.unwrap();
        assert_eq!(&body, pkt);
    }

    // Test E: Active probe / invalid ClientHello -> transparent fallback to `dest`
    {
        let mut probe_tcp = TcpStream::connect(srv_addr).await.unwrap();
        probe_tcp
            .write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 64];
        let n = probe_tcp.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"DEST-TARGET-OK");
    }

    // Test F: Xray-core XUDP (`CMD_MUX`) wrapped in XTLS-Vision padding over REALITY
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, true)
                .await
                .unwrap();

        // Build VLESS header with CMD_MUX (no port/addr) + flow="xtls-rprx-vision"
        let flow = b"xtls-rprx-vision";
        let mut req = vec![0u8];
        req.extend_from_slice(&user_uuid);
        let mut addons = vec![0x0a, flow.len() as u8];
        addons.extend_from_slice(flow);
        req.push(addons.len() as u8);
        req.extend_from_slice(&addons);
        req.push(CMD_MUX);

        // Build XUDP NEW frame targeting echo_udp_addr with GlobalID
        let pkt = b"hello-xudp-vision!";
        let mut xudp = Vec::new();
        let meta_len: u16 = 2 + 1 + 1 + 1 + 2 + 1 + 4 + 8; // sid+status+opt+net+port+atyp+ipv4+globalID
        xudp.extend_from_slice(&meta_len.to_be_bytes());
        xudp.extend_from_slice(&0u16.to_be_bytes()); // session_id = 0
        xudp.push(MUX_STATUS_NEW);
        xudp.push(MUX_OPT_DATA);
        xudp.push(MUX_NET_UDP);
        xudp.extend_from_slice(&echo_udp_addr.port().to_be_bytes());
        xudp.push(1); // IPv4
        let IpAddr::V4(v4) = echo_udp_addr.ip() else {
            unreachable!();
        };
        xudp.extend_from_slice(&v4.octets());
        xudp.extend_from_slice(&[0xaa; 8]); // GlobalID
        xudp.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        xudp.extend_from_slice(pkt);

        let mut cli_filter = VisionTlsFilter::default();
        cli_filter.filter(&xudp);
        let mut cli_padder = VisionPadder::new(user_uuid);
        req.extend_from_slice(&cli_padder.pad(&xudp, &cli_filter));
        wr.write_all_data(&req).await.unwrap();

        // Read VLESS response header + Vision-padded XUDP response frame
        let mut resp_hdr = [0u8; 2];
        rd.read_exact_bytes(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut cli_unpadder = VisionUnpadder::new(user_uuid);
        let mut plain_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let parsed_frame = loop {
            let n = rd.read_chunk(&mut tmp).await.unwrap();
            assert!(n > 0);
            let (u, _) = cli_unpadder.unpad(&tmp[..n]);
            plain_buf.extend_from_slice(&u);
            if let Some((frame, _)) = try_parse_xudp_frame(&plain_buf).unwrap() {
                break frame;
            }
        };
        assert_eq!(parsed_frame.session_id, 0);
        assert_eq!(parsed_frame.status, MUX_STATUS_KEEP);
        assert_eq!(parsed_frame.payload.as_deref(), Some(pkt.as_slice()));
    }

    // Test G: TLS 1.3 KeyUpdate mid-stream rotation over REALITY
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, false)
                .await
                .unwrap();

        let req = build_vision_req(&user_uuid, echo_tcp_addr, b"before-ku");
        wr.write_all_data(&req).await.unwrap();

        let mut resp_hdr = [0u8; 2];
        rd.read_exact_bytes(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);
        let mut unpadder = VisionUnpadder::new(user_uuid);
        let b1 = read_vision_exact(&mut rd, &mut unpadder, 9).await;
        assert_eq!(&b1, b"before-ku");

        // Rotate client write key via RFC 8446 KeyUpdate and keep sending!
        wr.send_key_update().await.unwrap();
        wr.write_all_data(b"after-key-update!").await.unwrap();
        let b2 = read_vision_exact(&mut rd, &mut unpadder, 17).await;
        assert_eq!(&b2, b"after-key-update!");
    }

    // Test H: Post-handshake ChangeCipherSpec flood must be rejected immediately (not spin)
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, false)
                .await
                .unwrap();
        // Inject illegal post-handshake CCS record
        wr.write_raw_tcp(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_secs(2), rd.read_chunk(&mut buf)).await;
        assert!(matches!(res, Ok(Ok(0)) | Ok(Err(_))));
    }

    // Test I: HTTP/1.1 keep-alive 2x latency probe over REALITY + Vision
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let (mut rd, mut wr) =
            connect_reality_client(tcp, srv_pub, "www.example.com", short_id, false)
                .await
                .unwrap();

        // Build VLESS request targeting domain "cp.cloudflare.com":80 with Vision
        let flow = b"xtls-rprx-vision";
        let dom = b"cp.cloudflare.com";
        let mut req = vec![0u8];
        req.extend_from_slice(&user_uuid);
        let mut addons = vec![0x0a, flow.len() as u8];
        addons.extend_from_slice(flow);
        req.push(addons.len() as u8);
        req.extend_from_slice(&addons);
        req.push(CMD_TCP);
        req.extend_from_slice(&80u16.to_be_bytes());
        req.push(2); // domain
        req.push(dom.len() as u8);
        req.extend_from_slice(dom);

        let http_req = b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: keep-alive\r\n\r\n";
        let mut f = VisionTlsFilter::default();
        f.packets_remaining = 0; // send CMD_PADDING_END immediately on non-TLS probe
        let mut padder = VisionPadder::new(user_uuid);
        req.extend_from_slice(&padder.pad(http_req, &f));
        wr.write_all_data(&req).await.unwrap();

        let mut resp_hdr = [0u8; 2];
        rd.read_exact_bytes(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr, [0x00, 0x00]);

        let mut unpadder = VisionUnpadder::new(user_uuid);
        let mut r1 = Vec::new();
        let mut tmp = [0u8; 4096];
        while !r1.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = rd.read_chunk(&mut tmp).await.unwrap();
            assert!(n > 0);
            let (u, _) = unpadder.unpad(&tmp[..n]);
            r1.extend_from_slice(&u);
        }
        assert!(std::str::from_utf8(&r1).unwrap().starts_with("HTTP/1.1 204"));

        // Second probe on the SAME keep-alive connection (post CMD_PADDING_END)
        wr.write_all_data(http_req).await.unwrap();
        let mut r2 = Vec::new();
        while !r2.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = rd.read_chunk(&mut tmp).await.unwrap();
            assert!(n > 0);
            r2.extend_from_slice(&tmp[..n]);
        }
        assert!(std::str::from_utf8(&r2).unwrap().starts_with("HTTP/1.1 204"));
    }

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

    // Verify lock-free traffic counters recorded usage
    let traffic = engine.take_traffic(&tag, 0);
    assert_eq!(traffic.len(), 1);
    assert_eq!(traffic[0].uid, 99);
    assert!(traffic[0].upload > 50);
    assert!(traffic[0].download > 50);

    engine.close_all().await;
}

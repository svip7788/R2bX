pub mod brutal;
pub mod h3_qpack;
pub mod salamander;
pub mod wire;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig, ServerConfig, TransportConfig, VarInt,
};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, RwLock};
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tracing::debug;

use r2bx_common::addr::{Destination, Host};
use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::config::NodeOptions;
use r2bx_common::limiter::{BtAction, ConnGuard, LimitCheck, NodeLimiter};
use r2bx_common::probe::{match_probe_response, PROBE_PORT};
use r2bx_common::ratelimit::BucketHolder;
use r2bx_common::sniffer::{sniff_tcp, tls_sni_needs_more};
use r2bx_common::sshguard::SSH_PORT;
use r2bx_common::types::Hysteria2Config;
use r2bx_common::user_table::{UserSlot, UserTable};

use crate::cert::build_tls_server_config;
use crate::copy::{Activity, DEFAULT_CONN_IDLE};
use crate::protocol::udp_guard::{check_udp_packet, SeenDests, UdpVerdict};
use crate::outbound::{
    bind_quic_udp_socket, dial_tcp, DialConfig, OutUdpTransport, SessionUdpRouter,
};

use self::brutal::BrutalFactory;
use self::h3_qpack::{
    build_server_settings_stream, decode_qpack_headers, encode_h3_data,
    encode_h3_response_headers, H3_FRAME_HEADERS, H3_STREAM_CONTROL, H3_STREAM_QPACK_DECODER,
    H3_STREAM_QPACK_ENCODER,
};
use self::salamander::{Salamander, SalamanderUdpSocket, SALAMANDER_SALT_LEN};
use self::wire::{
    encode_udp_datagrams, random_padding, read_tcp_request, read_varint, write_tcp_response,
    Defragger, UdpMessage,
    FRAME_TYPE_TCP_REQUEST,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);
const MAX_UDP_SESSIONS_PER_CONN: usize = 512;
const MAX_H3_HEADER_FRAME: usize = 32 * 1024;
const MAX_UNAUTH_STREAMS: u32 = 8;
/// Unauthenticated connections are closed after this long (keep-alive would
/// otherwise keep them open forever).
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent bidi streams granted before auth (the /auth request plus a few
/// pipelined TCP requests). Raised to `MAX_BIDI_STREAMS` once authenticated.
const PRE_AUTH_BIDI_STREAMS: u32 = 8;
const MAX_BIDI_STREAMS: u32 = 1024;
const STATUS_AUTH_OK: u16 = 233;
const H3_ERR_NO_ERROR: u32 = 0x100;

struct SharedCfg {
    tag: String,
    up_bps: u64,
    down_bps: u64,
    ignore_client_bandwidth: bool,
    disable_sniffing: bool,
    dial_cfg: DialConfig,
    users: Arc<UserTable>,
    limiter: Arc<NodeLimiter>,
}

/// How much unacknowledged data quinn may buffer per connection once the send
/// rate is fixed: one second of it. quinn's default is a flat 10 MB, which a
/// slow client's fast downloads fill and hold in server memory, and which caps
/// a fast link at 10 MB per RTT. In BBR mode (rate unknown) the default stays.
fn brutal_send_window(bps: u64) -> u64 {
    bps.clamp(1024 * 1024, 32 * 1024 * 1024)
}

fn build_transport_config(target_bps: Arc<AtomicU64>, salamander: bool) -> Arc<TransportConfig> {
    let mut tc = TransportConfig::default();
    if salamander {
        // The 8-byte salt rides outside the QUIC packet: probe 8 bytes lower so
        // the datagram on the wire tops out at the same 1452 as without obfs.
        let mut mtud = MtuDiscoveryConfig::default();
        mtud.upper_bound(1452 - SALAMANDER_SALT_LEN as u16);
        tc.mtu_discovery_config(Some(mtud));
    }
    tc.max_idle_timeout(Some(VarInt::from_u32(60_000).into()));
    tc.keep_alive_interval(Some(Duration::from_secs(20)));
    tc.max_concurrent_bidi_streams(VarInt::from_u32(PRE_AUTH_BIDI_STREAMS));
    tc.max_concurrent_uni_streams(VarInt::from_u32(16));
    tc.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    tc.datagram_send_buffer_size(2 * 1024 * 1024);
    // Receive windows only bound *client upload* (client→server) data we may
    // have to buffer. A rate-limited user, or a target that reads slowly, leaves
    // up to the full window queued in server memory per connection: at 20 MiB
    // that was ~2 GiB for 100 such users. The connection window is that bound;
    // a stream may use most of it (8 MiB, as Hysteria does), since on a lossy
    // long link a stream window holes from lost packets: 4 MiB held one upload
    // to 10 MB/s at 180 ms RTT and 1% loss, against 16 MB/s for V2bX-pro.
    // Download speed is governed by the client's windows and Brutal.
    tc.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
    tc.receive_window(VarInt::from_u32(10 * 1024 * 1024));
    tc.congestion_controller_factory(Arc::new(BrutalFactory::new(target_bps)));
    Arc::new(tc)
}

#[allow(clippy::too_many_arguments)]
pub async fn spawn_server(
    tag: String,
    listen_addr: SocketAddr,
    cfg: Hysteria2Config,
    options: NodeOptions,
    dial_cfg: DialConfig,
    users: Arc<UserTable>,
    limiter: Arc<NodeLimiter>,
    shutdown: Arc<Cancel>,
) -> Result<JoinHandle<()>> {
    let tls_cfg = build_tls_server_config(&options.cert_config, vec![b"h3".to_vec()])
        .with_context(|| format!("build Hysteria2 TLS config for {tag}"))?;
    let quic_crypto = Arc::new(
        QuicServerConfig::try_from(tls_cfg).context("convert rustls config to QUIC config")?,
    );

    // Base server config used for endpoint creation; each accepted connection gets its own
    // per-connection `AdaptiveBrutalController` target_bps via `incoming.accept_with(...)`.
    let base_srv = ServerConfig::with_crypto(quic_crypto.clone());

    let std_udp = bind_quic_udp_socket(listen_addr)
        .with_context(|| format!("bind Hysteria2 UDP socket {listen_addr}"))?;

    let salamander =
        cfg.obfs_type.eq_ignore_ascii_case("salamander") && !cfg.obfs_password.is_empty();
    let endpoint = if salamander {
        let obfs = Salamander::new(cfg.obfs_password.as_bytes())?;
        let raw_udp = tokio::net::UdpSocket::from_std(std_udp)
            .context("convert Salamander UDP socket to tokio")?;
        let wrapped = Arc::new(
            SalamanderUdpSocket::new(raw_udp, obfs).context("set up Salamander UDP socket")?,
        );
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(base_srv),
            wrapped,
            Arc::new(quinn::TokioRuntime),
        )
        .context("create Quinn endpoint with Salamander")?
    } else {
        // Native Quinn UDP socket with SO_REUSEPORT + 4 MiB buffers + Linux recvmmsg/sendmmsg + GSO/GRO.
        Endpoint::new(
            EndpointConfig::default(),
            Some(base_srv),
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .context("create Quinn endpoint")?
    };

    // Panel reports up_mbps / down_mbps in Mbps; convert to bytes/sec.
    let up_bps = cfg.up_mbps.saturating_mul(1_000_000) / 8;
    let down_bps = cfg.down_mbps.saturating_mul(1_000_000) / 8;

    let shared = Arc::new(SharedCfg {
        tag,
        up_bps,
        down_bps,
        ignore_client_bandwidth: cfg.ignore_client_bandwidth,
        disable_sniffing: options.disable_sniffing,
        dial_cfg,
        users,
        limiter,
    });

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    endpoint.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"shutdown");
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let target_bps = Arc::new(AtomicU64::new(0));
                    let mut conn_srv = ServerConfig::with_crypto(quic_crypto.clone());
                    conn_srv.transport_config(build_transport_config(target_bps.clone(), salamander));

                    let shared = shared.clone();
                    tokio::spawn(async move {
                        let Ok(connecting) = incoming.accept_with(Arc::new(conn_srv)) else {
                            return;
                        };
                        let conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await {
                            Ok(Ok(c)) => c,
                            Ok(Err(e)) => {
                                debug!(tag = %shared.tag, "hysteria2 quic handshake failed: {e}");
                                return;
                            }
                            Err(_) => return,
                        };
                        handle_quic_conn(conn, target_bps, shared).await;
                    });
                }
            }
        }
    });

    Ok(task)
}

struct AuthState {
    user: Option<Arc<UserSlot>>,
    udp_started: bool,
}

async fn handle_quic_conn(
    conn: Connection,
    target_bps: Arc<AtomicU64>,
    cfg: Arc<SharedCfg>,
) {
    let peer = conn.remote_address();

    // 1. Open HTTP/3 server control stream (bounded timeout against malicious peers) and keep it
    //    alive for the connection lifetime so clients never see H3_CLOSED_CRITICAL_STREAM.
    let _ctrl_stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.open_uni()).await {
        Ok(Ok(mut send)) => {
            let _ = send.write_all(&build_server_settings_stream()).await;
            Some(send)
        }
        _ => return,
    };

    // 2. Drain client HTTP/3 unidirectional streams (control + QPACK encoder/decoder).
    let uni_conn = conn.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let Ok(stype) = read_varint(&mut recv).await else {
                    return;
                };
                if matches!(
                    stype,
                    H3_STREAM_CONTROL | H3_STREAM_QPACK_ENCODER | H3_STREAM_QPACK_DECODER
                ) {
                    let mut sink = [0u8; 256];
                    while let Ok(Some(_)) = recv.read(&mut sink).await {}
                }
            });
        }
    });

    let auth_state = Arc::new(RwLock::new(AuthState {
        user: None,
        udp_started: false,
    }));
    let unauth_attempts = Arc::new(AtomicU32::new(0));

    // Auth deadline: without it a peer that never authenticates (but ACKs our
    // keep-alives) holds the connection and its stream buffers indefinitely.
    {
        let conn = conn.clone();
        let auth_state = auth_state.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = conn.closed() => {}
                _ = tokio::time::sleep(AUTH_TIMEOUT) => {
                    if auth_state.read().await.user.is_none() {
                        conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"");
                    }
                }
            }
        });
    }

    // 3. Accept bidirectional streams (HTTP/3 /auth requests AND Hysteria2 0x401 TCP streams).
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let conn_c = conn.clone();
        let auth_c = auth_state.clone();
        let bps_c = target_bps.clone();
        let cfg_c = cfg.clone();
        let unauth_c = unauth_attempts.clone();

        tokio::spawn(async move {
            let first = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_varint(&mut recv)).await
            {
                Ok(Ok(v)) => v,
                _ => return,
            };

            match first {
                H3_FRAME_HEADERS => {
                    // Whole request (length, header block, response) is bounded.
                    let _ = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        handle_h3_request(send, recv, conn_c, peer, auth_c, bps_c, unauth_c, cfg_c),
                    )
                    .await;
                }
                FRAME_TYPE_TCP_REQUEST => {
                    let user = auth_c.read().await.user.clone();
                    let Some(user) = user else {
                        let _ = send.finish();
                        if unauth_c.fetch_add(1, Ordering::Relaxed) >= MAX_UNAUTH_STREAMS {
                            conn_c.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"");
                        }
                        return;
                    };
                    handle_tcp_stream(conn_c, send, recv, peer.ip(), user, cfg_c).await;
                }
                _ => {
                    if auth_c.read().await.user.is_none()
                        && unauth_c.fetch_add(1, Ordering::Relaxed) >= MAX_UNAUTH_STREAMS
                    {
                        conn_c.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"");
                    }
                }
            }
        });
    }

    uni_task.abort();
}

#[allow(clippy::too_many_arguments)]
async fn handle_h3_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: Connection,
    peer: SocketAddr,
    auth_state: Arc<RwLock<AuthState>>,
    target_bps: Arc<AtomicU64>,
    unauth_attempts: Arc<AtomicU32>,
    cfg: Arc<SharedCfg>,
) {
    let Ok(frame_len_u64) = read_varint(&mut recv).await else {
        return;
    };
    let frame_len = frame_len_u64 as usize;
    if frame_len == 0 || frame_len > MAX_H3_HEADER_FRAME {
        return;
    }
    // Don't trust the declared length for allocation: grow only as bytes arrive.
    let mut header_block = Vec::with_capacity(frame_len.min(1024));
    match (&mut recv)
        .take(frame_len as u64)
        .read_to_end(&mut header_block)
        .await
    {
        Ok(n) if n == frame_len => {}
        _ => return,
    }
    let Ok(headers) = decode_qpack_headers(&header_block) else {
        return;
    };

    let method = headers.get(":method").map(String::as_str).unwrap_or("");
    let authority = headers
        .get(":authority")
        .or_else(|| headers.get("host"))
        .map(String::as_str)
        .unwrap_or("");
    let path = headers.get(":path").map(String::as_str).unwrap_or("");

    let host_ok = authority == "hysteria" || authority.starts_with("hysteria:");
    if method == "POST" && host_ok && path == "/auth" {
        let auth_pw = headers
            .get("hysteria-auth")
            .map(String::as_str)
            .unwrap_or("");
        let client_rx: u64 = headers
            .get("hysteria-cc-rx")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut st = auth_state.write().await;
        if st.user.is_none() {
            if let Some(user) = cfg.users.get_by_password(auth_pw) {
                // Safe Brutal bandwidth negotiation (matches xray-core hub.go):
                // - ignore_client_bandwidth: use server up_bps (0 = stay on BBR).
                // - normal: only enable Brutal when BOTH server up_bps > 0 and client_rx > 0,
                //   using min(up_bps, client_rx). Never let a client force unbounded Brutal when up_bps == 0!
                let negotiated = if cfg.ignore_client_bandwidth {
                    cfg.up_bps
                } else if cfg.up_bps > 0 && client_rx > 0 {
                    cfg.up_bps.min(client_rx)
                } else {
                    0
                };
                if negotiated > 0 {
                    target_bps.store(negotiated, Ordering::Release);
                    conn.set_send_window(brutal_send_window(negotiated));
                }

                st.user = Some(user.clone());
                conn.set_max_concurrent_bi_streams(VarInt::from_u32(MAX_BIDI_STREAMS));
                if !st.udp_started {
                    st.udp_started = true;
                    let udp_conn = conn.clone();
                    let udp_cfg = cfg.clone();
                    tokio::spawn(async move {
                        run_udp_datagram_loop(udp_conn, peer.ip(), user, udp_cfg).await;
                    });
                }
            }
        }

        if st.user.is_some() {
            drop(st);
            let pad = String::from_utf8(random_padding(256, 1024)).unwrap_or_default();
            let cc_rx_str = cfg.down_bps.to_string();
            let resp = encode_h3_response_headers(
                STATUS_AUTH_OK,
                &[
                    ("hysteria-udp", "true"),
                    ("hysteria-cc-rx", &cc_rx_str),
                    ("hysteria-padding", &pad),
                ],
            );
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return;
        }
    }

    // Masquerade 404 response for unauthenticated probes or non-auth HTTP/3 requests
    let resp_hdr = encode_h3_response_headers(404, &[("content-type", "text/plain")]);
    let resp_body = encode_h3_data(b"404 page not found\n");
    let _ = send.write_all(&resp_hdr).await;
    let _ = send.write_all(&resp_body).await;
    let _ = send.finish();

    if auth_state.read().await.user.is_none()
        && unauth_attempts.fetch_add(1, Ordering::Relaxed) >= MAX_UNAUTH_STREAMS
    {
        conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"");
    }
}

async fn handle_tcp_stream(
    conn: Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    client_ip: IpAddr,
    user: Arc<UserSlot>,
    cfg: Arc<SharedCfg>,
) {
    // 1. Read Hysteria2 TCPRequest (`addr_len + addr + pad_len + pad`)
    let addr_str = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_tcp_request(&mut recv)).await
    {
        Ok(Ok(a)) => a,
        _ => return,
    };

    let Some(mut dest) = parse_host_port(&addr_str) else {
        let _ = write_tcp_response(&mut send, false, "invalid destination address").await;
        let _ = send.finish();
        return;
    };

    // 2. Verify user is still active in UserTable, then check limiter
    if cfg.users.get_by_uid(user.uid).is_none() {
        let _ = write_tcp_response(&mut send, false, "unknown_user").await;
        let _ = send.finish();
        conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"unknown_user");
        return;
    }
    let (bucket, guard, cancel) = match cfg.limiter.check_and_register(user.uid, client_ip, true) {
        LimitCheck::Allowed {
            bucket,
            guard,
            cancel,
        } => (bucket, guard, cancel),
        LimitCheck::Rejected(reason) => {
            let _ = write_tcp_response(&mut send, false, reason).await;
            let _ = send.finish();
            if matches!(reason, "unknown_user" | "bt_banned" | "excess_device") {
                conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), reason.as_bytes());
            }
            return;
        }
    };
    if !cfg.users.is_current(&user) {
        // Removed or password reset after this QUIC connection authenticated.
        drop(guard);
        conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"credential revoked");
        return;
    }
    let user = user.track_conn(&cfg.tag, client_ip);

    // 3. Immediately respond TCPResponse OK so the client starts sending application data
    //    (needed for SNI/HTTP/BT sniffing & HTTP latency probes).
    if write_tcp_response(&mut send, true, "").await.is_err() {
        return;
    }

    // 4. Peek first chunk (up to 200ms) for zero-copy sniffing and HTTP probe fast-reply
    let mut initial = Vec::new();
    if !cfg.disable_sniffing || dest.port == PROBE_PORT {
        let mut pbuf = PooledBuf::acquire();
        let peek = tokio::select! {
            _ = cancel.cancelled() => return,
            res = tokio::time::timeout(SNIFF_TIMEOUT, recv.read(&mut pbuf)) => res,
        };
        match peek {
            Ok(Ok(Some(n))) if n > 0 => initial.extend_from_slice(&pbuf[..n]),
            Ok(Ok(None)) => {
                let _ = send.finish();
                return;
            }
            _ => {}
        }
        // A ClientHello split across reads (e.g. post-quantum key shares): read on for
        // up to SNIFF_TIMEOUT so SNI and ECH presence are both known before routing.
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        while !cfg.disable_sniffing && tls_sni_needs_more(&initial) {
            let more = tokio::select! {
                _ = cancel.cancelled() => return,
                res = tokio::time::timeout_at(deadline, recv.read(&mut pbuf)) => res,
            };
            match more {
                Ok(Ok(Some(n))) if n > 0 => initial.extend_from_slice(&pbuf[..n]),
                _ => break,
            }
        }
    }

    let orig_host = dest.host_str();
    let orig_ip = match dest.host {
        Host::Ip(ip) => Some(ip),
        Host::Domain(_) => None,
    };
    let client_ip_str = client_ip.to_string();

    let mut proto = "";
    let mut ech_sni: Option<String> = None;
    if !cfg.disable_sniffing && !initial.is_empty() {
        if let Some(sniff) = sniff_tcp(&initial) {
            proto = sniff.protocol;
            if let Some(bt) = sniff.bt
                && cfg.limiter.handle_bittorrent(
                    user.uid,
                    &client_ip_str,
                    &dest.to_string(),
                    bt,
                    true,
                ) != BtAction::Allow
            {
                let _ = send.finish();
                return;
            }
            if cfg.limiter.check_protocol_rule(sniff.protocol) {
                let _ = send.finish();
                return;
            }
            if let Some(dom) = sniff.override_domain() {
                dest.host = Host::Domain(dom.to_string());
            } else {
                // ECH (GREASE or real: indistinguishable): the requested host
                // (name or IP) stays the identity; the plaintext SNI may be a cover
                // name, so it can only add a block, never pick an address or outbound.
                ech_sni = sniff.ech_policy_name().map(str::to_string);
            }
        }
    }

    let target_host = dest.host_str();
    if cfg.limiter.check_domain_rule(&target_host)
        || ech_sni.as_deref().is_some_and(|n| cfg.limiter.check_domain_rule(n)) {
        let _ = send.finish();
        return;
    }
    if dest.port == SSH_PORT && cfg.limiter.check_ssh(user.uid, &client_ip_str, &target_host) {
        let _ = send.finish();
        return;
    }
    // ip_watch after block rules (V2bX-pro order): rejected attempts never count.
    if cfg.limiter.has_ip_watch() {
        let watched = ech_sni.as_deref().unwrap_or(&target_host);
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &orig_host, watched);
    }

    // Plaintext HTTP latency probe fast-reply (with keep-alive for mihomo unified-delay)
    if dest.port == PROBE_PORT && !initial.is_empty() {
        if let Some(first_resp) = match_probe_response(&target_host, &initial) {
            let mut pending = initial;
            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                pending.drain(..end + 4);
            } else {
                pending.clear();
            }
            if send.write_all(&first_resp).await.is_ok() {
                loop {
                    if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        let Some(resp) = match_probe_response(&target_host, &pending[..end + 4])
                        else {
                            break;
                        };
                        pending.drain(..end + 4);
                        if send.write_all(&resp).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    if pending.len() > 8192 {
                        break;
                    }
                    let next = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout(Duration::from_secs(30), recv.read_chunk(4096, true)) => r,
                    };
                    match next {
                        Ok(Ok(Some(chunk))) if !chunk.bytes.is_empty() => {
                            pending.extend_from_slice(&chunk.bytes);
                        }
                        _ => break,
                    }
                }
            }
            let _ = send.finish();
            return;
        }
    }

    let Ok((override_outbound, live_out)) =
        crate::live::route(&cfg.limiter, user.uid, &target_host, orig_ip, dest.port)
    else {
        let _ = send.finish();
        return;
    };
    user.live_open("tcp", &dest, proto, live_out);

    // 5. Dial outbound TCP
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return,
        res = dial_tcp(&dest, &cfg.dial_cfg, override_outbound.as_ref()) => match res {
            Ok(s) => s,
            Err(e) => {
                debug!(%dest, "hysteria2 tcp dial failed: {e}");
                let _ = send.finish();
                return;
            }
        }
    };
    let target_ip = crate::live::tcp_target_ip(&tcp, override_outbound.as_ref(), orig_ip);
    user.audit_open_tcp(&dest, target_ip, proto, crate::live::is_relay_label(live_out));

    let (tcp_rd, mut tcp_wr) = tcp.into_split();
    if !initial.is_empty() {
        user.add_up(initial.len() as u64);
        if !crate::copy::wait_or_stop(bucket.as_deref(), initial.len(), cancel.cancelled()).await {
            let _ = send.finish();
            return;
        }
        if tcp_wr.write_all(&initial).await.is_err() {
            let _ = send.finish();
            return;
        }
    }

    // 6. Bidirectional relay:
    //    - Uplink uses `recv.read_chunk()` (zero-copy from Quinn, 0 bytes held when idle!)
    //    - Downlink uses `pump_tcp_readable()` (buffer-on-read, 0 bytes held when idle, no mutex!)
    let _guard: ConnGuard = guard;
    let done = Arc::new(Cancel::new());
    let up_done = done.clone();
    let up_cancel = cancel.clone();
    let up_user = user.clone();
    let up_bucket = bucket.clone();
    // Connection-level idle (both directions), enforced by the downlink loop.
    let act = Activity::new();
    let up_act = act.clone();
    let up_err = Arc::new(Cancel::new());
    let up_failed = up_err.clone();

    let up_task = tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                _ = up_cancel.cancelled() => break,
                _ = up_done.cancelled() => break,
                r = recv.read_chunk(64 * 1024, true) => r,
            };
            match res {
                Ok(Some(chunk)) => {
                    let n = chunk.bytes.len();
                    if n == 0 {
                        continue;
                    }
                    up_act.touch();
                    up_user.add_up(n as u64);
                    if !crate::copy::wait_or_stop(up_bucket.as_deref(), n, async {
                        tokio::select! {
                            biased;
                            _ = up_cancel.cancelled() => {}
                            _ = up_done.cancelled() => {}
                        }
                    })
                    .await
                    {
                        break;
                    }
                    if tcp_wr.write_all(&chunk.bytes).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tcp_wr.shutdown().await;
                    break;
                }
                Err(_) => {
                    // Stream reset or QUIC connection lost: the client is gone, so the
                    // downlink must not keep the target open until the idle timeout.
                    up_failed.cancel();
                    break;
                }
            }
        }
    });

    // Downlink: buffer-on-read + zero-Vec-copy directly into Quinn SendStream
    let idle = act.idle(DEFAULT_CONN_IDLE);
    tokio::pin!(idle);
    // Resolves on STOP_SENDING from the client and when the connection dies, which a
    // quiet target (keep-alive, websocket) would otherwise hide for the full idle time.
    let stopped = send.stopped();
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = up_err.cancelled() => break,
            _ = &mut stopped => break,
            _ = &mut idle => break,
            r = tcp_rd.readable() => {
                if r.is_err() {
                    break;
                }
            }
        }
        let mut buf = PooledBuf::acquire_large();
        let n = match tcp_rd.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        };
        act.touch();
        user.add_down(n as u64);
        if !crate::copy::wait_or_stop(bucket.as_deref(), n, async {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                _ = up_err.cancelled() => {}
                _ = &mut stopped => {}
            }
        })
        .await
        {
            break;
        }
        // Bounded like the idle timeout: a client that stops granting flow-control
        // credit on this stream while keeping the connection alive would otherwise
        // park the relay here indefinitely.
        let wrote = tokio::select! {
            biased;
            _ = cancel.cancelled() => false,
            _ = &mut stopped => false,
            r = tokio::time::timeout(DEFAULT_CONN_IDLE, send.write_all(&buf[..n])) => matches!(r, Ok(Ok(()))),
        };
        if !wrote {
            break;
        }
    }

    done.cancel();
    crate::copy::join_or_abort(up_task, crate::copy::RELAY_TASK_GRACE).await;
    let _ = send.finish();
}

struct UdpSession {
    tx: mpsc::Sender<(Destination, Vec<u8>)>,
    defragger: Defragger,
    last_active: Instant,
    cancel: Arc<Cancel>,
}

async fn run_udp_datagram_loop(
    conn: Connection,
    client_ip: IpAddr,
    user: Arc<UserSlot>,
    cfg: Arc<SharedCfg>,
) {
    let sessions: Arc<Mutex<FxHashMap<u32, UdpSession>>> =
        Arc::new(Mutex::new(FxHashMap::default()));

    // Background idle cleanup for UDP sessions
    let clean_sessions = sessions.clone();
    let clean_conn = conn.clone();
    let cleaner = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            if clean_conn.close_reason().is_some() {
                break;
            }
            let now = Instant::now();
            let mut map = clean_sessions.lock();
            map.retain(|_, s| {
                if now.duration_since(s.last_active) > UDP_SESSION_IDLE || s.tx.is_closed() {
                    s.cancel.cancel();
                    false
                } else {
                    true
                }
            });
        }
    });

    while let Ok(dgram) = conn.read_datagram().await {
        let Ok(msg) = UdpMessage::parse(&dgram) else {
            continue;
        };
        let session_id = msg.session_id;

        // Reassemble fragments under session map lock (fast in-memory op)
        let assembled_and_tx: Option<(UdpMessage, mpsc::Sender<(Destination, Vec<u8>)>)> = {
            let mut map = sessions.lock();
            if let Some(sess) = map.get_mut(&session_id) {
                sess.last_active = Instant::now();
                sess.defragger.feed(msg).map(|m| (m, sess.tx.clone()))
            } else {
                if map.len() >= MAX_UDP_SESSIONS_PER_CONN {
                    continue;
                }
                let mut df = Defragger::default();
                let maybe_complete = df.feed(msg);

                // Verify user is still active, then register connection with limiter
                if cfg.users.get_by_uid(user.uid).is_none() {
                    conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"unknown_user");
                    return;
                }
                let (bucket, guard, cancel) =
                    match cfg.limiter.check_and_register(user.uid, client_ip, true) {
                        LimitCheck::Allowed {
                            bucket,
                            guard,
                            cancel,
                        } => (bucket, guard, cancel),
                        LimitCheck::Rejected(reason) => {
                            if matches!(reason, "unknown_user" | "bt_banned" | "excess_device") {
                                conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), reason.as_bytes());
                            }
                            continue;
                        }
                    };
                if !cfg.users.is_current(&user) {
                    drop(guard);
                    conn.close(VarInt::from_u32(H3_ERR_NO_ERROR), b"credential revoked");
                    break;
                }

                let (tx, rx) = mpsc::channel::<(Destination, Vec<u8>)>(128);
                map.insert(
                    session_id,
                    UdpSession {
                        tx: tx.clone(),
                        defragger: df,
                        last_active: Instant::now(),
                        cancel: cancel.clone(),
                    },
                );

                let s_conn = conn.clone();
                // One live-view entry per UDP session.
                let s_user = user.clone().track_live(&cfg.tag);
                let s_cfg = cfg.clone();
                let s_map = sessions.clone();
                let own = cancel.clone();
                tokio::spawn(async move {
                    run_udp_session_worker(
                        session_id,
                        client_ip,
                        s_conn,
                        s_user,
                        bucket,
                        guard,
                        cancel,
                        s_cfg,
                        rx,
                    )
                    .await;
                    // Only remove our own entry: after the cleaner evicted this session
                    // the client may already have opened a new one under the same id.
                    let mut map = s_map.lock();
                    if map.get(&session_id).is_some_and(|s| Arc::ptr_eq(&s.cancel, &own)) {
                        map.remove(&session_id);
                    }
                });

                maybe_complete.map(|m| (m, tx))
            }
        };

        if let Some((complete, tx)) = assembled_and_tx {
            if let Some(dest) = parse_host_port_udp(&complete.addr) {
                let _ = tx.try_send((dest, complete.data));
            }
        }
    }

    cleaner.abort();
    let mut map = sessions.lock();
    for (_, s) in map.drain() {
        s.cancel.cancel();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session_worker(
    session_id: u32,
    client_ip: IpAddr,
    conn: Connection,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cancel: Arc<Cancel>,
    cfg: Arc<SharedCfg>,
    mut rx: mpsc::Receiver<(Destination, Vec<u8>)>,
) {
    // Respect per-user egress (bind:IP or socks5:// UDP ASSOCIATE; http:// is refused so host IP never leaks)
    let user_egress = match cfg.limiter.resolve_user_egress(user.uid) {
        Ok(ob) => ob,
        Err(()) => return,
    };
    let Ok(transport) = OutUdpTransport::bind_for(user_egress.as_ref(), &cfg.dial_cfg).await else {
        return;
    };
    let transport = Arc::new(transport);
    let (mut router, mut relay_rx) =
        SessionUdpRouter::new(transport.clone(), user_egress.is_some(), UDP_SESSION_IDLE);
    router.sniff_quic(!cfg.disable_sniffing);

    // Downlink UDP reader -> fragment & send QUIC datagrams
    let udp_audit = r2bx_common::auditlog::track_udp_shared(&cfg.tag, user.uid, client_ip);
    let down_audit = udp_audit.clone();
    let down_tr = transport.clone();
    let down_conn = conn.clone();
    let down_user = user.clone();
    let down_bucket = bucket.clone();
    let down_cancel = cancel.clone();
    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    // One idle clock for both directions: the session ends only when neither
    // has moved a packet for UDP_SESSION_IDLE, and no timer is armed per packet.
    let act = Activity::new();
    let down_act = act.clone();

    let down_task = tokio::spawn(async move {
        let mut next_pkt_id: u16 = 1;
        // Registered once, not once per packet.
        let cancelled = down_cancel.cancelled();
        let finished = down_done.cancelled();
        let idle = down_act.idle(UDP_SESSION_IDLE);
        tokio::pin!(cancelled, finished, idle);
        // Most sessions talk to one peer: format its address once.
        let mut last_from: Option<(Host, u16, String)> = None;
        loop {
            let (from, payload): (Destination, Vec<u8>) = tokio::select! {
                biased;
                _ = &mut cancelled => break,
                _ = &mut finished => break,
                r = down_tr.readable() => {
                    if r.is_err() {
                        break;
                    }
                    // Buffer-on-read: borrow PooledBuf (16 KiB) ONLY while a packet is in
                    // flight, so idle UDP sessions hold no buffer memory.
                    let mut rbuf = PooledBuf::acquire();
                    match down_tr.try_recv_dest(&mut rbuf) {
                        Ok((from, n)) => (from, rbuf[..n].to_vec()),
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
                pkt = relay_rx.recv() => match pkt {
                    Some(v) => v,
                    None => break,
                },
                _ = &mut idle => break,
            };
            down_act.touch();
            let n = payload.len();
            down_user.add_down(n as u64);
            crate::live::udp_audit_down(&down_audit, &from, n as u64);
            if !crate::copy::wait_or_stop(down_bucket.as_deref(), n, async {
                tokio::select! {
                    biased;
                    _ = &mut cancelled => {}
                    _ = &mut finished => {}
                }
            })
            .await
            {
                break;
            }
            let pkt_id = next_pkt_id;
            next_pkt_id = next_pkt_id.wrapping_add(1).max(1);
            let same = last_from
                .as_ref()
                .map(|(h, p, _)| *p == from.port && *h == from.host)
                .unwrap_or(false);
            if !same {
                let s = from.to_string();
                last_from = Some((from.host, from.port, s));
            }
            let addr = last_from.as_ref().map(|(_, _, s)| s.as_str()).unwrap_or_default();
            // quinn's limit already excludes the packet header, AEAD tag and frame
            // overhead, and Salamander's salt sits outside the QUIC packet, so no
            // extra headroom: shaving it split every full-size proxied QUIC packet
            // (~1250-1350 B) in two.
            let max_dgram = down_conn.max_datagram_size().unwrap_or(1200);
            // Straight from the receive buffer into wire datagrams: one copy.
            let mut conn_gone = false;
            encode_udp_datagrams(session_id, pkt_id, addr, &payload, max_dgram, |dgram| {
                match down_conn.send_datagram(Bytes::from(dgram)) {
                    Ok(()) => true,
                    // Peer's limit shrank under us: drop this packet, keep the session.
                    Err(quinn::SendDatagramError::TooLarge) => false,
                    Err(e) => {
                        debug!(session_id, "hysteria2 send_datagram failed: {e}");
                        conn_gone = true;
                        false
                    }
                }
            });
            if conn_gone {
                return;
            }
        }
    });

    // Uplink UDP packets
    let client_ip_str = client_ip.to_string();
    let mut seen = SeenDests::default();
    let cancelled = cancel.cancelled();
    let idle = act.idle(UDP_SESSION_IDLE);
    tokio::pin!(cancelled, idle);
    loop {
        let next = tokio::select! {
            biased;
            _ = &mut cancelled => break,
            r = rx.recv() => r,
            _ = &mut idle => break,
        };
        let Some((dest, payload)) = next else {
            break;
        };
        act.touch();
        match check_udp_packet(
            &cfg.limiter,
            !cfg.disable_sniffing,
            cfg.dial_cfg.allow_quic,
            &mut seen,
            user.uid,
            &client_ip_str,
            &dest,
            &payload,
        ) {
            UdpVerdict::Forward => {}
            UdpVerdict::Drop => continue,
            UdpVerdict::RejectQuic => {
                router.reject_quic(&dest, &payload);
                continue;
            }
            UdpVerdict::Ban => break,
        }
        crate::live::open_udp(&user, &cfg.limiter, user_egress.is_some(), &dest, &payload);
        user.add_up(payload.len() as u64);
        if !crate::copy::wait_or_stop(bucket.as_deref(), payload.len(), &mut cancelled).await {
            break;
        }
        let peer = router
            .send(&dest, &payload, &cfg.limiter, &cfg.dial_cfg, &done, &cancel, &act)
            .await;
        crate::live::udp_audit_up(
            &udp_audit,
            &cfg.limiter,
            user_egress.is_some(),
            &dest,
            peer,
            payload.len() as u64,
            &payload,
        );
    }

    done.cancel();
    router.shutdown().await;
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
}

fn parse_host_port(addr: &str) -> Option<Destination> {
    let (host, port) = split_hp(addr)?;
    Some(Destination::tcp(host, port))
}

fn parse_host_port_udp(addr: &str) -> Option<Destination> {
    let (host, port) = split_hp(addr)?;
    Some(Destination::udp(host, port))
}

fn split_hp(addr: &str) -> Option<(Host, u16)> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Some((Host::Ip(sa.ip()), sa.port()));
    }
    if let Some(rest) = addr.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        let port: u16 = p.parse().ok()?;
        let host = match h.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(h.to_string()),
        };
        return Some((host, port));
    }
    let (h, p) = addr.rsplit_once(':')?;
    let port: u16 = p.parse().ok()?;
    let host = match h.parse::<IpAddr>() {
        Ok(ip) => Host::Ip(ip),
        Err(_) => Host::Domain(h.to_string()),
    };
    Some((host, port))
}

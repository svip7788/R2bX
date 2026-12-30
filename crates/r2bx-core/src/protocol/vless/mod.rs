pub mod reality;
pub mod vision;
pub mod wire;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use r2bx_common::addr::{normalize_ip, Destination, Host};
use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::config::NodeOptions;
use r2bx_common::limiter::{BtAction, ConnGuard, LimitCheck, NodeLimiter};
use r2bx_common::probe::{match_probe_response, PROBE_PORT};
use r2bx_common::ratelimit::BucketHolder;
use r2bx_common::sniffer::{sniff_tcp, tls_sni_needs_more};
use r2bx_common::sshguard::SSH_PORT;
use r2bx_common::types::{SecurityMode, VlessConfig};
use r2bx_common::user_table::{UserSlot, UserTable};

use crate::cert::build_tls_server_config;
use crate::copy::{Activity, DEFAULT_CONN_IDLE};
use crate::outbound::{
    bind_tcp_listener, dial_tcp, DialConfig, OutUdpTransport, SessionUdpRouter,
};
use crate::protocol::udp_guard::{
    blocked_quic, check_udp_bt, check_udp_packet, SeenDests, UdpVerdict,
};
use crate::proxy_proto::read_proxy_protocol;

use self::reality::{accept_reality, RealityAccept, RealityConfig, RealityReadHalf, RealityWriteHalf};
use self::vision::{VisionPadder, VisionTlsFilter, VisionUnpadder};
use self::wire::{
    encode_xudp_response, read_vless_request, try_parse_xudp_frame, CMD_MUX, CMD_TCP, CMD_UDP,
    MUX_STATUS_END, MUX_STATUS_KEEPALIVE, MUX_STATUS_NEW, VLESS_RESPONSE_HEADER,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PROBE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_XUDP_SESSIONS: usize = 64;
const MAX_UDP_PENDING_BUF: usize = 128 * 1024;

enum VlessTransport {
    Reality(Arc<RealityConfig>),
    Tls(TlsAcceptor),
    Plain,
}

struct SharedCfg {
    tag: String,
    transport: VlessTransport,
    enable_proxy_protocol: bool,
    disable_sniffing: bool,
    /// Node flow from the panel is `xtls-rprx-vision`.
    node_vision: bool,
    dial_cfg: DialConfig,
    users: Arc<UserTable>,
    limiter: Arc<NodeLimiter>,
}

#[allow(clippy::too_many_arguments)]
pub async fn spawn_server(
    tag: String,
    listen_addr: SocketAddr,
    security: SecurityMode,
    cfg: VlessConfig,
    options: NodeOptions,
    dial_cfg: DialConfig,
    users: Arc<UserTable>,
    limiter: Arc<NodeLimiter>,
    shutdown: Arc<Cancel>,
) -> Result<JoinHandle<()>> {
    let transport = match security {
        SecurityMode::Reality => {
            if !cfg.tls_settings.mldsa65_seed.trim().is_empty() {
                warn!(
                    tag = %tag,
                    "REALITY mldsa65Seed is configured on panel but ML-DSA-65 cert extension is not enabled in Rust core"
                );
            }
            let rc = RealityConfig::from_panel_settings(&cfg.tls_settings, &cfg.reality_config)
                .with_context(|| format!("build REALITY config for {tag}"))?;
            VlessTransport::Reality(Arc::new(rc))
        }
        SecurityMode::Tls => {
            let tls_cfg = build_tls_server_config(&options.cert_config, Vec::new())
                .with_context(|| format!("build VLESS TLS config for {tag}"))?;
            VlessTransport::Tls(TlsAcceptor::from(tls_cfg))
        }
        SecurityMode::None => VlessTransport::Plain,
    };

    let node_vision = cfg.flow.starts_with("xtls-rprx-vision");
    if node_vision && !matches!(transport, VlessTransport::Reality(_)) {
        warn!(
            tag = %tag,
            flow = %cfg.flow,
            "VLESS Vision is only implemented for REALITY in Rust core; on this TLS/plain node \
             clients using xtls-rprx-vision are rejected, clients with empty flow are served. \
             Set the node flow to empty in the panel."
        );
    }

    let listener = bind_tcp_listener(listen_addr)
        .with_context(|| format!("bind VLESS TCP listener {listen_addr}"))?;

    let shared = Arc::new(SharedCfg {
        tag,
        transport,
        enable_proxy_protocol: options.enable_proxy_protocol || cfg.accept_proxy_protocol,
        disable_sniffing: options.disable_sniffing,
        node_vision,
        dial_cfg,
        users,
        limiter,
    });

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                res = listener.accept() => {
                    match res {
                        Ok((mut tcp, mut peer)) => {
                            let _ = tcp.set_nodelay(true);
                            crate::outbound::set_keepalive(&tcp);
                            let shared = shared.clone();
                            tokio::spawn(async move {
                                if shared.enable_proxy_protocol {
                                    match tokio::time::timeout(
                                        HANDSHAKE_TIMEOUT,
                                        read_proxy_protocol(&mut tcp, peer),
                                    ).await {
                                        Ok(Ok(real)) => peer = real,
                                        _ => return,
                                    }
                                }
                                if let Err(e) = handle_conn(tcp, peer, shared).await {
                                    debug!(%peer, "vless conn ended: {e}");
                                }
                            });
                        }
                        Err(e) => {
                            warn!(tag = %shared.tag, "vless accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(task)
}

async fn handle_conn(tcp: TcpStream, peer: SocketAddr, cfg: Arc<SharedCfg>) -> io::Result<()> {
    match &cfg.transport {
        VlessTransport::Reality(rc) => {
            // Note: handshake timeout is enforced INSIDE `accept_reality` so fallback relays
            // to `dest` are never prematurely cut off after 6 seconds.
            match accept_reality(tcp, peer, rc, &cfg.dial_cfg).await? {
                RealityAccept::Authenticated(stream) => {
                    handle_reality_vless(stream.reader, stream.writer, peer.ip(), cfg).await
                }
                RealityAccept::FallbackDone => Ok(()),
            }
        }
        VlessTransport::Tls(acceptor) => {
            let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls accept timeout"))??;
            handle_generic_vless(tls, peer.ip(), cfg).await
        }
        VlessTransport::Plain => handle_generic_vless(tcp, peer.ip(), cfg).await,
    }
}

/// Adapter so `read_vless_request` can read the VLESS header cleanly from `RealityReadHalf`.
struct RealityHeaderReader<'a> {
    half: &'a mut RealityReadHalf,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a> RealityHeaderReader<'a> {
    fn new(half: &'a mut RealityReadHalf) -> Self {
        Self {
            half,
            buf: Vec::new(),
            pos: 0,
        }
    }

    async fn read_u8(&mut self) -> io::Result<u8> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }

    async fn read_exact(&mut self, dst: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < dst.len() {
            if self.pos < self.buf.len() {
                let take = (self.buf.len() - self.pos).min(dst.len() - off);
                dst[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                off += take;
                continue;
            }
            let mut tmp = PooledBuf::acquire();
            let n = self.half.read_chunk(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof reading vless header"));
            }
            self.buf.clear();
            self.buf.extend_from_slice(&tmp[..n]);
            self.pos = 0;
        }
        Ok(())
    }

    fn take_leftover(self) -> Vec<u8> {
        if self.pos < self.buf.len() {
            self.buf[self.pos..].to_vec()
        } else {
            Vec::new()
        }
    }
}

async fn read_vless_req_from_reality(
    hr: &mut RealityHeaderReader<'_>,
) -> io::Result<wire::VlessRequest> {
    let ver = hr.read_u8().await?;
    if ver != wire::VLESS_VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad vless version"));
    }
    let mut uuid = [0u8; 16];
    hr.read_exact(&mut uuid).await?;
    let addons_len = hr.read_u8().await? as usize;
    let mut addons = vec![0u8; addons_len];
    if addons_len > 0 {
        hr.read_exact(&mut addons).await?;
    }
    let command = hr.read_u8().await?;

    // Reconstruct a minimal slice for `wire::read_vless_request` so protobuf parsing is shared.
    let mut buf = Vec::with_capacity(64 + addons_len);
    buf.push(ver);
    buf.extend_from_slice(&uuid);
    buf.push(addons_len as u8);
    buf.extend_from_slice(&addons);
    buf.push(command);
    if command == CMD_TCP || command == CMD_UDP {
        let mut port_atyp = [0u8; 3];
        hr.read_exact(&mut port_atyp).await?;
        buf.extend_from_slice(&port_atyp);
        match port_atyp[2] {
            1 => {
                let mut ip = [0u8; 4];
                hr.read_exact(&mut ip).await?;
                buf.extend_from_slice(&ip);
            }
            2 => {
                let len = hr.read_u8().await?;
                buf.push(len);
                let mut d = vec![0u8; len as usize];
                hr.read_exact(&mut d).await?;
                buf.extend_from_slice(&d);
            }
            3 => {
                let mut ip = [0u8; 16];
                hr.read_exact(&mut ip).await?;
                buf.extend_from_slice(&ip);
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad vless atyp")),
        }
    }
    let mut slice = buf.as_slice();
    read_vless_request(&mut slice).await
}

/// Full VLESS + REALITY + XTLS-Vision handler (supports safe outer-TLS unwrap into raw TCP direct copy!).
async fn handle_reality_vless(
    mut r_rd: RealityReadHalf,
    mut r_wr: RealityWriteHalf,
    client_ip: IpAddr,
    cfg: Arc<SharedCfg>,
) -> io::Result<()> {
    let mut hr = RealityHeaderReader::new(&mut r_rd);
    let mut req = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_vless_req_from_reality(&mut hr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vless header timeout"))??;
    let first_raw = hr.take_leftover();

    let Some(user) = cfg.users.get_by_uuid16(&req.uuid) else {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "invalid vless uuid"));
    };
    req.check_flow(cfg.node_vision, true)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;

    let (bucket, guard, cancel) = match cfg.limiter.check_and_register(user.uid, client_ip, true) {
        LimitCheck::Allowed {
            bucket,
            guard,
            cancel,
        } => (bucket, guard, cancel),
        LimitCheck::Rejected(reason) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }
    };
    if !cfg.users.is_current(&user) {
        // Kicked (removed / UUID reset) between lookup and registration.
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "credential revoked"));
    }
    let user = user.track_live(&cfg.tag);

    let is_vision = req.is_vision();

    if req.command == CMD_UDP {
        // Vision + UDP is rejected by `check_flow` above (xray carries it over XUDP).
        return handle_reality_udp(
            r_rd, r_wr, first_raw, req.dest, client_ip, user, bucket, guard, cancel, cfg,
        )
        .await;
    }
    if req.command == CMD_MUX {
        return handle_reality_xudp(
            r_rd, r_wr, first_raw, req.uuid, is_vision, client_ip, user, bucket, guard, cancel, cfg,
        )
        .await;
    }
    if req.command != CMD_TCP {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported vless command"));
    }
    let user = user.track_audit(&cfg.tag, client_ip);

    let tls_filter = Arc::new(Mutex::new(VisionTlsFilter::default()));
    let mut unpadder = VisionUnpadder::new(req.uuid);

    // 1. Obtain initial uplink payload (unpadding Vision block if needed) for sniffing / probe
    let mut initial_plain = Vec::new();
    let mut initial_direct_leftover = Vec::new();

    if !first_raw.is_empty() {
        if is_vision {
            let (u, l) = unpadder.unpad(&first_raw);
            initial_plain.extend_from_slice(&u);
            initial_direct_leftover.extend_from_slice(&l);
            if unpadder.switch_to_direct {
                r_rd.switch_to_direct();
            }
        } else {
            initial_plain.extend_from_slice(&first_raw);
        }
    }

    // Also peek if first Vision padding block had `content_len == 0` (empty padding hiding VLESS header).
    if initial_plain.is_empty()
        && (!cfg.disable_sniffing || req.dest.port == PROBE_PORT || is_vision)
    {
        // The short sniff window only bounds the wait for the first byte. `read_chunk`
        // is not cancel-safe (it reads a record header, then the body), so once a
        // record has started arriving it must be read to completion: timing it out
        // at 200 ms lost the consumed bytes and desynced the record stream.
        let readable = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = tokio::time::timeout(SNIFF_TIMEOUT, r_rd.wait_readable()) => res,
        };
        let mut pbuf = PooledBuf::acquire();
        let peeked = if matches!(readable, Ok(Ok(()))) {
            let res = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = tokio::time::timeout(HANDSHAKE_TIMEOUT, r_rd.read_chunk(&mut pbuf)) => res,
            };
            match res {
                Ok(Ok(n)) => Some(n),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "first record stalled")),
            }
        } else {
            None
        };
        if let Some(n) = peeked {
            if n == 0 {
                return Ok(());
            }
            if is_vision {
                let (u, l) = unpadder.unpad(&pbuf[..n]);
                initial_plain.extend_from_slice(&u);
                initial_direct_leftover.extend_from_slice(&l);
                if unpadder.switch_to_direct {
                    r_rd.switch_to_direct();
                }
            } else {
                initial_plain.extend_from_slice(&pbuf[..n]);
            }
        }
    }

    // A large ClientHello split across records (e.g. post-quantum key shares): read
    // on for up to SNIFF_TIMEOUT so SNI and ECH presence are known before routing.
    if !cfg.disable_sniffing && !unpadder.switch_to_direct && tls_sni_needs_more(&initial_plain) {
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        while tls_sni_needs_more(&initial_plain) {
            let readable = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = tokio::time::timeout_at(deadline, r_rd.wait_readable()) => res,
            };
            if !matches!(readable, Ok(Ok(()))) {
                break;
            }
            // Not cancel-safe once a record started arriving (see above).
            let mut pbuf = PooledBuf::acquire();
            let n = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = tokio::time::timeout(HANDSHAKE_TIMEOUT, r_rd.read_chunk(&mut pbuf)) => match res {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "first record stalled")),
                },
            };
            if n == 0 {
                break;
            }
            if is_vision {
                let (u, l) = unpadder.unpad(&pbuf[..n]);
                initial_plain.extend_from_slice(&u);
                initial_direct_leftover.extend_from_slice(&l);
                if unpadder.switch_to_direct {
                    r_rd.switch_to_direct();
                    break;
                }
            } else {
                initial_plain.extend_from_slice(&pbuf[..n]);
            }
        }
    }

    if is_vision && !initial_plain.is_empty() {
        tls_filter.lock().filter(&initial_plain);
    }

    // 2. Zero-copy first-packet sniffing + BT/ip_watch/domain/SSH checks
    let orig_host = req.dest.host_str();
    let orig_ip = match req.dest.host {
        Host::Ip(ip) => Some(ip),
        Host::Domain(_) => None,
    };
    let client_ip_str = client_ip.to_string();

    let mut proto = "";
    let mut ech_sni: Option<String> = None;
    if !cfg.disable_sniffing && !initial_plain.is_empty() {
        if let Some(sniff) = sniff_tcp(&initial_plain) {
            proto = sniff.protocol;
            if let Some(bt) = sniff.bt
                && cfg.limiter.handle_bittorrent(
                    user.uid,
                    &client_ip_str,
                    &req.dest.to_string(),
                    bt,
                    true,
                ) != BtAction::Allow
            {
                return Ok(());
            }
            if cfg.limiter.check_protocol_rule(sniff.protocol) {
                return Ok(());
            }
            if let Some(dom) = sniff.override_domain() {
                req.dest.host = Host::Domain(dom.to_string());
            } else {
                // ECH (GREASE or real: indistinguishable): the requested host
                // (name or IP) stays the identity; the plaintext SNI may be a cover
                // name, so it can only add a block, never pick an address or outbound.
                ech_sni = sniff.ech_policy_name().map(str::to_string);
            }
        }
    }

    let target_host = req.dest.host_str();
    if cfg.limiter.check_domain_rule(&target_host)
        || ech_sni.as_deref().is_some_and(|n| cfg.limiter.check_domain_rule(n)) {
        return Ok(());
    }
    if req.dest.port == SSH_PORT
        && cfg.limiter.check_ssh(user.uid, &client_ip_str, &target_host)
    {
        return Ok(());
    }
    // ip_watch after block rules (V2bX-pro order): rejected attempts never count.
    if cfg.limiter.has_ip_watch() {
        let watched = ech_sni.as_deref().unwrap_or(&target_host);
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &orig_host, watched);
    }

    // 3. Plaintext HTTP latency probe fast-reply (supports HTTP/1.1 keep-alive for mihomo unified-delay)
    if req.dest.port == PROBE_PORT && !initial_plain.is_empty() {
        if let Some(resp) = match_probe_response(&target_host, &initial_plain) {
            let mut padder = VisionPadder::new(req.uuid);
            let mut out = VLESS_RESPONSE_HEADER.to_vec();
            if is_vision {
                let mut f = tls_filter.lock();
                f.packets_remaining = 0; // non-TLS probe -> CMD_PADDING_END immediately
                out.extend_from_slice(&padder.pad(&resp, &f));
            } else {
                out.extend_from_slice(&resp);
            }
            if r_wr.write_all_data(&out).await.is_ok() {
                // Keep-alive loop: handle follow-up probes on the same connection
                loop {
                    let ready = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout(PROBE_KEEPALIVE_TIMEOUT, r_rd.wait_readable()) => r,
                    };
                    if !matches!(ready, Ok(Ok(()))) {
                        break;
                    }
                    let mut pbuf = PooledBuf::acquire();
                    let n = match tokio::time::timeout(
                        PROBE_KEEPALIVE_TIMEOUT,
                        r_rd.read_chunk(&mut pbuf),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    let next_plain = if is_vision && unpadder.within_padding {
                        let (u, _) = unpadder.unpad(&pbuf[..n]);
                        u
                    } else {
                        pbuf[..n].to_vec()
                    };
                    if next_plain.is_empty() {
                        continue;
                    }
                    let Some(next_resp) = match_probe_response(&target_host, &next_plain) else {
                        break;
                    };
                    if r_wr.write_all_data(&next_resp).await.is_err() {
                        break;
                    }
                }
            }
            let _ = r_wr.shutdown().await;
            return Ok(());
        }
    }

    // 4. Per-user egress / relay outbound resolution
    let Ok((override_outbound, live_out)) =
        crate::live::route(&cfg.limiter, user.uid, &target_host, orig_ip, req.dest.port)
    else {
        return Ok(());
    };
    user.live_open("tcp", &req.dest, proto, live_out);

    // 5. Dial outbound TCP
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        res = dial_tcp(&req.dest, &cfg.dial_cfg, override_outbound.as_ref()) => match res {
            Ok(s) => s,
            Err(e) => {
                debug!(dest = %req.dest, "vless dial failed: {e}");
                return Ok(());
            }
        }
    };
    let target_ip = crate::live::tcp_target_ip(&tcp, override_outbound.as_ref(), orig_ip);
    user.audit_open_tcp(&req.dest, target_ip, proto, crate::live::is_relay_label(live_out));

    let (tcp_rd, mut tcp_wr) = tcp.into_split();

    // Flush initial uplink payload
    if !initial_plain.is_empty() {
        user.add_up(initial_plain.len() as u64);
        if !crate::copy::wait_or_stop(bucket.as_deref(), initial_plain.len(), cancel.cancelled()).await {
            return Ok(());
        }
        tcp_wr.write_all(&initial_plain).await?;
    }
    if !initial_direct_leftover.is_empty() {
        user.add_up(initial_direct_leftover.len() as u64);
        if !crate::copy::wait_or_stop(bucket.as_deref(), initial_direct_leftover.len(), cancel.cancelled()).await {
            return Ok(());
        }
        tcp_wr.write_all(&initial_direct_leftover).await?;
    }

    // 6. Bidirectional relay with XTLS-Vision padding/unpadding & zero-unsafe direct-copy switch!
    let _guard: ConnGuard = guard;
    let done = Arc::new(Cancel::new());
    let up_err = Arc::new(Cancel::new());
    let up_done = done.clone();
    let up_err_tx = up_err.clone();
    let up_cancel = cancel.clone();
    let up_user = user.clone();
    let up_bucket = bucket.clone();
    let up_filter = tls_filter.clone();
    // Idle is tracked for the connection as a whole (both directions) by the
    // downlink loop below; the uplink just records activity.
    let act = Activity::new();
    let up_act = act.clone();

    let up_task = tokio::spawn(async move {
        let mut up_filter_done = !is_vision;
        #[cfg(target_os = "linux")]
        let mut try_splice = true;
        loop {
            // Once XTLS-Vision has finished filtering, switched to raw direct TCP,
            // and drained all buffered bytes, move data kernel-to-kernel via `splice(2)`.
            #[cfg(target_os = "linux")]
            if try_splice && up_filter_done && r_rd.is_direct() && (!is_vision || !unpadder.within_padding) {
                use crate::copy::linux_splice::{splice_tcp_half, SpliceOutcome};
                let stop = async {
                    tokio::select! {
                        _ = up_cancel.cancelled() => {}
                        _ = up_done.cancelled() => {}
                    }
                };
                match splice_tcp_half(
                    r_rd.inner_tcp(),
                    &mut tcp_wr,
                    &up_act,
                    |n| up_user.add_up(n),
                    up_bucket.as_deref(),
                    stop,
                    DEFAULT_CONN_IDLE,
                )
                .await
                {
                    SpliceOutcome::Eof => {
                        let _ = tcp_wr.shutdown().await;
                        break;
                    }
                    SpliceOutcome::Stopped => break,
                    SpliceOutcome::Err => {
                        up_err_tx.cancel();
                        break;
                    }
                    SpliceOutcome::Unsupported => {
                        try_splice = false;
                    }
                }
            }

            // Wait for socket/plaintext readiness BEFORE borrowing PooledBuf (0 idle RAM in BOTH
            // encrypted and direct modes!)
            let ready = tokio::select! {
                biased;
                _ = up_cancel.cancelled() => break,
                _ = up_done.cancelled() => break,
                r = r_rd.wait_readable() => r,
            };
            if ready.is_err() {
                up_err_tx.cancel();
                break;
            }
            let can_coalesce = !is_vision || !unpadder.within_padding;
            // Past Vision padding (or non-Vision), take 64 KiB bites: fewer syscalls per byte.
            let mut buf = if can_coalesce || r_rd.is_direct() {
                PooledBuf::acquire_large()
            } else {
                PooledBuf::acquire()
            };
            let res = tokio::select! {
                biased;
                _ = up_cancel.cancelled() => break,
                _ = up_done.cancelled() => break,
                r = async {
                    if can_coalesce {
                        r_rd.read_chunk_coalesced(&mut buf).await
                    } else {
                        r_rd.read_chunk(&mut buf).await
                    }
                } => r,
            };
            up_act.touch();
            let n = match res {
                Ok(0) => {
                    // Clean client half-close FIN: shut down upstream write side, let downlink finish
                    let _ = tcp_wr.shutdown().await;
                    break;
                }
                Ok(n) => n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => {
                    // Abrupt error/reset: wake downlink immediately so ConnGuard isn't held
                    up_err_tx.cancel();
                    break;
                }
            };

            if is_vision && unpadder.within_padding {
                let (plain, leftover) = unpadder.unpad(&buf[..n]);
                if unpadder.switch_to_direct {
                    r_rd.switch_to_direct();
                }
                if !plain.is_empty() {
                    if !up_filter_done {
                        let mut f = up_filter.lock();
                        f.filter(&plain);
                        up_filter_done = f.packets_remaining <= 0;
                    }
                    up_user.add_up(plain.len() as u64);
                    if !crate::copy::wait_or_stop(up_bucket.as_deref(), plain.len(), async {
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
                    if tcp_wr.write_all(&plain).await.is_err() {
                        up_err_tx.cancel();
                        break;
                    }
                }
                if !leftover.is_empty() {
                    up_user.add_up(leftover.len() as u64);
                    if !crate::copy::wait_or_stop(up_bucket.as_deref(), leftover.len(), async {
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
                    if tcp_wr.write_all(&leftover).await.is_err() {
                        up_err_tx.cancel();
                        break;
                    }
                }
            } else {
                if !up_filter_done {
                    let mut f = up_filter.lock();
                    f.filter(&buf[..n]);
                    up_filter_done = f.packets_remaining <= 0;
                }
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
                if tcp_wr.write_all(&buf[..n]).await.is_err() {
                    up_err_tx.cancel();
                    break;
                }
            }
        }
    });

    // Downlink: buffer-on-read + VLESS response header + XTLS-Vision padding & direct switch
    let mut padder = VisionPadder::new(req.uuid);
    let mut sent_resp_hdr = false;
    #[cfg(target_os = "linux")]
    let mut try_down_splice = true;
    let idle = act.idle(DEFAULT_CONN_IDLE);
    tokio::pin!(idle);
    loop {
        // Once VLESS header & Vision padding finished and switched to direct TCP,
        // splice kernel-to-kernel directly on Linux (0 user-space copies, 0 idle FDs).
        #[cfg(target_os = "linux")]
        if try_down_splice && sent_resp_hdr && (!is_vision || !padder.is_padding) && r_wr.is_direct()
        {
            use crate::copy::linux_splice::{splice_tcp_half, SpliceOutcome};
            let stop = async {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = up_err.cancelled() => {}
                }
            };
            match splice_tcp_half(
                &tcp_rd,
                r_wr.inner_tcp(),
                &act,
                |n| user.add_down(n),
                bucket.as_deref(),
                stop,
                DEFAULT_CONN_IDLE,
            )
            .await
            {
                SpliceOutcome::Eof | SpliceOutcome::Stopped | SpliceOutcome::Err => break,
                SpliceOutcome::Unsupported => {
                    try_down_splice = false;
                }
            }
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = up_err.cancelled() => break,
            _ = &mut idle => break,
            r = tcp_rd.readable() => {
                if r.is_err() {
                    break;
                }
            }
        }
        // Always read 64 KiB on downlink (dropped while idle -> 0 idle RAM):
        // - Vision needs whole 16406 B TLS records to trigger direct switch.
        // - Non-Vision / encrypted REALITY coalesces 4 TLS records into 1 write syscall.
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
            }
        })
        .await
        {
            break;
        }

        if is_vision && padder.is_padding {
            let (wire_payload, direct_tail_off) = {
                let mut f = tls_filter.lock();
                f.filter(&buf[..n]);
                padder.pad_split(&buf[..n], &f)
            };
            let to_send = if !sent_resp_hdr {
                sent_resp_hdr = true;
                let mut v = Vec::with_capacity(2 + wire_payload.len());
                v.extend_from_slice(&VLESS_RESPONSE_HEADER);
                v.extend_from_slice(&wire_payload);
                v
            } else {
                wire_payload
            };
            if !write_client(&mut r_wr, &to_send, &cancel).await {
                break;
            }
            if padder.switch_to_direct_after_write {
                padder.switch_to_direct_after_write = false;
                r_wr.switch_to_direct();
                if direct_tail_off < n
                    && !write_client(&mut r_wr, &buf[direct_tail_off..n], &cancel).await
                {
                    break;
                }
            }
        } else if !sent_resp_hdr {
            sent_resp_hdr = true;
            let mut v = Vec::with_capacity(2 + n);
            v.extend_from_slice(&VLESS_RESPONSE_HEADER);
            v.extend_from_slice(&buf[..n]);
            if !write_client(&mut r_wr, &v, &cancel).await {
                break;
            }
        } else if !write_client(&mut r_wr, &buf[..n], &cancel).await {
            break;
        }
    }

    done.cancel();
    crate::copy::join_or_abort(up_task, crate::copy::RELAY_TASK_GRACE).await;
    let _ = r_wr.shutdown().await;
    Ok(())
}

/// Downlink write to the client, bounded like the idle timeout: a client that
/// vanished or stopped reading (zero window) would otherwise park the relay in
/// `write_all` — outside the idle/kick `select!` — until the kernel gives up
/// retransmitting, or forever, with the target socket and device slot held.
async fn write_client(w: &mut RealityWriteHalf, data: &[u8], cancel: &Cancel) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        r = tokio::time::timeout(DEFAULT_CONN_IDLE, w.write_all_data(data)) => matches!(r, Ok(Ok(()))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_reality_udp(
    mut r_rd: RealityReadHalf,
    mut r_wr: RealityWriteHalf,
    initial_buf: Vec<u8>,
    dest: r2bx_common::addr::Destination,
    client_ip: IpAddr,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cancel: Arc<Cancel>,
    cfg: Arc<SharedCfg>,
) -> io::Result<()> {
    let target_host = dest.host_str();
    let orig_ip = match dest.host {
        Host::Ip(ip) => Some(ip),
        Host::Domain(_) => None,
    };
    let client_ip_str = client_ip.to_string();
    if cfg.limiter.check_domain_rule(&target_host) {
        return Ok(());
    }
    if blocked_quic(&dest, cfg.dial_cfg.allow_quic) {
        let mut pending = initial_buf;
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        loop {
            match vless_udp_vn_frame(&pending) {
                Ok(Some(resp)) => {
                    let _ = r_wr.write_all_data(&resp).await;
                    let _ = r_wr.shutdown().await;
                    break;
                }
                Ok(None) => break,
                Err(()) if pending.len() >= 4096 => break,
                Err(()) => {
                    let ready = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout_at(deadline, r_rd.wait_readable()) => r,
                    };
                    if !matches!(ready, Ok(Ok(()))) {
                        break;
                    }
                    let mut rbuf = PooledBuf::acquire();
                    match tokio::time::timeout_at(deadline, r_rd.read_chunk(&mut rbuf)).await {
                        Ok(Ok(n)) if n > 0 => pending.extend_from_slice(&rbuf[..n]),
                        _ => break,
                    }
                }
            }
        }
        return Ok(());
    }
    // Once per session (single destination), after the block rule.
    if cfg.limiter.has_ip_watch() {
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &target_host, &target_host);
    }
    let Ok((override_outbound, live_out)) =
        crate::live::route(&cfg.limiter, user.uid, &target_host, orig_ip, dest.port)
    else {
        return Ok(());
    };
    let Ok(transport) =
        OutUdpTransport::bind_single(&dest, override_outbound.as_ref(), &cfg.dial_cfg).await
    else {
        return Ok(());
    };
    let transport = Arc::new(transport);

    let udp_audit = r2bx_common::auditlog::track_udp_shared(&cfg.tag, user.uid, client_ip);
    let down_audit = udp_audit.clone();
    let down_dest = dest.clone();
    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    let down_cancel = cancel.clone();
    let down_tr = transport.clone();
    let down_user = user.clone();
    let down_bucket = bucket.clone();

    // One activity clock for both directions: a session with traffic one way only
    // (the target is silent while the client keeps retrying, or the reverse) must
    // not have its other half torn down by a per-direction timeout.
    let act = Activity::new();
    let down_act = act.clone();
    let down_task = tokio::spawn(async move {
        let mut sent_hdr = false;
        loop {
            let ready = tokio::select! {
                _ = down_cancel.cancelled() => break,
                _ = down_done.cancelled() => break,
                r = tokio::time::timeout(UDP_IDLE_TIMEOUT, down_tr.readable()) => r,
            };
            match ready {
                Ok(Ok(())) => {}
                Err(_) if !down_act.is_idle(UDP_IDLE_TIMEOUT) => continue,
                _ => break,
            }
            let pkt = {
                let mut rbuf = PooledBuf::acquire();
                match down_tr.try_recv_dest(&mut rbuf) {
                    Ok((_, n)) => rbuf[..n].to_vec(),
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            };
            down_act.touch();
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            down_user.add_down(pkt.len() as u64);
            crate::live::udp_audit_down(&down_audit, &down_dest, pkt.len() as u64);
            if !crate::copy::wait_or_stop(down_bucket.as_deref(), pkt.len(), async {
                tokio::select! {
                    biased;
                    _ = down_cancel.cancelled() => {}
                    _ = down_done.cancelled() => {}
                }
            })
            .await
            {
                break;
            }
            let mut out = Vec::with_capacity(4 + pkt.len());
            if !sent_hdr {
                sent_hdr = true;
                out.extend_from_slice(&VLESS_RESPONSE_HEADER);
            }
            out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            out.extend_from_slice(&pkt);
            if r_wr.write_all_data(&out).await.is_err() {
                break;
            }
        }
        let _ = r_wr.shutdown().await;
    });

    // Uplink VLESS UDP framing: `[2B BE len][payload]`
    let mut pending = initial_buf;
    // QUIC to an IP: routed by the SNI of its ClientHello, like TCP.
    let mut quic = (!cfg.disable_sniffing
        && override_outbound.is_none()
        && matches!(dest.host, Host::Ip(_))
        && dest.port == crate::outbound::QUIC_PORT)
        .then(crate::outbound::QuicSingle::default);
    let mut send_to = dest.clone();
    let mut first_pkt = true;
    let is_relay = crate::live::is_relay_label(live_out);
    loop {
        // Parse with a cursor and compact once per read: draining per packet
        // memmoved the whole remaining buffer for every small datagram (O(n²)).
        let mut off = 0usize;
        while pending.len() - off >= 2 {
            let plen = u16::from_be_bytes([pending[off], pending[off + 1]]) as usize;
            if pending.len() - off < 2 + plen {
                break;
            }
            let payload = &pending[off + 2..off + 2 + plen];
            off += 2 + plen;
            // The weak uTP signal only counts on the flow's first datagram.
            let first = std::mem::take(&mut first_pkt);
            if !cfg.disable_sniffing {
                match check_udp_bt(&cfg.limiter, user.uid, &client_ip_str, &dest, payload, first) {
                    BtAction::Allow => {}
                    BtAction::Drop => continue,
                    BtAction::Ban => {
                        done.cancel();
                        crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                        return Ok(());
                    }
                }
            }
            if user.live_pending() {
                user.live_open("udp", &dest, crate::live::udp_proto(payload), live_out);
            }
            user.add_up(payload.len() as u64);
            if !crate::copy::wait_or_stop(bucket.as_deref(), payload.len(), cancel.cancelled()).await {
                done.cancel();
                crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                return Ok(());
            }
            if let Some(q) = quic.as_mut() {
                match q.feed(payload, &dest, &cfg.limiter, &cfg.dial_cfg).await {
                    crate::outbound::QuicSingleStep::Hold => continue,
                    crate::outbound::QuicSingleStep::Drop(vn) => {
                        if let (Some(vn), Host::Ip(ip)) = (vn, &dest.host) {
                            transport.inject(std::net::SocketAddr::new(*ip, dest.port), vn);
                        }
                        continue;
                    }
                    crate::outbound::QuicSingleStep::Flush { packets, to, sni } => {
                        quic = None;
                        if let Some(to) = to {
                            send_to = to;
                        }
                        for p in &packets {
                            let peer = transport.send_dest_target(&send_to, p).await.ok().and_then(|(_, a)| a);
                            crate::live::udp_audit_up_direct(&udp_audit, &dest, peer, p.len() as u64, p, is_relay);
                        }
                        if let Some(s) = sni.as_deref() {
                            crate::live::udp_audit_sni(&udp_audit, &dest, s);
                        }
                        continue;
                    }
                }
            }
            let peer = transport.send_dest_target(&send_to, payload).await.ok().and_then(|(_, a)| a);
            crate::live::udp_audit_up_direct(&udp_audit, &dest, peer, payload.len() as u64, payload, is_relay);
        }
        pending.drain(..off);
        if pending.len() > MAX_UDP_PENDING_BUF {
            break;
        }
        let ready = tokio::select! {
            _ = cancel.cancelled() => break,
            r = tokio::time::timeout(UDP_IDLE_TIMEOUT, r_rd.wait_readable()) => r,
        };
        match ready {
            Ok(Ok(())) => act.touch(),
            Err(_) if !act.is_idle(UDP_IDLE_TIMEOUT) => continue,
            _ => break,
        }
        let mut rbuf = PooledBuf::acquire();
        let res = tokio::select! {
            _ = cancel.cancelled() => break,
            r = tokio::time::timeout(UDP_IDLE_TIMEOUT, r_rd.read_chunk(&mut rbuf)) => r,
        };
        match res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                act.touch();
                pending.extend_from_slice(&rbuf[..n]);
            }
            Ok(Err(_)) => break,
        }
    }

    done.cancel();
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
    Ok(())
}

/// Xray XUDP (`CMD_MUX = 3`) over REALITY (supports both Vision-padded and plain XUDP).
/// Real Xray-core clients with `flow = "xtls-rprx-vision"` route ALL UDP (including DNS) via XUDP!
#[allow(clippy::too_many_arguments)]
async fn handle_reality_xudp(
    mut r_rd: RealityReadHalf,
    mut r_wr: RealityWriteHalf,
    first_raw: Vec<u8>,
    user_uuid: [u8; 16],
    is_vision: bool,
    client_ip: IpAddr,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cancel: Arc<Cancel>,
    cfg: Arc<SharedCfg>,
) -> io::Result<()> {
    let user_egress = match cfg.limiter.resolve_user_egress(user.uid) {
        Ok(ob) => ob,
        Err(()) => return Ok(()),
    };
    let Ok(transport) = OutUdpTransport::bind_for(user_egress.as_ref(), &cfg.dial_cfg).await else {
        return Ok(());
    };
    let transport = Arc::new(transport);
    let (mut router, mut relay_rx) =
        SessionUdpRouter::new(transport.clone(), user_egress.is_some(), UDP_IDLE_TIMEOUT);
    router.sniff_quic(!cfg.disable_sniffing);

    let udp_audit = r2bx_common::auditlog::track_udp_shared(&cfg.tag, user.uid, client_ip);
    let down_audit = udp_audit.clone();
    let tls_filter = Arc::new(Mutex::new(VisionTlsFilter::default()));
    let peer_sessions: Arc<Mutex<HashMap<SocketAddr, u16>>> = Arc::new(Mutex::new(HashMap::new()));
    let last_sid = Arc::new(AtomicU16::new(0));

    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    let down_cancel = cancel.clone();
    let down_tr = transport.clone();
    let down_user = user.clone();
    let down_bucket = bucket.clone();
    let down_filter = tls_filter.clone();
    let down_peers = peer_sessions.clone();
    let down_last_sid = last_sid.clone();

    // One activity clock for both directions: a session with traffic one way only
    // (the target is silent while the client keeps retrying, or the reverse) must
    // not have its other half torn down by a per-direction timeout.
    let act = Activity::new();
    let down_act = act.clone();
    let down_task = tokio::spawn(async move {
        let mut padder = VisionPadder::new(user_uuid);
        let mut sent_hdr = false;
        let cancelled = down_cancel.cancelled();
        let finished = down_done.cancelled();
        let idle = down_act.idle(UDP_IDLE_TIMEOUT);
        tokio::pin!(cancelled, finished, idle);
        loop {
            let (from, pkt): (Destination, Vec<u8>) = tokio::select! {
                biased;
                _ = &mut cancelled => break,
                _ = &mut finished => break,
                r = down_tr.readable() => {
                    if r.is_err() {
                        break;
                    }
                    let mut rbuf = PooledBuf::acquire();
                    match down_tr.try_recv_dest(&mut rbuf) {
                        Ok((from, n)) => (from, rbuf[..n].to_vec()),
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
                v = relay_rx.recv() => match v {
                    Some(x) => x,
                    None => break,
                },
                _ = &mut idle => break,
            };
            down_act.touch();
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            down_user.add_down(pkt.len() as u64);
            crate::live::udp_audit_down(&down_audit, &from, pkt.len() as u64);
            if !crate::copy::wait_or_stop(down_bucket.as_deref(), pkt.len(), async {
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
            let from_ip = match from.host {
                Host::Ip(ip) => normalize_ip(ip),
                Host::Domain(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            };
            let norm_from = SocketAddr::new(from_ip, from.port);
            let sid = down_peers
                .lock()
                .get(&norm_from)
                .copied()
                .unwrap_or_else(|| down_last_sid.load(Ordering::Relaxed));

            let mut frame = Vec::with_capacity(32 + pkt.len());
            encode_xudp_response(sid, norm_from.ip(), norm_from.port(), &pkt, &mut frame);

            let wire_payload = if is_vision && padder.is_padding {
                let mut f = down_filter.lock();
                f.filter(&frame);
                padder.pad(&frame, &f)
            } else {
                frame
            };

            let to_send = if !sent_hdr {
                sent_hdr = true;
                let mut v = Vec::with_capacity(2 + wire_payload.len());
                v.extend_from_slice(&VLESS_RESPONSE_HEADER);
                v.extend_from_slice(&wire_payload);
                v
            } else {
                wire_payload
            };
            if r_wr.write_all_data(&to_send).await.is_err() {
                break;
            }
        }
        let _ = r_wr.shutdown().await;
    });

    let mut unpadder = VisionUnpadder::new(user_uuid);
    let mut pending = Vec::new();
    if !first_raw.is_empty() {
        if is_vision {
            let (u, _) = unpadder.unpad(&first_raw);
            if !u.is_empty() {
                tls_filter.lock().filter(&u);
                pending.extend_from_slice(&u);
            }
        } else {
            pending.extend_from_slice(&first_raw);
        }
    }

    let client_ip_str = client_ip.to_string();
    let mut session_targets: HashMap<u16, Destination> = HashMap::new();
    let mut seen = SeenDests::default();
    loop {
        let mut off = 0usize;
        while let Some((frame, consumed)) = match try_parse_xudp_frame(&pending[off..]) {
            Ok(v) => v,
            Err(e) => {
                debug!("xudp frame error: {e}");
                done.cancel();
                router.shutdown().await;
                crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                return Ok(());
            }
        } {
            off += consumed;
            if frame.is_tcp {
                done.cancel();
                router.shutdown().await;
                crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TCP over VLESS MUX is not supported",
                ));
            }
            if frame.status == MUX_STATUS_KEEPALIVE {
                continue;
            }
            if frame.status == MUX_STATUS_END {
                session_targets.remove(&frame.session_id);
                continue;
            }
            let target_dest = if let Some(dest) = frame.dest {
                if frame.status == MUX_STATUS_NEW && session_targets.len() < MAX_XUDP_SESSIONS {
                    session_targets.insert(frame.session_id, dest.clone());
                }
                Some(dest)
            } else {
                session_targets.get(&frame.session_id).cloned()
            };

            if let (Some(target_dest), Some(payload)) = (target_dest, frame.payload) {
                // BT -> block rule -> ip_watch (once per new destination, not per packet).
                match check_udp_packet(
                    &cfg.limiter,
                    !cfg.disable_sniffing,
                    cfg.dial_cfg.allow_quic,
                    &mut seen,
                    user.uid,
                    &client_ip_str,
                    &target_dest,
                    &payload,
                ) {
                    UdpVerdict::Forward => {}
                    UdpVerdict::Drop => continue,
                    UdpVerdict::RejectQuic => {
                        last_sid.store(frame.session_id, Ordering::Relaxed);
                        if let Host::Ip(ip) = target_dest.host {
                            let mut peers = peer_sessions.lock();
                            if peers.len() >= MAX_XUDP_SESSIONS {
                                peers.clear();
                            }
                            peers.insert(SocketAddr::new(normalize_ip(ip), target_dest.port), frame.session_id);
                        }
                        router.reject_quic(&target_dest, &payload);
                        continue;
                    }
                    UdpVerdict::Ban => {
                        done.cancel();
                        router.shutdown().await;
                        crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE)
                            .await;
                        return Ok(());
                    }
                }
                last_sid.store(frame.session_id, Ordering::Relaxed);
                if let Host::Ip(ip) = target_dest.host {
                    let mut peers = peer_sessions.lock();
                    if peers.len() >= MAX_XUDP_SESSIONS {
                        peers.clear();
                    }
                    let norm_t = SocketAddr::new(normalize_ip(ip), target_dest.port);
                    peers.insert(norm_t, frame.session_id);
                }
                crate::live::open_udp(
                    &user,
                    &cfg.limiter,
                    user_egress.is_some(),
                    &target_dest,
                    &payload,
                );
                user.add_up(payload.len() as u64);
                if !crate::copy::wait_or_stop(bucket.as_deref(), payload.len(), cancel.cancelled()).await {
                    done.cancel();
                    router.shutdown().await;
                    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                    return Ok(());
                }
                let peer = router
                    .send(
                        &target_dest,
                        &payload,
                        &cfg.limiter,
                        &cfg.dial_cfg,
                        &done,
                        &cancel,
                        &act,
                    )
                    .await;
                crate::live::udp_audit_up(
                    &udp_audit,
                    &cfg.limiter,
                    user_egress.is_some(),
                    &target_dest,
                    peer,
                    payload.len() as u64,
                    &payload,
                );
                if let Some(peer) = peer {
                    let mut peers = peer_sessions.lock();
                    if peers.len() >= MAX_XUDP_SESSIONS {
                        peers.clear();
                    }
                    peers.insert(peer, frame.session_id);
                }
            }
        }
        pending.drain(..off);
        if pending.len() > MAX_UDP_PENDING_BUF {
            break;
        }
        let ready = tokio::select! {
            _ = cancel.cancelled() => break,
            r = tokio::time::timeout(UDP_IDLE_TIMEOUT, r_rd.wait_readable()) => r,
        };
        match ready {
            Ok(Ok(())) => act.touch(),
            Err(_) if !act.is_idle(UDP_IDLE_TIMEOUT) => continue,
            _ => break,
        }
        let mut rbuf = PooledBuf::acquire();
        let res = tokio::select! {
            _ = cancel.cancelled() => break,
            r = tokio::time::timeout(UDP_IDLE_TIMEOUT, r_rd.read_chunk(&mut rbuf)) => r,
        };
        match res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                if is_vision && unpadder.within_padding {
                    let (u, _) = unpadder.unpad(&rbuf[..n]);
                    if !u.is_empty() {
                        tls_filter.lock().filter(&u);
                        pending.extend_from_slice(&u);
                    }
                } else {
                    pending.extend_from_slice(&rbuf[..n]);
                }
            }
            Ok(Err(_)) => break,
        }
    }

    done.cancel();
    router.shutdown().await;
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
    Ok(())
}

/// Generic VLESS handler for plain TCP or standard TLS (`tokio_rustls`).
async fn handle_generic_vless<S>(mut stream: S, client_ip: IpAddr, cfg: Arc<SharedCfg>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut req = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_vless_request(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "vless header timeout"))??;

    let Some(user) = cfg.users.get_by_uuid16(&req.uuid) else {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "invalid vless uuid"));
    };
    req.check_flow(cfg.node_vision, false)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;

    let (bucket, guard, cancel) = match cfg.limiter.check_and_register(user.uid, client_ip, true) {
        LimitCheck::Allowed {
            bucket,
            guard,
            cancel,
        } => (bucket, guard, cancel),
        LimitCheck::Rejected(reason) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }
    };
    if !cfg.users.is_current(&user) {
        // Kicked (removed / UUID reset) between lookup and registration.
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "credential revoked"));
    }
    let user = user.track_live(&cfg.tag);

    if req.command == CMD_UDP {
        return handle_generic_udp(stream, req.dest, client_ip, user, bucket, guard, cancel, cfg)
            .await;
    }
    if req.command == CMD_MUX {
        return handle_generic_xudp(stream, client_ip, user, bucket, guard, cancel, cfg).await;
    }
    if req.command != CMD_TCP {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported vless command"));
    }
    let user = user.track_audit(&cfg.tag, client_ip);

    let mut initial = Vec::new();
    if !cfg.disable_sniffing || req.dest.port == PROBE_PORT {
        let mut pbuf = PooledBuf::acquire();
        if let Ok(Ok(n)) = tokio::time::timeout(SNIFF_TIMEOUT, stream.read(&mut pbuf)).await {
            if n == 0 {
                return Ok(());
            }
            initial.extend_from_slice(&pbuf[..n]);
            // A ClientHello split across reads: read on until its SNI is readable.
            let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
            while !cfg.disable_sniffing && tls_sni_needs_more(&initial) {
                match tokio::time::timeout_at(deadline, stream.read(&mut pbuf)).await {
                    Ok(Ok(n)) if n > 0 => initial.extend_from_slice(&pbuf[..n]),
                    _ => break,
                }
            }
        }
    }

    let orig_host = req.dest.host_str();
    let orig_ip = match req.dest.host {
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
                    &req.dest.to_string(),
                    bt,
                    true,
                ) != BtAction::Allow
            {
                return Ok(());
            }
            if cfg.limiter.check_protocol_rule(sniff.protocol) {
                return Ok(());
            }
            if let Some(dom) = sniff.override_domain() {
                req.dest.host = Host::Domain(dom.to_string());
            } else {
                // ECH (GREASE or real: indistinguishable): the requested host
                // (name or IP) stays the identity; the plaintext SNI may be a cover
                // name, so it can only add a block, never pick an address or outbound.
                ech_sni = sniff.ech_policy_name().map(str::to_string);
            }
        }
    }

    let target_host = req.dest.host_str();
    if cfg.limiter.check_domain_rule(&target_host)
        || ech_sni.as_deref().is_some_and(|n| cfg.limiter.check_domain_rule(n)) {
        return Ok(());
    }
    if req.dest.port == SSH_PORT
        && cfg.limiter.check_ssh(user.uid, &client_ip_str, &target_host)
    {
        return Ok(());
    }
    // ip_watch after block rules (V2bX-pro order): rejected attempts never count.
    if cfg.limiter.has_ip_watch() {
        let watched = ech_sni.as_deref().unwrap_or(&target_host);
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &orig_host, watched);
    }
    if req.dest.port == PROBE_PORT && !initial.is_empty() {
        if let Some(resp) = match_probe_response(&target_host, &initial) {
            if stream.write_all(&VLESS_RESPONSE_HEADER).await.is_ok()
                && stream.write_all(&resp).await.is_ok()
            {
                loop {
                    let mut pbuf = PooledBuf::acquire();
                    let n = match tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout(PROBE_KEEPALIVE_TIMEOUT, stream.read(&mut pbuf)) => r,
                    } {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    let Some(next_resp) = match_probe_response(&target_host, &pbuf[..n]) else {
                        break;
                    };
                    if stream.write_all(&next_resp).await.is_err() {
                        break;
                    }
                }
            }
            let _ = stream.shutdown().await;
            return Ok(());
        }
    }

    let Ok((override_outbound, live_out)) =
        crate::live::route(&cfg.limiter, user.uid, &target_host, orig_ip, req.dest.port)
    else {
        return Ok(());
    };
    user.live_open("tcp", &req.dest, proto, live_out);

    let mut tcp = dial_tcp(&req.dest, &cfg.dial_cfg, override_outbound.as_ref())
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    let target_ip = crate::live::tcp_target_ip(&tcp, override_outbound.as_ref(), orig_ip);
    user.audit_open_tcp(&req.dest, target_ip, proto, crate::live::is_relay_label(live_out));

    stream.write_all(&VLESS_RESPONSE_HEADER).await?;
    if !initial.is_empty() {
        user.add_up(initial.len() as u64);
        if !crate::copy::wait_or_stop(bucket.as_deref(), initial.len(), cancel.cancelled()).await {
            return Ok(());
        }
        tcp.write_all(&initial).await?;
    }

    let _guard: ConnGuard = guard;
    crate::copy::relay_counted(stream, tcp, user, bucket, cancel, DEFAULT_CONN_IDLE).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_generic_udp<S>(
    mut stream: S,
    dest: r2bx_common::addr::Destination,
    client_ip: IpAddr,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cancel: Arc<Cancel>,
    cfg: Arc<SharedCfg>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target_host = dest.host_str();
    let orig_ip = match dest.host {
        Host::Ip(ip) => Some(ip),
        Host::Domain(_) => None,
    };
    let client_ip_str = client_ip.to_string();
    if cfg.limiter.check_domain_rule(&target_host) {
        return Ok(());
    }
    if blocked_quic(&dest, cfg.dial_cfg.allow_quic) {
        let mut pending = Vec::new();
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        let mut rbuf = PooledBuf::acquire();
        loop {
            match vless_udp_vn_frame(&pending) {
                Ok(Some(resp)) => {
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.shutdown().await;
                    break;
                }
                Ok(None) => break,
                Err(()) if pending.len() >= 4096 => break,
                Err(()) => {
                    let res = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout_at(deadline, stream.read(&mut rbuf)) => r,
                    };
                    match res {
                        Ok(Ok(n)) if n > 0 => pending.extend_from_slice(&rbuf[..n]),
                        _ => break,
                    }
                }
            }
        }
        return Ok(());
    }
    // Once per session (single destination), after the block rule.
    if cfg.limiter.has_ip_watch() {
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &target_host, &target_host);
    }
    let Ok((override_outbound, live_out)) =
        crate::live::route(&cfg.limiter, user.uid, &target_host, orig_ip, dest.port)
    else {
        return Ok(());
    };
    let Ok(transport) =
        OutUdpTransport::bind_single(&dest, override_outbound.as_ref(), &cfg.dial_cfg).await
    else {
        return Ok(());
    };
    let transport = Arc::new(transport);

    let (mut s_rd, mut s_wr) = tokio::io::split(stream);
    let udp_audit = r2bx_common::auditlog::track_udp_shared(&cfg.tag, user.uid, client_ip);
    let down_audit = udp_audit.clone();
    let down_dest = dest.clone();
    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    let down_cancel = cancel.clone();
    let down_tr = transport.clone();
    let down_user = user.clone();
    let down_bucket = bucket.clone();

    // One activity clock for both directions: a session with traffic one way only
    // (the target is silent while the client keeps retrying, or the reverse) must
    // not have its other half torn down by a per-direction timeout.
    let act = Activity::new();
    let down_act = act.clone();
    let down_task = tokio::spawn(async move {
        let mut sent_hdr = false;
        loop {
            let ready = tokio::select! {
                _ = down_cancel.cancelled() => break,
                _ = down_done.cancelled() => break,
                r = tokio::time::timeout(UDP_IDLE_TIMEOUT, down_tr.readable()) => r,
            };
            match ready {
                Ok(Ok(())) => {}
                Err(_) if !down_act.is_idle(UDP_IDLE_TIMEOUT) => continue,
                _ => break,
            }
            let pkt = {
                let mut rbuf = PooledBuf::acquire();
                match down_tr.try_recv_dest(&mut rbuf) {
                    Ok((_, n)) => rbuf[..n].to_vec(),
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            };
            down_act.touch();
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            down_user.add_down(pkt.len() as u64);
            crate::live::udp_audit_down(&down_audit, &down_dest, pkt.len() as u64);
            if !crate::copy::wait_or_stop(down_bucket.as_deref(), pkt.len(), async {
                tokio::select! {
                    biased;
                    _ = down_cancel.cancelled() => {}
                    _ = down_done.cancelled() => {}
                }
            })
            .await
            {
                break;
            }
            let mut out = Vec::with_capacity(4 + pkt.len());
            if !sent_hdr {
                sent_hdr = true;
                out.extend_from_slice(&VLESS_RESPONSE_HEADER);
            }
            out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            out.extend_from_slice(&pkt);
            if s_wr.write_all(&out).await.is_err() {
                break;
            }
        }
        let _ = s_wr.shutdown().await;
    });

    let mut pending = Vec::new();
    // QUIC to an IP: routed by the SNI of its ClientHello, like TCP.
    let mut quic = (!cfg.disable_sniffing
        && override_outbound.is_none()
        && matches!(dest.host, Host::Ip(_))
        && dest.port == crate::outbound::QUIC_PORT)
        .then(crate::outbound::QuicSingle::default);
    let mut send_to = dest.clone();
    let mut first_pkt = true;
    let is_relay = crate::live::is_relay_label(live_out);
    loop {
        // Parse with a cursor and compact once per read: draining per packet
        // memmoved the whole remaining buffer for every small datagram (O(n²)).
        let mut off = 0usize;
        while pending.len() - off >= 2 {
            let plen = u16::from_be_bytes([pending[off], pending[off + 1]]) as usize;
            if pending.len() - off < 2 + plen {
                break;
            }
            let payload = &pending[off + 2..off + 2 + plen];
            off += 2 + plen;
            // The weak uTP signal only counts on the flow's first datagram.
            let first = std::mem::take(&mut first_pkt);
            if !cfg.disable_sniffing {
                match check_udp_bt(&cfg.limiter, user.uid, &client_ip_str, &dest, payload, first) {
                    BtAction::Allow => {}
                    BtAction::Drop => continue,
                    BtAction::Ban => {
                        done.cancel();
                        crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                        return Ok(());
                    }
                }
            }
            if user.live_pending() {
                user.live_open("udp", &dest, crate::live::udp_proto(payload), live_out);
            }
            user.add_up(payload.len() as u64);
            if !crate::copy::wait_or_stop(bucket.as_deref(), payload.len(), cancel.cancelled()).await {
                done.cancel();
                crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                return Ok(());
            }
            if let Some(q) = quic.as_mut() {
                match q.feed(payload, &dest, &cfg.limiter, &cfg.dial_cfg).await {
                    crate::outbound::QuicSingleStep::Hold => continue,
                    crate::outbound::QuicSingleStep::Drop(vn) => {
                        if let (Some(vn), Host::Ip(ip)) = (vn, &dest.host) {
                            transport.inject(std::net::SocketAddr::new(*ip, dest.port), vn);
                        }
                        continue;
                    }
                    crate::outbound::QuicSingleStep::Flush { packets, to, sni } => {
                        quic = None;
                        if let Some(to) = to {
                            send_to = to;
                        }
                        for p in &packets {
                            let peer = transport.send_dest_target(&send_to, p).await.ok().and_then(|(_, a)| a);
                            crate::live::udp_audit_up_direct(&udp_audit, &dest, peer, p.len() as u64, p, is_relay);
                        }
                        if let Some(s) = sni.as_deref() {
                            crate::live::udp_audit_sni(&udp_audit, &dest, s);
                        }
                        continue;
                    }
                }
            }
            let peer = transport.send_dest_target(&send_to, payload).await.ok().and_then(|(_, a)| a);
            crate::live::udp_audit_up_direct(&udp_audit, &dest, peer, payload.len() as u64, payload, is_relay);
        }
        pending.drain(..off);
        if pending.len() > MAX_UDP_PENDING_BUF {
            break;
        }
        let mut rbuf = PooledBuf::acquire();
        let res = tokio::select! {
            _ = cancel.cancelled() => break,
            r = tokio::time::timeout(UDP_IDLE_TIMEOUT, s_rd.read(&mut rbuf)) => r,
        };
        match res {
            Err(_) if !act.is_idle(UDP_IDLE_TIMEOUT) => continue,
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                act.touch();
                pending.extend_from_slice(&rbuf[..n]);
            }
            Ok(Err(_)) => break,
        }
    }

    done.cancel();
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_generic_xudp<S>(
    stream: S,
    client_ip: IpAddr,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cancel: Arc<Cancel>,
    cfg: Arc<SharedCfg>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let user_egress = match cfg.limiter.resolve_user_egress(user.uid) {
        Ok(ob) => ob,
        Err(()) => return Ok(()),
    };
    let Ok(transport) = OutUdpTransport::bind_for(user_egress.as_ref(), &cfg.dial_cfg).await else {
        return Ok(());
    };
    let transport = Arc::new(transport);
    let (mut router, mut relay_rx) =
        SessionUdpRouter::new(transport.clone(), user_egress.is_some(), UDP_IDLE_TIMEOUT);
    router.sniff_quic(!cfg.disable_sniffing);

    let (mut s_rd, mut s_wr) = tokio::io::split(stream);
    let udp_audit = r2bx_common::auditlog::track_udp_shared(&cfg.tag, user.uid, client_ip);
    let down_audit = udp_audit.clone();
    let peer_sessions: Arc<Mutex<HashMap<SocketAddr, u16>>> = Arc::new(Mutex::new(HashMap::new()));
    let last_sid = Arc::new(AtomicU16::new(0));
    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    let down_cancel = cancel.clone();
    let down_tr = transport.clone();
    let down_user = user.clone();
    let down_bucket = bucket.clone();
    let down_peers = peer_sessions.clone();
    let down_last_sid = last_sid.clone();

    // One activity clock for both directions: a session with traffic one way only
    // (the target is silent while the client keeps retrying, or the reverse) must
    // not have its other half torn down by a per-direction timeout.
    let act = Activity::new();
    let down_act = act.clone();
    let down_task = tokio::spawn(async move {
        let mut sent_hdr = false;
        let cancelled = down_cancel.cancelled();
        let finished = down_done.cancelled();
        let idle = down_act.idle(UDP_IDLE_TIMEOUT);
        tokio::pin!(cancelled, finished, idle);
        loop {
            let (from, pkt): (Destination, Vec<u8>) = tokio::select! {
                biased;
                _ = &mut cancelled => break,
                _ = &mut finished => break,
                r = down_tr.readable() => {
                    if r.is_err() {
                        break;
                    }
                    let mut rbuf = PooledBuf::acquire();
                    match down_tr.try_recv_dest(&mut rbuf) {
                        Ok((from, n)) => (from, rbuf[..n].to_vec()),
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
                v = relay_rx.recv() => match v {
                    Some(x) => x,
                    None => break,
                },
                _ = &mut idle => break,
            };
            down_act.touch();
            if pkt.len() > u16::MAX as usize {
                continue;
            }
            down_user.add_down(pkt.len() as u64);
            crate::live::udp_audit_down(&down_audit, &from, pkt.len() as u64);
            if !crate::copy::wait_or_stop(down_bucket.as_deref(), pkt.len(), async {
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
            let from_ip = match from.host {
                Host::Ip(ip) => normalize_ip(ip),
                Host::Domain(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            };
            let norm_from = SocketAddr::new(from_ip, from.port);
            let sid = down_peers
                .lock()
                .get(&norm_from)
                .copied()
                .unwrap_or_else(|| down_last_sid.load(Ordering::Relaxed));
            let mut out = Vec::with_capacity(34 + pkt.len());
            if !sent_hdr {
                sent_hdr = true;
                out.extend_from_slice(&VLESS_RESPONSE_HEADER);
            }
            encode_xudp_response(sid, norm_from.ip(), norm_from.port(), &pkt, &mut out);
            if s_wr.write_all(&out).await.is_err() {
                break;
            }
        }
        let _ = s_wr.shutdown().await;
    });

    let client_ip_str = client_ip.to_string();
    let mut pending = Vec::new();
    let mut session_targets: HashMap<u16, Destination> = HashMap::new();
    let mut seen = SeenDests::default();
    loop {
        let mut off = 0usize;
        while let Some((frame, consumed)) = match try_parse_xudp_frame(&pending[off..]) {
            Ok(v) => v,
            Err(_) => {
                done.cancel();
                router.shutdown().await;
                crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                return Ok(());
            }
        } {
            off += consumed;
            if frame.is_tcp {
                done.cancel();
                router.shutdown().await;
                crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TCP over VLESS MUX is not supported",
                ));
            }
            if frame.status == MUX_STATUS_KEEPALIVE {
                continue;
            }
            if frame.status == MUX_STATUS_END {
                session_targets.remove(&frame.session_id);
                continue;
            }
            let target_dest = if let Some(dest) = frame.dest {
                if frame.status == MUX_STATUS_NEW && session_targets.len() < MAX_XUDP_SESSIONS {
                    session_targets.insert(frame.session_id, dest.clone());
                }
                Some(dest)
            } else {
                session_targets.get(&frame.session_id).cloned()
            };
            if let (Some(target_dest), Some(payload)) = (target_dest, frame.payload) {
                // BT -> block rule -> ip_watch (once per new destination, not per packet).
                match check_udp_packet(
                    &cfg.limiter,
                    !cfg.disable_sniffing,
                    cfg.dial_cfg.allow_quic,
                    &mut seen,
                    user.uid,
                    &client_ip_str,
                    &target_dest,
                    &payload,
                ) {
                    UdpVerdict::Forward => {}
                    UdpVerdict::Drop => continue,
                    UdpVerdict::RejectQuic => {
                        last_sid.store(frame.session_id, Ordering::Relaxed);
                        if let Host::Ip(ip) = target_dest.host {
                            let mut peers = peer_sessions.lock();
                            if peers.len() >= MAX_XUDP_SESSIONS {
                                peers.clear();
                            }
                            peers.insert(SocketAddr::new(normalize_ip(ip), target_dest.port), frame.session_id);
                        }
                        router.reject_quic(&target_dest, &payload);
                        continue;
                    }
                    UdpVerdict::Ban => {
                        done.cancel();
                        router.shutdown().await;
                        crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE)
                            .await;
                        return Ok(());
                    }
                }
                last_sid.store(frame.session_id, Ordering::Relaxed);
                if let Host::Ip(ip) = target_dest.host {
                    let mut peers = peer_sessions.lock();
                    if peers.len() >= MAX_XUDP_SESSIONS {
                        peers.clear();
                    }
                    let norm_t = SocketAddr::new(normalize_ip(ip), target_dest.port);
                    peers.insert(norm_t, frame.session_id);
                }
                crate::live::open_udp(
                    &user,
                    &cfg.limiter,
                    user_egress.is_some(),
                    &target_dest,
                    &payload,
                );
                user.add_up(payload.len() as u64);
                if !crate::copy::wait_or_stop(bucket.as_deref(), payload.len(), cancel.cancelled()).await {
                    done.cancel();
                    router.shutdown().await;
                    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
                    return Ok(());
                }
                let peer = router
                    .send(
                        &target_dest,
                        &payload,
                        &cfg.limiter,
                        &cfg.dial_cfg,
                        &done,
                        &cancel,
                        &act,
                    )
                    .await;
                crate::live::udp_audit_up(
                    &udp_audit,
                    &cfg.limiter,
                    user_egress.is_some(),
                    &target_dest,
                    peer,
                    payload.len() as u64,
                    &payload,
                );
                if let Some(peer) = peer {
                    let mut peers = peer_sessions.lock();
                    if peers.len() >= MAX_XUDP_SESSIONS {
                        peers.clear();
                    }
                    peers.insert(peer, frame.session_id);
                }
            }
        }
        pending.drain(..off);
        if pending.len() > MAX_UDP_PENDING_BUF {
            break;
        }
        let mut rbuf = PooledBuf::acquire();
        let res = tokio::select! {
            _ = cancel.cancelled() => break,
            r = tokio::time::timeout(UDP_IDLE_TIMEOUT, s_rd.read(&mut rbuf)) => r,
        };
        match res {
            Err(_) if !act.is_idle(UDP_IDLE_TIMEOUT) => continue,
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                act.touch();
                pending.extend_from_slice(&rbuf[..n]);
            }
            Ok(Err(_)) => break,
        }
    }

    done.cancel();
    router.shutdown().await;
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
    Ok(())
}

/// Extract the first VLESS-framed UDP datagram (`[2B BE len][payload]`) and build
/// a VLESS response carrying a GREASE Version Negotiation if it is a QUIC Initial.
/// Returns `Ok(Some(frame))` for a QUIC Initial, `Ok(None)` when the first packet
/// is complete but not an Initial, and `Err(())` while more bytes are needed.
fn vless_udp_vn_frame(pending: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    if pending.len() < 2 {
        return Err(());
    }
    let plen = u16::from_be_bytes([pending[0], pending[1]]) as usize;
    if pending.len() < 2 + plen {
        return Err(());
    }
    let Some(vn) = crate::quic_probe::version_negotiation(&pending[2..2 + plen]) else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(4 + vn.len());
    out.extend_from_slice(&VLESS_RESPONSE_HEADER);
    out.extend_from_slice(&(vn.len() as u16).to_be_bytes());
    out.extend_from_slice(&vn);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocked_vless_udp_answers_quic_initial_with_version_negotiation() {
        let initial = crate::quic_sniff::test_client_initials("www.youtube.com", 0).await.remove(0);
        let mut framed = (initial.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&initial);
        assert!(vless_udp_vn_frame(&framed[..1]).is_err());
        assert!(vless_udp_vn_frame(&framed[..framed.len() - 1]).is_err());
        let resp = vless_udp_vn_frame(&framed).unwrap().expect("QUIC Initial gets VN");
        assert_eq!(&resp[..2], &VLESS_RESPONSE_HEADER);
        let vn_len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
        assert_eq!(resp.len(), 4 + vn_len);
        assert_eq!(&resp[5..9], &[0, 0, 0, 0], "QUIC Version Negotiation");

        let mut non_quic = (4u16).to_be_bytes().to_vec();
        non_quic.extend_from_slice(b"ping");
        assert_eq!(vless_udp_vn_frame(&non_quic), Ok(None));
    }
}

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use md5::{Digest as Md5Digest, Md5};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use r2bx_common::addr::{
    parse_socksaddr, parse_uot_addr, write_uot_addr, Destination, Host,
};
use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::config::NodeOptions;
use r2bx_common::limiter::{ConnGuard, LimitCheck, NodeLimiter};
use r2bx_common::probe::{match_probe_response, PROBE_PORT};
use r2bx_common::ratelimit::BucketHolder;
use r2bx_common::sniffer::{sniff_tcp, tls_sni_needs_more};
use r2bx_common::sshguard::SSH_PORT;
use r2bx_common::types::AnyTlsConfig;
use r2bx_common::user_table::{UserSlot, UserTable};

use crate::cert::build_tls_server_config;
use crate::copy::{pump_tcp_readable, Activity, DEFAULT_CONN_IDLE};
use crate::outbound::{
    bind_tcp_listener, dial_tcp, DialConfig, OutUdpTransport, SessionUdpRouter,
};
use crate::protocol::udp_guard::{check_udp_packet, SeenDests, UdpVerdict};
use crate::proxy_proto::read_proxy_protocol;

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_FRAME_PAYLOAD: usize = 0xffff;
/// Per-stream uplink queue depth (frames). Bounds buffered upload per stream to
/// 8 × ≤64 KiB (typically 8 × 16 KiB) instead of 64 × 64 KiB = 4 MiB, which with
/// 1024 streams/session allowed ~4 GiB per session.
const STREAM_QUEUE_FRAMES: usize = 8;
/// Most queued uplink frames written to the target in one `writev`.
const UPLINK_BATCH: usize = STREAM_QUEUE_FRAMES;
/// Session downlink queue depth (frames; up to 64 KiB each in bulk). Every stream of a session feeds this
/// one queue; 256 let a client slower than its targets park 4 MiB per session
/// (16 MiB with 64 KiB UoT frames). The writer drains in batches, so a short
/// queue costs no throughput, it only applies backpressure sooner.
const SESSION_QUEUE_FRAMES: usize = 32;
/// Downlink read sizes: frame header + payload fill exactly one TLS record
/// (interactive streams) or four (bulk transfers, once a read fills the small
/// buffer). A 16 KiB payload would push the 7-byte header into a record of its
/// own. Bulk frames match the reference's 64 KiB limit: with 16 KiB frames the
/// client handled four times as many frames, and a client short of CPU (as
/// phones often are) downloaded ~20% slower than from V2bX-pro.
const DOWNLINK_CHUNK: usize = 16 * 1024 - FRAME_HEADER_LEN;
const DOWNLINK_CHUNK_BULK: usize = 4 * 16 * 1024 - FRAME_HEADER_LEN;
/// A stream whose queue stays full this long (target not reading) is reset so it
/// can't freeze the shared session reader for every other stream.
const STREAM_SEND_STALL: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STREAMS_PER_SESSION: usize = 1024;
const MAX_UOT_BUF: usize = 128 * 1024;

struct OutFrame {
    cmd: u8,
    sid: u32,
    data: Vec<u8>,
}

/// Not a wire command: marks an `OutFrame` whose `data` is already a complete
/// frame, header included (see `psh_frame`). The writer sends it as is.
const FRAME_PREBUILT: u8 = 0xff;
const FRAME_HEADER_LEN: usize = 7;
/// Queued frames are written to TLS together up to this size: four full
/// records, encrypted and sent in a single syscall.
const WRITE_BATCH: usize = 4 * 16 * 1024;

/// Turn a downlink chunk read with `FRAME_HEADER_LEN` bytes of headroom into a
/// PSH frame by filling the header in place.
fn psh_frame(sid: u32, mut chunk: Vec<u8>) -> OutFrame {
    let len = (chunk.len() - FRAME_HEADER_LEN) as u16;
    chunk[0] = CMD_PSH;
    chunk[1..5].copy_from_slice(&sid.to_be_bytes());
    chunk[5..7].copy_from_slice(&len.to_be_bytes());
    OutFrame { cmd: FRAME_PREBUILT, sid, data: chunk }
}

struct SharedCfg {
    tag: String,
    padding_scheme: String,
    padding_md5: String,
    fallback_dest: Option<String>,
    enable_proxy_protocol: bool,
    disable_sniffing: bool,
    dial_cfg: DialConfig,
    users: Arc<UserTable>,
    limiter: Arc<NodeLimiter>,
}

pub async fn spawn_server(
    tag: String,
    listen_addr: SocketAddr,
    cfg: AnyTlsConfig,
    options: NodeOptions,
    dial_cfg: DialConfig,
    users: Arc<UserTable>,
    limiter: Arc<NodeLimiter>,
    shutdown: Arc<Cancel>,
) -> Result<JoinHandle<()>> {
    let alpn = if cfg.has_fallback() {
        vec![b"http/1.1".to_vec()]
    } else {
        Vec::new()
    };

    let tls_cfg = build_tls_server_config(&options.cert_config, alpn)
        .with_context(|| format!("build AnyTLS TLS config for {tag}"))?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    let listener = bind_tcp_listener(listen_addr)
        .with_context(|| format!("bind AnyTLS TCP listener {listen_addr}"))?;

    let padding_scheme = cfg.padding_scheme.join("\n");
    let padding_md5 = if padding_scheme.is_empty() {
        String::new()
    } else {
        hex::encode(Md5::digest(padding_scheme.as_bytes()))
    };
    let fallback_dest = if cfg.has_fallback() {
        Some(format!("{}:{}", cfg.fallback_addr, cfg.fallback_port))
    } else {
        None
    };

    let shared = Arc::new(SharedCfg {
        tag,
        padding_scheme,
        padding_md5,
        fallback_dest,
        enable_proxy_protocol: options.enable_proxy_protocol,
        disable_sniffing: options.disable_sniffing,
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
                            let acceptor = acceptor.clone();
                            let shared = shared.clone();
                            tokio::spawn(async move {
                                if shared.enable_proxy_protocol {
                                    match tokio::time::timeout(
                                        HANDSHAKE_TIMEOUT,
                                        read_proxy_protocol(&mut tcp, peer),
                                    ).await {
                                        Ok(Ok(real_peer)) => peer = real_peer,
                                        _ => return,
                                    }
                                }
                                let tls_stream = match tokio::time::timeout(
                                    HANDSHAKE_TIMEOUT,
                                    acceptor.accept(tcp),
                                ).await {
                                    Ok(Ok(s)) => s,
                                    Ok(Err(e)) => {
                                        debug!(tag = %shared.tag, %peer, "anytls tls accept failed: {e}");
                                        return;
                                    }
                                    Err(_) => return,
                                };
                                if let Err(e) = handle_session(tls_stream, peer, shared).await {
                                    debug!(%peer, "anytls session ended: {e}");
                                }
                            });
                        }
                        Err(e) => {
                            warn!(tag = %shared.tag, "anytls accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(task)
}

struct StreamEntry {
    tx: mpsc::Sender<Vec<u8>>,
    cancel: Arc<Cancel>,
}

async fn handle_session<S>(stream: S, peer: SocketAddr, cfg: Arc<SharedCfg>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(2048, rd);

    // 1. Read 34-byte auth header: 32B SHA-256(password) + 2B BE padlen.
    //    Decided on the first read, like the reference: a client writes the
    //    header and its padding at once, so it arrives in one TLS record. Waiting
    //    for 34 bytes instead made anything shorter (a 31-byte HTTP request) sit
    //    for the whole handshake timeout before reaching the fallback site.
    let mut head = [0u8; 34];
    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read(&mut head)).await;
    let (mut read_n, silent) = match first {
        Ok(res) => (res?, false),
        Err(_) => (0, true),
    };

    // The password alone decides, as in the reference, which reads the padding
    // length separately afterwards. A client that writes the 32-byte hash and
    // the rest as two records is a real client, not a short probe: wait for the
    // two length bytes instead of sending it to the fallback site.
    if (32..34).contains(&read_n) {
        let hash: [u8; 32] = head[..32].try_into().unwrap();
        if cfg.users.get_by_sha256(&hash).is_some() {
            let rest = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_exact(&mut head[read_n..])).await;
            if !matches!(rest, Ok(Ok(_))) {
                close_tls(&mut wr).await;
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short auth header"));
            }
            read_n = 34;
        }
    }

    if read_n < 34 {
        // A client that connects and says nothing goes to the fallback site too,
        // which applies its own idle timeout. EOF with nothing sent has no one
        // left to answer.
        if read_n > 0 || silent {
            if let Some(fb) = &cfg.fallback_dest {
                return run_fallback(reader, wr, &head[..read_n], fb).await;
            }
        }
        close_tls(&mut wr).await;
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short auth header"));
    }

    let hash: [u8; 32] = head[..32].try_into().unwrap();
    let Some(user) = cfg.users.get_by_sha256(&hash) else {
        if let Some(fb) = &cfg.fallback_dest {
            return run_fallback(reader, wr, &head, fb).await;
        }
        close_tls(&mut wr).await;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "invalid user"));
    };

    let padlen = u16::from_be_bytes([head[32], head[33]]) as usize;
    if padlen > 0 {
        discard_exact(&mut reader, padlen).await?;
    }

    // 2. Spawn single writer task so all streams push frames lock-free with coalesced flushes.
    let (frame_tx, mut frame_rx) = mpsc::channel::<OutFrame>(SESSION_QUEUE_FRAMES);
    let session_closed = Arc::new(Cancel::new());
    let writer_closed = session_closed.clone();
    // Downlink progress, in ms since `session_start`. The read loop counts it as
    // liveness: a one-way download sends no client frames at all, and must not
    // look idle while the client is still taking data.
    let session_start = Instant::now();
    let last_write_ms = Arc::new(AtomicU64::new(0));
    let writer_last_write = last_write_ms.clone();
    let writer_task = tokio::spawn(async move {
        let mut wr = wr;
        // Frames waiting to go out together. Empty, with no allocation, whenever
        // the queue is drained: an idle session holds no write buffer.
        let mut batch: Vec<u8> = Vec::new();
        // Every write is bounded: a client that vanished or stopped reading would
        // otherwise park this task (and, through the full queue, every stream and
        // the heartbeat) until the kernel gives up retransmitting, or forever on a
        // zero window. `timeout` polls the write first, so a write that completes
        // at once never touches the timer wheel.
        'session: while let Some(frame) = frame_rx.recv().await {
            let mut next = Some(frame);
            while let Some(f) = next.take() {
                next = frame_rx.try_recv().ok();
                let res = if batch.is_empty()
                    && f.cmd == FRAME_PREBUILT
                    && (next.is_none() || f.data.len() >= WRITE_BATCH)
                {
                    // Already in wire form, and nothing to batch it with (or a
                    // full bulk frame): the buffer the target socket was read
                    // into goes to TLS as is.
                    tokio::time::timeout(DEFAULT_CONN_IDLE, wr.write_all(&f.data)).await
                } else {
                    append_frame(&mut batch, &f);
                    if next.is_some() && batch.len() < WRITE_BATCH {
                        continue;
                    }
                    let res = tokio::time::timeout(DEFAULT_CONN_IDLE, wr.write_all(&batch)).await;
                    batch.clear();
                    res
                };
                if !matches!(res, Ok(Ok(()))) {
                    break 'session;
                }
                writer_last_write
                    .store(session_start.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
            batch = Vec::new();
            if !matches!(tokio::time::timeout(DEFAULT_CONN_IDLE, wr.flush()).await, Ok(Ok(()))) {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), wr.shutdown()).await;
        writer_closed.cancel();
    });

    // 3. Session read loop: NEVER dials, NEVER sniffs, NEVER sleeps on rate-limit.
    //    All per-stream I/O runs in dedicated lightweight tasks to eliminate HOL blocking.
    let mut peer_version: u8 = 1;
    let mut handshake_done = false;
    let mut streams: FxHashMap<u32, StreamEntry> = FxHashMap::default();
    let mut fhdr = [0u8; 7];
    let mut last_read = Instant::now();
    let mut heartbeat_sent_at: Option<Instant> = None;

    // One timer for the whole session, re-armed lazily when it fires, instead of
    // a new timer registration per frame.
    let idle = tokio::time::sleep(DEFAULT_CONN_IDLE);
    tokio::pin!(idle);
    // Bytes of the current frame header already read. Kept across the idle
    // timeout so a header that straddles it is not lost (which would desync
    // the session); `read` is cancel-safe, `read_exact` is not.
    let mut hdr_n = 0usize;
    // Registered once for the session rather than once per frame.
    let closed = session_closed.cancelled();
    tokio::pin!(closed);

    // An async block so `?` and `break` both fall through to the cleanup below.
    let loop_res: io::Result<()> = async {
      loop {
        // Reclaim closed stream entries opportunistically so map stays bounded.
        if streams.len() > 64 {
            streams.retain(|_, e| !e.tx.is_closed());
        }

        let got_hdr = loop {
            tokio::select! {
                biased;
                _ = &mut closed => return Ok(()),
                res = reader.read(&mut fhdr[hdr_n..]) => {
                    let n = res?;
                    if n == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    hdr_n += n;
                    last_read = Instant::now();
                    heartbeat_sent_at = None;
                    if hdr_n == fhdr.len() {
                        hdr_n = 0;
                        break true;
                    }
                }
                _ = idle.as_mut() => {
                    let deadline = match heartbeat_sent_at {
                        Some(hb) => hb + HEARTBEAT_TIMEOUT,
                        None => {
                            let last_write = session_start
                                + Duration::from_millis(last_write_ms.load(Ordering::Relaxed));
                            last_read.max(last_write) + DEFAULT_CONN_IDLE
                        }
                    };
                    if Instant::now() < deadline {
                        idle.as_mut().reset(tokio::time::Instant::from_std(deadline));
                        continue;
                    }
                    break false;
                }
            }
        };

        if !got_hdr {
            if heartbeat_sent_at.is_some() {
                break Err(io::Error::new(io::ErrorKind::TimedOut, "anytls heartbeat timeout"));
            }
            // Heartbeats are a v2 command; a v1 peer ignores them, so probing one
            // only delays closing a session that is idle in both directions.
            if peer_version < 2 {
                break Err(io::Error::new(io::ErrorKind::TimedOut, "anytls session idle"));
            }
            heartbeat_sent_at = Some(Instant::now());
            // Bounded: with the downlink queue full (client not reading) the probe
            // could not even be queued, and the heartbeat deadline never started.
            let queued = tokio::time::timeout(
                HEARTBEAT_TIMEOUT,
                send_frame_or_closed(
                    &frame_tx,
                    &session_closed,
                    OutFrame {
                        cmd: CMD_HEART_REQUEST,
                        sid: 0,
                        data: Vec::new(),
                    },
                ),
            )
            .await;
            match queued {
                Ok(true) => continue,
                Ok(false) => break Ok(()),
                Err(_) => {
                    break Err(io::Error::new(io::ErrorKind::TimedOut, "anytls heartbeat timeout"));
                }
            }
        }

        let cmd = fhdr[0];
        let sid = u32::from_be_bytes([fhdr[1], fhdr[2], fhdr[3], fhdr[4]]);
        let len = u16::from_be_bytes([fhdr[5], fhdr[6]]) as usize;

        match cmd {
            CMD_WASTE => {
                if len > 0 {
                    read_discard(&mut reader, len, &mut idle).await?;
                }
            }
            CMD_SETTINGS => {
                let mut data = vec![0u8; len];
                if len > 0 {
                    read_body(&mut reader, &mut data, &mut idle).await?;
                }
                if handshake_done {
                    continue;
                }
                let mut client_padding_md5 = String::new();
                if let Ok(text) = std::str::from_utf8(&data) {
                    for line in text.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            match k {
                                "v" => {
                                    if let Ok(ver) = v.parse::<u8>() {
                                        peer_version = ver;
                                    }
                                }
                                "padding-md5" => client_padding_md5 = v.to_ascii_lowercase(),
                                _ => {}
                            }
                        }
                    }
                }
                if peer_version >= 2
                    && !send_frame_or_closed(
                        &frame_tx,
                        &session_closed,
                        OutFrame {
                            cmd: CMD_SERVER_SETTINGS,
                            sid: 0,
                            data: b"v=2".to_vec(),
                        },
                    )
                    .await
                {
                    break Ok(());
                }
                if !cfg.padding_scheme.is_empty() && cfg.padding_md5 != client_padding_md5 {
                    let _ = send_frame_or_closed(
                        &frame_tx,
                        &session_closed,
                        OutFrame {
                            cmd: CMD_UPDATE_PADDING_SCHEME,
                            sid: 0,
                            data: cfg.padding_scheme.as_bytes().to_vec(),
                        },
                    )
                    .await;
                }
                handshake_done = true;
            }
            CMD_HEART_REQUEST => {
                if len > 0 {
                    read_discard(&mut reader, len, &mut idle).await?;
                }
                let _ = send_frame_or_closed(
                    &frame_tx,
                    &session_closed,
                    OutFrame {
                        cmd: CMD_HEART_RESPONSE,
                        sid: 0,
                        data: Vec::new(),
                    },
                )
                .await;
            }
            CMD_HEART_RESPONSE => {
                if len > 0 {
                    read_discard(&mut reader, len, &mut idle).await?;
                }
            }
            CMD_SYN => {
                if !handshake_done {
                    let _ = send_frame_or_closed(
                        &frame_tx,
                        &session_closed,
                        OutFrame {
                            cmd: CMD_ALERT,
                            sid: 0,
                            data: b"client did not send its settings".to_vec(),
                        },
                    )
                    .await;
                    break Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "client did not send settings",
                    ));
                }
                if len > 0 {
                    read_discard(&mut reader, len, &mut idle).await?;
                    reject_stream(&frame_tx, peer_version, sid, "unexpected syn body").await;
                    continue;
                }
                streams.retain(|_, e| !e.tx.is_closed());
                if streams.len() >= MAX_STREAMS_PER_SESSION {
                    reject_stream(&frame_tx, peer_version, sid, "too many streams").await;
                    continue;
                }
                if !streams.contains_key(&sid) {
                    let (st_tx, st_rx) = mpsc::channel::<Vec<u8>>(STREAM_QUEUE_FRAMES);
                    let st_cancel = Arc::new(Cancel::new());
                    streams.insert(
                        sid,
                        StreamEntry {
                            tx: st_tx,
                            cancel: st_cancel.clone(),
                        },
                    );
                    let s_cfg = cfg.clone();
                    let s_user = user.clone();
                    let s_frame_tx = frame_tx.clone();
                    let s_sess_closed = session_closed.clone();
                    tokio::spawn(async move {
                        run_stream_task(
                            sid,
                            peer.ip(),
                            peer_version,
                            s_user,
                            s_cfg,
                            st_rx,
                            s_frame_tx,
                            st_cancel,
                            s_sess_closed,
                        )
                        .await;
                    });
                }
            }
            CMD_PSH => {
                // An empty PSH carries nothing; the reference ignores it.
                if len == 0 {
                    continue;
                }
                let payload = read_body_vec(&mut reader, len, &mut idle).await?;

                if let Some(entry) = streams.get(&sid) {
                    // Fast path: queue has room (no timer, no sender clone).
                    let sent = match entry.tx.try_send(payload) {
                        Ok(()) => true,
                        Err(mpsc::error::TrySendError::Closed(_)) => false,
                        Err(mpsc::error::TrySendError::Full(payload)) => tokio::select! {
                            _ = session_closed.cancelled() => break Ok(()),
                            res = tokio::time::timeout(STREAM_SEND_STALL, entry.tx.send(payload)) => {
                                matches!(res, Ok(Ok(())))
                            }
                        },
                    };
                    if !sent {
                        // Closed, or stalled: abort just this stream.
                        if let Some(e) = streams.remove(&sid) {
                            e.cancel.cancel();
                        }
                    }
                }
            }
            CMD_FIN => {
                if len > 0 {
                    read_discard(&mut reader, len, &mut idle).await?;
                }
                if let Some(e) = streams.remove(&sid) {
                    // Dropping `e.tx` signals clean EOF to the stream task without aborting in-flight downlink.
                    drop(e.tx);
                }
            }
            _ => {
                if len > 0 {
                    read_discard(&mut reader, len, &mut idle).await?;
                }
            }
        }
    }
    }
    .await;

    session_closed.cancel();
    for (_, e) in streams.drain() {
        e.cancel.cancel();
    }
    drop(frame_tx);
    crate::copy::join_or_abort(writer_task, crate::copy::RELAY_TASK_GRACE).await;
    loop_res
}

#[allow(clippy::too_many_arguments)]
async fn run_stream_task(
    sid: u32,
    client_ip: IpAddr,
    peer_version: u8,
    user: Arc<UserSlot>,
    cfg: Arc<SharedCfg>,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    frame_tx: mpsc::Sender<OutFrame>,
    st_cancel: Arc<Cancel>,
    session_closed: Arc<Cancel>,
) {
    // Wait for first CMD_PSH containing the SOCKS5 destination address.
    let first_psh = tokio::select! {
        _ = session_closed.cancelled() => return,
        _ = st_cancel.cancelled() => return,
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, up_rx.recv()) => match res {
            Ok(Some(p)) => p,
            _ => return,
        }
    };

    let (host, port, consumed) = match parse_socksaddr(&first_psh) {
        Ok(v) => v,
        Err(e) => {
            reject_stream(&frame_tx, peer_version, sid, &format!("bad socksaddr: {e}")).await;
            return;
        }
    };
    let mut initial = first_psh[consumed..].to_vec();

    // 1. Verify user is still active in UserTable, then check limiter
    if cfg.users.get_by_uid(user.uid).is_none() {
        reject_stream(&frame_tx, peer_version, sid, "limited: unknown_user").await;
        return;
    }
    let (bucket, guard, lim_cancel) =
        match cfg.limiter.check_and_register(user.uid, client_ip, true) {
            LimitCheck::Allowed {
                bucket,
                guard,
                cancel,
            } => (bucket, guard, cancel),
            LimitCheck::Rejected(reason) => {
                reject_stream(&frame_tx, peer_version, sid, &format!("limited: {reason}")).await;
                return;
            }
        };
    if !cfg.users.is_current(&user) {
        // User removed or password reset since this session authenticated:
        // the whole multiplexed session runs on a revoked credential.
        drop(guard);
        reject_stream(&frame_tx, peer_version, sid, "credential revoked").await;
        session_closed.cancel();
        return;
    }
    let user = user.track_live(&cfg.tag);

    // 2. UoT v2 UDP stream
    if let Host::Domain(ref d) = host {
        if d == "sp.v2.udp-over-tcp.arpa" {
            send_synack(&frame_tx, peer_version, sid, "").await;
            run_uot_v2_stream(
                sid,
                client_ip,
                initial,
                user,
                bucket,
                guard,
                cfg,
                up_rx,
                frame_tx,
                lim_cancel,
                st_cancel,
                session_closed,
            )
            .await;
            return;
        } else if d.contains("udp-over-tcp.arpa") {
            reject_stream(&frame_tx, peer_version, sid, "unsupported udp-over-tcp").await;
            return;
        }
    }

    // 3. Immediately acknowledge stream open (v2 SYNACK) so clients waiting for SYNACK
    //    proceed to send TLS ClientHello / HTTP payload without stalling on sniff/dial.
    send_synack(&frame_tx, peer_version, sid, "").await;

    let mut dest = Destination::tcp(host, port);

    // 4. If first PSH only carried the destination address, wait briefly (<=200ms)
    //    for the first business bytes so SNI/HTTP/BT sniffing and HTTP probe fast-reply work.
    let need_peek = initial.is_empty() && (!cfg.disable_sniffing || port == PROBE_PORT);
    if need_peek {
        let peeked = tokio::select! {
            _ = session_closed.cancelled() => return,
            _ = lim_cancel.cancelled() => return,
            _ = st_cancel.cancelled() => return,
            res = tokio::time::timeout(SNIFF_TIMEOUT, up_rx.recv()) => res,
        };
        match peeked {
            Ok(Some(chunk)) => initial = chunk,
            Ok(None) => {
                let _ = frame_tx
                    .send(OutFrame {
                        cmd: CMD_FIN,
                        sid,
                        data: Vec::new(),
                    })
                    .await;
                return;
            }
            Err(_) => {} // Server-speaks-first protocol (e.g. SSH/SMTP): proceed to dial directly.
        }
    }
    // A ClientHello split across frames (Chrome's post-quantum one): read on for
    // up to SNIFF_TIMEOUT so its SNI, not the client-resolved IP, picks the address.
    if !cfg.disable_sniffing && tls_sni_needs_more(&initial) {
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        while tls_sni_needs_more(&initial) {
            let more = tokio::select! {
                _ = session_closed.cancelled() => return,
                _ = lim_cancel.cancelled() => return,
                _ = st_cancel.cancelled() => return,
                res = tokio::time::timeout_at(deadline, up_rx.recv()) => res,
            };
            match more {
                Ok(Some(chunk)) => initial.extend_from_slice(&chunk),
                _ => break,
            }
        }
    }

    // 5. Zero-copy first-packet sniffing
    let orig_host = dest.host_str();
    let orig_ip = match dest.host {
        Host::Ip(ip) => Some(ip),
        Host::Domain(_) => None,
    };
    let client_ip_str = client_ip.to_string();

    let mut proto = "";
    if !cfg.disable_sniffing && !initial.is_empty() {
        if let Some(sniff) = sniff_tcp(&initial) {
            proto = sniff.protocol;
            if sniff.protocol == "bittorrent" && !cfg.limiter.allow_bt() {
                cfg.limiter
                    .ban_bittorrent(user.uid, &client_ip_str, &dest.to_string());
                let _ = frame_tx
                    .send(OutFrame {
                        cmd: CMD_FIN,
                        sid,
                        data: Vec::new(),
                    })
                    .await;
                return;
            }
            if cfg.limiter.check_protocol_rule(sniff.protocol) {
                let _ = frame_tx
                    .send(OutFrame {
                        cmd: CMD_FIN,
                        sid,
                        data: Vec::new(),
                    })
                    .await;
                return;
            }
            if let Some(dom) = sniff.domain {
                dest.host = Host::Domain(dom);
            }
        }
    }

    // 6. Domain rule, SSH port-22 guard & ip_watch monitoring
    let target_host = dest.host_str();
    if cfg.limiter.check_domain_rule(&target_host) {
        let _ = frame_tx
            .send(OutFrame {
                cmd: CMD_FIN,
                sid,
                data: Vec::new(),
            })
            .await;
        return;
    }
    if dest.port == SSH_PORT && cfg.limiter.check_ssh(user.uid, &client_ip_str, &target_host) {
        let _ = frame_tx
            .send(OutFrame {
                cmd: CMD_FIN,
                sid,
                data: Vec::new(),
            })
            .await;
        return;
    }
    // ip_watch after block rules (V2bX-pro order): rejected attempts never count.
    if cfg.limiter.has_ip_watch() {
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &orig_host, &target_host);
    }

    // 7. Plaintext HTTP latency probe fast-reply (port 80 `/generate_204`, `cp.cloudflare.com`, etc.)
    if dest.port == PROBE_PORT && !initial.is_empty() {
        if let Some(resp) = match_probe_response(&target_host, &initial) {
            run_probe_keepalive(
                sid,
                &target_host,
                initial,
                resp,
                &mut up_rx,
                &frame_tx,
                &lim_cancel,
                &session_closed,
            )
            .await;
            return;
        }
    }

    // 8. Per-user egress / relay outbound selection
    let Ok((override_outbound, live_out)) =
        crate::live::route(&cfg.limiter, user.uid, &target_host, orig_ip, dest.port)
    else {
        let _ = frame_tx
            .send(OutFrame {
                cmd: CMD_FIN,
                sid,
                data: Vec::new(),
            })
            .await;
        return;
    };
    user.live_open("tcp", &dest, proto, live_out);

    // 9. Dial outbound TCP (inside per-stream task -> zero HOL blocking!)
    let stream = tokio::select! {
        _ = session_closed.cancelled() => return,
        _ = lim_cancel.cancelled() => return,
        _ = st_cancel.cancelled() => return,
        res = dial_tcp(&dest, &cfg.dial_cfg, override_outbound.as_ref()) => match res {
            Ok(s) => s,
            Err(e) => {
                debug!(%dest, "anytls dial failed: {e}");
                let _ = frame_tx.send(OutFrame { cmd: CMD_FIN, sid, data: Vec::new() }).await;
                return;
            }
        }
    };

    let (rd, mut wr) = stream.into_split();
    if !initial.is_empty() {
        user.add_up(initial.len() as u64);
        if let Some(bh) = &bucket {
            bh.wait(initial.len()).await;
        }
        if wr.write_all(&initial).await.is_err() {
            let _ = frame_tx
                .send(OutFrame {
                    cmd: CMD_FIN,
                    sid,
                    data: Vec::new(),
                })
                .await;
            return;
        }
    }

    // Shared cancellation across uplink & downlink
    let done_cancel = Arc::new(Cancel::new());
    let up_done = done_cancel.clone();
    let up_lim = lim_cancel.clone();
    let up_sess = session_closed.clone();
    let up_st = st_cancel.clone();
    let up_user = user.clone();
    let up_bucket = bucket.clone();
    let act = Activity::new();
    let up_act = act.clone();

    let up_task = tokio::spawn(async move {
        // Registered once for the stream rather than once per frame: each
        // `cancelled()` takes the lock of a `Notify` shared with every stream of
        // the session (or every connection of the user).
        let stop = async {
            tokio::select! {
                _ = up_sess.cancelled() => {}
                _ = up_lim.cancelled() => {}
                _ = up_done.cancelled() => {}
                _ = up_st.cancelled() => {}
            }
        };
        tokio::pin!(stop);
        let mut batch: Vec<Vec<u8>> = Vec::new();
        loop {
            let first = tokio::select! {
                biased;
                _ = &mut stop => break,
                chunk = up_rx.recv() => chunk,
            };
            // `None`: CMD_FIN (the session dropped the sender).
            let mut fin = first.is_none();
            if let Some(data) = first {
                batch.push(data);
                // Frames that queued up meanwhile go out in the same write.
                while batch.len() < UPLINK_BATCH {
                    match up_rx.try_recv() {
                        Ok(d) => batch.push(d),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            fin = true;
                            break;
                        }
                    }
                }
                let total: usize = batch.iter().map(Vec::len).sum();
                up_act.touch();
                up_user.add_up(total as u64);
                if let Some(bh) = &up_bucket {
                    bh.wait(total).await;
                }
                if write_all_batch(&mut wr, &batch).await.is_err() {
                    break;
                }
                batch.clear();
            }
            if fin {
                // AnyTLS has no half-close: the client has dropped the stream and
                // discards anything further for it. Queued uplink was written
                // above; now stop the downlink too, instead of pulling the rest of
                // a cancelled download from the target and billing it.
                let _ = wr.shutdown().await;
                up_st.cancel();
                break;
            }
        }
    });

    // Downlink buffer-on-read pump (holds 0 bytes of buffer while idle!).
    // Kick / session close are polled in place (no per-stream forwarding task).
    let _guard: ConnGuard = guard;
    let stop = async {
        tokio::select! {
            _ = lim_cancel.cancelled() => {}
            _ = session_closed.cancelled() => {}
            _ = st_cancel.cancelled() => {}
        }
    };

    let _ = pump_tcp_readable(
        rd,
        user,
        bucket,
        stop,
        DEFAULT_CONN_IDLE,
        act,
        FRAME_HEADER_LEN,
        DOWNLINK_CHUNK,
        DOWNLINK_CHUNK_BULK,
        |chunk: Vec<u8>| {
            // The chunk was read with room for the frame header in front of it,
            // so it becomes the frame, and later the TLS record, without a copy.
            let send = frame_tx.send(psh_frame(sid, chunk));
            async move {
                send.await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "session closed"))
            }
        },
    )
    .await;

    done_cancel.cancel();
    crate::copy::join_or_abort(up_task, crate::copy::RELAY_TASK_GRACE).await;
    let _ = frame_tx
        .send(OutFrame {
            cmd: CMD_FIN,
            sid,
            data: Vec::new(),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_probe_keepalive(
    sid: u32,
    target_host: &str,
    mut pending: Vec<u8>,
    first_resp: Vec<u8>,
    up_rx: &mut mpsc::Receiver<Vec<u8>>,
    frame_tx: &mpsc::Sender<OutFrame>,
    lim_cancel: &Arc<Cancel>,
    session_closed: &Arc<Cancel>,
) {
    // Advance past the first complete HTTP header
    if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
        pending.drain(..end + 4);
    } else {
        pending.clear();
    }
    if frame_tx
        .send(OutFrame {
            cmd: CMD_PSH,
            sid,
            data: first_resp,
        })
        .await
        .is_err()
    {
        return;
    }

    // Keep-alive loop (mihomo unified-delay sends a second GET on the same connection)
    loop {
        if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            let req_slice = &pending[..end + 4];
            let Some(resp) = match_probe_response(target_host, req_slice) else {
                break;
            };
            pending.drain(..end + 4);
            if frame_tx
                .send(OutFrame {
                    cmd: CMD_PSH,
                    sid,
                    data: resp,
                })
                .await
                .is_err()
            {
                break;
            }
            continue;
        }
        if pending.len() > 8192 {
            break;
        }
        let next = tokio::select! {
            _ = session_closed.cancelled() => break,
            _ = lim_cancel.cancelled() => break,
            res = tokio::time::timeout(PROBE_IDLE_TIMEOUT, up_rx.recv()) => res,
        };
        match next {
            Ok(Some(chunk)) => pending.extend_from_slice(&chunk),
            _ => break,
        }
    }
    let _ = frame_tx
        .send(OutFrame {
            cmd: CMD_FIN,
            sid,
            data: Vec::new(),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_uot_v2_stream(
    sid: u32,
    client_ip: IpAddr,
    mut buf: Vec<u8>,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cfg: Arc<SharedCfg>,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    frame_tx: mpsc::Sender<OutFrame>,
    lim_cancel: Arc<Cancel>,
    st_cancel: Arc<Cancel>,
    session_closed: Arc<Cancel>,
) {
    // 1. Parse sing-box UoT v2 request header (`sing/common/uot/protocol.go::ReadRequest`):
    //    1B isConnect + M.SocksaddrSerializer (1=IPv4, 3=Domain, 4=IPv6).
    //    (Note: per-packet headers when !isConnect use uot.AddrParser 0=IPv4, 1=IPv6, 2=Domain.)
    let (is_connect, default_dest) = loop {
        if buf.len() >= 2 {
            let connect_flag = buf[0] != 0;
            match parse_socksaddr(&buf[1..]) {
                Ok((h, p, consumed)) => {
                    buf.drain(..1 + consumed);
                    break (connect_flag, Destination::udp(h, p));
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(_) => {
                    let _ = frame_tx
                        .send(OutFrame {
                            cmd: CMD_FIN,
                            sid,
                            data: Vec::new(),
                        })
                        .await;
                    return;
                }
            }
        }
        if buf.len() > MAX_UOT_BUF {
            let _ = frame_tx
                .send(OutFrame {
                    cmd: CMD_FIN,
                    sid,
                    data: Vec::new(),
                })
                .await;
            return;
        }
        let chunk = tokio::select! {
            _ = session_closed.cancelled() => return,
            _ = lim_cancel.cancelled() => return,
            _ = st_cancel.cancelled() => return,
            res = tokio::time::timeout(HANDSHAKE_TIMEOUT, up_rx.recv()) => match res {
                Ok(Some(c)) => c,
                _ => return,
            }
        };
        buf.extend_from_slice(&chunk);
    };

    let user_egress = match cfg.limiter.resolve_user_egress(user.uid) {
        Ok(ob) => ob,
        Err(()) => {
            let _ = frame_tx
                .send(OutFrame {
                    cmd: CMD_FIN,
                    sid,
                    data: Vec::new(),
                })
                .await;
            return;
        }
    };
    let Ok(transport) = OutUdpTransport::bind_for(user_egress.as_ref(), &cfg.dial_cfg).await else {
        let _ = frame_tx
            .send(OutFrame {
                cmd: CMD_FIN,
                sid,
                data: Vec::new(),
            })
            .await;
        return;
    };
    let transport = Arc::new(transport);
    let (mut router, mut relay_rx) =
        SessionUdpRouter::new(transport.clone(), user_egress.is_some(), DEFAULT_CONN_IDLE);
    router.sniff_quic(!cfg.disable_sniffing);

    // Downlink UDP reader task (0 bytes buffered while idle)
    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    let down_tr = transport.clone();
    let down_tx = frame_tx.clone();
    let down_user = user.clone();
    let down_bucket = bucket.clone();
    let down_lim = lim_cancel.clone();
    let down_sess = session_closed.clone();

    // One activity clock for both directions: with a per-direction timeout, a
    // target that stayed silent for the idle period ended the downlink for good
    // while the uplink kept the session looking alive.
    let act = Activity::new();
    let down_act = act.clone();
    let down_task = tokio::spawn(async move {
        let sess_c = down_sess.cancelled();
        let lim_c = down_lim.cancelled();
        let done_c = down_done.cancelled();
        let idle = down_act.idle(DEFAULT_CONN_IDLE);
        tokio::pin!(sess_c, lim_c, done_c, idle);
        loop {
            let (from, payload): (Destination, Vec<u8>) = tokio::select! {
                biased;
                _ = &mut sess_c => break,
                _ = &mut lim_c => break,
                _ = &mut done_c => break,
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
                pkt = relay_rx.recv() => match pkt {
                    Some(v) => v,
                    None => break,
                },
                _ = &mut idle => break,
            };
            down_act.touch();
            let n = payload.len();
            if n > u16::MAX as usize {
                continue;
            }
            down_user.add_down(n as u64);
            if let Some(bh) = &down_bucket {
                bh.wait(n).await;
            }
            let mut frame_body = Vec::with_capacity(n + 24);
            if !is_connect {
                let _ = write_uot_addr(&from.host, from.port, &mut frame_body);
            }
            frame_body.extend_from_slice(&(n as u16).to_be_bytes());
            frame_body.extend_from_slice(&payload);
            // Nearly always one frame: move the body instead of copying it again.
            if frame_body.len() <= MAX_FRAME_PAYLOAD {
                if down_tx.send(OutFrame { cmd: CMD_PSH, sid, data: frame_body }).await.is_err() {
                    return;
                }
                continue;
            }
            for part in frame_body.chunks(MAX_FRAME_PAYLOAD) {
                if down_tx
                    .send(OutFrame {
                        cmd: CMD_PSH,
                        sid,
                        data: part.to_vec(),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });

    // Uplink UoT packet decode & send loop
    let client_ip_str = client_ip.to_string();
    let mut seen = SeenDests::default();
    loop {
        // Drain complete packets currently in `buf`. Parsed with a cursor and
        // compacted once per read: copying each payload out and draining per packet
        // cost an allocation plus a memmove of the whole remainder per datagram.
        let mut malformed = false;
        let mut off = 0usize;
        loop {
            let rest = &buf[off..];
            let (pkt_dest_owned, hdr_len) = if is_connect {
                (None, 0usize)
            } else {
                match parse_uot_addr(rest) {
                    Ok((h, p, c)) => (Some(Destination::udp(h, p)), c),
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(_) => {
                        malformed = true;
                        break;
                    }
                }
            };
            let pkt_dest = pkt_dest_owned.as_ref().unwrap_or(&default_dest);
            if rest.len() < hdr_len + 2 {
                break;
            }
            let plen = u16::from_be_bytes([rest[hdr_len], rest[hdr_len + 1]]) as usize;
            if rest.len() < hdr_len + 2 + plen {
                break;
            }
            let payload = &rest[hdr_len + 2..hdr_len + 2 + plen];
            off += hdr_len + 2 + plen;

            match check_udp_packet(
                &cfg.limiter,
                !cfg.disable_sniffing,
                cfg.dial_cfg.allow_quic,
                &mut seen,
                user.uid,
                &client_ip_str,
                pkt_dest,
                payload,
            ) {
                UdpVerdict::Forward => {}
                UdpVerdict::Drop => continue,
                UdpVerdict::Ban => {
                    malformed = true;
                    break;
                }
            }

            crate::live::open_udp(&user, &cfg.limiter, user_egress.is_some(), pkt_dest, payload);
            user.add_up(payload.len() as u64);
            if let Some(bh) = &bucket {
                bh.wait(payload.len()).await;
            }

            router
                .send(
                    pkt_dest,
                    payload,
                    &cfg.limiter,
                    &cfg.dial_cfg,
                    &done,
                    &lim_cancel,
                    &act,
                )
                .await;
        }
        buf.drain(..off);

        if malformed || buf.len() > MAX_UOT_BUF {
            break;
        }

        let next = tokio::select! {
            _ = session_closed.cancelled() => break,
            _ = lim_cancel.cancelled() => break,
            _ = st_cancel.cancelled() => break,
            res = tokio::time::timeout(DEFAULT_CONN_IDLE, up_rx.recv()) => res,
        };
        match next {
            Ok(Some(chunk)) => {
                act.touch();
                buf.extend_from_slice(&chunk);
            }
            Err(_) if !act.is_idle(DEFAULT_CONN_IDLE) => continue,
            _ => break,
        }
    }

    done.cancel();
    router.shutdown().await;
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
    let _ = frame_tx
        .send(OutFrame {
            cmd: CMD_FIN,
            sid,
            data: Vec::new(),
        })
        .await;
}

/// Write every buffer of `batch`, in order, with as few syscalls as the
/// socket allows (one `writev` when it takes them all).
async fn write_all_batch(wr: &mut tokio::net::tcp::OwnedWriteHalf, batch: &[Vec<u8>]) -> io::Result<()> {
    if let [one] = batch {
        return wr.write_all(one).await;
    }
    let mut slices: Vec<io::IoSlice<'_>> = batch.iter().map(|b| io::IoSlice::new(b)).collect();
    let mut rest = &mut slices[..];
    while !rest.is_empty() {
        let n = wr.write_vectored(rest).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        io::IoSlice::advance_slices(&mut rest, n);
    }
    Ok(())
}

async fn send_frame_or_closed(
    tx: &mpsc::Sender<OutFrame>,
    closed: &Cancel,
    frame: OutFrame,
) -> bool {
    tokio::select! {
        _ = closed.cancelled() => false,
        res = tx.send(frame) => res.is_ok(),
    }
}

async fn send_synack(tx: &mpsc::Sender<OutFrame>, peer_version: u8, sid: u32, err_msg: &str) {
    if peer_version < 2 {
        return;
    }
    let _ = tx
        .send(OutFrame {
            cmd: CMD_SYNACK,
            sid,
            data: err_msg.as_bytes().to_vec(),
        })
        .await;
}

async fn reject_stream(tx: &mpsc::Sender<OutFrame>, peer_version: u8, sid: u32, reason: &str) {
    if peer_version >= 2 {
        send_synack(tx, peer_version, sid, reason).await;
    } else {
        let _ = tx
            .send(OutFrame {
                cmd: CMD_FIN,
                sid,
                data: Vec::new(),
            })
            .await;
    }
}

/// Append `frame` in wire form to `out`.
fn append_frame(out: &mut Vec<u8>, frame: &OutFrame) {
    if frame.cmd != FRAME_PREBUILT {
        out.push(frame.cmd);
        out.extend_from_slice(&frame.sid.to_be_bytes());
        out.extend_from_slice(&(frame.data.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&frame.data);
}

/// A frame body that makes no progress for this long kills the session (a peer
/// that sends a header and then stalls would otherwise pin it until TCP gives up).
const FRAME_BODY_STALL: Duration = Duration::from_secs(30);

/// `read_exact` bounded by the session's shared timer. With data already
/// buffered (the common case) the timer is not even polled.
/// `read_body` into a new `Vec` of exactly `len` bytes, without zeroing it
/// first: the bytes are read straight into its spare capacity.
async fn read_body_vec<R: AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
    idle: &mut std::pin::Pin<&mut tokio::time::Sleep>,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(len);
    let mut last = tokio::time::Instant::now();
    while buf.len() < len {
        let mut limited = (&mut *r).take((len - buf.len()) as u64);
        tokio::select! {
            biased;
            res = limited.read_buf(&mut buf) => {
                if res? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if buf.len() < len {
                    last = tokio::time::Instant::now();
                }
            }
            _ = idle.as_mut() => {
                let deadline = last + FRAME_BODY_STALL;
                if tokio::time::Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "anytls frame body stalled"));
                }
                idle.as_mut().reset(deadline);
            }
        }
    }
    Ok(buf)
}

async fn read_body<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut [u8],
    idle: &mut std::pin::Pin<&mut tokio::time::Sleep>,
) -> io::Result<()> {
    let mut n = 0usize;
    let mut last = tokio::time::Instant::now();
    while n < buf.len() {
        tokio::select! {
            biased;
            res = r.read(&mut buf[n..]) => {
                let k = res?;
                if k == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                n += k;
                if n < buf.len() {
                    last = tokio::time::Instant::now();
                }
            }
            _ = idle.as_mut() => {
                let deadline = last + FRAME_BODY_STALL;
                if tokio::time::Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "anytls frame body stalled"));
                }
                idle.as_mut().reset(deadline);
            }
        }
    }
    Ok(())
}

async fn read_discard<R: AsyncRead + Unpin>(
    r: &mut R,
    mut remaining: usize,
    idle: &mut std::pin::Pin<&mut tokio::time::Sleep>,
) -> io::Result<()> {
    let mut sink = [0u8; 1024];
    while remaining > 0 {
        let take = remaining.min(sink.len());
        read_body(r, &mut sink[..take], idle).await?;
        remaining -= take;
    }
    Ok(())
}

async fn discard_exact<R: AsyncRead + Unpin>(r: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut sink = [0u8; 1024];
    while remaining > 0 {
        let take = remaining.min(sink.len());
        r.read_exact(&mut sink[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

/// End a rejected connection the way a TLS server does, with close_notify,
/// rather than dropping the socket mid-stream.
async fn close_tls<W: AsyncWrite + Unpin>(wr: &mut W) {
    let _ = tokio::time::timeout(Duration::from_secs(2), wr.shutdown()).await;
}

/// Forward an unauthenticated probe (including already-read head bytes) to the local fallback site.
async fn run_fallback<R, W>(
    mut client_rd: BufReader<R>,
    mut client_wr: W,
    head: &[u8],
    fallback_dest: &str,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let fb = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(fallback_dest))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fallback dial timeout"))??;
    let _ = fb.set_nodelay(true);
    let (mut fb_rd, mut fb_wr) = fb.into_split();
    fb_wr.write_all(head).await?;

    let c2f = async {
        let mut buf = [0u8; 8192];
        loop {
            match tokio::time::timeout(DEFAULT_CONN_IDLE, client_rd.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => fb_wr.write_all(&buf[..n]).await?,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        let _ = fb_wr.shutdown().await;
        Ok::<(), io::Error>(())
    };
    let f2c = async {
        let mut buf = [0u8; 8192];
        loop {
            match tokio::time::timeout(DEFAULT_CONN_IDLE, fb_rd.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => client_wr.write_all(&buf[..n]).await?,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        let _ = client_wr.shutdown().await;
        Ok::<(), io::Error>(())
    };
    let _ = tokio::try_join!(c2f, f2c);
    Ok(())
}

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use r2bx_common::cancel::Cancel;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use r2bx_common::addr::{
    parse_socksaddr, parse_uot_addr, write_uot_addr, Destination, Host,
};
use r2bx_common::buf_pool::{PooledBuf, DEFAULT_BUF_SIZE, LARGE_BUF_SIZE};
use r2bx_common::config::NodeOptions;
use r2bx_common::limiter::{BtAction, ConnGuard, LimitCheck, NodeLimiter};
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
/// Per-stream and per-session uplink buffer caps. Absorbs bursts of small UoT
/// frames or pipelined uplink during `dial_tcp` / rate-limiting without stalling
/// other streams on the multiplexed session, while bounding worst-case RAM.
const MAX_STREAM_QUEUE_BYTES: usize = 1024 * 1024;
const MAX_STREAM_QUEUE_FRAMES: usize = 256;
const MAX_SESSION_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Most queued uplink frames written to the target in one `writev`, and the byte
/// count past which no further frame joins the batch. The queue only frees space
/// between batches, even when a slow stream sends a single frame in pieces.
const UPLINK_BATCH: usize = 16;
const UPLINK_BATCH_BYTES: usize = 256 * 1024;

/// Stop adding frames at ~8 ms (one rate-limiter quantum) of this UID's budget
/// so steady-state batches fit a single grant and stay on `writev`, while
/// oversized single frames still stream in pieces within STREAM_SEND_STALL.
fn uplink_batch_target(bps: u64) -> usize {
    if bps == 0 {
        UPLINK_BATCH_BYTES
    } else {
        (bps / 1000).clamp(1, UPLINK_BATCH_BYTES as u64) as usize
    }
}

/// Downlink read sizes: frame header + payload fill exactly one TLS record
/// (interactive streams) or four (bulk transfers, once a read fills the small
/// buffer). A 16 KiB payload would push the 7-byte header into a record of its
/// own. Bulk frames match the reference's 64 KiB limit: with 16 KiB frames the
/// client handled four times as many frames, and a client short of CPU (as
/// phones often are) downloaded ~20% slower than from V2bX-pro.
const DOWNLINK_CHUNK: usize = 16 * 1024 - FRAME_HEADER_LEN;
const DOWNLINK_CHUNK_BULK: usize = 4 * 16 * 1024 - FRAME_HEADER_LEN;
/// A full stream queue has 30s to make progress. A 65,535-byte frame
/// at 10 kbit/s can take 53s to finish, so count successful partial sends.
/// Even continuous progress cannot block the shared reader indefinitely.
const STREAM_SEND_STALL: Duration = Duration::from_secs(30);
const STREAM_MAX_QUEUE_WAIT: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(30);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(500);
/// Ports whose server speaks first: FTP, SSH, SMTP (25/587/2525), POP3, IMAP,
/// MySQL and VNC. The client stays silent until greeted, so waiting for its first
/// bytes only delays the connection. STARTTLS comes after the greeting, so there
/// is no SNI to miss either.
const SERVER_FIRST_PORTS: [u16; 10] = [21, SSH_PORT, 25, 110, 143, 587, 2525, 3306, 5900, 5901];
const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STREAMS_PER_SESSION: usize = 1024;
const MAX_UOT_BUF: usize = 128 * 1024;

/// Direct serialized writer for an AnyTLS TLS session. Streams write framed
/// `PooledBuf`s straight into rustls on the same worker thread (0 channel queue
/// RAM, 0 cross-thread buffer/cache migration, 0 per-frame timer-wheel churn).
struct SessionWriter<W> {
    inner: tokio::sync::Mutex<SessionWriterInner<W>>,
    closed: Arc<Cancel>,
    session_start: Instant,
    last_write_ms: Arc<AtomicU64>,
}

struct SessionWriterInner<W> {
    wr: W,
    idle: std::pin::Pin<Box<tokio::time::Sleep>>,
}

/// RAII guard for serialized TLS writes: if the write future is cancelled or
/// dropped mid-frame (e.g. by an external timeout or task abort) before
/// committing, `closed` is cancelled so no later stream can write onto a torn
/// AnyTLS frame boundary.
struct WriteCommit<'a> {
    closed: &'a Cancel,
    committed: bool,
}

impl<'a> WriteCommit<'a> {
    #[inline]
    fn arm(closed: &'a Cancel) -> Self {
        Self {
            closed,
            committed: false,
        }
    }

    #[inline]
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for WriteCommit<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.committed {
            self.closed.cancel();
        }
    }
}

impl<W: AsyncWrite + Unpin> SessionWriter<W> {
    fn new(
        wr: W,
        closed: Arc<Cancel>,
        session_start: Instant,
        last_write_ms: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner: tokio::sync::Mutex::new(SessionWriterInner {
                wr,
                idle: Box::pin(tokio::time::sleep(DEFAULT_CONN_IDLE)),
            }),
            closed,
            session_start,
            last_write_ms,
        }
    }

    async fn run_guarded<F: std::future::Future<Output = io::Result<()>>>(
        &self,
        fut: F,
        idle: &mut std::pin::Pin<Box<tokio::time::Sleep>>,
    ) -> bool {
        let commit = WriteCommit::arm(&self.closed);
        let start = tokio::time::Instant::now();
        tokio::pin!(fut);
        loop {
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => return false,
                res = &mut fut => {
                    if res.is_ok() {
                        commit.commit();
                        self.last_write_ms.store(
                            self.session_start.elapsed().as_millis() as u64,
                            Ordering::Relaxed,
                        );
                        return true;
                    }
                    return false;
                }
                _ = idle.as_mut() => {
                    let deadline = start + DEFAULT_CONN_IDLE;
                    if tokio::time::Instant::now() >= deadline {
                        return false;
                    }
                    idle.as_mut().reset(deadline);
                }
            }
        }
    }

    /// Write a pre-framed slice straight into TLS and flush any remaining encrypted records.
    async fn write_slice(&self, data: &[u8]) -> bool {
        let mut guard = tokio::select! {
            biased;
            _ = self.closed.cancelled() => return false,
            g = self.inner.lock() => g,
        };
        if self.closed.is_cancelled() {
            return false;
        }
        let SessionWriterInner { wr, idle } = &mut *guard;
        self.run_guarded(
            async move {
                wr.write_all(data).await?;
                wr.flush().await
            },
            idle,
        )
        .await
    }

    /// Write a control or UoT frame with zero heap allocation.
    async fn write_control(&self, cmd: u8, sid: u32, payload: &[u8]) -> bool {
        self.write_control_inner(cmd, sid, payload, None).await
    }

    /// Like [`write_control`], but gives up without closing the session if the
    /// writer lock stays busy for `lock_wait` (e.g. another stream stalled on a
    /// slow downlink). Once the lock is acquired the frame is written to
    /// completion under `DEFAULT_CONN_IDLE`, so it never tears a frame or kills
    /// a live session over a best-effort control reply.
    async fn write_control_bounded(
        &self,
        cmd: u8,
        sid: u32,
        payload: &[u8],
        lock_wait: Duration,
    ) -> bool {
        self.write_control_inner(cmd, sid, payload, Some(lock_wait))
            .await
    }

    async fn write_control_inner(
        &self,
        cmd: u8,
        sid: u32,
        payload: &[u8],
        lock_wait: Option<Duration>,
    ) -> bool {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[0] = cmd;
        hdr[1..5].copy_from_slice(&sid.to_be_bytes());
        hdr[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let mut guard = match lock_wait {
            Some(wait) => tokio::select! {
                biased;
                _ = self.closed.cancelled() => return false,
                res = tokio::time::timeout(wait, self.inner.lock()) => match res {
                    Ok(g) => g,
                    Err(_) => return false,
                },
            },
            None => tokio::select! {
                biased;
                _ = self.closed.cancelled() => return false,
                g = self.inner.lock() => g,
            },
        };
        if self.closed.is_cancelled() {
            return false;
        }
        let SessionWriterInner { wr, idle } = &mut *guard;
        if payload.len() <= 256 - FRAME_HEADER_LEN {
            let mut stack = [0u8; 256];
            stack[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
            stack[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload.len()].copy_from_slice(payload);
            let total = FRAME_HEADER_LEN + payload.len();
            return self
                .run_guarded(
                    async move {
                        wr.write_all(&stack[..total]).await?;
                        wr.flush().await
                    },
                    idle,
                )
                .await;
        }
        self.run_guarded(
            async move {
                let mut iovs = [io::IoSlice::new(&hdr), io::IoSlice::new(payload)];
                write_all_slices(wr, &mut iovs).await?;
                wr.flush().await
            },
            idle,
        )
        .await
    }

    async fn shutdown(&self) {
        if let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(2), self.inner.lock()).await {
            let _ = tokio::time::timeout(Duration::from_secs(2), guard.wr.shutdown()).await;
        }
    }
}

/// Uplink payload handed from the session reader to a stream task: bulk frames
/// ride in a pooled buffer (zero heap alloc/free across threads).
enum UpChunk {
    Pooled {
        buf: PooledBuf,
        start: usize,
        end: usize,
    },
    Owned(Vec<u8>),
}

impl UpChunk {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled { buf, start, end } => &buf[*start..*end],
            Self::Owned(v) => v,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

struct QueueInner {
    chunks: VecDeque<UpChunk>,
    bytes: usize,
    eof: bool,
    closed: bool,
}

/// Byte- and frame-bounded per-stream uplink queue with a shared session-wide
/// byte cap. An empty stream always admits its first frame immediately so one
/// flooded stream can never starve a newly opened stream's header or probe.
struct StreamQueue {
    inner: Mutex<QueueInner>,
    created: tokio::time::Instant,
    /// `elapsed_ms + 1` of the last throttled write (`0` means none), lock-free.
    last_limited_write_ms: AtomicU64,
    session_bytes: Arc<AtomicUsize>,
    has_data: Notify,
    session_space: Arc<Notify>,
}

impl StreamQueue {
    fn new(session_bytes: Arc<AtomicUsize>, session_space: Arc<Notify>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(QueueInner {
                chunks: VecDeque::new(),
                bytes: 0,
                eof: false,
                closed: false,
            }),
            created: tokio::time::Instant::now(),
            last_limited_write_ms: AtomicU64::new(0),
            session_bytes,
            has_data: Notify::new(),
            session_space,
        })
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.inner.lock().closed
    }

    /// `Ok(())` pushed; `Err(None)` closed/eof; `Err(Some(chunk))` full.
    fn try_push(&self, chunk: UpChunk) -> Result<(), Option<UpChunk>> {
        let mut q = self.inner.lock();
        if q.closed || q.eof {
            return Err(None);
        }
        let n = chunk.len();
        let cur_session = self.session_bytes.load(Ordering::Relaxed);
        let fits = q.chunks.is_empty()
            || (q.chunks.len() < MAX_STREAM_QUEUE_FRAMES
                && q.bytes.saturating_add(n) <= MAX_STREAM_QUEUE_BYTES
                && cur_session.saturating_add(n) <= MAX_SESSION_QUEUE_BYTES);
        if !fits {
            return Err(Some(chunk));
        }
        q.bytes += n;
        q.chunks.push_back(chunk);
        self.session_bytes.fetch_add(n, Ordering::Relaxed);
        drop(q);
        self.has_data.notify_one();
        Ok(())
    }

    fn note_limited_write(&self) {
        let ms = tokio::time::Instant::now()
            .saturating_duration_since(self.created)
            .as_millis()
            .min((u64::MAX - 1) as u128) as u64;
        self.last_limited_write_ms.store(ms + 1, Ordering::Relaxed);
    }

    fn last_limited_write(&self) -> Option<tokio::time::Instant> {
        let raw = self.last_limited_write_ms.load(Ordering::Relaxed);
        (raw > 0).then(|| self.created + Duration::from_millis(raw - 1))
    }

    async fn push_or_wait(&self, chunk: UpChunk, session_closed: &Cancel) -> bool {
        let mut chunk = match self.try_push(chunk) {
            Ok(()) => return true,
            Err(None) => return false,
            Err(Some(c)) => c,
        };
        let start = tokio::time::Instant::now();
        let hard_deadline = start + STREAM_MAX_QUEUE_WAIT;
        let mut deadline = start + STREAM_SEND_STALL;
        loop {
            let space = self.session_space.notified();
            tokio::pin!(space);
            space.as_mut().enable();
            match self.try_push(chunk) {
                Ok(()) => return true,
                Err(None) => return false,
                Err(Some(c)) => chunk = c,
            }
            // Other streams also notify session_space. Only this stream's
            // actual writes can extend its deadline, never a token reservation.
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let Some(last) = self.last_limited_write() else {
                    return false;
                };
                deadline = hard_deadline.min(last + STREAM_SEND_STALL);
                if now >= deadline {
                    return false;
                }
            }
            tokio::select! {
                biased;
                _ = session_closed.cancelled() => return false,
                _ = &mut space => {}
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    fn finish_eof(&self) {
        let mut q = self.inner.lock();
        q.eof = true;
        drop(q);
        self.has_data.notify_one();
    }

    fn close_consumer(&self) {
        let mut q = self.inner.lock();
        q.closed = true;
        let freed = std::mem::take(&mut q.bytes);
        q.chunks.clear();
        drop(q);
        if freed > 0 {
            self.session_bytes.fetch_sub(freed, Ordering::Relaxed);
        }
        self.session_space.notify_one();
    }

    fn try_pop_up_to(&self, max_len: usize) -> Result<UpChunk, bool> {
        let mut q = self.inner.lock();
        if let Some(front) = q.chunks.front() {
            if front.len() > max_len {
                return Err(false);
            }
            let chunk = q.chunks.pop_front().unwrap();
            let n = chunk.len();
            q.bytes -= n;
            drop(q);
            self.session_bytes.fetch_sub(n, Ordering::Relaxed);
            self.session_space.notify_one();
            return Ok(chunk);
        }
        Err(q.eof || q.closed)
    }

    async fn recv(&self) -> Option<UpChunk> {
        loop {
            let data = self.has_data.notified();
            tokio::pin!(data);
            data.as_mut().enable();
            match self.try_pop_up_to(usize::MAX) {
                Ok(chunk) => return Some(chunk),
                Err(true) => return None,
                Err(false) => {}
            }
            data.await;
        }
    }
}

/// Consumer half of [`StreamQueue`]; guarantees buffered bytes are accounted back
/// to the session whenever a stream task exits or is aborted.
struct StreamRx(Arc<StreamQueue>);

impl StreamRx {
    async fn recv(&mut self) -> Option<UpChunk> {
        self.0.recv().await
    }

    /// Add frames that are already queued to `batch`, up to [`UPLINK_BATCH`] frames
    /// or the current byte target without overshooting once non-empty. Returns the
    /// batch's total bytes and whether the stream has ended.
    fn fill_batch(&mut self, batch: &mut Vec<UpChunk>, target: usize) -> (usize, bool) {
        let mut total: usize = batch.iter().map(UpChunk::len).sum();
        while batch.len() < UPLINK_BATCH && total < target {
            let max_len = if batch.is_empty() { usize::MAX } else { target - total };
            match self.0.try_pop_up_to(max_len) {
                Ok(chunk) => {
                    total += chunk.len();
                    batch.push(chunk);
                }
                Err(ended) => return (total, ended),
            }
        }
        (total, false)
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        self.0.close_consumer();
    }
}

const FRAME_HEADER_LEN: usize = 7;
/// rustls send buffer limit: up to eight full TLS records (128 KiB) encrypted
/// and sent in a single `writev` syscall while holding 0 bytes when idle.
const WRITE_BATCH: usize = 8 * 16 * 1024;

/// On-demand buffered reader for an AnyTLS session: holds `None` (0 bytes) while
/// idle instead of a permanent `BufReader`, acquires a pooled 16 KiB buffer when
/// data arrives, and hands off full-buffer frames zero-copy without allocating.
struct SessionReader<R> {
    rd: R,
    buf: Option<PooledBuf>,
    pos: usize,
    len: usize,
}

impl<R: AsyncRead + Unpin> SessionReader<R> {
    fn new(rd: R) -> Self {
        Self {
            rd,
            buf: None,
            pos: 0,
            len: 0,
        }
    }

    #[inline]
    fn avail(&self) -> usize {
        self.len - self.pos
    }

    #[inline]
    fn release_if_empty(&mut self) {
        if self.pos >= self.len {
            self.buf = None;
            self.pos = 0;
            self.len = 0;
        }
    }

    /// Read available bytes. When no unread bytes are buffered (the idle state),
    /// reads directly into `out` so idle sessions hold 0 bytes of buffer RAM.
    async fn read_some(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let n = self.avail().min(out.len());
            out[..n].copy_from_slice(&self.buf.as_ref().unwrap()[self.pos..self.pos + n]);
            self.pos += n;
            self.release_if_empty();
            return Ok(n);
        }
        self.rd.read(out).await
    }

    async fn read_exact_raw(&mut self, mut out: &mut [u8]) -> io::Result<()> {
        while !out.is_empty() {
            let n = self.read_some(out).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            out = &mut out[n..];
        }
        Ok(())
    }

    /// Read a `len`-byte `CMD_PSH` payload into a pooled buffer (0 heap allocs
    /// for bulk frames, 0 idle RAM, and keeps any trailing bytes from the same
    /// 16 KiB read buffered so back-to-back small frames parse with 0 syscalls).
    async fn read_psh_chunk(
        &mut self,
        len: usize,
        idle: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    ) -> io::Result<UpChunk> {
        // Fast path 1: frame body is already completely inside our buffered read.
        if self.avail() >= len {
            let start = self.pos;
            let end = start + len;
            if end == self.len {
                let buf = self.buf.take().unwrap();
                self.pos = 0;
                self.len = 0;
                if len >= 4096 {
                    return Ok(UpChunk::Pooled { buf, start, end });
                }
                return Ok(UpChunk::Owned(buf[start..end].to_vec()));
            }
            let chunk = if len >= 4096 {
                let mut dst = PooledBuf::acquire();
                dst[..len].copy_from_slice(&self.buf.as_ref().unwrap()[start..end]);
                UpChunk::Pooled {
                    buf: dst,
                    start: 0,
                    end: len,
                }
            } else {
                UpChunk::Owned(self.buf.as_ref().unwrap()[start..end].to_vec())
            };
            self.pos = end;
            self.release_if_empty();
            return Ok(chunk);
        }

        // Fast path 2: buffer is empty and frame fits in a 16 KiB pooled buffer.
        // Read up to full 16 KiB in one call: if the whole frame (and possibly
        // trailing frames) arrives in one read, hand off zero-copy or keep the tail.
        if self.pos >= self.len && len <= DEFAULT_BUF_SIZE {
            let mut dst = PooledBuf::acquire();
            let mut got = 0usize;
            let mut last = tokio::time::Instant::now();
            while got < len {
                tokio::select! {
                    biased;
                    res = self.rd.read(&mut dst[got..]) => {
                        let k = res?;
                        if k == 0 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                        got += k;
                        if got < len {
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
            if got == len {
                if len >= 4096 {
                    return Ok(UpChunk::Pooled {
                        buf: dst,
                        start: 0,
                        end: len,
                    });
                }
                return Ok(UpChunk::Owned(dst[..len].to_vec()));
            }
            // Extra trailing bytes (next frame header + start of next frame) arrived
            // in the same TLS record: keep them in `self.buf` for 0-syscall parsing.
            let chunk = if len >= 4096 {
                let mut out = PooledBuf::acquire();
                out[..len].copy_from_slice(&dst[..len]);
                UpChunk::Pooled {
                    buf: out,
                    start: 0,
                    end: len,
                }
            } else {
                UpChunk::Owned(dst[..len].to_vec())
            };
            self.buf = Some(dst);
            self.pos = len;
            self.len = got;
            return Ok(chunk);
        }

        // Fast path 3: frame spans beyond current buffer or exceeds 16 KiB (e.g.
        // 64 KiB bulk upload frame) -> read straight into a pooled buffer.
        let mut dst = if len <= DEFAULT_BUF_SIZE {
            PooledBuf::acquire()
        } else if len <= LARGE_BUF_SIZE {
            PooledBuf::acquire_large()
        } else {
            let mut v = vec![0u8; len];
            self.read_body_slice(&mut v, idle).await?;
            return Ok(UpChunk::Owned(v));
        };
        self.read_body_slice(&mut dst[..len], idle).await?;
        Ok(UpChunk::Pooled {
            buf: dst,
            start: 0,
            end: len,
        })
    }

    async fn read_body_slice(
        &mut self,
        dst: &mut [u8],
        idle: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    ) -> io::Result<()> {
        let mut off = 0usize;
        if self.pos < self.len {
            let take = self.avail().min(dst.len());
            dst[..take].copy_from_slice(&self.buf.as_ref().unwrap()[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
            self.release_if_empty();
        }
        if off == dst.len() {
            return Ok(());
        }
        let mut last = tokio::time::Instant::now();
        while off < dst.len() {
            tokio::select! {
                biased;
                res = self.rd.read(&mut dst[off..]) => {
                    let k = res?;
                    if k == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    off += k;
                    if off < dst.len() {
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

    async fn read_discard(
        &mut self,
        mut remaining: usize,
        idle: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    ) -> io::Result<()> {
        if self.pos < self.len {
            let skip = self.avail().min(remaining);
            self.pos += skip;
            remaining -= skip;
            self.release_if_empty();
        }
        let mut sink = [0u8; 1024];
        while remaining > 0 {
            let take = remaining.min(sink.len());
            self.read_body_slice(&mut sink[..take], idle).await?;
            remaining -= take;
        }
        Ok(())
    }

    fn into_parts(self) -> (R, Vec<u8>) {
        let rem = if self.pos < self.len {
            self.buf.as_ref().unwrap()[self.pos..self.len].to_vec()
        } else {
            Vec::new()
        };
        (self.rd, rem)
    }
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
                            crate::outbound::set_keepalive(&tcp);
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
                                    acceptor.accept_with(tcp, |conn| {
                                        conn.set_buffer_limit(Some(WRITE_BATCH));
                                    }),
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
    queue: Arc<StreamQueue>,
    cancel: Arc<Cancel>,
}

async fn handle_session<S>(stream: S, peer: SocketAddr, cfg: Arc<SharedCfg>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = SessionReader::new(rd);

    // 1. Read 34-byte auth header: 32B SHA-256(password) + 2B BE padlen.
    //    Decided on the first read, like the reference: a client writes the
    //    header and its padding at once, so it arrives in one TLS record. Waiting
    //    for 34 bytes instead made anything shorter (a 31-byte HTTP request) sit
    //    for the whole handshake timeout before reaching the fallback site.
    let mut head = [0u8; 34];
    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, reader.read_some(&mut head)).await;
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
            let rest = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                reader.read_exact_raw(&mut head[read_n..]),
            )
            .await;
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
                let (rd, rem) = reader.into_parts();
                let mut prefix = head[..read_n].to_vec();
                prefix.extend_from_slice(&rem);
                return run_fallback(rd, wr, &prefix, fb).await;
            }
        }
        close_tls(&mut wr).await;
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short auth header"));
    }

    let hash: [u8; 32] = head[..32].try_into().unwrap();
    let Some(user) = cfg.users.get_by_sha256(&hash) else {
        if let Some(fb) = &cfg.fallback_dest {
            let (rd, rem) = reader.into_parts();
            let mut prefix = head.to_vec();
            prefix.extend_from_slice(&rem);
            return run_fallback(rd, wr, &prefix, fb).await;
        }
        close_tls(&mut wr).await;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "invalid user"));
    };

    let padlen = u16::from_be_bytes([head[32], head[33]]) as usize;
    if padlen > 0 {
        let drain = async {
            let mut sink = [0u8; 1024];
            let mut rem = padlen;
            while rem > 0 {
                let take = rem.min(sink.len());
                reader.read_exact_raw(&mut sink[..take]).await?;
                rem -= take;
            }
            Ok::<(), io::Error>(())
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, drain)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "auth padding timeout"))??;
    }

    // 2. Direct serialized TLS writer shared by streams (0 queue RAM, 0 cross-thread hops).
    let session_closed = Arc::new(Cancel::new());
    // Downlink progress, in ms since `session_start`. The read loop counts it as
    // liveness: a one-way download sends no client frames at all, and must not
    // look idle while the client is still taking data.
    let session_start = Instant::now();
    let last_write_ms = Arc::new(AtomicU64::new(0));
    let writer = Arc::new(SessionWriter::new(
        wr,
        session_closed.clone(),
        session_start,
        last_write_ms.clone(),
    ));

    // 3. Session read loop: NEVER dials, NEVER sniffs, NEVER sleeps on rate-limit.
    //    All per-stream I/O runs in dedicated lightweight tasks to eliminate HOL blocking.
    let mut peer_version: u8 = 1;
    let mut handshake_done = false;
    let mut streams: FxHashMap<u32, StreamEntry> = FxHashMap::default();
    let session_queued_bytes = Arc::new(AtomicUsize::new(0));
    let session_space = Arc::new(Notify::new());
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
            streams.retain(|_, e| !e.queue.is_closed());
        }

        let got_hdr = loop {
            tokio::select! {
                biased;
                _ = &mut closed => return Ok(()),
                res = reader.read_some(&mut fhdr[hdr_n..]) => {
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
                writer.write_control(CMD_HEART_REQUEST, 0, &[]),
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
                    reader.read_discard(len, &mut idle).await?;
                }
            }
            CMD_SETTINGS => {
                let mut data = vec![0u8; len];
                if len > 0 {
                    reader.read_body_slice(&mut data, &mut idle).await?;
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
                    && !writer.write_control(CMD_SERVER_SETTINGS, 0, b"v=2").await
                {
                    break Ok(());
                }
                if !cfg.padding_scheme.is_empty() && cfg.padding_md5 != client_padding_md5 {
                    let _ = writer
                        .write_control(CMD_UPDATE_PADDING_SCHEME, 0, cfg.padding_scheme.as_bytes())
                        .await;
                }
                handshake_done = true;
            }
            CMD_HEART_REQUEST => {
                if len > 0 {
                    reader.read_discard(len, &mut idle).await?;
                }
                let _ = writer
                    .write_control_bounded(CMD_HEART_RESPONSE, 0, &[], HEARTBEAT_TIMEOUT)
                    .await;
            }
            CMD_HEART_RESPONSE => {
                if len > 0 {
                    reader.read_discard(len, &mut idle).await?;
                }
            }
            CMD_SYN => {
                if !handshake_done {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        writer.write_control(CMD_ALERT, 0, b"client did not send its settings"),
                    )
                    .await;
                    break Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "client did not send settings",
                    ));
                }
                if len > 0 {
                    reader.read_discard(len, &mut idle).await?;
                    reject_stream_bounded(
                        &writer,
                        peer_version,
                        sid,
                        "unexpected syn body",
                        Duration::from_secs(5),
                    )
                    .await;
                    continue;
                }
                streams.retain(|_, e| !e.queue.is_closed());
                if streams.len() >= MAX_STREAMS_PER_SESSION {
                    reject_stream_bounded(
                        &writer,
                        peer_version,
                        sid,
                        "too many streams",
                        Duration::from_secs(5),
                    )
                    .await;
                    continue;
                }
                if !streams.contains_key(&sid) {
                    let queue = StreamQueue::new(
                        session_queued_bytes.clone(),
                        session_space.clone(),
                    );
                    let st_rx = StreamRx(queue.clone());
                    let st_cancel = Arc::new(Cancel::new());
                    streams.insert(
                        sid,
                        StreamEntry {
                            queue,
                            cancel: st_cancel.clone(),
                        },
                    );
                    let s_cfg = cfg.clone();
                    let s_user = user.clone();
                    let s_writer = writer.clone();
                    let s_sess_closed = session_closed.clone();
                    tokio::spawn(async move {
                        run_stream_task(
                            sid,
                            peer.ip(),
                            peer_version,
                            s_user,
                            s_cfg,
                            st_rx,
                            s_writer,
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
                let payload = reader.read_psh_chunk(len, &mut idle).await?;

                if let Some(entry) = streams.get(&sid) {
                    let sent = entry.queue.push_or_wait(payload, &session_closed).await;
                    if session_closed.is_cancelled() {
                        break Ok(());
                    }
                    if !sent {
                        // Closed or timed out: abort only this stream
                        // and release its buffered bytes back to the session immediately.
                        if let Some(e) = streams.remove(&sid) {
                            e.queue.close_consumer();
                            e.cancel.cancel();
                        }
                    }
                }
            }
            CMD_FIN => {
                if len > 0 {
                    reader.read_discard(len, &mut idle).await?;
                }
                if let Some(e) = streams.remove(&sid) {
                    // Signals clean EOF to the stream task without dropping in-flight uplink.
                    e.queue.finish_eof();
                }
            }
            _ => {
                if len > 0 {
                    reader.read_discard(len, &mut idle).await?;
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
    writer.shutdown().await;
    loop_res
}

/// Whether to wait for the client's first bytes when a stream opened with only its
/// destination. Bytes that arrived with the destination are sniffed on any port.
fn peeks_first_bytes(port: u16, disable_sniffing: bool) -> bool {
    port == PROBE_PORT || (!disable_sniffing && !SERVER_FIRST_PORTS.contains(&port))
}

#[allow(clippy::too_many_arguments)]
async fn run_stream_task<W: AsyncWrite + Unpin + Send + 'static>(
    sid: u32,
    client_ip: IpAddr,
    peer_version: u8,
    user: Arc<UserSlot>,
    cfg: Arc<SharedCfg>,
    mut up_rx: StreamRx,
    writer: Arc<SessionWriter<W>>,
    st_cancel: Arc<Cancel>,
    session_closed: Arc<Cancel>,
) {
    // Wait for first CMD_PSH containing the SOCKS5 destination address.
    let first_psh = tokio::select! {
        _ = session_closed.cancelled() => return,
        _ = st_cancel.cancelled() => return,
        res = tokio::time::timeout(HANDSHAKE_TIMEOUT, up_rx.recv()) => match res {
            Ok(Some(p)) => p,
            Ok(None) => return,
            Err(_) => {
                reject_stream_bounded(
                    &writer,
                    peer_version,
                    sid,
                    "stream open timeout",
                    Duration::from_secs(2),
                )
                .await;
                return;
            }
        }
    };

    let (host, port, consumed) = match parse_socksaddr(first_psh.as_slice()) {
        Ok(v) => v,
        Err(e) => {
            reject_stream(&writer, peer_version, sid, &format!("bad socksaddr: {e}")).await;
            return;
        }
    };
    let mut initial = first_psh.as_slice()[consumed..].to_vec();

    // 1. Verify user is still active in UserTable, then check limiter
    if cfg.users.get_by_uid(user.uid).is_none() {
        reject_stream(&writer, peer_version, sid, "limited: unknown_user").await;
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
                reject_stream(&writer, peer_version, sid, &format!("limited: {reason}")).await;
                return;
            }
        };
    if !cfg.users.is_current(&user) {
        // User removed or password reset since this session authenticated:
        // the whole multiplexed session runs on a revoked credential.
        drop(guard);
        reject_stream(&writer, peer_version, sid, "credential revoked").await;
        session_closed.cancel();
        return;
    }
    let user = user.track_live(&cfg.tag);

    // 2. UoT v2 UDP stream
    if let Host::Domain(ref d) = host {
        if d == "sp.v2.udp-over-tcp.arpa" {
            send_synack(&writer, peer_version, sid, "").await;
            run_uot_v2_stream(
                sid,
                client_ip,
                initial,
                user,
                bucket,
                guard,
                cfg,
                up_rx,
                writer,
                lim_cancel,
                st_cancel,
                session_closed,
            )
            .await;
            return;
        } else if d.contains("udp-over-tcp.arpa") {
            reject_stream(&writer, peer_version, sid, "unsupported udp-over-tcp").await;
            return;
        }
    }

    // 3. Immediately acknowledge stream open (v2 SYNACK) so clients waiting for SYNACK
    //    proceed to send TLS ClientHello / HTTP payload without stalling on sniff/dial.
    let user = user.track_audit(&cfg.tag, client_ip);
    send_synack(&writer, peer_version, sid, "").await;

    let mut dest = Destination::tcp(host, port);

    // 4. If first PSH only carried the destination address, wait briefly (<=500ms)
    //    for the first business bytes so SNI/HTTP/BT sniffing and HTTP probe fast-reply work.
    //    Server-speaks-first ports are dialed at once.
    if initial.is_empty() && peeks_first_bytes(port, cfg.disable_sniffing) {
        let peeked = tokio::select! {
            _ = session_closed.cancelled() => return,
            _ = lim_cancel.cancelled() => {
                let _ = writer
                    .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                    .await;
                return;
            }
            _ = st_cancel.cancelled() => {
                let _ = writer
                    .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                    .await;
                return;
            }
            res = tokio::time::timeout(SNIFF_TIMEOUT, up_rx.recv()) => res,
        };
        match peeked {
            Ok(Some(chunk)) => initial = chunk.as_slice().to_vec(),
            Ok(None) => {
                let _ = writer.write_control(CMD_FIN, sid, &[]).await;
                return;
            }
            Err(_) => {} // Server speaks first on some other port: proceed to dial directly.
        }
    }
    // A ClientHello split across frames (e.g. post-quantum key shares): read on for
    // up to SNIFF_TIMEOUT so SNI and ECH presence are both known before routing.
    if !cfg.disable_sniffing && tls_sni_needs_more(&initial) {
        let deadline = tokio::time::Instant::now() + SNIFF_TIMEOUT;
        while tls_sni_needs_more(&initial) {
            let more = tokio::select! {
                _ = session_closed.cancelled() => return,
                _ = lim_cancel.cancelled() => {
                    let _ = writer
                        .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                        .await;
                    return;
                }
                _ = st_cancel.cancelled() => {
                    let _ = writer
                        .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                        .await;
                    return;
                }
                res = tokio::time::timeout_at(deadline, up_rx.recv()) => res,
            };
            match more {
                Ok(Some(chunk)) => initial.extend_from_slice(chunk.as_slice()),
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
                let _ = writer.write_control(CMD_FIN, sid, &[]).await;
                return;
            }
            if cfg.limiter.check_protocol_rule(sniff.protocol) {
                let _ = writer.write_control(CMD_FIN, sid, &[]).await;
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

    // 6. Domain rule, SSH port-22 guard & ip_watch monitoring
    let target_host = dest.host_str();
    if cfg.limiter.check_domain_rule(&target_host)
        || ech_sni.as_deref().is_some_and(|n| cfg.limiter.check_domain_rule(n)) {
        let _ = writer.write_control(CMD_FIN, sid, &[]).await;
        return;
    }
    if dest.port == SSH_PORT && cfg.limiter.check_ssh(user.uid, &client_ip_str, &target_host) {
        let _ = writer.write_control(CMD_FIN, sid, &[]).await;
        return;
    }
    // ip_watch after block rules (V2bX-pro order): rejected attempts never count.
    if cfg.limiter.has_ip_watch() {
        let watched = ech_sni.as_deref().unwrap_or(&target_host);
        cfg.limiter
            .check_ip_watch(user.uid, &client_ip_str, &orig_host, watched);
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
                &writer,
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
        let _ = writer.write_control(CMD_FIN, sid, &[]).await;
        return;
    };
    user.live_open("tcp", &dest, proto, live_out);

    // 9. Dial outbound TCP (inside per-stream task -> zero HOL blocking!)
    let stream = tokio::select! {
        _ = session_closed.cancelled() => return,
        _ = lim_cancel.cancelled() => {
            let _ = writer
                .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                .await;
            return;
        }
        _ = st_cancel.cancelled() => {
            let _ = writer
                .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                .await;
            return;
        }
        res = dial_tcp(&dest, &cfg.dial_cfg, override_outbound.as_ref()) => match res {
            Ok(s) => s,
            Err(e) => {
                debug!(%dest, "anytls dial failed: {e}");
                let _ = writer.write_control(CMD_FIN, sid, &[]).await;
                return;
            }
        }
    };
    let target_ip = crate::live::tcp_target_ip(&stream, override_outbound.as_ref(), orig_ip);
    user.audit_open_tcp(&dest, target_ip, proto, crate::live::is_relay_label(live_out));

    let (rd, mut wr) = stream.into_split();
    let act = Activity::new();
    let stop = async {
        tokio::select! {
            _ = lim_cancel.cancelled() => {}
            _ = session_closed.cancelled() => {}
            _ = st_cancel.cancelled() => {}
        }
    };
    tokio::pin!(stop);
    let mut batch_target = if initial.is_empty() {
        let rate = bucket.as_deref().and_then(BucketHolder::active).map_or(0, |b| b.rate_bps());
        uplink_batch_target(rate)
    } else {
        let len = initial.len();
        user.add_up(len as u64);
        let batch = [UpChunk::Owned(initial)];
        let Ok(target) = write_uplink(
            &mut wr, &batch, len, bucket.as_deref(), &act, &up_rx.0, &mut stop,
        ).await else {
            if !session_closed.is_cancelled() {
                let _ = writer.write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2)).await;
            }
            return;
        };
        target
    };

    // Shared cancellation across uplink & downlink
    let done_cancel = Arc::new(Cancel::new());
    let up_done = done_cancel.clone();
    let up_lim = lim_cancel.clone();
    let up_sess = session_closed.clone();
    let up_st = st_cancel.clone();
    let up_user = user.clone();
    let up_bucket = bucket.clone();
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
        let mut batch: Vec<UpChunk> = Vec::new();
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
                let total;
                (total, fin) = up_rx.fill_batch(&mut batch, batch_target);
                up_act.touch();
                up_user.add_up(total as u64);
                let Ok(target) = write_uplink(
                    &mut wr, &batch, total, up_bucket.as_deref(), &up_act, &up_rx.0, &mut stop,
                ).await else {
                    break;
                };
                batch_target = target;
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
        |mut buf: PooledBuf, total_len: usize| {
            // Frame in place on the reader's own worker thread and write straight
            // to TLS (0 channel queue RAM, 0 cross-thread pool/cache bounce).
            let payload_len = (total_len - FRAME_HEADER_LEN) as u16;
            buf[0] = CMD_PSH;
            buf[1..5].copy_from_slice(&sid.to_be_bytes());
            buf[5..7].copy_from_slice(&payload_len.to_be_bytes());
            let writer = writer.clone();
            async move {
                if writer.write_slice(&buf[..total_len]).await {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"))
                }
            }
        },
    )
    .await;

    done_cancel.cancel();
    crate::copy::join_or_abort(up_task, crate::copy::RELAY_TASK_GRACE).await;
    let _ = writer.write_control(CMD_FIN, sid, &[]).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_probe_keepalive<W: AsyncWrite + Unpin>(
    sid: u32,
    target_host: &str,
    mut pending: Vec<u8>,
    first_resp: Vec<u8>,
    up_rx: &mut StreamRx,
    writer: &SessionWriter<W>,
    lim_cancel: &Arc<Cancel>,
    session_closed: &Arc<Cancel>,
) {
    // Advance past the first complete HTTP header
    if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
        pending.drain(..end + 4);
    } else {
        pending.clear();
    }
    if !writer.write_control(CMD_PSH, sid, &first_resp).await {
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
            if !writer.write_control(CMD_PSH, sid, &resp).await {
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
            Ok(Some(chunk)) => pending.extend_from_slice(chunk.as_slice()),
            _ => break,
        }
    }
    let _ = writer.write_control(CMD_FIN, sid, &[]).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_uot_v2_stream<W: AsyncWrite + Unpin + Send + 'static>(
    sid: u32,
    client_ip: IpAddr,
    mut buf: Vec<u8>,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    _guard: ConnGuard,
    cfg: Arc<SharedCfg>,
    mut up_rx: StreamRx,
    writer: Arc<SessionWriter<W>>,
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
                    let _ = writer.write_control(CMD_FIN, sid, &[]).await;
                    return;
                }
            }
        }
        if buf.len() > MAX_UOT_BUF {
            let _ = writer.write_control(CMD_FIN, sid, &[]).await;
            return;
        }
        let chunk = tokio::select! {
            _ = session_closed.cancelled() => return,
            _ = lim_cancel.cancelled() => {
                let _ = writer
                    .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                    .await;
                return;
            }
            _ = st_cancel.cancelled() => {
                let _ = writer
                    .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                    .await;
                return;
            }
            res = tokio::time::timeout(HANDSHAKE_TIMEOUT, up_rx.recv()) => match res {
                Ok(Some(c)) => c,
                _ => {
                    let _ = writer
                        .write_control_bounded(CMD_FIN, sid, &[], Duration::from_secs(2))
                        .await;
                    return;
                }
            }
        };
        buf.extend_from_slice(chunk.as_slice());
    };

    let user_egress = match cfg.limiter.resolve_user_egress(user.uid) {
        Ok(ob) => ob,
        Err(()) => {
            let _ = writer.write_control(CMD_FIN, sid, &[]).await;
            return;
        }
    };
    let Ok(transport) = OutUdpTransport::bind_for(user_egress.as_ref(), &cfg.dial_cfg).await else {
        let _ = writer.write_control(CMD_FIN, sid, &[]).await;
        return;
    };
    let transport = Arc::new(transport);
    let (mut router, mut relay_rx) =
        SessionUdpRouter::new(transport.clone(), user_egress.is_some(), DEFAULT_CONN_IDLE);
    router.sniff_quic(!cfg.disable_sniffing);

    // Downlink UDP reader task (0 bytes buffered while idle)
    let udp_audit = r2bx_common::auditlog::track_udp_shared(&cfg.tag, user.uid, client_ip);
    let down_audit = udp_audit.clone();
    let done = Arc::new(Cancel::new());
    let down_done = done.clone();
    let down_tr = transport.clone();
    let down_wr = writer.clone();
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
            crate::live::udp_audit_down(&down_audit, &from, n as u64);
            if !crate::copy::wait_or_stop(down_bucket.as_deref(), n, async {
                tokio::select! {
                    biased;
                    _ = &mut sess_c => {}
                    _ = &mut lim_c => {}
                    _ = &mut done_c => {}
                }
            })
            .await
            {
                break;
            }
            let mut frame_body = Vec::with_capacity(n + 24);
            if !is_connect {
                let _ = write_uot_addr(&from.host, from.port, &mut frame_body);
            }
            frame_body.extend_from_slice(&(n as u16).to_be_bytes());
            frame_body.extend_from_slice(&payload);
            for part in frame_body.chunks(MAX_FRAME_PAYLOAD) {
                if !down_wr.write_control(CMD_PSH, sid, part).await {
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
                UdpVerdict::RejectQuic => {
                    router.reject_quic(pkt_dest, payload);
                    continue;
                }
                UdpVerdict::Ban => {
                    malformed = true;
                    break;
                }
            }

            crate::live::open_udp(&user, &cfg.limiter, user_egress.is_some(), pkt_dest, payload);
            user.add_up(payload.len() as u64);
            if !crate::copy::wait_or_stop(bucket.as_deref(), payload.len(), async {
                tokio::select! {
                    biased;
                    _ = session_closed.cancelled() => {}
                    _ = lim_cancel.cancelled() => {}
                    _ = st_cancel.cancelled() => {}
                }
            })
            .await
            {
                malformed = true;
                break;
            }

            let peer = router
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
            crate::live::udp_audit_up(
                &udp_audit,
                &cfg.limiter,
                user_egress.is_some(),
                pkt_dest,
                peer,
                payload.len() as u64,
                payload,
            );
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
                buf.extend_from_slice(chunk.as_slice());
            }
            Err(_) if !act.is_idle(DEFAULT_CONN_IDLE) => continue,
            _ => break,
        }
    }

    done.cancel();
    router.shutdown().await;
    crate::copy::join_or_abort(down_task, crate::copy::RELAY_TASK_GRACE).await;
    let _ = writer.write_control(CMD_FIN, sid, &[]).await;
}

/// Write `slices` completely using `write_vectored` (one syscall/TLS pass when
/// the writer accepts them all).
async fn write_all_slices<W: AsyncWrite + Unpin>(
    wr: &mut W,
    mut rest: &mut [io::IoSlice<'_>],
) -> io::Result<()> {
    while !rest.is_empty() {
        let n = wr.write_vectored(rest).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        io::IoSlice::advance_slices(&mut rest, n);
    }
    Ok(())
}

/// Both the initial payload and subsequent batches can stall on a token
/// reservation or the target socket. Cancellation tears down this TCP stream,
/// so a partially written batch is never retried.
async fn write_uplink<W: AsyncWrite + Unpin>(
    wr: &mut W,
    batch: &[UpChunk],
    total: usize,
    bucket: Option<&BucketHolder>,
    act: &Activity,
    queue: &StreamQueue,
    stop: impl std::future::Future<Output = ()>,
) -> io::Result<usize> {
    tokio::select! {
        biased;
        _ = stop => Err(io::ErrorKind::Interrupted.into()),
        res = write_uplink_batch(wr, batch, total, bucket, act, queue) => res,
    }
}

/// Flush each granted prefix of a throttled upload without buffering another
/// copy. If the entire batch fits the available budget, keep the single writev.
async fn write_uplink_batch<W: AsyncWrite + Unpin>(
    wr: &mut W,
    batch: &[UpChunk],
    total: usize,
    bucket: Option<&BucketHolder>,
    act: &Activity,
    queue: &StreamQueue,
) -> io::Result<usize> {
    let mut bps = 0;
    if let Some(bh) = bucket {
        let mut granted;
        (granted, bps) = bh.wait_up_to(total).await;
        if granted < total {
            let mut left = total;
            for chunk in batch {
                let mut data = chunk.as_slice();
                while !data.is_empty() {
                    if granted == 0 {
                        (granted, bps) = bh.wait_up_to(left).await;
                    }
                    let n = granted.min(data.len());
                    wr.write_all(&data[..n]).await?;
                    queue.note_limited_write();
                    act.touch();
                    data = &data[n..];
                    left -= n;
                    granted -= n;
                }
            }
            return Ok(uplink_batch_target(bps));
        }
    }
    if let [one] = batch {
        wr.write_all(one.as_slice()).await?;
        return Ok(uplink_batch_target(bps));
    }
    let mut slices = [io::IoSlice::new(&[]); UPLINK_BATCH];
    for (dst, chunk) in slices.iter_mut().zip(batch.iter()) {
        *dst = io::IoSlice::new(chunk.as_slice());
    }
    write_all_slices(wr, &mut slices[..batch.len()]).await?;
    Ok(uplink_batch_target(bps))
}

async fn send_synack<W: AsyncWrite + Unpin>(
    writer: &SessionWriter<W>,
    peer_version: u8,
    sid: u32,
    err_msg: &str,
) {
    if peer_version < 2 {
        return;
    }
    let _ = writer.write_control(CMD_SYNACK, sid, err_msg.as_bytes()).await;
}

async fn reject_stream<W: AsyncWrite + Unpin>(
    writer: &SessionWriter<W>,
    peer_version: u8,
    sid: u32,
    reason: &str,
) {
    if peer_version >= 2 {
        send_synack(writer, peer_version, sid, reason).await;
    } else {
        let _ = writer.write_control(CMD_FIN, sid, &[]).await;
    }
}

async fn reject_stream_bounded<W: AsyncWrite + Unpin>(
    writer: &SessionWriter<W>,
    peer_version: u8,
    sid: u32,
    reason: &str,
    lock_wait: Duration,
) {
    if peer_version >= 2 {
        let _ = writer
            .write_control_bounded(CMD_SYNACK, sid, reason.as_bytes(), lock_wait)
            .await;
    } else {
        let _ = writer
            .write_control_bounded(CMD_FIN, sid, &[], lock_wait)
            .await;
    }
}

/// A frame body that makes no progress for this long kills the session (a peer
/// that sends a header and then stalls would otherwise pin it until TCP gives up).
const FRAME_BODY_STALL: Duration = Duration::from_secs(30);

/// End a rejected connection the way a TLS server does, with close_notify,
/// rather than dropping the socket mid-stream.
async fn close_tls<W: AsyncWrite + Unpin>(wr: &mut W) {
    let _ = tokio::time::timeout(Duration::from_secs(2), wr.shutdown()).await;
}

/// Forward an unauthenticated probe (including already-read head bytes) to the local fallback site.
async fn run_fallback<R, W>(
    mut client_rd: R,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_writer_cancels_session_on_mid_write_timeout() {
        // Tiny duplex (4 bytes) so a 16-byte frame stalls mid-write after acquiring the lock.
        let (client, _server) = tokio::io::duplex(4);
        let closed = Arc::new(Cancel::new());
        let writer = SessionWriter::new(
            client,
            closed.clone(),
            Instant::now(),
            Arc::new(AtomicU64::new(0)),
        );
        let timed_out = tokio::time::timeout(
            Duration::from_millis(30),
            writer.write_control(CMD_PSH, 1, b"0123456789abcdef"),
        )
        .await;
        assert!(timed_out.is_err(), "write should stall on full 4-byte pipe");
        assert!(
            closed.is_cancelled(),
            "dropping a write future mid-frame must cancel the session to prevent torn frames"
        );
        assert!(!writer.write_control(CMD_FIN, 1, &[]).await);
    }

    #[tokio::test]
    async fn write_control_bounded_skips_reply_without_closing_session_when_busy() {
        let (client, mut server) = tokio::io::duplex(256);
        let closed = Arc::new(Cancel::new());
        let writer = Arc::new(SessionWriter::new(
            client,
            closed.clone(),
            Instant::now(),
            Arc::new(AtomicU64::new(0)),
        ));
        // Hold the writer lock to simulate another stream stalled on a slow downlink.
        let guard = writer.inner.lock().await;
        let sent = writer
            .write_control_bounded(CMD_SYNACK, 99, b"too many streams", Duration::from_millis(20))
            .await;
        assert!(!sent, "should give up once lock_wait expires");
        assert!(
            !closed.is_cancelled(),
            "giving up on a busy lock must not close the live session"
        );
        drop(guard);

        // Session must still accept subsequent frames cleanly.
        assert!(writer.write_control(CMD_FIN, 1, &[]).await);
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        server.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], CMD_FIN);
    }

    #[tokio::test]
    async fn stream_queue_bounds_session_bytes_without_starving_empty_streams() {
        let sess_bytes = Arc::new(AtomicUsize::new(0));
        let sess_space = Arc::new(Notify::new());
        let q1 = StreamQueue::new(sess_bytes.clone(), sess_space.clone());
        let q2 = StreamQueue::new(sess_bytes.clone(), sess_space.clone());
        let rx1 = StreamRx(q1.clone());
        let mut rx2 = StreamRx(q2.clone());

        // Fill q1 to its 1 MiB cap: next push returns Full without blocking.
        for _ in 0..16 {
            assert!(q1.try_push(UpChunk::Owned(vec![1u8; 64 * 1024])).is_ok());
        }
        assert_eq!(sess_bytes.load(Ordering::Relaxed), MAX_STREAM_QUEUE_BYTES);
        assert!(matches!(q1.try_push(UpChunk::Owned(vec![1u8; 1024])), Err(Some(_))));

        // Even if session budget is full, an empty stream's first frame is always admitted.
        sess_bytes.store(MAX_SESSION_QUEUE_BYTES, Ordering::Relaxed);
        assert!(q2.try_push(UpChunk::Owned(vec![2u8; 128])).is_ok());
        assert_eq!(rx2.recv().await.unwrap().len(), 128);
        sess_bytes.store(MAX_STREAM_QUEUE_BYTES, Ordering::Relaxed);

        // Dropping consumer releases all buffered bytes back to the session.
        drop(rx1);
        assert!(q1.is_closed());
        assert_eq!(sess_bytes.load(Ordering::Relaxed), 0);
        assert!(matches!(q1.try_push(UpChunk::Owned(vec![1u8; 8])), Err(None)));
    }

    #[test]
    fn server_first_ports_skip_the_sniff_wait_and_client_first_ports_keep_it() {
        for port in [21, 22, 25, 110, 143, 587, 2525, 3306, 5900] {
            assert!(!peeks_first_bytes(port, false), "port {port} would wait for nothing");
        }
        // Implicit-TLS mail ports start with a ClientHello, like HTTPS.
        for port in [80, 443, 465, 853, 993, 995, 8080, 8443, 51413] {
            assert!(peeks_first_bytes(port, false), "port {port} would lose sniffing");
        }
        // The local latency probe works even with sniffing off.
        assert!(peeks_first_bytes(PROBE_PORT, true));
        assert!(!peeks_first_bytes(443, true));
    }

    fn full_queue() -> (Arc<StreamQueue>, StreamRx) {
        let q = StreamQueue::new(Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
        while q.try_push(UpChunk::Owned(vec![1u8; 64 * 1024])).is_ok() {}
        let rx = StreamRx(q.clone());
        (q, rx)
    }

    #[tokio::test(start_paused = true)]
    async fn slow_stream_survives_a_long_drain_gap_but_a_stuck_one_is_aborted() {
        let closed = Cancel::new();
        // One batch of a rate-limited upload can take well over 5 s to go out.
        let (q, mut rx) = full_queue();
        let drain = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            assert!(rx.recv().await.is_some());
            rx
        });
        assert!(
            q.push_or_wait(UpChunk::Owned(vec![1u8; 1024]), &closed).await,
            "a slowly draining stream must not be aborted"
        );
        drop(drain.await.unwrap());

        let (q, _rx) = full_queue();
        let start = tokio::time::Instant::now();
        assert!(!q.push_or_wait(UpChunk::Owned(vec![1u8; 1024]), &closed).await);
        let waited = start.elapsed();
        assert!(
            waited >= STREAM_SEND_STALL && waited < STREAM_SEND_STALL + Duration::from_secs(1),
            "aborted after {waited:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn limited_writes_can_finish_a_slow_frame_but_cannot_hold_the_session_forever() {
        let closed = Cancel::new();
        let (q, mut rx) = full_queue();
        let drain = tokio::spawn(async move {
            // Simulate a maximum-sized frame draining at 10 kbit/s. There is
            // no queue pop until the last prefix of the frame is written.
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                rx.0.note_limited_write();
            }
            tokio::time::sleep(Duration::from_secs(13)).await;
            assert!(rx.recv().await.is_some());
            rx
        });
        assert!(q.push_or_wait(UpChunk::Owned(vec![1; MAX_FRAME_PAYLOAD]), &closed).await);
        drop(drain.await.unwrap());

        let (q, _rx) = full_queue();
        let start = tokio::time::Instant::now();
        let sent = tokio::select! {
            sent = q.push_or_wait(UpChunk::Owned(vec![1]), &closed) => sent,
            _ = async {
                for _ in 0..7 {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    q.note_limited_write();
                }
            } => panic!("partial writes kept the shared session reader blocked"),
        };
        assert!(!sent);
        assert_eq!(start.elapsed(), STREAM_MAX_QUEUE_WAIT);
    }

    #[tokio::test(start_paused = true)]
    async fn only_writes_by_the_blocked_stream_extend_the_stall_timer() {
        let closed = Cancel::new();
        let (q, _rx) = full_queue();
        let other = StreamQueue::new(q.session_bytes.clone(), q.session_space.clone());
        let start = tokio::time::Instant::now();
        let (sent, ()) = tokio::join!(
            q.push_or_wait(UpChunk::Owned(vec![1]), &closed),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                q.note_limited_write();
                tokio::time::sleep(Duration::from_secs(20)).await;
                other.note_limited_write();
                other.session_space.notify_one();
            }
        );
        assert!(!sent);
        assert_eq!(start.elapsed(), Duration::from_secs(5) + STREAM_SEND_STALL);
    }

    #[tokio::test]
    async fn cancelling_initial_or_batched_upload_interrupts_token_and_socket_waits() {
        use r2bx_common::ratelimit::TokenBucket;
        let act = Activity::new();
        let (q, _rx) = full_queue();
        let token = TokenBucket::from_mbps(1, 0).unwrap();
        token.take(250_000); // Reserve the initial burst and one second of future tokens.
        let bucket = BucketHolder::new(Some(token), None);
        for initial in [true, false] {
            let stop = Cancel::new();
            let (mut wr, _reader) = tokio::io::duplex(1);
            let frames = [UpChunk::Owned(vec![1; 32]), UpChunk::Owned(vec![2; 32])];
            let (batch, limit) = if initial {
                (&frames[..1], Some(&bucket))
            } else {
                (&frames[..], None)
            };
            let send = write_uplink(
                &mut wr, batch, batch.len() * 32, limit, &act, &q, stop.cancelled(),
            );
            tokio::pin!(send);
            tokio::select! {
                biased;
                _ = &mut send => panic!("upload should be blocked"),
                _ = std::future::ready(()) => {}
            }
            assert!(q.last_limited_write().is_none());
            stop.cancel();
            let err = tokio::time::timeout(Duration::from_millis(100), send)
                .await.expect("cancelled upload hung").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        }
    }

    #[test]
    fn uplink_batch_is_bounded_by_bytes_and_frames_and_reports_the_end() {
        // Bulk frames: a batch must not swallow the whole 1 MiB queue at once.
        let (q, mut rx) = full_queue();
        let mut batch = Vec::new();
        assert_eq!(rx.fill_batch(&mut batch, UPLINK_BATCH_BYTES), (UPLINK_BATCH_BYTES, false));
        assert_eq!(batch.len(), 4);

        // Small frames: bounded by count, and nothing queued before FIN is lost.
        drop(rx);
        let q2 = StreamQueue::new(q.session_bytes.clone(), q.session_space.clone());
        let mut rx = StreamRx(q2.clone());
        for _ in 0..UPLINK_BATCH + 2 {
            assert!(q2.try_push(UpChunk::Owned(vec![1u8; 10])).is_ok());
        }
        q2.finish_eof();
        batch.clear();
        assert_eq!(rx.fill_batch(&mut batch, UPLINK_BATCH_BYTES), (UPLINK_BATCH * 10, false));
        batch.clear();
        assert_eq!(rx.fill_batch(&mut batch, UPLINK_BATCH_BYTES), (20, true));
    }

    #[tokio::test]
    async fn steady_state_rate_limited_batch_fits_one_quantum_and_keeps_fast_path() {
        use r2bx_common::ratelimit::TokenBucket;
        // 30 Mbps typical dynamic limit: 1 quantum (8 ms) = 30_000 bytes.
        let token = TokenBucket::from_mbps(30, 0).unwrap();
        // Spend the 1-second burst so we test steady-state pacing.
        assert_eq!(token.take(3_750_000), Duration::ZERO);
        let bucket = BucketHolder::new(Some(token), None);
        let q = StreamQueue::new(Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
        let mut rx = StreamRx(q.clone());
        for i in 0..8u8 {
            assert!(q.try_push(UpChunk::Owned(vec![i; 4096])).is_ok());
        }
        let target = uplink_batch_target(bucket.active().unwrap().rate_bps());
        let mut batch = vec![rx.recv().await.unwrap()];
        let (total, fin) = rx.fill_batch(&mut batch, target);
        assert!(!fin);
        assert!(total <= 30_000, "batch {total} B exceeds one 8 ms quantum (30_000 B)");
        let (mut wr, mut reader) = tokio::io::duplex(total);
        let act = Activity::new();
        let next_target = write_uplink(
            &mut wr, &batch, total, Some(&bucket), &act, &q, std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(next_target, 30_000);
        // Entire batch fit in one grant (writev fast path, never split via partial loop).
        assert!(q.last_limited_write().is_none());
        let mut got = vec![0; total];
        reader.read_exact(&mut got).await.unwrap();
    }

    #[tokio::test]
    async fn slow_upload_streams_the_first_grant_and_preserves_cross_frame_order() {
        use r2bx_common::ratelimit::TokenBucket;
        let bucket = BucketHolder::new(TokenBucket::from_mbps(1, 0), None);
        let (q, mut rx) = full_queue();
        let mut one = Vec::new();
        let target = uplink_batch_target(bucket.active().unwrap().rate_bps());
        assert_eq!(rx.fill_batch(&mut one, target), (64 * 1024, false));
        assert_eq!(one.len(), 1, "do not coalesce four frames at 1 Mbps");

        let batch = [1, 2, 3].map(|v| UpChunk::Owned(vec![v; 60_000]));
        let expected: Vec<u8> = batch.iter().flat_map(|c| c.as_slice().iter().copied()).collect();
        let (mut wr, mut reader) = tokio::io::duplex(expected.len());
        let act = Activity::new();
        let send = write_uplink(
            &mut wr, &batch, expected.len(), Some(&bucket), &act, &q, std::future::pending(),
        );
        tokio::pin!(send);
        tokio::select! {
            biased;
            _ = &mut send => panic!("the entire batch exceeds the burst"),
            _ = std::future::ready(()) => {}
        }
        let mut received = vec![0; expected.len()];
        tokio::time::timeout(Duration::from_secs(1), reader.read_exact(&mut received[..125_000]))
            .await.unwrap().unwrap();
        assert_eq!(&received[..125_000], &expected[..125_000]);
        assert!(q.last_limited_write().is_some());
        bucket.update(None, None);
        send.await.unwrap();
        reader.read_exact(&mut received[125_000..]).await.unwrap();
        assert_eq!(received, expected);
    }
}

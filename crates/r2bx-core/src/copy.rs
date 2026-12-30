use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use r2bx_common::cancel::Cancel;

use r2bx_common::buf_pool::{PooledBuf, DEFAULT_BUF_SIZE, LARGE_BUF_SIZE};
use r2bx_common::ratelimit::BucketHolder;
use r2bx_common::user_table::UserSlot;

pub const DEFAULT_CONN_IDLE: Duration = Duration::from_secs(300);

/// Connection-level idle tracker shared by both relay directions.
///
/// Replaces `tokio::time::timeout(idle, read)` around every read, which (a)
/// inserted and removed a timer-wheel entry per read and (b) timed each
/// direction separately, killing one-way transfers (a long download where the
/// client sends nothing for `idle`). Here each read is one `Instant::now()` plus
/// a relaxed atomic store, and a single sleep per connection re-arms only when
/// its deadline passes.
pub struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        })
    }

    /// Record traffic in either direction.
    #[inline]
    pub fn touch(&self) {
        self.last_ms
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    /// Whether nothing was recorded for at least `idle`. For loops that keep a
    /// per-direction read timeout: when it fires, the session only ends if the
    /// other direction was quiet too.
    #[inline]
    pub fn is_idle(&self, idle: Duration) -> bool {
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last) >= idle
    }

    /// Resolves once no `touch()` happened for `idle`. Create it once per
    /// connection and poll it (pinned) from a `select!`; don't recreate per read.
    pub async fn idle(&self, idle: Duration) {
        loop {
            let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let deadline = self.start + last + idle;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Wait for `n` bytes from `bucket`, returning `false` if `stop` resolves first.
#[inline]
pub(crate) async fn wait_or_stop(
    bucket: Option<&BucketHolder>,
    n: usize,
    stop: impl std::future::Future<Output = ()>,
) -> bool {
    let Some(bh) = bucket else {
        return true;
    };
    tokio::select! {
        biased;
        _ = stop => false,
        _ = bh.wait(n) => true,
    }
}

/// Copy `rd` → `wr` until EOF, borrowing a pooled buffer only while data is in
/// hand (idle connections hold no I/O buffer), then half-close `wr`.
pub(crate) async fn pump_tcp_half<W: AsyncWrite + Unpin>(
    rd: &OwnedReadHalf,
    wr: &mut W,
    act: &Activity,
    mut count: impl FnMut(u64),
    bucket: Option<&BucketHolder>,
) -> io::Result<()> {
    loop {
        rd.readable().await?;
        let mut buf = PooledBuf::acquire();
        let n = match rd.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        act.touch();
        count(n as u64);
        if let Some(bh) = bucket {
            bh.wait(n).await;
        }
        wr.write_all(&buf[..n]).await?;
    }
    let _ = wr.shutdown().await;
    Ok(())
}

/// Bidirectional copy for raw TCP-to-TCP fallback (no I/O buffer held while idle).
pub async fn relay_tcp_fallback(
    client: TcpStream,
    target: TcpStream,
    idle: Duration,
) -> io::Result<()> {
    let (cr, mut cw) = client.into_split();
    let (tr, mut tw) = target.into_split();
    let act = Activity::new();

    let c2t = pump_tcp_half(&cr, &mut tw, &act, |_| {}, None);
    let t2c = pump_tcp_half(&tr, &mut cw, &act, |_| {}, None);

    tokio::select! {
        _ = act.idle(idle) => {}
        _ = async { tokio::try_join!(c2t, t2c) } => {}
    }
    Ok(())
}

/// Bidirectional relay between a client stream (TLS/plain) and a target TCP socket with:
/// - Inline atomic traffic accounting (`UserSlot`)
/// - Inline lock-free rate limiting (`BucketHolder`)
/// - Immediate, sticky cancellation (`Cancel`)
/// - Connection-level (both directions) idle timeout
///
/// The target→client direction holds no buffer while idle. The client side is a
/// generic `AsyncRead` (e.g. rustls, which may hold decrypted plaintext), so it
/// keeps one pooled buffer for the connection's lifetime.
pub async fn relay_counted<A>(
    a: A,
    b: TcpStream,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    cancel: Arc<Cancel>,
    idle: Duration,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (br, mut bw) = b.into_split();
    let act = Activity::new();

    let up = async {
        let mut buf = PooledBuf::acquire();
        loop {
            let n = ar.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            act.touch();
            user.add_up(n as u64);
            if let Some(bh) = &bucket {
                bh.wait(n).await;
            }
            bw.write_all(&buf[..n]).await?;
        }
        let _ = bw.shutdown().await;
        Ok::<(), io::Error>(())
    };
    let down = pump_tcp_half(&br, &mut aw, &act, |n| user.add_down(n), bucket.as_deref());

    tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        _ = act.idle(idle) => Ok(()),
        res = async { tokio::try_join!(up, down) } => res.map(|_| ()),
    }
}

/// Buffer-on-read downlink pump from a `TcpStream` into a channel/writer callback.
/// A pooled buffer is acquired only once the socket is readable, so idle streams
/// hold 0 bytes of I/O buffer, and the socket is read straight into it past
/// `headroom` leading bytes (reserved for a protocol frame header, e.g. AnyTLS).
/// Reads start at `min_chunk` bytes and grow to `max_chunk` (capped by
/// `LARGE_BUF_SIZE - headroom`) once a read fills its buffer, dropping back only
/// after several consecutive small reads so concurrent bulk transfers stay on
/// large frames without thrashing.
#[allow(clippy::too_many_arguments)]
pub async fn pump_tcp_readable<F, Fut, S>(
    reader: tokio::net::tcp::OwnedReadHalf,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    stop: S,
    idle: Duration,
    act: Arc<Activity>,
    headroom: usize,
    min_chunk: usize,
    max_chunk: usize,
    mut on_chunk: F,
) -> io::Result<()>
where
    F: FnMut(PooledBuf, usize) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>>,
    S: std::future::Future<Output = ()>,
{
    let max_chunk = max_chunk.min(LARGE_BUF_SIZE.saturating_sub(headroom));
    let min_chunk = min_chunk.min(max_chunk);
    let idle_fut = act.idle(idle);
    tokio::pin!(idle_fut);
    tokio::pin!(stop);
    let mut cur = min_chunk;
    let mut small_streak: u8 = 0;
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            _ = &mut idle_fut => return Ok(()),
            ready = reader.readable() => ready?,
        }

        let mut buf = if headroom + cur <= DEFAULT_BUF_SIZE {
            PooledBuf::acquire()
        } else {
            PooledBuf::acquire_large()
        };
        let n = match reader.try_read(&mut buf[headroom..headroom + cur]) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        if n == cur {
            cur = max_chunk;
            small_streak = 0;
        } else if n <= min_chunk {
            small_streak = small_streak.saturating_add(1);
            if small_streak >= 4 {
                cur = min_chunk;
            }
        } else {
            small_streak = 0;
        }

        act.touch();
        user.add_down(n as u64);
        if !wait_or_stop(bucket.as_deref(), n, &mut stop).await {
            return Ok(());
        }
        on_chunk(buf, headroom + n).await?;
    }
}

/// Linux `splice(2)` zero-copy TCP-to-TCP half pump for raw direct relays
/// (e.g. XTLS-Vision direct mode). Acquires a pipe from a small thread-local
/// pool only while moving bytes so idle connections hold 0 FDs and 0 pipe RAM.
#[cfg(target_os = "linux")]
pub(crate) mod linux_splice {
    use std::cell::RefCell;
    use std::future::Future;
    use std::io;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::time::Duration;

    use tokio::io::Interest;
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

    use r2bx_common::ratelimit::BucketHolder;

    use super::Activity;

    const SPLICE_PIPE_SIZE: usize = 128 * 1024;
    /// Cap per-chunk splice when a user rate limiter is active so low-Mbps
    /// limits pace smoothly instead of sleeping multiple seconds per burst.
    const SPLICE_LIMITED_CHUNK: usize = 64 * 1024;
    const MAX_LOCAL_PIPES: usize = 2;

    struct PipePool(Vec<(RawFd, RawFd)>);

    impl Drop for PipePool {
        fn drop(&mut self) {
            for (r, w) in self.0.drain(..) {
                unsafe {
                    libc::close(r);
                    libc::close(w);
                }
            }
        }
    }

    thread_local! {
        static LOCAL_PIPES: RefCell<PipePool> = const { RefCell::new(PipePool(Vec::new())) };
    }

    struct PooledPipe {
        rd: RawFd,
        wr: RawFd,
        /// Set while unread bytes sit in the pipe; a dirty pipe dropped on cancel
        /// or error is closed instead of returned to the pool.
        dirty: bool,
    }

    impl PooledPipe {
        fn acquire() -> io::Result<Self> {
            if let Some((rd, wr)) = LOCAL_PIPES.with(|p| p.borrow_mut().0.pop()) {
                return Ok(Self { rd, wr, dirty: false });
            }
            let mut fds = [0 as RawFd; 2];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // Best-effort pipe resize; kernel clamps to pipe-max-size if unprivileged.
            unsafe {
                libc::fcntl(fds[1], libc::F_SETPIPE_SZ, SPLICE_PIPE_SIZE as libc::c_int);
            }
            Ok(Self {
                rd: fds[0],
                wr: fds[1],
                dirty: false,
            })
        }
    }

    impl Drop for PooledPipe {
        fn drop(&mut self) {
            if !self.dirty {
                let returned = LOCAL_PIPES
                    .try_with(|p| {
                        let mut pool = p.borrow_mut();
                        if pool.0.len() < MAX_LOCAL_PIPES {
                            pool.0.push((self.rd, self.wr));
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if returned {
                    return;
                }
            }
            unsafe {
                libc::close(self.rd);
                libc::close(self.wr);
            }
        }
    }

    #[inline]
    fn splice_once(in_fd: RawFd, out_fd: RawFd, len: usize) -> io::Result<usize> {
        let rc = unsafe {
            libc::splice(
                in_fd,
                std::ptr::null_mut(),
                out_fd,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    pub(crate) enum SpliceOutcome {
        /// Clean EOF on `rd`.
        Eof,
        /// Cancelled via `stop` or connection idle timeout.
        Stopped,
        /// Kernel/FD refused `splice` before moving any bytes; caller should fall back.
        Unsupported,
        /// Transport I/O error.
        Err,
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn splice_tcp_half<S: Future<Output = ()>>(
        rd: &OwnedReadHalf,
        wr: &mut OwnedWriteHalf,
        act: &Activity,
        mut count: impl FnMut(u64),
        bucket: Option<&BucketHolder>,
        stop: S,
        idle: Duration,
    ) -> SpliceOutcome {
        let idle_fut = act.idle(idle);
        tokio::pin!(idle_fut);
        tokio::pin!(stop);
        let rd_fd = rd.as_ref().as_raw_fd();
        let wr_fd = wr.as_ref().as_raw_fd();

        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return SpliceOutcome::Stopped,
                _ = &mut idle_fut => return SpliceOutcome::Stopped,
                r = rd.readable() => {
                    if r.is_err() {
                        return SpliceOutcome::Err;
                    }
                }
            }

            let chunk_limit = if bucket.is_some() {
                SPLICE_LIMITED_CHUNK
            } else {
                SPLICE_PIPE_SIZE
            };
            let Ok(mut pipe) = PooledPipe::acquire() else {
                return SpliceOutcome::Unsupported;
            };
            let n = match rd.as_ref().try_io(Interest::READABLE, || {
                splice_once(rd_fd, pipe.wr, chunk_limit)
            }) {
                Ok(0) => return SpliceOutcome::Eof,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                    return SpliceOutcome::Unsupported;
                }
                Err(_) => return SpliceOutcome::Err,
            };
            pipe.dirty = true;
            act.touch();
            count(n as u64);
            if let Some(bh) = bucket {
                tokio::select! {
                    biased;
                    _ = &mut stop => return SpliceOutcome::Stopped,
                    _ = &mut idle_fut => return SpliceOutcome::Stopped,
                    _ = bh.wait(n) => {}
                }
            }

            let mut rem = n;
            while rem > 0 {
                match wr.as_ref().try_io(Interest::WRITABLE, || splice_once(pipe.rd, wr_fd, rem)) {
                    Ok(0) => return SpliceOutcome::Err,
                    Ok(m) => {
                        rem -= m;
                        act.touch();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::select! {
                            biased;
                            _ = &mut stop => return SpliceOutcome::Stopped,
                            _ = &mut idle_fut => return SpliceOutcome::Stopped,
                            r = wr.writable() => {
                                if r.is_err() {
                                    return SpliceOutcome::Err;
                                }
                            }
                        }
                    }
                    Err(_) => return SpliceOutcome::Err,
                }
            }
            pipe.dirty = false;
        }
    }
}

/// How long a relay half may keep running after its peer half finished and the
/// shared `done` signal fired. Covers tasks parked in `write_all` / rate-limit
/// waits (not cancellable mid-await), e.g. a target that stopped reading.
pub const RELAY_TASK_GRACE: Duration = Duration::from_secs(5);

/// Await `task`, aborting it if it hasn't finished within `grace`, so a stuck
/// half can't pin the connection's socket, task and limiter slot forever.
pub async fn join_or_abort<T>(mut task: tokio::task::JoinHandle<T>, grace: Duration) {
    if tokio::time::timeout(grace, &mut task).await.is_err() {
        task.abort();
        let _ = task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn activity_idle_is_shared_and_rearms() {
        let act = Activity::new();
        let idle = Duration::from_secs(10);
        let fut = act.idle(idle);
        tokio::pin!(fut);
        // Touch at t=6s: deadline moves to 16s.
        tokio::time::sleep(Duration::from_secs(6)).await;
        act.touch();
        assert!(tokio::time::timeout(Duration::from_secs(9), &mut fut).await.is_err());
        // t=15s → fires by t=16s.
        assert!(tokio::time::timeout(Duration::from_secs(2), &mut fut).await.is_ok());
    }

    #[tokio::test]
    async fn fallback_relay_copies_both_ways() {
        use tokio::net::TcpListener;
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = echo.accept().await.unwrap();
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(&b[..n]).await.unwrap();
        });
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        tokio::spawn(async move {
            let (c, _) = front.accept().await.unwrap();
            let t = TcpStream::connect(echo_addr).await.unwrap();
            let _ = relay_tcp_fallback(c, t, Duration::from_secs(5)).await;
        });
        let mut c = TcpStream::connect(front_addr).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
    }

    #[tokio::test(start_paused = true)]
    async fn is_idle_follows_the_last_touch() {
        let act = Activity::new();
        let idle = Duration::from_secs(10);
        tokio::time::advance(Duration::from_secs(8)).await;
        act.touch();
        tokio::time::advance(Duration::from_secs(8)).await;
        assert!(!act.is_idle(idle), "8 s since the last touch");
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(act.is_idle(idle));
    }

    #[tokio::test]
    async fn pump_tcp_readable_stops_promptly_while_waiting_on_slow_bucket() {
        use r2bx_common::ratelimit::{BucketHolder, TokenBucket};
        use r2bx_common::types::UserInfo;
        use r2bx_common::user_table::UserSlot;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sender = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let _ = s.write_all(&vec![0xab; 16 * 1024]).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (sock, _) = listener.accept().await.unwrap();
        let (rd, _wr) = sock.into_split();

        // 8 bps = 1 B/s; waiting for 16 KiB takes hours unless stop interrupts bh.wait.
        let slow = TokenBucket::from_mbps(1, 0).unwrap();
        slow.take(10_000_000); // exhaust burst + queue 80 s of debt
        let bucket = Arc::new(BucketHolder::new(Some(slow), None));
        let user = Arc::new(UserSlot::new(&UserInfo {
            id: 1,
            uuid: String::new(),
            speed_limit: 0,
            device_limit: 0,
            conn_limit: 0,
        }));
        let stop = Arc::new(Cancel::new());
        let act = Activity::new();
        let pump_stop = stop.clone();
        let pump_bucket = bucket.clone();
        let pump = tokio::spawn(async move {
            pump_tcp_readable(
                rd,
                user,
                Some(pump_bucket),
                pump_stop.cancelled(),
                Duration::from_secs(30),
                act,
                0,
                4096,
                16 * 1024,
                |_buf, _len| async { Ok(()) },
            )
            .await
        });
        // Give pump_tcp_readable time to read from socket and park in bh.wait(n).
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.cancel();
        tokio::time::timeout(Duration::from_millis(200), pump)
            .await
            .expect("pump_tcp_readable hung inside bh.wait after stop")
            .unwrap()
            .unwrap();
        sender.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_splice_tcp_half_copies_and_counts() {
        use tokio::net::TcpListener;
        let payload = vec![0x5au8; 512 * 1024 + 137];
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();

        let p_send = payload.clone();
        let sender = tokio::spawn(async move {
            let mut s = TcpStream::connect(a1).await.unwrap();
            s.write_all(&p_send).await.unwrap();
            s.shutdown().await.unwrap();
        });
        let receiver = tokio::spawn(async move {
            let (mut s, _) = l2.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        });

        let (c_in, _) = l1.accept().await.unwrap();
        let c_out = TcpStream::connect(a2).await.unwrap();
        let (rd, _cw) = c_in.into_split();
        let (_tr, mut wr) = c_out.into_split();
        let act = Activity::new();
        let mut total = 0u64;
        let out = linux_splice::splice_tcp_half(
            &rd,
            &mut wr,
            &act,
            |n| total += n,
            None,
            std::future::pending(),
            Duration::from_secs(10),
        )
        .await;
        assert!(matches!(out, linux_splice::SpliceOutcome::Eof));
        let _ = wr.shutdown().await;
        sender.await.unwrap();
        let got = receiver.await.unwrap();
        assert_eq!(total as usize, payload.len());
        assert_eq!(got, payload);
    }
}

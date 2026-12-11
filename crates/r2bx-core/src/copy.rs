use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use r2bx_common::cancel::Cancel;

use r2bx_common::buf_pool::PooledBuf;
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
/// A chunk's buffer is allocated only once the socket is readable, so idle
/// streams hold no I/O buffer, and the socket is read straight into it: the
/// chunk handed to `on_chunk` is the buffer the kernel filled, not a copy.
/// `act` is the connection's shared activity tracker: the caller's uplink must
/// `touch()` it too, and the pump returns once both directions were idle for
/// `idle`.
/// `stop` resolves when the stream must end (kick, session close, ...); it is
/// polled in place, so no forwarding task is needed to combine several signals.
/// Reads start at `min_chunk` bytes and grow to `max_chunk` once a read fills
/// its buffer (a bulk transfer), dropping back when a read is small again: few
/// large chunks for downloads, small buffers for interactive streams. Callers
/// that frame each chunk pick sizes for which header + chunk fill whole TLS
/// records. Each chunk starts with `headroom` zero bytes for that header, so
/// framing needs no second buffer.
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
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>>,
    S: std::future::Future<Output = ()>,
{
    use bytes::BufMut as _;

    let idle_fut = act.idle(idle);
    tokio::pin!(idle_fut);
    tokio::pin!(stop);
    let mut cur = min_chunk.min(max_chunk);
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            _ = &mut idle_fut => return Ok(()),
            ready = reader.readable() => ready?,
        }

        let mut chunk = Vec::with_capacity(headroom + cur);
        chunk.resize(headroom, 0);
        let n = match reader.try_read_buf(&mut (&mut chunk).limit(cur)) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        cur = if n == cur {
            max_chunk
        } else if n <= min_chunk {
            min_chunk.min(max_chunk)
        } else {
            cur
        };

        act.touch();
        user.add_down(n as u64);
        if let Some(bh) = &bucket {
            bh.wait(n).await;
        }
        on_chunk(chunk).await?;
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
}

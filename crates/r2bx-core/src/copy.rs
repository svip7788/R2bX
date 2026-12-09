use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::ratelimit::BucketHolder;
use r2bx_common::user_table::UserSlot;

pub const DEFAULT_CONN_IDLE: Duration = Duration::from_secs(300);

/// Bidirectional copy for raw TCP-to-TCP fallback (zero idle buffer held on read side).
pub async fn relay_tcp_fallback(
    client: TcpStream,
    target: TcpStream,
    idle: Duration,
) -> io::Result<()> {
    let (mut cr, mut cw) = client.into_split();
    let (mut tr, mut tw) = target.into_split();

    let c2t = async {
        let mut buf = PooledBuf::acquire();
        loop {
            match tokio::time::timeout(idle, cr.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => tw.write_all(&buf[..n]).await?,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
        }
        let _ = tw.shutdown().await;
        Ok(())
    };

    let t2c = async {
        let mut buf = PooledBuf::acquire();
        loop {
            match tokio::time::timeout(idle, tr.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => cw.write_all(&buf[..n]).await?,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
        }
        let _ = cw.shutdown().await;
        Ok(())
    };

    let _ = tokio::try_join!(c2t, t2c);
    Ok(())
}

/// Generic bidirectional relay with:
/// - Inline atomic traffic accounting (`UserSlot`)
/// - Inline lock-free rate limiting (`BucketHolder`)
/// - Immediate cancellation (`Notify`)
/// - Idle timeout
pub async fn relay_counted<A, B>(
    a: A,
    b: B,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    cancel: Arc<Notify>,
    idle: Duration,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let up_user = user.clone();
    let up_bucket = bucket.clone();
    let up = async {
        let mut buf = PooledBuf::acquire();
        loop {
            let n = match tokio::time::timeout(idle, ar.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            up_user.add_up(n as u64);
            if let Some(bh) = &up_bucket {
                bh.wait(n).await;
            }
            bw.write_all(&buf[..n]).await?;
        }
        let _ = bw.shutdown().await;
        Ok::<(), io::Error>(())
    };

    let down = async {
        let mut buf = PooledBuf::acquire();
        loop {
            let n = match tokio::time::timeout(idle, br.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            };
            user.add_down(n as u64);
            if let Some(bh) = &bucket {
                bh.wait(n).await;
            }
            aw.write_all(&buf[..n]).await?;
        }
        let _ = aw.shutdown().await;
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        _ = cancel.notified() => Ok(()),
        res = async { tokio::try_join!(up, down) } => res.map(|_| ()),
    }
}

/// Buffer-on-read downlink pump from a `TcpStream` into a channel/writer callback.
/// Crucially drops its `PooledBuf` whenever waiting for socket readability,
/// so thousands of idle streams hold 0 bytes of I/O buffer memory!
pub async fn pump_tcp_readable<F, Fut>(
    reader: tokio::net::tcp::OwnedReadHalf,
    user: Arc<UserSlot>,
    bucket: Option<Arc<BucketHolder>>,
    cancel: Arc<Notify>,
    idle: Duration,
    mut on_chunk: F,
) -> io::Result<()>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>>,
{
    loop {
        tokio::select! {
            biased;
            _ = cancel.notified() => return Ok(()),
            ready = tokio::time::timeout(idle, reader.readable()) => {
                match ready {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(()),
                }
            }
        }

        // Borrow buffer ONLY while actually reading from the kernel.
        let chunk = {
            let mut buf = PooledBuf::acquire();
            match reader.try_read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => buf[..n].to_vec(),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        };

        let n = chunk.len();
        user.add_down(n as u64);
        if let Some(bh) = &bucket {
            bh.wait(n).await;
        }
        on_chunk(chunk).await?;
    }
}

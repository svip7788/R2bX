use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{bail, Result};
use blake2::digest::{consts::U32, Digest};
use blake2::Blake2b;
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{RecvMeta, Transmit};
use rand::RngCore;
use tokio::io::Interest;
use tokio::net::UdpSocket;

type Blake2b256 = Blake2b<U32>;

pub const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_MIN_PSK: usize = 4;

/// Lock-free Hysteria2 Salamander obfuscator (`[8B random salt][XOR(payload, BLAKE2b-256(psk || salt))]`).
#[derive(Clone)]
pub struct Salamander {
    psk: Arc<[u8]>,
}

impl Salamander {
    pub fn new(psk: &[u8]) -> Result<Self> {
        if psk.len() < SALAMANDER_MIN_PSK {
            bail!("salamander password must be at least {SALAMANDER_MIN_PSK} bytes");
        }
        Ok(Self {
            psk: Arc::from(psk),
        })
    }

    #[inline]
    fn derive_key(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(&self.psk);
        h.update(&salt[..SALAMANDER_SALT_LEN]);
        h.finalize().into()
    }

    pub fn obfuscate_into_slice(&self, input: &[u8], out: &mut [u8]) -> usize {
        let total = input.len() + SALAMANDER_SALT_LEN;
        rand::thread_rng().fill_bytes(&mut out[..SALAMANDER_SALT_LEN]);
        let key = self.derive_key(&out[..SALAMANDER_SALT_LEN]);
        for (i, &b) in input.iter().enumerate() {
            out[SALAMANDER_SALT_LEN + i] = b ^ key[i & 31];
        }
        total
    }

    pub fn obfuscate(&self, input: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.resize(input.len() + SALAMANDER_SALT_LEN, 0);
        self.obfuscate_into_slice(input, out);
    }

    pub fn deobfuscate_in_place(&self, buf: &mut [u8], len: usize) -> Option<usize> {
        if len <= SALAMANDER_SALT_LEN {
            return None;
        }
        let key = self.derive_key(&buf[..SALAMANDER_SALT_LEN]);
        let payload_len = len - SALAMANDER_SALT_LEN;
        for i in 0..payload_len {
            buf[i] = buf[SALAMANDER_SALT_LEN + i] ^ key[i & 31];
        }
        Some(payload_len)
    }
}

/// `quinn::AsyncUdpSocket` wrapper applying Salamander obfuscation transparently to every QUIC packet.
pub struct SalamanderUdpSocket {
    io: Arc<UdpSocket>,
    obfs: Salamander,
}

impl SalamanderUdpSocket {
    pub fn new(io: UdpSocket, obfs: Salamander) -> Self {
        Self {
            io: Arc::new(io),
            obfs,
        }
    }
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("local_addr", &self.io.local_addr())
            .finish()
    }
}

struct SalamanderPoller {
    io: Arc<UdpSocket>,
}

impl fmt::Debug for SalamanderPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderPoller").finish()
    }
}

impl UdpPoller for SalamanderPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderPoller {
            io: self.io.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        let mut stack_buf = [0u8; 2048];
        let mut heap_buf = Vec::new();
        for chunk in transmit.contents.chunks(seg_size) {
            let wire: &[u8] = if chunk.len() + SALAMANDER_SALT_LEN <= stack_buf.len() {
                let n = self.obfs.obfuscate_into_slice(chunk, &mut stack_buf);
                &stack_buf[..n]
            } else {
                self.obfs.obfuscate(chunk, &mut heap_buf);
                &heap_buf
            };
            self.io.try_send_to(wire, transmit.destination)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let cap = bufs.len().min(meta.len());
        if cap == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut junk_rounds = 0u8;
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            match self.io.try_io(Interest::READABLE, || {
                let mut count = 0usize;
                // quinn pairs `meta[k]` with `bufs[k]`, so a datagram must always land in
                // the slot its metadata will describe. A rejected (malformed) datagram
                // leaves `count` alone and the next one overwrites the same buffer; the
                // attempt budget keeps a junk flood from pinning this loop.
                let mut attempts = cap * 2;
                while count < cap && attempts > 0 {
                    attempts -= 1;
                    match self.io.try_recv_from(&mut bufs[count]) {
                        Ok((n, addr)) => {
                            if let Some(plain_len) =
                                self.obfs.deobfuscate_in_place(&mut bufs[count], n)
                            {
                                meta[count] = RecvMeta {
                                    addr,
                                    len: plain_len,
                                    stride: plain_len,
                                    ecn: None,
                                    dst_ip: None,
                                };
                                count += 1;
                            }
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if count == 0 {
                                return Err(io::Error::from(io::ErrorKind::WouldBlock));
                            }
                            break;
                        }
                        Err(e) => {
                            if count == 0 {
                                return Err(e);
                            }
                            break;
                        }
                    }
                }
                Ok(count)
            }) {
                Ok(0) => {
                    // Only malformed datagrams so far. Keep draining, but hand the worker
                    // back periodically so a junk flood cannot starve other tasks.
                    junk_rounds += 1;
                    if junk_rounds >= 4 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    continue;
                }
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        // Each obfuscated datagram needs its own 8-byte random salt.
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_roundtrip() {
        let s = Salamander::new(b"secret-password").unwrap();
        let plain = b"hello hysteria2 salamander quic packet!";
        let mut wire = Vec::new();
        s.obfuscate(plain, &mut wire);
        assert_eq!(wire.len(), plain.len() + 8);
        assert_ne!(&wire[8..], plain);
        let len = wire.len();
        let dec_len = s.deobfuscate_in_place(&mut wire, len).unwrap();
        assert_eq!(&wire[..dec_len], plain);
    }

    /// Malformed datagrams mixed into a batch must not shift later packets away
    /// from the metadata slot quinn reads them through (`meta[k]` <-> `bufs[k]`).
    #[tokio::test]
    async fn junk_datagrams_do_not_misalign_batch() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let sock = SalamanderUdpSocket::new(server, Salamander::new(b"secret-password").unwrap());
        let obfs = Salamander::new(b"secret-password").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let first = b"first real quic packet".to_vec();
        let second = b"second, longer real quic packet!".to_vec();
        let mut wire = Vec::new();
        client.send_to(b"junk", addr).await.unwrap();
        obfs.obfuscate(&first, &mut wire);
        client.send_to(&wire, addr).await.unwrap();
        client.send_to(b"x", addr).await.unwrap();
        obfs.obfuscate(&second, &mut wire);
        client.send_to(&wire, addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let mut storage = [[0u8; 256]; 4];
        let mut got: Vec<Vec<u8>> = Vec::new();
        while got.len() < 2 {
            let mut meta = [RecvMeta::default(); 4];
            let n = {
                let mut bufs: Vec<IoSliceMut<'_>> =
                    storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    std::future::poll_fn(|cx| sock.poll_recv(cx, &mut bufs, &mut meta)),
                )
                .await
                .expect("packets arrive")
                .unwrap()
            };
            for k in 0..n {
                got.push(storage[k][..meta[k].len].to_vec());
            }
        }
        assert_eq!(got, vec![first, second]);
    }
}

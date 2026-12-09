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
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if bufs.is_empty() || meta.is_empty() {
                return Poll::Ready(Ok(0));
            }
            match self.io.try_io(Interest::READABLE, || {
                let mut count = 0usize;
                for i in 0..bufs.len().min(meta.len()) {
                    match self.io.try_recv_from(&mut bufs[i]) {
                        Ok((n, addr)) => {
                            if let Some(plain_len) = self.obfs.deobfuscate_in_place(&mut bufs[i], n)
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
                Ok(0) => continue, // Dropped malformed (<9B) packet, keep polling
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
}

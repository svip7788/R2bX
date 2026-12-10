use std::cell::RefCell;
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
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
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
        let body = &mut out[SALAMANDER_SALT_LEN..total];
        body.copy_from_slice(input);
        xor_key(body, &key);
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
        buf.copy_within(SALAMANDER_SALT_LEN..len, 0);
        xor_key(&mut buf[..payload_len], &key);
        Some(payload_len)
    }

    /// Obfuscate a GSO batch: `contents` holds datagrams of `seg` bytes (the last
    /// may be shorter); `out` receives them with a stride of `seg + 8`.
    fn obfuscate_segments(&self, contents: &[u8], seg: usize, out: &mut Vec<u8>) {
        let segs = contents.len().div_ceil(seg);
        out.clear();
        out.resize(contents.len() + segs * SALAMANDER_SALT_LEN, 0);
        let mut w = 0;
        for chunk in contents.chunks(seg) {
            w += self.obfuscate_into_slice(chunk, &mut out[w..]);
        }
    }

    /// Deobfuscate a GRO batch in place: `buf[..len]` holds datagrams `stride`
    /// apart (the last may be shorter). Returns the new `(len, stride)`, each
    /// datagram 8 bytes shorter and packed at the new stride. A trailing
    /// datagram too short to carry a salt is dropped; `(0, _)` if none is valid.
    fn deobfuscate_segments(&self, buf: &mut [u8], len: usize, stride: usize) -> (usize, usize) {
        if stride <= SALAMANDER_SALT_LEN || len <= SALAMANDER_SALT_LEN {
            return (0, 1);
        }
        let (mut r, mut w) = (0, 0);
        while len - r > SALAMANDER_SALT_LEN {
            let seg = stride.min(len - r);
            let key = self.derive_key(&buf[r..r + SALAMANDER_SALT_LEN]);
            let n = seg - SALAMANDER_SALT_LEN;
            buf.copy_within(r + SALAMANDER_SALT_LEN..r + seg, w);
            xor_key(&mut buf[w..w + n], &key);
            r += seg;
            w += n;
            if r >= len {
                break;
            }
        }
        (w, stride - SALAMANDER_SALT_LEN)
    }
}

/// `data[i] ^= key[i % 32]`, a key-sized block at a time so it vectorises.
#[inline]
fn xor_key(data: &mut [u8], key: &[u8; 32]) {
    let mut blocks = data.chunks_exact_mut(32);
    for block in &mut blocks {
        for (d, k) in block.iter_mut().zip(key) {
            *d ^= k;
        }
    }
    for (d, k) in blocks.into_remainder().iter_mut().zip(key) {
        *d ^= k;
    }
}

thread_local! {
    /// Obfuscated copy of the batch being sent; a full GSO batch is ~100 KiB.
    static SEND_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// `quinn::AsyncUdpSocket` wrapper applying Salamander obfuscation transparently to every QUIC packet.
///
/// Built on `quinn_udp::UdpSocketState` like quinn's own socket, so the
/// obfuscated path keeps segmentation offload (one syscall per batch of
/// datagrams, both ways), ECN, the don't-fragment bit that MTU discovery needs,
/// and replies from the address the client actually sent to.
pub struct SalamanderUdpSocket {
    io: Arc<UdpSocket>,
    state: UdpSocketState,
    obfs: Salamander,
}

impl SalamanderUdpSocket {
    pub fn new(io: UdpSocket, obfs: Salamander) -> io::Result<Self> {
        let state = UdpSocketState::new((&io).into())?;
        Ok(Self {
            io: Arc::new(io),
            state,
            obfs,
        })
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
        if transmit.contents.is_empty() {
            return Ok(());
        }
        let seg = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        SEND_SCRATCH.with(|scratch| {
            let mut wire = scratch.borrow_mut();
            self.obfs.obfuscate_segments(transmit.contents, seg, &mut wire);
            let obfuscated = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &wire,
                // Every datagram grew by its salt, so the batch keeps a uniform stride.
                segment_size: transmit.segment_size.map(|s| s + SALAMANDER_SALT_LEN),
                src_ip: transmit.src_ip,
            };
            self.io.try_io(Interest::WRITABLE, || {
                self.state.send((&*self.io).into(), &obfuscated)
            })
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if let Ok(n) = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&*self.io).into(), bufs, meta)
            }) {
                break n;
            }
        };
        // quinn pairs `meta[k]` with `bufs[k]`, so a malformed datagram keeps its
        // slot and is reported as empty (quinn skips a zero-length buffer) rather
        // than shifting later ones away from their metadata.
        for (buf, m) in bufs.iter_mut().zip(meta.iter_mut()).take(n) {
            (m.len, m.stride) = self.obfs.deobfuscate_segments(buf, m.len, m.stride);
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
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

    #[test]
    fn segment_batches_roundtrip() {
        let s = Salamander::new(b"secret-password").unwrap();
        // Three datagrams of 100 bytes and a short last one, as GSO hands them over.
        let plain: Vec<u8> = (0..337u32).map(|i| (i * 7) as u8).collect();
        let mut wire = Vec::new();
        s.obfuscate_segments(&plain, 100, &mut wire);
        assert_eq!(wire.len(), 337 + 4 * 8);
        // Each datagram decodes on its own, as a peer without GRO sees them.
        for (i, dgram) in wire.chunks(108).enumerate() {
            let mut d = dgram.to_vec();
            let n = s.deobfuscate_in_place(&mut d, dgram.len()).unwrap();
            assert_eq!(&d[..n], &plain[i * 100..(i * 100 + n)]);
        }
        // And as one GRO buffer.
        let len = wire.len();
        assert_eq!(s.deobfuscate_segments(&mut wire, len, 108), (337, 100));
        assert_eq!(&wire[..337], &plain[..]);

        // A trailing runt is dropped; a buffer of nothing but runts is empty.
        let mut wire = Vec::new();
        s.obfuscate_segments(&plain[..200], 100, &mut wire);
        wire.extend_from_slice(b"junk");
        let len = wire.len();
        assert_eq!(s.deobfuscate_segments(&mut wire, len, 108), (200, 100));
        assert_eq!(&wire[..200], &plain[..200]);
        assert_eq!(s.deobfuscate_segments(&mut [1, 2, 3, 4], 4, 4).0, 0);
        assert_eq!(s.deobfuscate_segments(&mut [0u8; 8], 8, 8).0, 0);
    }

    /// Malformed datagrams mixed into a batch must not shift later packets away
    /// from the metadata slot quinn reads them through (`meta[k]` <-> `bufs[k]`).
    #[tokio::test]
    async fn junk_datagrams_do_not_misalign_batch() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let sock = SalamanderUdpSocket::new(server, Salamander::new(b"secret-password").unwrap()).unwrap();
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
                // Junk comes back as an empty slot, which quinn skips.
                if meta[k].len > 0 {
                    got.push(storage[k][..meta[k].len].to_vec());
                }
            }
        }
        assert_eq!(got, vec![first, second]);
    }
}

use std::io;

use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub const MAX_ADDRESS_LEN: usize = 2048;
pub const MAX_MESSAGE_LEN: usize = 2048;
pub const MAX_PADDING_LEN: usize = 4096;

const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Generate random ASCII alphanumeric padding in `[min, max)`.
pub fn random_padding(min: usize, max: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let n = rng.gen_range(min..max);
    let mut out = vec![0u8; n];
    for b in &mut out {
        *b = PADDING_CHARS[rng.gen_range(0..PADDING_CHARS.len())];
    }
    out
}

/// Read a QUIC variable-length integer (RFC 9000 §16) from an async reader.
pub async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let first = r.read_u8().await?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let mut val = (first & 0x3f) as u64;
    for _ in 1..len {
        let b = r.read_u8().await?;
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

/// Decode a QUIC variable-length integer from a slice. Returns `(value, consumed)`.
pub fn decode_varint(buf: &[u8]) -> io::Result<(u64, usize)> {
    if buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty varint"));
    }
    let prefix = buf[0] >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short varint"));
    }
    let mut val = (buf[0] & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

/// Encode a QUIC variable-length integer into `out`.
pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

#[inline]
pub fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

/// Read Hysteria2 `TCPRequest` (after the leading `0x401` varint has already been read):
/// `[addr_len: varint][addr: utf8][padding_len: varint][padding]`
pub async fn read_tcp_request<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let addr_len = read_varint(r).await? as usize;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hysteria2 tcp address length",
        ));
    }
    let mut addr_buf = vec![0u8; addr_len];
    r.read_exact(&mut addr_buf).await?;
    let addr = String::from_utf8(addr_buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 address"))?;

    let pad_len = read_varint(r).await? as usize;
    if pad_len > MAX_PADDING_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hysteria2 tcp padding length",
        ));
    }
    if pad_len > 0 {
        let mut sink = [0u8; 512];
        let mut rem = pad_len;
        while rem > 0 {
            let take = rem.min(sink.len());
            r.read_exact(&mut sink[..take]).await?;
            rem -= take;
        }
    }
    Ok(addr)
}

/// Write Hysteria2 `TCPResponse`:
/// `[status: u8 (0=ok, 1=err)][msg_len: varint][msg][pad_len: varint][padding]`
pub async fn write_tcp_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    ok: bool,
    msg: &str,
) -> io::Result<()> {
    let pad = random_padding(128, 1024);
    let mut buf = Vec::with_capacity(1 + 4 + msg.len() + 4 + pad.len());
    buf.push(if ok { 0 } else { 1 });
    encode_varint(msg.len() as u64, &mut buf);
    buf.extend_from_slice(msg.as_bytes());
    encode_varint(pad.len() as u64, &mut buf);
    buf.extend_from_slice(&pad);
    w.write_all(&buf).await
}

/// Encode one UDP payload straight into wire datagrams of at most `max_size`
/// bytes, fragmenting when needed, with a single copy of the payload (the
/// `UdpMessage::fragment` + `serialize` route copies it three times and
/// allocates per fragment). `emit` returns `false` to stop early.
/// Returns `false` if the payload cannot be sent (does not fit in 255 fragments,
/// or `emit` stopped).
pub fn encode_udp_datagrams(
    session_id: u32,
    packet_id: u16,
    addr: &str,
    data: &[u8],
    max_size: usize,
    mut emit: impl FnMut(Vec<u8>) -> bool,
) -> bool {
    let hdr = 4 + 2 + 1 + 1 + varint_len(addr.len() as u64) + addr.len();
    let mut one = |frag_id: u8, frag_count: u8, chunk: &[u8]| {
        let mut out = Vec::with_capacity(hdr + chunk.len());
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.push(frag_id);
        out.push(frag_count);
        encode_varint(addr.len() as u64, &mut out);
        out.extend_from_slice(addr.as_bytes());
        out.extend_from_slice(chunk);
        emit(out)
    };
    if hdr + data.len() <= max_size {
        return one(0, 1, data);
    }
    if max_size <= hdr {
        return false;
    }
    let max_payload = max_size - hdr;
    let total = data.len().div_ceil(max_payload);
    if total > 255 {
        return false;
    }
    for (i, chunk) in data.chunks(max_payload).enumerate() {
        if !one(i as u8, total as u8, chunk) {
            return false;
        }
    }
    true
}

/// Hysteria2 QUIC DATAGRAM UDP message.
#[derive(Debug, Clone)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

impl UdpMessage {
    pub fn header_size(&self) -> usize {
        4 + 2 + 1 + 1 + varint_len(self.addr.len() as u64) + self.addr.len()
    }

    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 9 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short hysteria2 udp message",
            ));
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_count = raw[7];
        let (addr_len_u64, vlen) = decode_varint(&raw[8..])?;
        let addr_len = addr_len_u64 as usize;
        if addr_len == 0 || addr_len > MAX_MESSAGE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid udp address length",
            ));
        }
        let data_off = 8 + vlen + addr_len;
        if raw.len() <= data_off {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "udp message missing payload",
            ));
        }
        let addr = std::str::from_utf8(&raw[8 + vlen..data_off])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid udp addr utf8"))?
            .to_string();
        Ok(Self {
            session_id,
            packet_id,
            frag_id,
            frag_count,
            addr,
            data: raw[data_off..].to_vec(),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_size() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_count);
        encode_varint(self.addr.len() as u64, &mut out);
        out.extend_from_slice(self.addr.as_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Fragment `self` so each resulting serialized datagram fits within `max_size`.
    pub fn fragment(&self, max_size: usize) -> Vec<UdpMessage> {
        let hdr = self.header_size();
        if hdr + self.data.len() <= max_size {
            return vec![self.clone()];
        }
        if max_size <= hdr {
            return Vec::new();
        }
        let max_payload = max_size - hdr;
        let total = self.data.len().div_ceil(max_payload);
        if total > 255 {
            return Vec::new();
        }
        let frag_count = total as u8;
        self.data
            .chunks(max_payload)
            .enumerate()
            .map(|(i, chunk)| UdpMessage {
                session_id: self.session_id,
                packet_id: self.packet_id,
                frag_id: i as u8,
                frag_count,
                addr: self.addr.clone(),
                data: chunk.to_vec(),
            })
            .collect()
    }
}

pub const MAX_UDP_FRAG_COUNT: u8 = 64;
pub const MAX_UDP_ASSEMBLED_SIZE: usize = 65535;

/// Reassembles fragmented Hysteria2 UDP messages for one session (with DoS bounds).
#[derive(Default)]
pub struct Defragger {
    pkt_id: u16,
    frags: Vec<Option<Vec<u8>>>,
    received: u8,
    total_size: usize,
}

impl Defragger {
    pub fn feed(&mut self, msg: UdpMessage) -> Option<UdpMessage> {
        if msg.frag_count <= 1 {
            return Some(msg);
        }
        if msg.frag_id >= msg.frag_count || msg.frag_count > MAX_UDP_FRAG_COUNT {
            return None;
        }
        if msg.packet_id != self.pkt_id || (msg.frag_count as usize) != self.frags.len() {
            self.pkt_id = msg.packet_id;
            self.frags = vec![None; msg.frag_count as usize];
            self.received = 0;
            self.total_size = 0;
        }
        let idx = msg.frag_id as usize;
        if self.frags[idx].is_none() {
            let new_total = self.total_size.saturating_add(msg.data.len());
            if new_total > MAX_UDP_ASSEMBLED_SIZE {
                // Reject oversized fragment bomb and clear state
                self.frags.clear();
                self.received = 0;
                self.total_size = 0;
                return None;
            }
            self.total_size = new_total;
            self.frags[idx] = Some(msg.data);
            self.received += 1;
            if (self.received as usize) == self.frags.len() {
                let mut assembled = Vec::with_capacity(self.total_size);
                for f in self.frags.drain(..) {
                    if let Some(chunk) = f {
                        assembled.extend_from_slice(&chunk);
                    }
                }
                self.received = 0;
                self.total_size = 0;
                return Some(UdpMessage {
                    session_id: msg.session_id,
                    packet_id: msg.packet_id,
                    frag_id: 0,
                    frag_count: 1,
                    addr: msg.addr,
                    data: assembled,
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_frag_and_defrag_roundtrip() {
        let orig = UdpMessage {
            session_id: 7,
            packet_id: 99,
            frag_id: 0,
            frag_count: 1,
            addr: "8.8.8.8:53".to_string(),
            data: vec![0xab; 2500],
        };
        let frags = orig.fragment(1000);
        assert_eq!(frags.len(), 3);
        let mut df = Defragger::default();
        assert!(df.feed(UdpMessage::parse(&frags[2].serialize()).unwrap()).is_none());
        assert!(df.feed(UdpMessage::parse(&frags[0].serialize()).unwrap()).is_none());
        let out = df.feed(UdpMessage::parse(&frags[1].serialize()).unwrap()).unwrap();
        assert_eq!(out.data, orig.data);
        assert_eq!(out.addr, "8.8.8.8:53");
        assert_eq!(out.session_id, 7);
    }

    #[test]
    fn defragger_rejects_excessive_frag_count_and_oversized_bomb() {
        let mut df = Defragger::default();
        // frag_count > 64 rejected
        let bad = UdpMessage {
            session_id: 1,
            packet_id: 1,
            frag_id: 0,
            frag_count: 100,
            addr: "1.1.1.1:53".to_string(),
            data: vec![1; 100],
        };
        assert!(df.feed(bad).is_none());

        // Oversized total (>65535B) cleared and rejected
        for i in 0..60u8 {
            let m = UdpMessage {
                session_id: 1,
                packet_id: 2,
                frag_id: i,
                frag_count: 60,
                addr: "1.1.1.1:53".to_string(),
                data: vec![0xaa; 1200],
            };
            assert!(df.feed(m).is_none());
        }
    }

    #[test]
    fn direct_encoding_matches_fragment_then_serialize() {
        let addr = "[2001:db8::1]:443";
        for (len, max) in [(10usize, 1150usize), (1100, 1150), (1200, 1150), (5000, 300), (9000, 256)] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let msg = UdpMessage {
                session_id: 0xdead_beef,
                packet_id: 77,
                frag_id: 0,
                frag_count: 1,
                addr: addr.to_string(),
                data: data.clone(),
            };
            let want: Vec<Vec<u8>> = msg.fragment(max).iter().map(|f| f.serialize()).collect();
            let mut got = Vec::new();
            let ok = encode_udp_datagrams(0xdead_beef, 77, addr, &data, max, |d| {
                got.push(d);
                true
            });
            assert!(ok && !want.is_empty());
            assert_eq!(got, want, "len={len} max={max}");
            assert!(got.iter().all(|d| d.len() <= max));
        }
        // Does not fit in 255 fragments, or no room for payload at all.
        assert!(!encode_udp_datagrams(1, 1, addr, &[0u8; 70_000], 64, |_| true));
        assert!(!encode_udp_datagrams(1, 1, addr, &[0u8; 100], 10, |_| true));
    }
}

//! SNI of a QUIC connection, read from the client's Initial packets.
//!
//! Initial packets are encrypted with keys derived from the connection ID the
//! client picked (RFC 9001 §5.2), so anyone on the path can read the TLS
//! ClientHello they carry. A post-quantum ClientHello (Chrome, Firefox) is
//! larger than one packet: its CRYPTO frames span two or more Initial packets,
//! possibly out of order, so they are reassembled by offset.

use rustls::quic::{Keys, Version};
use rustls::Side;

use r2bx_common::sniffer::client_hello_sni;

/// Largest ClientHello reassembled; anything bigger is not worth holding for.
const MAX_HELLO: usize = 16 * 1024;
/// Initial packets looked at before giving up on a flow.
pub const MAX_PACKETS: usize = 6;

const VERSION_1: u32 = 0x0000_0001;
const VERSION_2: u32 = 0x6b33_43cf;

/// What the datagrams of a flow fed so far say.
#[derive(Debug, PartialEq, Eq)]
pub enum QuicSniff {
    /// The ClientHello is complete (or far enough along) and names this host.
    Sni(String),
    /// A ClientHello is being reassembled; more Initial packets are needed.
    NeedMore,
    /// Not a client Initial, undecryptable, or a ClientHello without SNI.
    Unknown,
}

/// ClientHello reassembly for one QUIC flow.
#[derive(Default)]
pub struct QuicHello {
    /// CRYPTO frame data by stream offset, as received.
    chunks: Vec<(usize, Vec<u8>)>,
    packets: usize,
}

impl QuicHello {
    /// Whether `datagram` starts with a QUIC v1/v2 Initial packet (long header).
    pub fn is_initial(datagram: &[u8]) -> bool {
        initial_version(datagram).is_some()
    }

    /// Feed one client datagram of the flow.
    pub fn feed(&mut self, datagram: &[u8]) -> QuicSniff {
        self.packets += 1;
        if self.packets > MAX_PACKETS {
            return QuicSniff::Unknown;
        }
        let mut rest = datagram;
        let mut any = false;
        // A datagram may coalesce several long-header packets.
        while let Some((version, len)) = long_packet(rest) {
            let (pkt, tail) = rest.split_at(len);
            if let Some(v) = version
                && decrypt_initial(pkt, v, &mut self.chunks).is_some()
            {
                any = true;
            }
            rest = tail;
        }
        if !any {
            return if self.chunks.is_empty() { QuicSniff::Unknown } else { QuicSniff::NeedMore };
        }
        self.verdict()
    }

    fn verdict(&mut self) -> QuicSniff {
        let hello = self.contiguous();
        if hello.len() < 4 || hello[0] != 0x01 {
            return if hello.is_empty() { QuicSniff::NeedMore } else { QuicSniff::Unknown };
        }
        let total = 4 + (usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]));
        // The SNI may sit in the first part already (extension order varies).
        if let Some(sni) = client_hello_sni(&hello) {
            return QuicSniff::Sni(sni);
        }
        if hello.len() >= total || total > MAX_HELLO {
            QuicSniff::Unknown
        } else {
            QuicSniff::NeedMore
        }
    }

    /// CRYPTO bytes from offset 0 up to the first gap.
    fn contiguous(&mut self) -> Vec<u8> {
        self.chunks.sort_by_key(|c| c.0);
        let mut out: Vec<u8> = Vec::new();
        for (off, data) in &self.chunks {
            if *off > out.len() {
                break;
            }
            let end = off + data.len();
            if end > out.len() {
                out.extend_from_slice(&data[out.len() - off..]);
            }
        }
        out
    }
}

/// QUIC version of the Initial packet `d` starts with.
fn initial_version(d: &[u8]) -> Option<Version> {
    if d.len() < 7 || d[0] & 0x80 == 0 {
        return None;
    }
    let (version, initial_type) = match u32::from_be_bytes([d[1], d[2], d[3], d[4]]) {
        VERSION_1 => (Version::V1, 0),
        VERSION_2 => (Version::V2, 1),
        _ => return None,
    };
    ((d[0] >> 4) & 0x03 == initial_type).then_some(version)
}

/// The long-header packet at the start of `d`: its version if it is an
/// Initial, and its length. `None` for a short header, Retry, version
/// negotiation or a malformed header.
fn long_packet(d: &[u8]) -> Option<(Option<Version>, usize)> {
    if d.len() < 7 || d[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
    let ty = (d[0] >> 4) & 0x03;
    let retry = match version {
        VERSION_1 => ty == 3,
        VERSION_2 => ty == 0,
        _ => return None,
    };
    if retry {
        return None;
    }
    let initial = initial_version(d);
    let mut pos = 5;
    let dcid_len = *d.get(pos)? as usize;
    pos += 1 + dcid_len;
    let scid_len = *d.get(pos)? as usize;
    pos += 1 + scid_len;
    if initial.is_some() {
        let (token_len, n) = varint(d.get(pos..)?)?;
        pos = pos.checked_add(n)?.checked_add(usize::try_from(token_len).ok()?)?;
    }
    let (len, n) = varint(d.get(pos..)?)?;
    let end = pos.checked_add(n)?.checked_add(usize::try_from(len).ok()?)?;
    (end <= d.len()).then_some((initial, end))
}

/// Decrypt the client Initial packet `pkt` and collect its CRYPTO frames.
fn decrypt_initial(pkt: &[u8], version: Version, chunks: &mut Vec<(usize, Vec<u8>)>) -> Option<()> {
    let dcid_len = *pkt.get(5)? as usize;
    if dcid_len > 20 {
        return None;
    }
    let dcid = pkt.get(6..6 + dcid_len)?;
    let mut pos = 6 + dcid_len;
    let scid_len = *pkt.get(pos)? as usize;
    pos += 1 + scid_len;
    let (token_len, n) = varint(pkt.get(pos..)?)?;
    pos += n + usize::try_from(token_len).ok()?;
    let (_, n) = varint(pkt.get(pos..)?)?;
    let pn_offset = pos + n;

    let (suite, quic) = initial_suite()?;
    let keys = Keys::initial(version, suite, quic, dcid, Side::Server);
    let hp = &keys.remote.header;
    let sample = pkt.get(pn_offset + 4..pn_offset + 4 + hp.sample_len())?;

    let mut buf = pkt.to_vec();
    let (head, body) = buf.split_at_mut(pn_offset);
    let pn_area = body.get_mut(..4)?;
    hp.decrypt_in_place(sample, &mut head[0], pn_area).ok()?;
    let pn_len = usize::from(head[0] & 0x03) + 1;
    let pn = buf[pn_offset..pn_offset + pn_len]
        .iter()
        .fold(0u64, |acc, &b| acc << 8 | u64::from(b));
    let (header, payload) = buf.split_at_mut(pn_offset + pn_len);
    let plain = keys.remote.packet.decrypt_in_place(pn, header, payload).ok()?;
    collect_crypto(plain, chunks)
}

fn initial_suite() -> Option<(&'static rustls::Tls13CipherSuite, &'static dyn rustls::quic::Algorithm)> {
    match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(s) => Some((s, s.quic?)),
        _ => None,
    }
}

/// CRYPTO frames of a decrypted Initial payload. PADDING, PING and ACK are
/// skipped; any other frame ends the scan (none carries handshake data).
fn collect_crypto(mut p: &[u8], chunks: &mut Vec<(usize, Vec<u8>)>) -> Option<()> {
    while let Some(&ty) = p.first() {
        match ty {
            0x00 | 0x01 => p = &p[1..],
            0x02 | 0x03 => {
                // Largest, delay, range count, first range, then a gap and a
                // length per further range.
                let mut q = &p[1..];
                let mut fields = 4;
                let mut i = 0;
                while i < fields {
                    let (v, n) = varint(q)?;
                    if i == 2 {
                        fields += usize::try_from(v.checked_mul(2)?).ok()?;
                    }
                    q = &q[n..];
                    i += 1;
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        let (_, n) = varint(q)?;
                        q = &q[n..];
                    }
                }
                p = q;
            }
            0x06 => {
                let (off, n1) = varint(&p[1..])?;
                let (len, n2) = varint(&p[1 + n1..])?;
                let start = 1 + n1 + n2;
                let len = usize::try_from(len).ok()?;
                let off = usize::try_from(off).ok()?;
                let data = p.get(start..start + len)?;
                if off + len <= MAX_HELLO {
                    let held: usize = chunks.iter().map(|c| c.1.len()).sum();
                    if held + len <= MAX_HELLO {
                        chunks.push((off, data.to_vec()));
                    }
                }
                p = &p[start + len..];
            }
            _ => break,
        }
    }
    Some(())
}

/// QUIC variable-length integer: (value, bytes used).
fn varint(d: &[u8]) -> Option<(u64, usize)> {
    let first = *d.first()?;
    let len = 1usize << (first >> 6);
    let bytes = d.get(..len)?;
    let mut v = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        v = v << 8 | u64::from(b);
    }
    Some((v, len))
}

#[cfg(test)]
/// The first datagrams a real QUIC client (quinn) sends for `sni`, with
/// `alpn_count` ALPN entries to grow the ClientHello. With none, only X25519 is
/// offered so the ClientHello fits one packet (the post-quantum key share of
/// the default provider makes it span two, as Chrome's does).
pub(crate) async fn test_client_initials(sni: &str, alpn_count: usize) -> Vec<Vec<u8>> {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = sink.local_addr().unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if alpn_count == 0 {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    tls.alpn_protocols = (0..alpn_count).map(|i| format!("proto-{i:04}-padding-padding").into_bytes()).collect();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(crypto)));
    let _conn = ep.connect(target, sni).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    // The first flight: every datagram that arrives within a short window.
    while let Ok(Ok((n, _))) =
        tokio::time::timeout(std::time::Duration::from_millis(150), sink.recv_from(&mut buf)).await
    {
        out.push(buf[..n].to_vec());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sni_from_one_initial_packet() {
        let dgrams = test_client_initials("www.example.com", 0).await;
        assert!(QuicHello::is_initial(&dgrams[0]));
        let mut h = QuicHello::default();
        assert_eq!(h.feed(&dgrams[0]), QuicSniff::Sni("www.example.com".into()));
    }

    #[tokio::test]
    async fn sni_from_a_client_hello_split_across_packets() {
        let dgrams = test_client_initials("gemini.google.com", 120).await;
        assert!(dgrams.len() >= 2, "ClientHello should need several packets");
        let mut h = QuicHello::default();
        let mut verdicts = Vec::new();
        for d in &dgrams {
            let v = h.feed(d);
            let done = v != QuicSniff::NeedMore;
            verdicts.push(v);
            if done {
                break;
            }
        }
        assert_eq!(verdicts.last(), Some(&QuicSniff::Sni("gemini.google.com".into())));
    }

    /// ClientHello whose SNI extension comes after `pad` bytes of padding.
    fn client_hello(sni: &str, pad: usize) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0015u16.to_be_bytes());
        ext.extend_from_slice(&(pad as u16).to_be_bytes());
        ext.extend(std::iter::repeat_n(0u8, pad));
        let name = sni.as_bytes();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
        ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn sni_in_a_later_packet_waits_for_it() {
        let hello = client_hello("late.example.org", 1500);
        let (a, b) = hello.split_at(1100);
        let mut h = QuicHello::default();
        h.chunks.push((0, a.to_vec()));
        assert_eq!(h.verdict(), QuicSniff::NeedMore);
        h.chunks.push((1100, b.to_vec()));
        assert_eq!(h.verdict(), QuicSniff::Sni("late.example.org".into()));
        // A gap (middle missing) is not read past.
        let mut h = QuicHello::default();
        h.chunks.push((0, hello[..500].to_vec()));
        h.chunks.push((1200, hello[1200..].to_vec()));
        assert_eq!(h.verdict(), QuicSniff::NeedMore);
        // Complete without SNI: give up instead of waiting.
        let mut no_sni = client_hello("x", 100);
        no_sni.truncate(no_sni.len() - 10);
        let body_len = no_sni.len() - 4;
        no_sni[2] = (body_len >> 8) as u8;
        no_sni[3] = body_len as u8;
        let mut h = QuicHello::default();
        h.chunks.push((0, no_sni));
        assert_eq!(h.verdict(), QuicSniff::Unknown);
    }

    #[tokio::test]
    async fn packets_out_of_order_still_reassemble() {
        let dgrams = test_client_initials("video.example.net", 120).await;
        let mut h = QuicHello::default();
        let mut last = QuicSniff::NeedMore;
        for d in dgrams.iter().rev() {
            last = h.feed(d);
            if last != QuicSniff::NeedMore {
                break;
            }
        }
        assert_eq!(last, QuicSniff::Sni("video.example.net".into()));
    }

    #[test]
    fn not_quic() {
        let mut h = QuicHello::default();
        assert!(!QuicHello::is_initial(b"\x01\x02\x03\x04\x05\x06\x07\x08"));
        assert_eq!(h.feed(b"\x40short header packet ....."), QuicSniff::Unknown);
        // Long header, wrong version.
        let mut junk = vec![0xc0, 0, 0, 0, 9, 8];
        junk.extend_from_slice(&[0u8; 1200]);
        assert_eq!(h.feed(&junk), QuicSniff::Unknown);
        // Right version, garbage payload: fails to decrypt.
        let mut bad = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0xd0];
        bad.extend_from_slice(&[0x5au8; 1200]);
        assert_eq!(QuicHello::default().feed(&bad), QuicSniff::Unknown);
    }

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x25]), Some((37, 1)));
        assert_eq!(varint(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494_878_333, 4)));
        assert_eq!(varint(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]), Some((151_288_809_941_952_652, 8)));
        assert_eq!(varint(&[0x7b]), None);
    }
}

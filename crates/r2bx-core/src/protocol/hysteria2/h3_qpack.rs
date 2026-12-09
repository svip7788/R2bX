use std::collections::HashMap;
use std::io;
use std::sync::OnceLock;

use crate::protocol::hysteria2::wire::{decode_varint, encode_varint};

pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_SETTINGS: u64 = 0x04;

pub const H3_STREAM_CONTROL: u64 = 0x00;
pub const H3_STREAM_QPACK_ENCODER: u64 = 0x02;
pub const H3_STREAM_QPACK_DECODER: u64 = 0x03;

/// Build a server HTTP/3 control stream preface (`stream_type=0x00`, `SETTINGS` with
/// `QPACK_MAX_TABLE_CAPACITY=0`).
/// IMPORTANT: Do NOT set `SETTINGS_H3_DATAGRAM (0x33) = 1`! Hysteria2 uses raw QUIC DATAGRAM
/// frames (RFC 9221), NOT HTTP/3 Datagrams (RFC 9297); advertising `SETTINGS_H3_DATAGRAM=1`
/// causes `quic-go/http3` clients to spawn an H3 datagram reader that steals Hysteria2 UDP packets!
pub fn build_server_settings_stream() -> Vec<u8> {
    let mut settings_payload = Vec::new();
    // SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01) = 0
    encode_varint(0x01, &mut settings_payload);
    encode_varint(0, &mut settings_payload);

    let mut out = Vec::with_capacity(16);
    encode_varint(H3_STREAM_CONTROL, &mut out);
    encode_varint(H3_FRAME_SETTINGS, &mut out);
    encode_varint(settings_payload.len() as u64, &mut out);
    out.extend_from_slice(&settings_payload);
    out
}

/// Encode an HTTP/3 `HEADERS` frame using QPACK static/literal encoding (Required Insert Count = 0).
pub fn encode_h3_response_headers(status: u16, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::with_capacity(256);
    // QPACK Header Block Prefix: Required Insert Count = 0, Delta Base = 0
    block.push(0x00);
    block.push(0x00);

    // :status
    match status {
        200 => block.push(0x80 | 0x40 | 25), // Indexed static #25 (:status 200)
        404 => block.push(0x80 | 0x40 | 27), // Indexed static #27 (:status 404)
        _ => {
            // Literal Field Line with Name Reference (static #24 :status): 01NTxxxx, T=1 -> 0x50 | index
            // index 24 >= 15 => 0x5f, then 24 - 15 = 9
            block.push(0x5f);
            block.push(9);
            let s = status.to_string();
            encode_qpack_str_plain(s.as_bytes(), &mut block);
        }
    }

    for &(name, val) in headers {
        // Literal Field Line with Literal Name: 001 N H NameLen(3-bit prefix)
        let lower = name.to_ascii_lowercase();
        encode_prefixed_int(0x20, 3, lower.len() as u64, &mut block);
        block.extend_from_slice(lower.as_bytes());
        encode_qpack_str_plain(val.as_bytes(), &mut block);
    }

    let mut frame = Vec::with_capacity(block.len() + 8);
    encode_varint(H3_FRAME_HEADERS, &mut frame);
    encode_varint(block.len() as u64, &mut frame);
    frame.extend_from_slice(&block);
    frame
}

/// Encode an HTTP/3 `HEADERS` frame for a client request (used in E2E tests).
pub fn encode_h3_request_headers(
    method: &str,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Vec<u8> {
    let mut block = Vec::with_capacity(256);
    block.push(0x00);
    block.push(0x00);

    let mut all: Vec<(&str, &str)> = vec![
        (":method", method),
        (":scheme", scheme),
        (":authority", authority),
        (":path", path),
    ];
    all.extend_from_slice(headers);

    for (name, val) in all {
        let lower = name.to_ascii_lowercase();
        encode_prefixed_int(0x20, 3, lower.len() as u64, &mut block);
        block.extend_from_slice(lower.as_bytes());
        encode_qpack_str_plain(val.as_bytes(), &mut block);
    }

    let mut frame = Vec::with_capacity(block.len() + 8);
    encode_varint(H3_FRAME_HEADERS, &mut frame);
    encode_varint(block.len() as u64, &mut frame);
    frame.extend_from_slice(&block);
    frame
}

/// Encode an HTTP/3 `DATA` frame.
pub fn encode_h3_data(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 8);
    encode_varint(H3_FRAME_DATA, &mut out);
    encode_varint(body.len() as u64, &mut out);
    out.extend_from_slice(body);
    out
}

/// Decode a QPACK field section (RFC 9204) with `Required Insert Count == 0` into lowercase header map.
pub fn decode_qpack_headers(block: &[u8]) -> io::Result<HashMap<String, String>> {
    let mut pos = 0usize;
    let (ric, n1) = decode_prefixed_int(block, pos, 8)?;
    pos += n1;
    let (_delta_base, n2) = decode_prefixed_int(block, pos, 7)?;
    pos += n2;
    if ric != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dynamic QPACK table not supported (RIC != 0)",
        ));
    }

    let mut out = HashMap::new();
    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // 1 T Index(6): Indexed Field Line
            let is_static = (b & 0x40) != 0;
            let (idx, n) = decode_prefixed_int(block, pos, 6)?;
            pos += n;
            if is_static {
                if let Some(&(k, v)) = QPACK_STATIC.get(idx as usize) {
                    out.insert(k.to_string(), v.to_string());
                }
            }
        } else if (b & 0xc0) == 0x40 {
            // 0 1 N T NameIndex(4): Literal Field Line with Name Reference
            let is_static = (b & 0x10) != 0;
            let (idx, n) = decode_prefixed_int(block, pos, 4)?;
            pos += n;
            let (val, vn) = decode_qpack_str(block, pos)?;
            pos += vn;
            if is_static {
                if let Some(&(k, _)) = QPACK_STATIC.get(idx as usize) {
                    out.insert(k.to_string(), val);
                }
            }
        } else if (b & 0xe0) == 0x20 {
            // 0 0 1 N H NameLen(3): Literal Field Line with Literal Name
            let huff = (b & 0x08) != 0;
            let (name_len, n) = decode_prefixed_int(block, pos, 3)?;
            pos += n;
            let name_len = name_len as usize;
            if pos + name_len > block.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short qpack name"));
            }
            let raw_name = &block[pos..pos + name_len];
            pos += name_len;
            let name = if huff {
                String::from_utf8(huffman_decode(raw_name)?)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad utf8 name"))?
            } else {
                String::from_utf8_lossy(raw_name).into_owned()
            };
            let (val, vn) = decode_qpack_str(block, pos)?;
            pos += vn;
            out.insert(name.to_ascii_lowercase(), val);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported QPACK instruction 0x{b:02x}"),
            ));
        }
    }
    Ok(out)
}

/// Parse an HTTP/3 `HEADERS` frame from a raw frame buffer (used in tests).
pub fn decode_h3_headers_frame(buf: &[u8]) -> io::Result<HashMap<String, String>> {
    let (ft, n1) = decode_varint(buf)?;
    if ft != H3_FRAME_HEADERS {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not HEADERS frame"));
    }
    let (len, n2) = decode_varint(&buf[n1..])?;
    let start = n1 + n2;
    let end = start + (len as usize);
    if end > buf.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated HEADERS frame"));
    }
    decode_qpack_headers(&buf[start..end])
}

fn encode_qpack_str_plain(s: &[u8], out: &mut Vec<u8>) {
    encode_prefixed_int(0x00, 7, s.len() as u64, out);
    out.extend_from_slice(s);
}

fn encode_prefixed_int(first_mask: u8, prefix_bits: u8, mut val: u64, out: &mut Vec<u8>) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn decode_prefixed_int(buf: &[u8], pos: usize, prefix_bits: u8) -> io::Result<(u64, usize)> {
    if pos >= buf.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty prefixed int"));
    }
    let max_prefix = (1u64 << prefix_bits) - 1;
    let mut val = (buf[pos] as u64) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut m = 0u32;
    let mut consumed = 1usize;
    loop {
        if pos + consumed >= buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated prefixed int"));
        }
        let b = buf[pos + consumed];
        consumed += 1;
        val = val
            .checked_add(((b & 0x7f) as u64).checked_shl(m).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "prefixed int overflow")
            })?)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "prefixed int overflow"))?;
        if (b & 0x80) == 0 {
            return Ok((val, consumed));
        }
        m += 7;
        if m > 56 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "prefixed int too big"));
        }
    }
}

fn decode_qpack_str(buf: &[u8], pos: usize) -> io::Result<(String, usize)> {
    if pos >= buf.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty qpack str"));
    }
    let huff = (buf[pos] & 0x80) != 0;
    let (len, n) = decode_prefixed_int(buf, pos, 7)?;
    let len = len as usize;
    let start = pos + n;
    let end = start + len;
    if end > buf.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated qpack str"));
    }
    let raw = &buf[start..end];
    let s = if huff {
        String::from_utf8(huffman_decode(raw)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 huffman str"))?
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    Ok((s, n + len))
}

// RFC 7541 Appendix B Huffman codes
const HUFF_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFF_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

struct HuffNode {
    children: [u16; 2],
    sym: i16,
}

fn huff_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode {
            children: [0, 0],
            sym: -1,
        }];
        for sym in 0..256usize {
            let code = HUFF_CODES[sym];
            let len = HUFF_LENS[sym];
            let mut cur = 0usize;
            for bit_idx in (0..len).rev() {
                let bit = ((code >> bit_idx) & 1) as usize;
                let next = nodes[cur].children[bit] as usize;
                if next == 0 {
                    let new_idx = nodes.len() as u16;
                    nodes.push(HuffNode {
                        children: [0, 0],
                        sym: -1,
                    });
                    nodes[cur].children[bit] = new_idx;
                    cur = new_idx as usize;
                } else {
                    cur = next;
                }
            }
            nodes[cur].sym = sym as i16;
        }
        nodes
    })
}

pub fn huffman_decode(input: &[u8]) -> io::Result<Vec<u8>> {
    let trie = huff_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut cur = 0usize;
    let mut pad_bits = 0usize;
    let mut pad_all_ones = true;

    for &byte in input {
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as usize;
            let next = trie[cur].children[bit] as usize;
            if next == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid huffman code"));
            }
            cur = next;
            pad_bits += 1;
            if bit == 0 {
                pad_all_ones = false;
            }
            if trie[cur].sym >= 0 {
                out.push(trie[cur].sym as u8);
                cur = 0;
                pad_bits = 0;
                pad_all_ones = true;
            }
        }
    }
    if pad_bits > 7 || (pad_bits > 0 && !pad_all_ones) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid huffman padding",
        ));
    }
    Ok(out)
}

// RFC 9204 Appendix A QPACK Static Table (99 entries)
const QPACK_STATIC: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_encode_decode_hysteria2_auth() {
        let frame = encode_h3_request_headers(
            "POST",
            "https",
            "hysteria",
            "/auth",
            &[
                ("Hysteria-Auth", "11111111-2222-3333-4444-555555555555"),
                ("Hysteria-CC-RX", "12500000"),
            ],
        );
        let decoded = decode_h3_headers_frame(&frame).unwrap();
        assert_eq!(decoded.get(":method").map(String::as_str), Some("POST"));
        assert_eq!(decoded.get(":authority").map(String::as_str), Some("hysteria"));
        assert_eq!(decoded.get(":path").map(String::as_str), Some("/auth"));
        assert_eq!(
            decoded.get("hysteria-auth").map(String::as_str),
            Some("11111111-2222-3333-4444-555555555555")
        );

        let resp = encode_h3_response_headers(
            233,
            &[
                ("hysteria-udp", "true"),
                ("hysteria-cc-rx", "25000000"),
            ],
        );
        let resp_dec = decode_h3_headers_frame(&resp).unwrap();
        assert_eq!(resp_dec.get(":status").map(String::as_str), Some("233"));
        assert_eq!(resp_dec.get("hysteria-udp").map(String::as_str), Some("true"));
    }

    #[test]
    fn huffman_decodes_known_http_strings() {
        // RFC 7541 Appendix C.4.1: "www.example.com" -> f1e3 c2e5 f23a 6ba0 ab90 f4ff
        let encoded = hex::decode("f1e3c2e5f23a6ba0ab90f4ff").unwrap();
        let decoded = huffman_decode(&encoded).unwrap();
        assert_eq!(decoded, b"www.example.com");
    }
}

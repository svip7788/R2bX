/// Zero-copy first-packet protocol & domain sniffer (TLS SNI, HTTP Host, BitTorrent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: &'static str,
    pub domain: Option<String>,
}

/// Sniff TCP payload in place without allocating extra buffers.
pub fn sniff_tcp(data: &[u8]) -> Option<SniffResult> {
    if data.is_empty() {
        return None;
    }
    if is_bittorrent_tcp(data) {
        return Some(SniffResult {
            protocol: "bittorrent",
            domain: None,
        });
    }
    if let Some(sni) = sniff_tls_sni(data) {
        return Some(SniffResult {
            protocol: "tls",
            domain: Some(sni),
        });
    }
    if let Some(host) = sniff_http_host(data) {
        return Some(SniffResult {
            protocol: "http",
            domain: Some(host),
        });
    }
    None
}

/// Sniff UDP payload for BitTorrent DHT / uTP hints.
pub fn sniff_udp(data: &[u8]) -> Option<SniffResult> {
    if is_bittorrent_dht(data) {
        return Some(SniffResult {
            protocol: "bittorrent",
            domain: None,
        });
    }
    None
}

fn is_bittorrent_tcp(data: &[u8]) -> bool {
    data.len() >= 20 && data[0] == 19 && &data[1..20] == b"BitTorrent protocol"
}

fn is_bittorrent_dht(data: &[u8]) -> bool {
    // Standard bencoded KRPC message: `d1:ad2:id20:...` or `d1:q` / `d1:r` / `d1:y1:`
    data.len() >= 16
        && data[0] == b'd'
        && data.windows(5).any(|w| w == b"1:y1:")
        && (data.windows(4).any(|w| w == b"1:ad")
            || data.windows(4).any(|w| w == b"1:rd")
            || data.windows(4).any(|w| w == b"1:q"))
}

/// Extract SNI from a TLS ClientHello record.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: 0x16 (Handshake), version 0x03 0x00..=0x04, 2B length
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload = data.get(5..data.len().min(5 + rec_len))?;
    // Handshake header: 0x01 (ClientHello), 3B length
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let mut pos = 4;
    // client_version (2) + random (32)
    pos += 34;
    if pos >= payload.len() {
        return None;
    }
    // session_id
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return None;
    }
    // cipher_suites
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > payload.len() {
        return None;
    }
    // compression_methods
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return None;
    }
    // extensions
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(payload.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let sni_data = &payload[pos..pos + ext_len];
            if sni_data.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni_data[0], sni_data[1]]) as usize;
            let mut sp = 2;
            let send = (2 + list_len).min(sni_data.len());
            while sp + 3 <= send {
                let name_type = sni_data[sp];
                let name_len = u16::from_be_bytes([sni_data[sp + 1], sni_data[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > send {
                    break;
                }
                if name_type == 0 {
                    let s = std::str::from_utf8(&sni_data[sp..sp + name_len]).ok()?;
                    return Some(s.to_ascii_lowercase());
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(&data[..data.len().min(4096)]).ok()?;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v.trim();
                let host = if let Some(h) = host.strip_prefix('[') {
                    h.split(']').next().unwrap_or(host)
                } else {
                    host.split(':').next().unwrap_or(host)
                };
                if !host.is_empty() {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_http_and_bt() {
        let r = sniff_tcp(b"GET / HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n").unwrap();
        assert_eq!(r.protocol, "http");
        assert_eq!(r.domain.as_deref(), Some("example.com"));

        let bt = b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(sniff_tcp(bt).unwrap().protocol, "bittorrent");
    }
}

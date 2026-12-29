//! Zero-allocation-friendly ClickHouse `RowBinary` encoder.
//!
//! ClickHouse `RowBinary` wire types:
//! - `DateTime64(3)` -> little-endian `i64` (UTC ms)
//! - `UInt16/32/64`  -> little-endian unsigned ints
//! - `Enum8`         -> single byte (`i8`/`u8`)
//! - `IPv6`          -> 16 bytes in network (big-endian) order
//! - `String` / `LowCardinality(String)` -> unsigned LEB128 length + raw UTF-8 bytes

use std::net::IpAddr;

use anyhow::{Context, Result};
use r2bx_common::audit_proto::{to_clickhouse_ipv6, AuditRecord};

#[derive(Debug, Clone)]
pub struct AnomalyRow {
    pub detected_at_ms: i64,
    pub rule: &'static str,
    pub site: String,
    pub node_id: u32,
    pub uid: u32,
    pub client_ip: Option<IpAddr>,
    pub target_ip: Option<IpAddr>,
    pub host: String,
    pub port: u16,
    pub metric_val: u64,
    pub window_sec: u16,
    pub detail: String,
}

#[inline]
fn write_varuint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

#[inline]
fn write_str(s: &str, out: &mut Vec<u8>) {
    write_varuint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

/// Encode `AuditRecord` slice into ClickHouse `access_logs` `RowBinary` format.
pub fn encode_access_logs(records: &[AuditRecord], out: &mut Vec<u8>) {
    out.reserve(records.len().saturating_mul(96));
    for r in records {
        out.extend_from_slice(&r.started_at_ms.to_le_bytes());
        out.extend_from_slice(&r.duration_ms.to_le_bytes());
        write_str(&r.site, out);
        out.extend_from_slice(&r.node_id.to_le_bytes());
        out.extend_from_slice(&r.uid.to_le_bytes());
        out.extend_from_slice(&to_clickhouse_ipv6(Some(r.client_ip)).octets());
        out.push(r.net);
        write_str(&r.proto, out);
        write_str(&r.host, out);
        out.extend_from_slice(&r.port.to_le_bytes());
        out.extend_from_slice(&to_clickhouse_ipv6(r.target_ip).octets());
        out.extend_from_slice(&r.up.to_le_bytes());
        out.extend_from_slice(&r.down.to_le_bytes());
        out.extend_from_slice(&r.conns.max(1).to_le_bytes());
        out.push(r.out);
    }
}

pub fn encode_access_logs_zstd(records: &[AuditRecord]) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    encode_access_logs(records, &mut raw);
    zstd::bulk::compress(&raw, 1).context("zstd compress RowBinary access_logs")
}

/// Encode `AnomalyRow` slice into ClickHouse `anomalies` `RowBinary` format.
pub fn encode_anomalies_zstd(rows: &[AnomalyRow]) -> Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(rows.len().saturating_mul(128));
    for a in rows {
        raw.extend_from_slice(&a.detected_at_ms.to_le_bytes());
        write_str(a.rule, &mut raw);
        write_str(&a.site, &mut raw);
        raw.extend_from_slice(&a.node_id.to_le_bytes());
        raw.extend_from_slice(&a.uid.to_le_bytes());
        raw.extend_from_slice(&to_clickhouse_ipv6(a.client_ip).octets());
        raw.extend_from_slice(&to_clickhouse_ipv6(a.target_ip).octets());
        write_str(&a.host, &mut raw);
        raw.extend_from_slice(&a.port.to_le_bytes());
        raw.extend_from_slice(&a.metric_val.to_le_bytes());
        raw.extend_from_slice(&a.window_sec.to_le_bytes());
        write_str(&a.detail, &mut raw);
    }
    zstd::bulk::compress(&raw, 1).context("zstd compress RowBinary anomalies")
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2bx_common::audit_proto::{NET_TCP, OUT_DIRECT};
    use std::sync::Arc;

    #[test]
    fn rowbinary_layout_matches_clickhouse_types() {
        let rec = AuditRecord {
            kind: r2bx_common::audit_proto::RecordKind::Legacy,
            started_at_ms: 1_700_000_000_123,
            duration_ms: 42,
            site: Arc::from("https://a.test"),
            node_id: 2,
            uid: 152250,
            client_ip: "39.144.156.103".parse().unwrap(),
            net: NET_TCP,
            proto: Arc::from("tls"),
            host: "cp.cloudflare.com".into(),
            port: 443,
            target_ip: Some("104.16.132.229".parse().unwrap()),
            up: 467,
            down: 1024,
            conns: 1,
            out: OUT_DIRECT,
        };
        let mut buf = Vec::new();
        encode_access_logs(&[rec], &mut buf);

        // Verify exact offsets
        assert_eq!(
            i64::from_le_bytes(buf[0..8].try_into().unwrap()),
            1_700_000_000_123
        );
        assert_eq!(u32::from_le_bytes(buf[8..12].try_into().unwrap()), 42);
        assert_eq!(buf[12], 14); // len("https://a.test")
        assert_eq!(&buf[13..27], b"https://a.test");
        assert_eq!(u32::from_le_bytes(buf[27..31].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(buf[31..35].try_into().unwrap()), 152250);
        // client_ip IPv4-mapped IPv6 in network byte order: ::ffff:39.144.156.103
        assert_eq!(
            &buf[35..51],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 39, 144, 156, 103]
        );
        assert_eq!(buf[51], NET_TCP);
        assert_eq!(buf[buf.len() - 1], OUT_DIRECT);

        // Zstd roundtrip sanity
        let z = encode_access_logs_zstd(&[]).unwrap();
        assert!(!z.is_empty());
    }
}

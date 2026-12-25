//! Shared wire protocol and flood-folding logic for R2bX access audit logs.
//!
//! Shared by both `r2bx-common` (node collector) and `r2bx-auditd` (ingest server)
//! so schema changes are compile-time verified on both sides.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u8 = 1;

pub const NET_TCP: u8 = 1;
pub const NET_UDP: u8 = 2;

pub const OUT_DIRECT: u8 = 1;
pub const OUT_RELAY: u8 = 2;

/// Convert IPv4-mapped IPv6 (`::ffff:a.b.c.d`) back to native `IpAddr::V4`.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Convert any `Option<IpAddr>` into its ClickHouse `IPv6` 16-byte representation:
/// `None` -> `::` (unspecified), `V4` -> `::ffff:a.b.c.d`, `V6` -> unchanged.
#[inline]
pub fn to_clickhouse_ipv6(ip: Option<IpAddr>) -> Ipv6Addr {
    match ip.map(normalize_ip) {
        None => Ipv6Addr::UNSPECIFIED,
        Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
        Some(IpAddr::V6(v6)) => v6,
    }
}

/// Extract `(site, node_id)` from canonical node tag `[api_host]-type:id`.
pub fn parse_tag(tag: &str) -> (&str, u32) {
    let site = tag
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]-"))
        .map(|(s, _)| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .unwrap_or("local");
    let node_id = tag
        .rsplit_once(':')
        .and_then(|(_, id)| id.parse::<u32>().ok())
        .unwrap_or(0);
    (site, node_id)
}

/// Normalized panel key matching `MachineConfig::panel_key()`.
#[inline]
pub fn normalize_site_key(api_host: &str) -> String {
    api_host.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Exact or dot-suffix case-insensitive host check for `IgnoreHosts`.
pub fn host_ignored(host: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() || host.is_empty() {
        return false;
    }
    let h = host.trim().trim_end_matches('.');
    for raw in patterns {
        let pat = raw.trim().trim_start_matches('.').trim_end_matches('.');
        if pat.is_empty() {
            continue;
        }
        if h.eq_ignore_ascii_case(pat) {
            return true;
        }
        if h.len() > pat.len() {
            let split = h.len() - pat.len();
            if h.as_bytes()[split - 1] == b'.' && h[split..].eq_ignore_ascii_case(pat) {
                return true;
            }
        }
    }
    false
}

/// Current UTC Unix timestamp in milliseconds.
#[inline]
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// In-memory access audit record produced by R2bX nodes and consumed by `r2bx-auditd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub started_at_ms: i64,
    pub duration_ms: u32,
    pub site: Arc<str>,
    pub node_id: u32,
    pub uid: u32,
    pub client_ip: IpAddr,
    pub net: u8,
    pub proto: Arc<str>,
    pub host: String,
    pub port: u16,
    pub target_ip: Option<IpAddr>,
    pub up: u64,
    pub down: u64,
    pub conns: u32,
    pub out: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireIp {
    None,
    V4([u8; 4]),
    V6([u8; 16]),
}

impl From<Option<IpAddr>> for WireIp {
    #[inline]
    fn from(ip: Option<IpAddr>) -> Self {
        match ip.map(normalize_ip) {
            None => Self::None,
            Some(IpAddr::V4(v4)) => Self::V4(v4.octets()),
            Some(IpAddr::V6(v6)) => Self::V6(v6.octets()),
        }
    }
}

impl From<IpAddr> for WireIp {
    #[inline]
    fn from(ip: IpAddr) -> Self {
        Self::from(Some(ip))
    }
}

impl From<WireIp> for Option<IpAddr> {
    #[inline]
    fn from(w: WireIp) -> Self {
        match w {
            WireIp::None => None,
            WireIp::V4(b) => Some(IpAddr::V4(Ipv4Addr::from(b))),
            WireIp::V6(b) => Some(normalize_ip(IpAddr::V6(Ipv6Addr::from(b)))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRecord {
    pub started_at_ms: i64,
    pub duration_ms: u32,
    pub site_idx: u16,
    pub node_id: u32,
    pub uid: u32,
    pub client_ip: WireIp,
    pub net: u8,
    pub proto_idx: u8,
    pub host: String,
    pub port: u16,
    pub target_ip: WireIp,
    pub up: u64,
    pub down: u64,
    pub conns: u32,
    pub out: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditBatch {
    pub version: u8,
    pub agent: String,
    pub sent_at_ms: i64,
    pub dropped: u64,
    pub sites: Vec<String>,
    pub protos: Vec<String>,
    pub records: Vec<WireRecord>,
}

/// Flood-guard folding: keeps up to `fold_threshold` individual connections per
/// `(site, node_id, uid, net, host, target_ip, port)` key in a flush batch, and
/// collapses overflow burst connections (e.g., CC attacks) into a single summed
/// record (`conns = overflow_count`). Normal traffic stays 100% per-connection.
pub fn fold_records(records: Vec<AuditRecord>, fold_threshold: u32) -> Vec<AuditRecord> {
    if fold_threshold == 0 || records.len() <= fold_threshold as usize {
        return records;
    }

    #[derive(Hash, PartialEq, Eq)]
    struct Key {
        site: Arc<str>,
        node_id: u32,
        uid: u32,
        net: u8,
        host: String,
        target_ip: Option<IpAddr>,
        port: u16,
    }

    struct FoldState {
        seen: u32,
        folded: Option<(AuditRecord, i64)>, // (record, max_end_ms)
    }

    let mut map: FxHashMap<Key, FoldState> = FxHashMap::default();
    let mut out = Vec::with_capacity(records.len());

    for rec in records {
        let key = Key {
            site: rec.site.clone(),
            node_id: rec.node_id,
            uid: rec.uid,
            net: rec.net,
            host: rec.host.clone(),
            target_ip: rec.target_ip,
            port: rec.port,
        };
        let state = map.entry(key).or_insert(FoldState {
            seen: 0,
            folded: None,
        });
        if state.seen < fold_threshold {
            state.seen += 1;
            out.push(rec);
        } else {
            let end_ms = rec.started_at_ms.saturating_add(rec.duration_ms as i64);
            match &mut state.folded {
                None => {
                    let mut first_agg = rec;
                    first_agg.conns = first_agg.conns.max(1);
                    state.folded = Some((first_agg, end_ms));
                }
                Some((agg, max_end)) => {
                    agg.started_at_ms = agg.started_at_ms.min(rec.started_at_ms);
                    *max_end = (*max_end).max(end_ms);
                    agg.up = agg.up.saturating_add(rec.up);
                    agg.down = agg.down.saturating_add(rec.down);
                    agg.conns = agg.conns.saturating_add(rec.conns.max(1));
                }
            }
        }
    }

    for (_, state) in map {
        if let Some((mut agg, max_end)) = state.folded {
            agg.duration_ms = max_end
                .saturating_sub(agg.started_at_ms)
                .clamp(0, u32::MAX as i64) as u32;
            out.push(agg);
        }
    }

    out
}

/// Build an interned `AuditBatch` from in-memory `AuditRecord`s.
pub fn build_batch(agent: &str, dropped: u64, records: &[AuditRecord]) -> AuditBatch {
    let mut site_map: FxHashMap<&str, u16> = FxHashMap::default();
    let mut sites: Vec<String> = Vec::new();
    let mut proto_map: FxHashMap<&str, u8> = FxHashMap::default();
    let mut protos: Vec<String> = Vec::new();
    let mut wire = Vec::with_capacity(records.len());

    for r in records {
        let site_idx = match site_map.get(r.site.as_ref()) {
            Some(&i) => i,
            None => {
                let idx = sites.len().min(u16::MAX as usize) as u16;
                if (idx as usize) == sites.len() {
                    sites.push(r.site.to_string());
                    site_map.insert(r.site.as_ref(), idx);
                }
                idx
            }
        };
        let proto_idx = match proto_map.get(r.proto.as_ref()) {
            Some(&i) => i,
            None => {
                let idx = protos.len().min(u8::MAX as usize) as u8;
                if (idx as usize) == protos.len() {
                    protos.push(r.proto.to_string());
                    proto_map.insert(r.proto.as_ref(), idx);
                }
                idx
            }
        };
        wire.push(WireRecord {
            started_at_ms: r.started_at_ms,
            duration_ms: r.duration_ms,
            site_idx,
            node_id: r.node_id,
            uid: r.uid,
            client_ip: WireIp::from(r.client_ip),
            net: r.net,
            proto_idx,
            host: r.host.clone(),
            port: r.port,
            target_ip: WireIp::from(r.target_ip),
            up: r.up,
            down: r.down,
            conns: r.conns.max(1),
            out: r.out,
        });
    }

    AuditBatch {
        version: PROTOCOL_VERSION,
        agent: agent.to_string(),
        sent_at_ms: now_unix_ms(),
        dropped,
        sites,
        protos,
        records: wire,
    }
}

/// Encode `AuditRecord`s as MessagePack + Zstd (level 1).
pub fn encode_batch_zstd(agent: &str, dropped: u64, records: &[AuditRecord]) -> Result<Vec<u8>> {
    let batch = build_batch(agent, dropped, records);
    let raw = rmp_serde::to_vec(&batch).context("msgpack encode AuditBatch")?;
    zstd::bulk::compress(&raw, 1).context("zstd compress AuditBatch")
}

/// Decode a Zstd-compressed MessagePack `AuditBatch` with a strict decompressed
/// size limit (protects the ingest server against zip-bombs).
pub fn decode_batch_zstd(
    compressed: &[u8],
    max_decompressed: usize,
) -> Result<(AuditBatch, Vec<AuditRecord>)> {
    let decoder = zstd::stream::read::Decoder::new(compressed).context("init zstd decoder")?;
    let mut limited = decoder.take((max_decompressed as u64).saturating_add(1));
    let mut raw = Vec::new();
    limited
        .read_to_end(&mut raw)
        .context("zstd decompress AuditBatch")?;
    if raw.len() > max_decompressed {
        bail!("decompressed batch exceeds limit ({max_decompressed} bytes)");
    }
    decode_batch_msgpack(&raw)
}

/// Decode raw (already decompressed) MessagePack `AuditBatch` into `AuditRecord`s.
pub fn decode_batch_msgpack(raw: &[u8]) -> Result<(AuditBatch, Vec<AuditRecord>)> {
    let batch: AuditBatch = rmp_serde::from_slice(raw).context("msgpack decode AuditBatch")?;
    if batch.version != PROTOCOL_VERSION {
        bail!("unsupported AuditBatch version {}", batch.version);
    }
    let sites: Vec<Arc<str>> = batch.sites.iter().map(|s| Arc::from(s.as_str())).collect();
    let protos: Vec<Arc<str>> = batch.protos.iter().map(|s| Arc::from(s.as_str())).collect();
    let fallback_site: Arc<str> = Arc::from("local");
    let empty_proto: Arc<str> = Arc::from("");

    let mut records = Vec::with_capacity(batch.records.len());
    for w in &batch.records {
        let Some(client_ip): Option<IpAddr> = w.client_ip.into() else {
            continue;
        };
        let site = sites
            .get(w.site_idx as usize)
            .cloned()
            .unwrap_or_else(|| fallback_site.clone());
        let proto = protos
            .get(w.proto_idx as usize)
            .cloned()
            .unwrap_or_else(|| empty_proto.clone());
        let net = if w.net == NET_UDP { NET_UDP } else { NET_TCP };
        let out = if w.out == OUT_RELAY { OUT_RELAY } else { OUT_DIRECT };
        records.push(AuditRecord {
            started_at_ms: w.started_at_ms,
            duration_ms: w.duration_ms,
            site,
            node_id: w.node_id,
            uid: w.uid,
            client_ip,
            net,
            proto,
            host: w.host.clone(),
            port: w.port,
            target_ip: w.target_ip.into(),
            up: w.up,
            down: w.down,
            conns: w.conns.max(1),
            out,
        });
    }
    Ok((batch, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(uid: u32, host: &str, started_at_ms: i64, up: u64) -> AuditRecord {
        AuditRecord {
            started_at_ms,
            duration_ms: 50,
            site: Arc::from("https://panel.example.com"),
            node_id: 7,
            uid,
            client_ip: "39.144.156.103".parse().unwrap(),
            net: NET_TCP,
            proto: Arc::from("tls"),
            host: host.to_string(),
            port: 443,
            target_ip: Some("104.16.132.229".parse().unwrap()),
            up,
            down: up * 4,
            conns: 1,
            out: OUT_DIRECT,
        }
    }

    #[test]
    fn parse_tag_extracts_site_and_node_id() {
        assert_eq!(
            parse_tag("[https://api.example.com/]-vless:42"),
            ("https://api.example.com", 42)
        );
        assert_eq!(parse_tag("[http://10.0.0.1:8080]-anytls:7"), ("http://10.0.0.1:8080", 7));
        assert_eq!(parse_tag("plain"), ("local", 0));
    }

    #[test]
    fn host_ignored_matches_exact_and_suffix() {
        let pats = vec!["www.gstatic.com".into(), ".cloudflare.com".into()];
        assert!(host_ignored("www.gstatic.com", &pats));
        assert!(host_ignored("WWW.GSTATIC.COM.", &pats));
        assert!(host_ignored("cp.cloudflare.com", &pats));
        assert!(host_ignored("cloudflare.com", &pats));
        assert!(!host_ignored("notcloudflare.com", &pats));
        assert!(!host_ignored("example.com", &pats));
    }

    #[test]
    fn fold_records_keeps_normal_and_collapses_cc_burst() {
        let mut list = Vec::new();
        // 25 burst connections to same victim
        for i in 0..25 {
            list.push(sample(100, "victim.example", 1_700_000_000_000 + i * 10, 100));
        }
        // 2 normal connections to another host
        list.push(sample(100, "ok.example", 1_700_000_000_000, 500));
        list.push(sample(101, "victim.example", 1_700_000_000_000, 200));

        let folded = fold_records(list, 5);
        // 5 samples + 1 folded (conns=20) for (uid=100, victim) + 2 normal = 8 rows
        assert_eq!(folded.len(), 8);
        let burst: Vec<_> = folded.iter().filter(|r| r.conns > 1).collect();
        assert_eq!(burst.len(), 1);
        assert_eq!(burst[0].conns, 20);
        assert_eq!(burst[0].up, 20 * 100);
        assert_eq!(burst[0].down, 20 * 400);
        assert_eq!(burst[0].started_at_ms, 1_700_000_000_050);
        // Last burst item starts at +240ms and lasts 50ms -> span = 290 - 50 = 240ms
        assert_eq!(burst[0].duration_ms, 240);
    }

    #[test]
    fn zstd_msgpack_roundtrip_and_zip_bomb_guard() {
        let recs = vec![
            sample(1, "example.com", 1_700_000_001_000, 123),
            AuditRecord {
                target_ip: None,
                client_ip: "::ffff:192.0.2.5".parse().unwrap(),
                net: NET_UDP,
                proto: Arc::from("quic"),
                out: OUT_RELAY,
                ..sample(2, "relay.example", 1_700_000_002_000, 456)
            },
        ];
        let bytes = encode_batch_zstd("hk-01", 3, &recs).unwrap();
        let (batch, decoded) = decode_batch_zstd(&bytes, 1024 * 1024).unwrap();
        assert_eq!(batch.version, PROTOCOL_VERSION);
        assert_eq!(batch.agent, "hk-01");
        assert_eq!(batch.dropped, 3);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], recs[0]);
        // IPv4-mapped IPv6 normalized to IPv4
        assert_eq!(decoded[1].client_ip, "192.0.2.5".parse::<IpAddr>().unwrap());
        assert_eq!(decoded[1].target_ip, None);
        assert_eq!(decoded[1].net, NET_UDP);
        assert_eq!(decoded[1].out, OUT_RELAY);

        // Zip-bomb limit rejects tiny cap
        assert!(decode_batch_zstd(&bytes, 10).is_err());
    }
}

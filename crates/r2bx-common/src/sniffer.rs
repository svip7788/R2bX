//! Zero-copy first-packet protocol & domain sniffer (TLS SNI, HTTP Host, BitTorrent).
//!
//! BitTorrent detection covers TCP peer handshake (BEP 3), plaintext HTTP tracker
//! announce/scrape (BEP 3 / BEP 48), UDP tracker connect (BEP 15), Mainline DHT
//! (BEP 5) and uTP ST_SYN (BEP 29).
//! Idle DHT housekeeping (`ping` / `find_node` / responses without `info_hash`) is
//! marked drop-only so background clients with no active torrents never trigger bans.
//! Active BT hits are blocked per connection/datagram immediately and only escalate
//! to a temporary user ban + violation report once the user hits
//! [`BT_CONFIRM_TARGETS`] distinct destinations within [`BT_CONFIRM_WINDOW`].

use std::borrow::Cow;
use std::hash::Hasher;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHasher};

pub const BITTORRENT: &str = "bittorrent";

/// Which signature identified the BitTorrent traffic. Reported to the panel with the
/// ban, so a user's "BT limited" complaint can be traced to what triggered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtSignature {
    /// TCP peer handshake (BEP 3).
    PeerHandshake,
    /// Plaintext HTTP tracker announce/scrape (BEP 3 / BEP 48).
    HttpTracker,
    /// Active Mainline DHT torrent lookup/announce (`get_peers` / `announce_peer`
    /// carrying `info_hash`, BEP 5).
    Dht,
    /// Idle Mainline DHT routing-table traffic (`ping` / `find_node` / responses
    /// without `info_hash`, BEP 5): dropped silently, never bans or reports.
    DhtIdle,
    /// UDP tracker connect (BEP 15).
    UdpTracker,
    /// uTP ST_SYN (BEP 29): the only weak signal, see [`Self::is_weak`].
    Utp,
}

impl BtSignature {
    /// Weak single-packet signal: forwarded until confirmed across
    /// [`BT_CONFIRM_TARGETS`] distinct destinations so a single 20-byte datagram
    /// never breaks game/VoIP traffic.
    #[inline]
    pub fn is_weak(self) -> bool {
        matches!(self, Self::Utp)
    }

    /// Background BT noise (no torrent `info_hash`): dropped silently without
    /// counting toward a ban or reporting a violation.
    #[inline]
    pub fn is_drop_only(self) -> bool {
        matches!(self, Self::DhtIdle)
    }

    /// Violation text shown in the panel.
    pub fn detail(self) -> &'static str {
        match self {
            Self::PeerHandshake => "检测到 BitTorrent 协议：TCP 握手",
            Self::HttpTracker => "检测到 BitTorrent 协议：HTTP Tracker",
            Self::Dht => "检测到 BitTorrent 协议：DHT 查种",
            Self::DhtIdle => "检测到 BitTorrent 协议：DHT 心跳",
            Self::UdpTracker => "检测到 BitTorrent 协议：UDP Tracker",
            Self::Utp => "检测到 BitTorrent 协议：uTP（1 分钟内 3 次）",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: &'static str,
    pub domain: Option<String>,
    /// Set exactly when `protocol` is [`BITTORRENT`].
    pub bt: Option<BtSignature>,
    /// The TLS ClientHello carries an `encrypted_client_hello` (`0xfe0d`) extension.
    /// On the wire GREASE ECH (sent by Chrome/Firefox on every handshake without an
    /// ECH config: `domain` is the real name) cannot be told from real ECH (`domain`
    /// is the outer cover name such as `cloudflare-ech.com`): see [`Self::override_domain`].
    pub ech: bool,
}

impl SniffResult {
    #[inline]
    pub fn is_bittorrent(&self) -> bool {
        self.protocol == BITTORRENT
    }

    fn bittorrent(domain: Option<String>, bt: BtSignature) -> Self {
        Self {
            protocol: BITTORRENT,
            domain,
            bt: Some(bt),
            ech: false,
        }
    }

    /// The name to re-address a TCP request to, replacing its requested host.
    ///
    /// Only without ECH. A ClientHello carrying `encrypted_client_hello` may be
    /// GREASE (plaintext SNI = real name) or real ECH (plaintext SNI = outer cover
    /// name, inner name encrypted); an unauthenticated outer ClientHello cannot
    /// tell them apart. Re-addressing to a cover name could reach a different
    /// front (split DNS, unlock DNS answers, another PoP) than the address the
    /// client chose, so with ECH the requested host (name or IP) is kept and the
    /// SNI may only deny: see [`Self::ech_policy_name`].
    pub fn override_domain(&self) -> Option<&str> {
        if self.ech {
            return None;
        }
        self.domain.as_deref()
    }

    /// With ECH, the plaintext SNI for deny (block) checks only: never to
    /// re-address, pick an outbound or choose a DNS. It is the real name under
    /// GREASE ECH and the outer cover name under real ECH; the inner name is never
    /// known here, and no DNS evidence (shared IPs, stale or other clients'
    /// answers) authenticates it. Denying on it can over-block real ECH whose cover
    /// name is blocked; an inner name cannot be blocked at all.
    pub fn ech_policy_name(&self) -> Option<&str> {
        if !self.ech {
            return None;
        }
        self.domain.as_deref()
    }
}

/// Sniff TCP payload in place without allocating extra buffers.
pub fn sniff_tcp(data: &[u8]) -> Option<SniffResult> {
    if data.is_empty() {
        return None;
    }
    if is_http_tracker_request(data) {
        return Some(SniffResult::bittorrent(sniff_http_host(data), BtSignature::HttpTracker));
    }
    if is_bittorrent_tcp(data) {
        return Some(SniffResult::bittorrent(None, BtSignature::PeerHandshake));
    }
    if let Some((sni, is_ech)) = sniff_tls_sni_info(data) {
        return Some(SniffResult {
            protocol: "tls",
            domain: sni,
            bt: None,
            ech: is_ech,
        });
    }
    if let Some(host) = sniff_http_host(data) {
        return Some(SniffResult {
            protocol: "http",
            domain: Some(host),
            bt: None,
            ech: false,
        });
    }
    None
}

/// Sniff a UDP datagram for BitTorrent: DHT (active `info_hash` lookup vs idle
/// housekeeping), UDP tracker connect (BEP 15) and uTP ST_SYN (weak, see
/// [`BtSignature::is_weak`]).
pub fn sniff_udp(data: &[u8]) -> Option<SniffResult> {
    if let Some(dht) = classify_dht_message(data) {
        return Some(SniffResult::bittorrent(None, dht));
    }
    if is_udp_tracker_connect(data) {
        return Some(SniffResult::bittorrent(None, BtSignature::UdpTracker));
    }
    if is_utp_syn(data) && is_strict_utp_syn(data) {
        return Some(SniffResult::bittorrent(None, BtSignature::Utp));
    }
    None
}

fn is_bittorrent_tcp(data: &[u8]) -> bool {
    data.len() >= 20 && data[0] == 19 && &data[1..20] == b"BitTorrent protocol"
}

#[inline]
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Mainline DHT (KRPC, BEP 5) query or response. Requires a complete bencoded dict
/// (`d...e`, >= 32 bytes) carrying both the `a`/`r` body with a 20-byte node id and
/// the matching `y` type, so arbitrary bencode-looking payloads do not match.
/// Only queries carrying `9:info_hash20:` (`get_peers` / `announce_peer`) count as
/// active torrent lookups; `ping` / `find_node` / responses are idle housekeeping.
fn classify_dht_message(p: &[u8]) -> Option<BtSignature> {
    if p.len() < 32 || p[0] != b'd' || p[p.len() - 1] != b'e' {
        return None;
    }
    if contains(p, b"1:ad2:id20:") && contains(p, b"1:y1:q") {
        if contains(p, b"9:info_hash20:") {
            return Some(BtSignature::Dht);
        }
        return Some(BtSignature::DhtIdle);
    }
    if contains(p, b"1:rd2:id20:") && contains(p, b"1:y1:r") {
        return Some(BtSignature::DhtIdle);
    }
    None
}

/// UDP tracker protocol connect request (BEP 15): exact 16 bytes, magic protocol id + action 0.
fn is_udp_tracker_connect(p: &[u8]) -> bool {
    const PROTOCOL_ID: u64 = 0x0417_2710_1980;
    p.len() == 16
        && u64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]) == PROTOCOL_ID
        && p[8..12] == [0, 0, 0, 0]
}

/// Plaintext HTTP tracker announce/scrape request (BEP 3 / BEP 48): a `GET`
/// request line carrying `info_hash=` plus `peer_id=` (announce) or `/scrape`.
fn is_http_tracker_request(b: &[u8]) -> bool {
    if !b.starts_with(b"GET ") {
        return false;
    }
    let Some(end) = b.iter().position(|&c| c == b'\n') else {
        return false;
    };
    let line = &b[..end];
    contains(line, b"info_hash=") && (contains(line, b"peer_id=") || contains(line, b"/scrape"))
}

/// uTP ST_SYN header shape (xray-core `bittorrent.SniffUTP`): type 4 / version 1,
/// zero timestamp_difference, and a well-formed extension chain that consumes the
/// whole datagram (a SYN carries no payload).
fn is_utp_syn(b: &[u8]) -> bool {
    if b.len() < 20 || b[0] != 0x41 || b[8..12] != [0, 0, 0, 0] {
        return false;
    }
    let mut extension = b[1];
    let mut offset = 20usize;
    while extension != 0 {
        if b.len() < offset + 2 {
            return false;
        }
        let length = b[offset + 1] as usize;
        match extension {
            1 if length >= 4 && length.is_multiple_of(4) => {} // selective ack
            2 if length == 8 => {}                             // extension bits (uTorrent SYN)
            _ => return false,
        }
        if b.len() < offset + 2 + length {
            return false;
        }
        extension = b[offset];
        offset += 2 + length;
    }
    b.len() == offset
}

/// BEP 29 ST_SYN invariants on top of [`is_utp_syn`]: `wnd_size != 0 && ack_nr == 0`.
fn is_strict_utp_syn(b: &[u8]) -> bool {
    b.len() >= 20 && b[12..16] != [0, 0, 0, 0] && b[18..20] == [0, 0]
}

/// Sliding window in which distinct BT targets are counted per user before banning.
pub const BT_CONFIRM_WINDOW: Duration = Duration::from_secs(60);
/// Distinct destinations within [`BT_CONFIRM_WINDOW`] required before a user is banned.
pub const BT_CONFIRM_TARGETS: usize = 3;
const BT_SWEEP_INTERVAL: Duration = Duration::from_secs(300);
const BT_MAX_TRACKED_USERS: usize = 65_536;

fn dest_hash(dest: &str) -> u64 {
    let mut h = FxHasher::default();
    for b in dest.bytes() {
        h.write_u8(b.to_ascii_lowercase());
    }
    h.finish()
}

struct BtTargetHits {
    targets: Vec<(u64, Instant)>,
    last_seen: Instant,
}

struct BtConfirmerInner {
    users: FxHashMap<i64, BtTargetHits>,
    last_sweep: Option<Instant>,
}

/// Bounded, time-pruned per-user distinct-destination counter for BT confirmation.
pub struct BtConfirmer {
    inner: Mutex<BtConfirmerInner>,
}

impl Default for BtConfirmer {
    fn default() -> Self {
        Self::new()
    }
}

impl BtConfirmer {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(BtConfirmerInner {
                users: FxHashMap::default(),
                last_sweep: None,
            }),
        }
    }

    /// Record a hit for `(uid, dest)` now; returns `true` once the user reached
    /// [`BT_CONFIRM_TARGETS`] distinct destinations within [`BT_CONFIRM_WINDOW`].
    pub fn confirm(&self, uid: i64, dest: &str) -> bool {
        self.confirm_at(uid, dest, Instant::now())
    }

    /// Record a hit for `(uid, dest)` at `now`; true once the user reached
    /// [`BT_CONFIRM_TARGETS`] distinct destinations within [`BT_CONFIRM_WINDOW`]
    /// (the counter then resets). Repeated retries to the same `dest` only refresh
    /// its timestamp and never escalate on their own.
    pub fn confirm_at(&self, uid: i64, dest: &str, now: Instant) -> bool {
        let mut inner = self.inner.lock();
        let sweep_due = inner
            .last_sweep
            .is_none_or(|t| now.saturating_duration_since(t) >= BT_SWEEP_INTERVAL);
        if sweep_due || inner.users.len() >= BT_MAX_TRACKED_USERS {
            inner.last_sweep = Some(now);
            inner
                .users
                .retain(|_, s| now.saturating_duration_since(s.last_seen) < BT_CONFIRM_WINDOW);
        }
        if inner.users.len() >= BT_MAX_TRACKED_USERS && !inner.users.contains_key(&uid) {
            // Every slot belongs to a user active within the window: stay bounded.
            return false;
        }
        let s = inner.users.entry(uid).or_insert_with(|| BtTargetHits {
            targets: Vec::with_capacity(BT_CONFIRM_TARGETS),
            last_seen: now,
        });
        s.last_seen = now;
        s.targets
            .retain(|&(_, t)| now.saturating_duration_since(t) < BT_CONFIRM_WINDOW);
        let key = dest_hash(dest);
        if let Some((_, ts)) = s.targets.iter_mut().find(|(k, _)| *k == key) {
            *ts = now;
        } else {
            s.targets.push((key, now));
        }
        if s.targets.len() >= BT_CONFIRM_TARGETS {
            s.targets.clear();
            return true;
        }
        false
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.inner.lock().users.len()
    }
}

/// Extract SNI from a TLS ClientHello record.
/// Largest ClientHello worth waiting for (Chrome's post-quantum one is ~2 KiB).
const MAX_CLIENT_HELLO: usize = 64 * 1024;

/// Handshake bytes carried by the leading TLS handshake records of `data`: a
/// ClientHello may span several records, and the last one may be cut off.
/// `None` when `data` does not start with a TLS handshake record header.
fn tls_handshake_bytes(data: &[u8]) -> Option<Cow<'_, [u8]>> {
    // TLS record header: 0x16 (Handshake), version 0x03 0x00..=0x04, 2B length
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let first_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let first = &data[5..data.len().min(5 + first_len)];
    let total = handshake_len(first);
    // Usual case: the message fits the first record, or the data ends inside it.
    if 5 + first_len >= data.len() || total.is_some_and(|t| t <= first.len()) {
        return Some(Cow::Borrowed(first));
    }
    let mut out = first.to_vec();
    let mut off = 5 + first_len;
    while off + 5 <= data.len() && data[off] == 0x16 && data[off + 1] == 0x03 {
        if handshake_len(&out).is_some_and(|t| out.len() >= t) || out.len() > MAX_CLIENT_HELLO {
            break;
        }
        let len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        out.extend_from_slice(&data[off + 5..data.len().min(off + 5 + len)]);
        off += 5 + len;
    }
    Some(Cow::Owned(out))
}

/// Total length (header included) of the handshake message `hs` starts with.
fn handshake_len(hs: &[u8]) -> Option<usize> {
    (hs.len() >= 4).then(|| 4 + (usize::from(hs[1]) << 16 | usize::from(hs[2]) << 8 | usize::from(hs[3])))
}

/// `data` is the start of a TLS ClientHello whose SNI is not readable yet
/// because the rest has not arrived (a large ClientHello split across reads,
/// as Chrome's post-quantum one often is). Callers read on for a short while,
/// like xray-core and sing-box do, before sniffing.
pub fn tls_sni_needs_more(data: &[u8]) -> bool {
    if data.is_empty()
        || data.len() > MAX_CLIENT_HELLO
        || data[0] != 0x16
        || (data.len() >= 2 && data[1] != 0x03)
    {
        return false;
    }
    let Some(hs) = tls_handshake_bytes(data) else {
        return true; // record header still incomplete
    };
    if hs.first().is_some_and(|&t| t != 0x01) {
        return false; // not a ClientHello
    }
    // Wait for the whole ClientHello even once the SNI is in: an ECH extension
    // may follow it (Chrome randomizes extension order), and it decides whether
    // the name may re-address the request.
    let complete = handshake_len(&hs).is_some_and(|t| hs.len() >= t || t > MAX_CLIENT_HELLO);
    !complete
}

/// Extract TLS SNI and whether Encrypted Client Hello (`0xfe0d`) is present.
/// Returns `Some((sni, is_ech))` when `data` starts with a TLS ClientHello whose
/// SNI or ECH extension is parsed.
fn sniff_tls_sni_info(data: &[u8]) -> Option<(Option<String>, bool)> {
    let hs = tls_handshake_bytes(data)?;
    if hs.first() != Some(&0x01) {
        return None;
    }
    let (sni, is_ech) = client_hello_sni_info(&hs);
    // A truncated ClientHello cannot rule ECH out (it may sit in the missing
    // part): treat it as ECH so its name is never used to re-address.
    let is_ech = is_ech || handshake_len(&hs).is_none_or(|t| hs.len() < t);
    if is_ech || sni.is_some() {
        Some((sni, is_ech))
    } else {
        None
    }
}

pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    client_hello_sni(&tls_handshake_bytes(data)?)
}

/// SNI of a ClientHello handshake message (header included), outside any TLS
/// record: as carried in QUIC CRYPTO frames. `None` while the extension has not
/// arrived yet, or when there is none. Returned with or without ECH (`0xfe0d`):
/// GREASE ECH, on every Chrome/Firefox handshake, carries the real name there;
/// callers that must not trust a possible real-ECH cover name use
/// [`client_hello_sni_info`].
pub fn client_hello_sni(payload: &[u8]) -> Option<String> {
    client_hello_sni_info(payload).0
}

/// SNI of a ClientHello handshake message and whether it carries ECH (`0xfe0d`).
pub fn client_hello_sni_info(payload: &[u8]) -> (Option<String>, bool) {
    // Handshake header: 0x01 (ClientHello), 3B length
    if payload.len() < 4 || payload[0] != 0x01 {
        return (None, false);
    }
    let mut pos = 4;
    // client_version (2) + random (32)
    pos += 34;
    if pos >= payload.len() {
        return (None, false);
    }
    // session_id
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return (None, false);
    }
    // cipher_suites
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > payload.len() {
        return (None, false);
    }
    // compression_methods
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return (None, false);
    }
    // extensions
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(payload.len());
    let mut sni: Option<String> = None;
    let mut is_ech = false;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0xfe0d {
            // Keep reading: the SNI may come after it (extension order varies).
            is_ech = true;
        }
        if ext_type == 0x0000 && sni.is_none() {
            // server_name extension
            let sni_data = &payload[pos..pos + ext_len];
            if sni_data.len() >= 5 {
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
                        if let Ok(s) = std::str::from_utf8(&sni_data[sp..sp + name_len]) {
                            sni = Some(s.to_ascii_lowercase());
                        }
                        break;
                    }
                    sp += name_len;
                }
            }
        }
        pos += ext_len;
    }
    (sni, is_ech)
}

fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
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

    /// ClientHello handshake message about Chrome's post-quantum size (~1.8 KiB),
    /// the SNI before or after it (Chrome shuffles extension order).
    fn client_hello(sni: &str, sni_last: bool) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let name = sni.as_bytes();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        let mut key_share = vec![0x00, 0x33];
        key_share.extend_from_slice(&1700u16.to_be_bytes());
        key_share.resize(4 + 1700, 0xab);
        let exts = if sni_last { [key_share, sni_ext].concat() } else { [sni_ext, key_share].concat() };

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]); // random
        body.push(32);
        body.extend_from_slice(&[9u8; 32]); // session id
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let len = body.len();
        let mut hs = vec![0x01, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        hs.extend_from_slice(&body);
        hs
    }

    /// `hs` in TLS handshake records of at most `max` bytes each.
    fn records(hs: &[u8], max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in hs.chunks(max) {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn large_client_hello_split_across_reads() {
        let hello = records(&client_hello("www.netflix.com", true), 16384);
        assert!(hello.len() > 1460, "bigger than one TCP segment");
        let first_segment = &hello[..1400];

        // SNI after the big extension: not in the first segment, so wait for more.
        assert_eq!(sniff_tls_sni(first_segment), None);
        assert!(tls_sni_needs_more(first_segment));
        assert!(tls_sni_needs_more(&hello[..3]), "record header cut off");
        // Once complete it is read, and nothing more is awaited.
        assert_eq!(sniff_tls_sni(&hello).as_deref(), Some("www.netflix.com"));
        assert!(!tls_sni_needs_more(&hello));

        // SNI first: readable from the first segment already, but the rest is still
        // awaited (an ECH extension may follow); until then it counts as ECH.
        let early = records(&client_hello("www.netflix.com", false), 16384);
        assert_eq!(sniff_tls_sni(&early[..1400]).as_deref(), Some("www.netflix.com"));
        assert!(tls_sni_needs_more(&early[..1400]));
        let partial = sniff_tcp(&early[..1400]).unwrap();
        assert!(partial.ech, "a truncated ClientHello cannot rule ECH out");
        assert_eq!(partial.override_domain(), None);
        assert!(!tls_sni_needs_more(&early));
        let whole = sniff_tcp(&early).unwrap();
        assert!(!whole.ech);
        assert_eq!(whole.override_domain(), Some("www.netflix.com"));
    }

    #[test]
    fn client_hello_fragmented_into_many_records() {
        let hs = client_hello("disney.com", true);
        for max in [1, 100, 517, 1000] {
            let data = records(&hs, max);
            assert_eq!(sniff_tls_sni(&data).as_deref(), Some("disney.com"), "records of {max}");
            assert!(!tls_sni_needs_more(&data));
            assert!(tls_sni_needs_more(&data[..data.len() - 1]), "records of {max}, cut short");
        }
    }

    #[test]
    fn only_a_pending_client_hello_waits() {
        for data in [
            &b"GET / HTTP/1.1\r\nHost: a"[..],
            b"SSH-2.0-OpenSSH_9.6\r\n",
            b"\x17\x03\x03\x00\x10abc",             // application data
            b"\x16\x03\x03\x00\x30\x02\x00\x00\x2c", // ServerHello
            b"\x16\x01",                           // not TLS 1.x
            b"",
        ] {
            assert!(!tls_sni_needs_more(data), "{data:?}");
        }
        // An absurd declared length is not waited for.
        let huge = [0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0xff, 0xff, 0xff];
        assert!(!tls_sni_needs_more(&huge));
    }

    #[test]
    fn non_client_hello_and_oversized_buffers_do_not_misclassify_or_grow_unbounded() {
        // Non-ClientHello records starting with 0x16 0x03 must never be tagged as TLS/ECH.
        for non_ch in [
            &b"\x16\x03\x03\x00\x30\x02\x00\x00\x2c"[..], // ServerHello
            b"\x16\x03\x01\x00\x00",                       // empty handshake record
            b"\x16\x03\xff\x00\x02\x00\x00",               // arbitrary binary
        ] {
            assert_eq!(sniff_tcp(non_ch), None, "{non_ch:?}");
        }
        // A partial ClientHello followed by non-handshake garbage must stop waiting
        // instead of letting callers buffer unbounded data.
        let mut garbage = vec![0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x10, 0x00, 0, 0, 0, 0];
        garbage.extend(std::iter::repeat_n(0x17u8, MAX_CLIENT_HELLO + 64));
        assert!(!tls_sni_needs_more(&garbage));
    }

    fn hex_fixture(text: &str) -> Vec<u8> {
        let t = text.trim();
        (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap()).collect()
    }

    /// Real client ClientHellos (shared with nexpath's sing-box sniff tests,
    /// `common/sniff/testdata`): uTLS v1.8.7 Chrome 133 / Firefox 120 (GREASE ECH,
    /// SNI www.netflix.com), Safari 16 (no ECH), and Go 1.26 crypto/tls with a real
    /// ECHConfig (inner chatgpt.com encrypted, outer cover cloudflare-ech.com).
    const CHROME_GREASE: &str = include_str!("../testdata/client_hello/chrome133_grease_ech_www.netflix.com.hex");
    const FIREFOX_GREASE: &str = include_str!("../testdata/client_hello/firefox120_grease_ech_www.netflix.com.hex");
    const SAFARI_PLAIN: &str = include_str!("../testdata/client_hello/safari16_no_ech_www.netflix.com.hex");
    const REAL_ECH: &str =
        include_str!("../testdata/client_hello/go_real_ech_inner_chatgpt.com_outer_cloudflare-ech.com.hex");

    #[test]
    fn grease_ech_keeps_the_real_name_for_rules_but_never_readdresses() {
        for fx in [CHROME_GREASE, FIREFOX_GREASE] {
            let rec = hex_fixture(fx);
            assert!(!tls_sni_needs_more(&rec));
            let r = sniff_tcp(&rec).expect("TLS");
            assert_eq!(r.protocol, "tls");
            assert!(r.ech, "GREASE ECH looks like ECH on the wire");
            assert_eq!(r.domain.as_deref(), Some("www.netflix.com"));
            // Domain rules / accounting still see the real name...
            assert_eq!(r.ech_policy_name(), Some("www.netflix.com"));
            // ...but it is not trusted to re-address (it could be a cover name).
            assert_eq!(r.override_domain(), None);
            // QUIC CRYPTO frames carry the bare handshake message.
            let (sni, ech) = client_hello_sni_info(&rec[5..]);
            assert_eq!((sni.as_deref(), ech), (Some("www.netflix.com"), true));
            assert_eq!(client_hello_sni(&rec[5..]).as_deref(), Some("www.netflix.com"));
        }
    }

    #[test]
    fn real_ech_exposes_only_the_cover_name_and_never_readdresses() {
        let rec = hex_fixture(REAL_ECH);
        let r = sniff_tcp(&rec).expect("TLS");
        assert!(r.ech);
        // The inner name is encrypted: only the cover name is visible, and it is
        // not claimed to be the destination.
        assert_eq!(r.domain.as_deref(), Some("cloudflare-ech.com"));
        assert_eq!(r.override_domain(), None);
        assert_eq!(r.ech_policy_name(), Some("cloudflare-ech.com"));
        assert!(!rec.windows(b"chatgpt.com".len()).any(|w| w == b"chatgpt.com"));
    }

    #[test]
    fn plain_client_hello_still_readdresses_by_sni() {
        let r = sniff_tcp(&hex_fixture(SAFARI_PLAIN)).expect("TLS");
        assert!(!r.ech);
        assert_eq!(r.override_domain(), Some("www.netflix.com"));
        assert_eq!(r.ech_policy_name(), None);
    }

    #[test]
    fn ech_flag_is_found_before_or_after_the_sni_and_on_truncation() {
        for ech_before_sni in [false, true] {
            let mut sni_ext = Vec::new();
            let name = b"cloudflare-ech.com";
            sni_ext.extend_from_slice(&0u16.to_be_bytes());
            sni_ext.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
            sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            sni_ext.push(0);
            sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(name);
            let ech_ext = vec![0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03];
            let exts = if ech_before_sni { [ech_ext, sni_ext].concat() } else { [sni_ext, ech_ext].concat() };
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[7u8; 32]);
            body.push(0);
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&[0x13, 0x01]);
            body.extend_from_slice(&[1, 0]);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            let len = body.len();
            let mut hs = vec![0x01, (len >> 16) as u8, (len >> 8) as u8, len as u8];
            hs.extend_from_slice(&body);
            let rec = records(&hs, 16384);

            assert_eq!(client_hello_sni_info(&hs), (Some("cloudflare-ech.com".into()), true));
            let r = sniff_tcp(&rec).expect("still recognized as TLS");
            assert_eq!(r.protocol, "tls");
            assert!(r.ech);
            assert_eq!(r.override_domain(), None, "ECH order {ech_before_sni}");
            // Cut before the ECH extension (SNI first): unknown, so treated as ECH.
            if !ech_before_sni {
                let cut = &rec[..rec.len() - 4];
                assert!(tls_sni_needs_more(cut));
                assert!(sniff_tcp(cut).unwrap().ech);
            }
        }
    }

    #[test]
    fn sniff_http_and_bt() {
        let r = sniff_tcp(b"GET / HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n").unwrap();
        assert_eq!(r.protocol, "http");
        assert_eq!(r.domain.as_deref(), Some("example.com"));

        let bt = b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00";
        let r = sniff_tcp(bt).unwrap();
        assert_eq!((r.protocol, r.bt), (BITTORRENT, Some(BtSignature::PeerHandshake)));
    }

    const ID: &str = "abcdefghij0123456789";

    fn bt(r: Option<SniffResult>) -> Option<BtSignature> {
        r.filter(SniffResult::is_bittorrent)?.bt
    }

    #[test]
    fn http_tracker_announce_and_scrape() {
        // V2bX-pro sniffer_test.go samples.
        let r = sniff_tcp(
            b"GET /announce?info_hash=%12&peer_id=-TR4050-abcdefghijkl HTTP/1.1\r\nHost: t.example.com:6969\r\n\r\n",
        )
        .unwrap();
        assert_eq!(bt(Some(r.clone())), Some(BtSignature::HttpTracker));
        assert_eq!(r.domain.as_deref(), Some("t.example.com"));

        let r = sniff_tcp(
            b"GET http://tracker.example.org:1337/announce?info_hash=%12&peer_id=-TR4050-abcdefghijkl HTTP/1.1\r\nHost: tracker.example.org:1337\r\n\r\n",
        )
        .unwrap();
        assert!(r.is_bittorrent());
        assert_eq!(r.domain.as_deref(), Some("tracker.example.org"));

        let r = sniff_tcp(b"GET /scrape?info_hash=%aa%bb HTTP/1.1\r\nHost: t.example.com\r\n\r\n");
        assert_eq!(bt(r), Some(BtSignature::HttpTracker));
    }

    #[test]
    fn http_tracker_false_positives() {
        // Plain page stays plain HTTP.
        let r = sniff_tcp(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        assert_eq!(r.protocol, "http");
        assert_eq!(r.domain.as_deref(), Some("example.com"));
        // info_hash alone (no peer_id, not /scrape) is not an announce.
        let r = sniff_tcp(b"GET /search?info_hash=abc HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(r.unwrap().protocol, "http");
        // Markers only outside the request line do not count.
        let r =
            sniff_tcp(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Q: info_hash=1&peer_id=2\r\n\r\n");
        assert_eq!(r.unwrap().protocol, "http");
        // Only GET requests are tracker requests.
        let r = sniff_tcp(
            b"POST /announce?info_hash=%12&peer_id=x HTTP/1.1\r\nHost: example.com\r\n\r\n",
        );
        assert_eq!(r.unwrap().protocol, "http");
        // Incomplete request line: no decision.
        assert!(sniff_tcp(b"GET /announce?info_hash=%12&peer_id=x").is_none());
    }

    #[test]
    fn dht_messages() {
        let query = format!("d1:ad2:id20:{ID}9:info_hash20:{ID}e1:q9:get_peers1:t2:aa1:y1:qe");
        assert_eq!(bt(sniff_udp(query.as_bytes())), Some(BtSignature::Dht));
        // Non-canonical key order (the old `1:q` window branch could never match).
        let reordered = format!("d1:t2:aa1:y1:q1:q9:get_peers1:ad2:id20:{ID}9:info_hash20:{ID}ee");
        assert_eq!(bt(sniff_udp(reordered.as_bytes())), Some(BtSignature::Dht));
        let announce = format!(
            "d1:ad2:id20:{ID}12:implied_porti1e9:info_hash20:{ID}4:porti6881e5:token2:aae1:q13:announce_peer1:t2:aa1:y1:qe"
        );
        assert_eq!(bt(sniff_udp(announce.as_bytes())), Some(BtSignature::Dht));

        // Idle DHT housekeeping (ping, find_node, responses) has no info_hash and must
        // never be classified as active torrent lookup.
        let ping = format!("d1:ad2:id20:{ID}e1:q4:ping1:t2:aa1:y1:qe");
        let find_node = format!("d1:ad2:id20:{ID}6:target20:{ID}e1:q9:find_node1:t2:aa1:y1:qe");
        let response = format!("d1:rd2:id20:{ID}5:token8:aoeusnthe1:t2:aa1:y1:re");
        for idle in [ping, find_node, response] {
            assert_eq!(bt(sniff_udp(idle.as_bytes())), Some(BtSignature::DhtIdle));
        }
    }

    #[test]
    fn dht_false_positives() {
        // Truncated (no closing `e`).
        let trunc = format!("d1:ad2:id20:{ID}e1:q4:ping1:t2:aa1:y1:q");
        assert!(sniff_udp(trunc.as_bytes()).is_none());
        // Too short.
        assert!(sniff_udp(b"d1:ad2:id20:e1:y1:qe").is_none());
        // Query body with response type (mismatched pair).
        let mixed = format!("d1:ad2:id20:{ID}e1:q4:ping1:t2:aa1:y1:re");
        assert!(sniff_udp(mixed.as_bytes()).is_none());
        // KRPC error message carries neither body.
        assert!(sniff_udp(b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee").is_none());
        // Arbitrary bencoded dict.
        assert!(sniff_udp(b"d4:spaml1:a1:bee3:cow3:moo4:spam4:eggse").is_none());
    }

    #[test]
    fn udp_tracker_connect() {
        let pkt = b"\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x12\x34\x56\x78";
        assert_eq!(bt(sniff_udp(pkt)), Some(BtSignature::UdpTracker));
        // Announce (action 1) is not a connect; wrong magic; short packet.
        assert!(
            sniff_udp(b"\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x01\x12\x34\x56\x78")
                .is_none()
        );
        assert!(
            sniff_udp(b"\x00\x00\x04\x17\x27\x10\x19\x81\x00\x00\x00\x00\x12\x34\x56\x78")
                .is_none()
        );
        assert!(
            sniff_udp(b"\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x12\x34\x56").is_none()
        );
        // BEP 15 connect request is always exactly 16 bytes.
        assert!(
            sniff_udp(b"\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x12\x34\x56\x78\x99")
                .is_none()
        );
    }

    fn make_utp_syn(wnd: u32, ack: u16) -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0] = 0x41;
        b[2..4].copy_from_slice(&0x1234u16.to_be_bytes());
        b[4..8].copy_from_slice(&0x8c3a_91d2u32.to_be_bytes());
        b[12..16].copy_from_slice(&wnd.to_be_bytes());
        b[16..18].copy_from_slice(&1u16.to_be_bytes());
        b[18..20].copy_from_slice(&ack.to_be_bytes());
        b
    }

    #[test]
    fn utp_syn_is_weak_bittorrent() {
        let r = sniff_udp(&make_utp_syn(0x0010_0000, 0)).unwrap();
        assert_eq!(bt(Some(r)), Some(BtSignature::Utp));

        // uTorrent SYN with an 8-byte extension-bits extension.
        let mut ext = make_utp_syn(0x0010_0000, 0);
        ext[1] = 2;
        ext.extend_from_slice(&[0, 8, 0, 0, 0, 0, 0, 0x10, 0, 0]);
        assert!(bt(sniff_udp(&ext)) == Some(BtSignature::Utp));
    }

    #[test]
    fn utp_false_positives() {
        // Non-zero ack_nr or zero wnd_size must not look like a SYN (V2bX-pro strict check).
        assert!(sniff_udp(&make_utp_syn(0x0010_0000, 1)).is_none());
        assert!(sniff_udp(&make_utp_syn(0, 0)).is_none());
        // Non-zero timestamp_difference.
        let mut b = make_utp_syn(0x0010_0000, 0);
        b[8] = 1;
        assert!(sniff_udp(&b).is_none());
        // ST_DATA (type 0) / ST_STATE (type 2) headers.
        let mut b = make_utp_syn(0x0010_0000, 0);
        b[0] = 0x01;
        assert!(sniff_udp(&b).is_none());
        b[0] = 0x21;
        assert!(sniff_udp(&b).is_none());
        // SYN must not carry payload.
        let mut b = make_utp_syn(0x0010_0000, 0);
        b.extend_from_slice(b"payload");
        assert!(sniff_udp(&b).is_none());
        // Malformed extension chain (unknown type / bad length / truncated).
        let mut b = make_utp_syn(0x0010_0000, 0);
        b[1] = 3;
        b.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
        assert!(sniff_udp(&b).is_none());
        let mut b = make_utp_syn(0x0010_0000, 0);
        b[1] = 1;
        b.extend_from_slice(&[0, 3, 0, 0, 0]);
        assert!(sniff_udp(&b).is_none());
        let mut b = make_utp_syn(0x0010_0000, 0);
        b[1] = 2;
        b.extend_from_slice(&[0, 8, 0, 0]);
        assert!(sniff_udp(&b).is_none());
        // Too short.
        assert!(sniff_udp(&make_utp_syn(0x0010_0000, 0)[..19]).is_none());
    }

    #[test]
    fn signature_classification_and_detail_texts() {
        use BtSignature::*;
        let all = [PeerHandshake, HttpTracker, Dht, DhtIdle, UdpTracker, Utp];
        assert!(all.iter().all(|s| s.is_weak() == (*s == Utp)));
        assert!(all.iter().all(|s| s.is_drop_only() == (*s == DhtIdle)));
        let texts: std::collections::HashSet<_> = all.iter().map(|s| s.detail()).collect();
        assert_eq!(texts.len(), all.len());
        // The panel cuts the detail to 64 characters in the ban reason.
        assert!(texts.iter().all(|t| t.chars().count() <= 64));
    }

    #[test]
    fn bt_confirmer_needs_three_distinct_targets_within_a_minute() {
        let c = BtConfirmer::new();
        let now = Instant::now();
        // Repeated retries to the same target never confirm.
        for i in 0..10u64 {
            assert!(!c.confirm_at(7, "198.51.100.1:6969", now + Duration::from_secs(i)));
        }
        assert!(!c.confirm_at(7, "198.51.100.2:6969", now + Duration::from_secs(10)));
        // Another user's hits are independent.
        assert!(!c.confirm_at(8, "198.51.100.3:6969", now + Duration::from_secs(15)));
        assert!(
            c.confirm_at(7, "198.51.100.3:6969", now + Duration::from_secs(20)),
            "third distinct target confirms"
        );
        // Counter resets after a confirmation...
        assert!(!c.confirm_at(7, "198.51.100.4:6969", now + Duration::from_secs(25)));
        assert!(!c.confirm_at(7, "198.51.100.5:6969", now + Duration::from_secs(30)));
        // ...and hits older than the window expire.
        let later = now + Duration::from_secs(30) + BT_CONFIRM_WINDOW + Duration::from_secs(1);
        assert!(!c.confirm_at(7, "198.51.100.6:6969", later));
        assert!(!c.confirm_at(7, "198.51.100.7:6969", later + Duration::from_secs(1)));
        assert!(c.confirm_at(7, "198.51.100.8:6969", later + Duration::from_secs(2)));
        // Hits spread wider than the window never confirm.
        let c = BtConfirmer::new();
        for i in 0..10u64 {
            assert!(!c.confirm_at(
                9,
                &format!("198.51.100.{}:6969", i + 1),
                now + Duration::from_secs(31 * i)
            ));
        }
    }

    #[test]
    fn bt_confirmer_prunes_idle_users() {
        let c = BtConfirmer::new();
        let now = Instant::now();
        for uid in 0..100 {
            c.confirm_at(uid, "198.51.100.1:6969", now);
        }
        assert_eq!(c.tracked(), 100);
        c.confirm_at(1000, "198.51.100.1:6969", now + BT_SWEEP_INTERVAL);
        assert_eq!(c.tracked(), 1, "idle users swept");
    }
}

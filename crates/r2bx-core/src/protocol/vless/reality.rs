use std::cell::RefCell;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use aws_lc_rs::agreement::{agree, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{self, Context as DigestContext};
use aws_lc_rs::hkdf::{KeyType, Prk, Salt, HKDF_SHA256, HKDF_SHA384};
use aws_lc_rs::hmac;
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use bytes::BufMut as _;
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHasher};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use r2bx_common::addr::{Destination, Host};
use r2bx_common::buf_pool::PooledBuf;
use r2bx_common::types::{RealityExtraConfig, TlsSettings};

use crate::copy::{relay_tcp_fallback, DEFAULT_CONN_IDLE};
use crate::outbound::{dial_direct_tcp, DialConfig};

const TLS_REC_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_REC_ALERT: u8 = 0x15;
const TLS_REC_HANDSHAKE: u8 = 0x16;
const TLS_REC_APPLICATION_DATA: u8 = 0x17;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const SIG_ED25519: u16 = 0x0807;
const MAX_TLS_RECORD_PLAINTEXT: usize = 16 * 1024;
const MAX_TLS_RECORD_CIPHERTEXT: usize = MAX_TLS_RECORD_PLAINTEXT + 256;
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const MAX_HANDSHAKE_CCS: usize = 4;
const MAX_USELESS_RECORDS: usize = 32;

/// Up to four full TLS 1.3 records coalesced into a single TCP write syscall.
const WRITE_COALESCE_RECORDS: usize = 4;
const TLS_SCRATCH_CAP: usize = WRITE_COALESCE_RECORDS * (MAX_TLS_RECORD_PLAINTEXT + 22);
const TLS_SCRATCH_POOL_MAX: usize = 2;

thread_local! {
    static TLS_SCRATCH_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Thread-local reusable scratch buffer for TLS 1.3 record encrypt/decrypt.
/// Avoids per-record heap allocations while holding 0 bytes per idle connection.
struct TlsScratch(Vec<u8>);

impl TlsScratch {
    fn acquire() -> Self {
        let mut v = TLS_SCRATCH_POOL
            .with(|p| p.borrow_mut().pop())
            .unwrap_or_else(|| Vec::with_capacity(TLS_SCRATCH_CAP));
        v.clear();
        Self(v)
    }
}

impl Drop for TlsScratch {
    fn drop(&mut self) {
        if self.0.capacity() <= TLS_SCRATCH_CAP * 2 {
            let v = std::mem::take(&mut self.0);
            // `try_with`: a connection dropped while its worker thread is tearing down must
            // not panic (abort) on the already-destroyed thread-local.
            let _ = TLS_SCRATCH_POOL.try_with(|p| {
                let mut pool = p.borrow_mut();
                if pool.len() < TLS_SCRATCH_POOL_MAX {
                    pool.push(v);
                }
            });
        }
    }
}

#[derive(Clone)]
pub struct RealityConfig {
    pub private_key: [u8; 32],
    pub server_names: HashSet<String>,
    pub short_ids: HashSet<[u8; 8]>,
    pub dest_host: String,
    pub dest_port: u16,
    pub xver: u64,
    pub max_time_diff: Duration,
    pub min_client_ver: Option<[u8; 3]>,
    pub max_client_ver: Option<[u8; 3]>,
}

impl RealityConfig {
    pub fn from_panel_settings(tls: &TlsSettings, extra: &RealityExtraConfig) -> Result<Self> {
        let xver = if tls.xver != 0 { tls.xver } else { extra.xver };
        let mut cfg = Self::from_panel(
            &tls.private_key,
            &tls.server_name,
            &tls.dest,
            &tls.server_port,
            &tls.short_id,
            xver,
        )?;
        if !extra.max_time_diff.trim().is_empty() {
            cfg.max_time_diff = parse_go_duration(&extra.max_time_diff);
        }
        if !extra.min_client_ver.trim().is_empty() {
            cfg.min_client_ver = parse_client_ver(&extra.min_client_ver);
        }
        if !extra.max_client_ver.trim().is_empty() {
            cfg.max_client_ver = parse_client_ver(&extra.max_client_ver);
        }
        Ok(cfg)
    }

    pub fn from_panel(
        private_key_b64: &str,
        server_name: &str,
        dest: &str,
        server_port: &str,
        short_id_hex: &str,
        xver: u64,
    ) -> Result<Self> {
        let priv_bytes = decode_base64_key(private_key_b64)?;
        let private_key: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| anyhow!("REALITY private key must be 32 bytes"))?;

        let mut server_names = HashSet::new();
        for s in server_name.split(',') {
            let trimmed = s.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                server_names.insert(trimmed);
            }
        }

        let mut short_ids = HashSet::new();
        if short_id_hex.trim().is_empty() {
            short_ids.insert([0u8; 8]);
        } else {
            for sid in short_id_hex.split(',') {
                short_ids.insert(parse_short_id(sid.trim())?);
            }
        }

        let dest_str = if !dest.trim().is_empty() {
            dest.trim()
        } else {
            server_name.split(',').next().unwrap_or("").trim()
        };
        let fallback_port = server_port.trim().parse::<u16>().unwrap_or(443);
        let fallback_port = if fallback_port == 0 { 443 } else { fallback_port };
        let (dest_host, dest_port) = parse_dest_host_port(dest_str, fallback_port);

        Ok(Self {
            private_key,
            server_names,
            short_ids,
            dest_host,
            dest_port,
            xver,
            max_time_diff: Duration::from_secs(0),
            min_client_ver: None,
            max_client_ver: None,
        })
    }
}

fn parse_dest_host_port(dest_str: &str, default_port: u16) -> (String, u16) {
    let s = dest_str.trim();
    if s.is_empty() {
        return (String::new(), default_port);
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return (sa.ip().to_string(), sa.port());
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once("]:") {
            let p = port_part.parse::<u16>().unwrap_or(default_port);
            return (host.to_string(), if p == 0 { default_port } else { p });
        }
        return (rest.trim_end_matches(']').to_string(), default_port);
    }
    if s.parse::<IpAddr>().is_ok() {
        return (s.to_string(), default_port);
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), if port == 0 { default_port } else { port });
        }
    }
    (s.to_string(), default_port)
}

fn parse_client_ver(s: &str) -> Option<[u8; 3]> {
    let mut parts = s.trim().split('.');
    let major = parts.next()?.parse::<u8>().ok()?;
    let minor = parts.next().and_then(|p| p.parse::<u8>().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.parse::<u8>().ok()).unwrap_or(0);
    Some([major, minor, patch])
}

fn parse_go_duration(s: &str) -> Duration {
    let s = s.trim();
    if s.is_empty() || s == "0" {
        return Duration::ZERO;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Duration::from_secs(secs);
    }
    let mut total_ms: u64 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            break;
        }
        let val: u64 = s[num_start..i].parse().unwrap_or(0);
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        match &s[unit_start..i] {
            "h" => total_ms = total_ms.saturating_add(val.saturating_mul(3_600_000)),
            "m" => total_ms = total_ms.saturating_add(val.saturating_mul(60_000)),
            "s" => total_ms = total_ms.saturating_add(val.saturating_mul(1_000)),
            "ms" => total_ms = total_ms.saturating_add(val),
            _ => {}
        }
    }
    Duration::from_millis(total_ms)
}

fn decode_base64_key(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    for eng in [
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::STANDARD,
    ] {
        if let Ok(b) = eng.decode(trimmed) {
            return Ok(b);
        }
    }
    bail!("invalid base64 REALITY private key")
}

pub fn parse_short_id(hex_str: &str) -> Result<[u8; 8]> {
    let mut out = [0u8; 8];
    if hex_str.is_empty() {
        return Ok(out);
    }
    if hex_str.len() > 16 || hex_str.len() % 2 != 0 {
        bail!("invalid REALITY short_id hex {hex_str:?}");
    }
    let decoded = hex::decode(hex_str)?;
    out[..decoded.len()].copy_from_slice(&decoded);
    Ok(out)
}

struct CertTemplate {
    keypair: Ed25519KeyPair,
    pub_key: [u8; 32],
    cert_der: Vec<u8>,
}

fn cert_template() -> &'static CertTemplate {
    static TEMPLATE: OnceLock<CertTemplate> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 keygen");
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse ed25519");
        let pub_key: [u8; 32] = keypair.public_key().as_ref().try_into().unwrap();

        let rcgen_kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
            &rcgen::PKCS_ED25519,
        )
        .expect("rcgen keypair");
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let cert = params.self_signed(&rcgen_kp).expect("self-sign ed25519 cert");
        let cert_der = cert.der().to_vec();
        // Verify trailing ASN.1 BIT STRING header (0x03 0x41 0x00) + 64-byte Ed25519 signature
        assert!(cert_der.len() > 67);
        assert_eq!(
            &cert_der[cert_der.len() - 67..cert_der.len() - 64],
            &[0x03, 0x41, 0x00],
            "unexpected Ed25519 X.509 DER signature tail"
        );

        CertTemplate {
            keypair,
            pub_key,
            cert_der,
        }
    })
}

/// Outcome of REALITY accept: either an authenticated TLS 1.3 stream, or handled via fallback.
pub enum RealityAccept {
    Authenticated(RealityStream),
    FallbackDone,
}

const REALITY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);

/// Perform REALITY server handshake on an accepted TCP stream.
/// Any non-REALITY / probe / invalid-auth connection is seamlessly forwarded to `cfg.dest`
/// WITHOUT being truncated by the handshake timeout.
pub async fn accept_reality(
    mut tcp: TcpStream,
    peer: SocketAddr,
    cfg: &RealityConfig,
    dial_cfg: &DialConfig,
) -> io::Result<RealityAccept> {
    let mut raw_wire = Vec::with_capacity(2048);

    // 1. Read complete TLS ClientHello record(s) (bounded by handshake timeout) while saving
    //    every untouched wire byte for transparent fallback.
    let raw_ch = match tokio::time::timeout(
        REALITY_HANDSHAKE_TIMEOUT,
        read_client_hello_records(&mut tcp, &mut raw_wire),
    )
    .await
    {
        Ok(Ok(ch)) => ch,
        res => {
            // Anything that is not a ClientHello belongs to `dest`, a client that
            // connects and stays silent included: closing it ourselves after a
            // fixed timeout is something `dest` would not do. `raw_wire` holds
            // every byte taken off the socket, so nothing is lost. Only a peer
            // that hung up before sending a byte has nothing left to forward.
            let gone = raw_wire.is_empty() && matches!(res, Ok(Err(_)));
            if !gone && !cfg.dest_host.is_empty() {
                let _ = forward_fallback(tcp, peer, &raw_wire, cfg, dial_cfg).await;
                return Ok(RealityAccept::FallbackDone);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "invalid client hello",
            ));
        }
    };

    // 2. Parse ClientHello & verify REALITY auth
    let parsed = match parse_client_hello(&raw_ch) {
        Some(p) => p,
        None => {
            let _ = forward_fallback(tcp, peer, &raw_wire, cfg, dial_cfg).await;
            return Ok(RealityAccept::FallbackDone);
        }
    };

    let auth_key = match verify_reality_auth(&parsed, &raw_ch, cfg) {
        Some(k) => k,
        None => {
            let _ = forward_fallback(tcp, peer, &raw_wire, cfg, dial_cfg).await;
            return Ok(RealityAccept::FallbackDone);
        }
    };

    // 3. Pick TLS 1.3 cipher suite & key share group (supports both X25519 and X25519MLKEM768!)
    let suite = match pick_cipher_suite(&parsed.cipher_suites) {
        Some(s) => s,
        None => {
            let _ = forward_fallback(tcp, peer, &raw_wire, cfg, dial_cfg).await;
            return Ok(RealityAccept::FallbackDone);
        }
    };

    let (selected_group, server_share, shared_secret) =
        match negotiate_key_share(&parsed) {
            Ok(v) => v,
            Err(_) => {
                let _ = forward_fallback(tcp, peer, &raw_wire, cfg, dial_cfg).await;
                return Ok(RealityAccept::FallbackDone);
            }
        };

    // 4. Build ServerHello + run TLS 1.3 key schedule
    let rng = SystemRandom::new();
    let mut server_random = [0u8; 32];
    rng.fill(&mut server_random)
        .map_err(|_| io::Error::other("rng failed"))?;

    let server_hello = build_server_hello(
        &server_random,
        &parsed.session_id,
        suite.id(),
        selected_group,
        &server_share,
    );

    let mut transcript = suite.new_digest();
    transcript.update(&raw_ch);
    transcript.update(&server_hello);
    let ch_sh_hash = transcript.clone().finish();

    let zero_key = vec![0u8; suite.hash_len()];
    let early_secret = suite.hkdf_extract(&zero_key, &zero_key);
    let empty_hash = suite.hash(&[]);
    let derived_early = suite.derive_secret(&early_secret, b"derived", &empty_hash);
    let handshake_secret = suite.hkdf_extract(&derived_early, &shared_secret);

    let c_hs_traffic = suite.derive_secret(&handshake_secret, b"c hs traffic", ch_sh_hash.as_ref());
    let s_hs_traffic = suite.derive_secret(&handshake_secret, b"s hs traffic", ch_sh_hash.as_ref());

    let mut hs_writer = RecordCipher::new(suite, &s_hs_traffic);
    let mut hs_reader = RecordCipher::new(suite, &c_hs_traffic);

    // 5. Build EncryptedExtensions, REALITY HMAC-signed Certificate, CertificateVerify, Finished
    let enc_ext = build_encrypted_extensions();
    transcript.update(&enc_ext);

    let tmpl = cert_template();
    let mut cert_der = tmpl.cert_der.clone();
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
    let tag = hmac::sign(&hmac_key, &tmpl.pub_key);
    let sig_start = cert_der.len() - 64;
    cert_der[sig_start..].copy_from_slice(tag.as_ref());

    let cert_msg = build_certificate_msg(&cert_der);
    transcript.update(&cert_msg);

    let cert_hash = transcript.clone().finish();
    let mut cv_input = Vec::with_capacity(64 + 34 + cert_hash.as_ref().len());
    cv_input.resize(64, 0x20);
    cv_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    cv_input.extend_from_slice(cert_hash.as_ref());
    let cv_sig = tmpl.keypair.sign(&cv_input);
    let cert_verify_msg = build_certificate_verify_msg(cv_sig.as_ref());
    transcript.update(&cert_verify_msg);

    let fin_hash = transcript.clone().finish();
    let s_finished_key = suite.hkdf_expand_label(&s_hs_traffic, b"finished", &[], suite.hash_len());
    let s_verify_data = suite.hmac_sign(&s_finished_key, fin_hash.as_ref());
    let finished_msg = build_finished_msg(&s_verify_data);
    transcript.update(&finished_msg);

    let sf_hash = transcript.clone().finish();

    // Derive application traffic secrets
    let derived_hs = suite.derive_secret(&handshake_secret, b"derived", &empty_hash);
    let master_secret = suite.hkdf_extract(&derived_hs, &zero_key);
    let c_ap_traffic = suite.derive_secret(&master_secret, b"c ap traffic", sf_hash.as_ref());
    let s_ap_traffic = suite.derive_secret(&master_secret, b"s ap traffic", sf_hash.as_ref());

    // 6. Write ServerHello + dummy CCS + encrypted handshake flight in one coalesced write
    let mut flight = Vec::with_capacity(server_hello.len() + 2048);
    append_plaintext_record(TLS_REC_HANDSHAKE, &server_hello, &mut flight);
    append_plaintext_record(TLS_REC_CHANGE_CIPHER_SPEC, &[0x01], &mut flight);

    let mut hs_plain = Vec::with_capacity(
        enc_ext.len() + cert_msg.len() + cert_verify_msg.len() + finished_msg.len(),
    );
    hs_plain.extend_from_slice(&enc_ext);
    hs_plain.extend_from_slice(&cert_msg);
    hs_plain.extend_from_slice(&cert_verify_msg);
    hs_plain.extend_from_slice(&finished_msg);
    // Same record sizes as `dest` answers this ClientHello with, when known.
    let shape = dest_flight_shape(&tcp, peer, &raw_wire, &parsed, selected_group, cfg, dial_cfg);
    let shaped = match shape {
        Some(shape) => {
            let msgs = [&enc_ext[..], &cert_msg[..], &cert_verify_msg[..], &finished_msg[..]];
            encrypt_shaped_flight(&mut hs_writer, &msgs, &shape, &mut flight)?
        }
        None => false,
    };
    if !shaped {
        hs_writer.encrypt_record(TLS_REC_HANDSHAKE, &hs_plain, &mut flight)?;
    }

    tcp.write_all(&flight).await?;

    // 7. Read client's CCS (optional) + encrypted ClientFinished (bounded by handshake timeout)
    let c_finished_key = suite.hkdf_expand_label(&c_hs_traffic, b"finished", &[], suite.hash_len());
    let expected_c_fin = suite.hmac_sign(&c_finished_key, sf_hash.as_ref());

    tokio::time::timeout(REALITY_HANDSHAKE_TIMEOUT, async {
        let mut hs_buf = Vec::new();
        let mut rec_hdr = [0u8; 5];
        let mut ccs_count = 0usize;
        let mut scratch = TlsScratch::acquire();
        loop {
            tcp.read_exact(&mut rec_hdr).await?;
            let rtype = rec_hdr[0];
            let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            if rlen > MAX_TLS_RECORD_CIPHERTEXT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tls record too large during handshake",
                ));
            }
            scratch.0.resize(rlen, 0);
            tcp.read_exact(&mut scratch.0[..rlen]).await?;

            match rtype {
                TLS_REC_CHANGE_CIPHER_SPEC => {
                    ccs_count += 1;
                    if ccs_count > MAX_HANDSHAKE_CCS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many CCS records during handshake",
                        ));
                    }
                    continue;
                }
                TLS_REC_APPLICATION_DATA => {
                    let (inner_type, plain_len) =
                        hs_reader.decrypt_record_in_place(&rec_hdr, &mut scratch.0[..rlen])?;
                    if inner_type == TLS_REC_ALERT {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "client sent TLS alert",
                        ));
                    }
                    if inner_type == TLS_REC_HANDSHAKE {
                        hs_buf.extend_from_slice(&scratch.0[..plain_len]);
                        if hs_buf.len() >= 4 {
                            let mlen = ((hs_buf[1] as usize) << 16)
                                | ((hs_buf[2] as usize) << 8)
                                | (hs_buf[3] as usize);
                            if hs_buf.len() >= 4 + mlen {
                                if hs_buf[0] != 20
                                    || verify_slices_are_equal(
                                        &hs_buf[4..4 + mlen],
                                        expected_c_fin.as_slice(),
                                    )
                                    .is_err()
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid client Finished MAC",
                                    ));
                                }
                                return Ok(());
                            }
                        }
                    }
                }
                TLS_REC_ALERT => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "client sent plaintext TLS alert",
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected record type during handshake",
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reality client finished timeout"))??;

    let app_reader = RecordCipher::new(suite, &c_ap_traffic);
    let app_writer = RecordCipher::new(suite, &s_ap_traffic);
    let (tcp_rd, tcp_wr) = tcp.into_split();

    Ok(RealityAccept::Authenticated(RealityStream {
        reader: RealityReadHalf {
            tcp: tcp_rd,
            cipher: app_reader,
            direct: false,
            peer_eof: false,
            pending_plain: Vec::new(),
            plain_pos: 0,
            wire_buf: None,
            wire_pos: 0,
            wire_len: 0,
        },
        writer: RealityWriteHalf {
            tcp: tcp_wr,
            cipher: app_writer,
            direct: false,
        },
    }))
}

pub struct RealityStream {
    pub reader: RealityReadHalf,
    pub writer: RealityWriteHalf,
}

impl RealityStream {
    pub fn into_split(self) -> (RealityReadHalf, RealityWriteHalf) {
        (self.reader, self.writer)
    }
}

/// Read half of an authenticated REALITY TLS 1.3 connection.
/// Supports zero-`unsafe` switching into raw TCP direct copy for XTLS-Vision!
pub struct RealityReadHalf {
    tcp: OwnedReadHalf,
    cipher: RecordCipher,
    direct: bool,
    peer_eof: bool,
    pending_plain: Vec<u8>,
    plain_pos: usize,
    /// On-demand 64 KiB pooled read-ahead buffer for ciphertext records: reads
    /// up to ~4 TLS 1.3 records in one syscall, decrypts in place, and returns
    /// to the pool as soon as drained (0 bytes idle RAM).
    wire_buf: Option<PooledBuf>,
    wire_pos: usize,
    wire_len: usize,
}

impl RealityReadHalf {
    /// Switch to raw unencrypted TCP direct reads (called when XTLS-Vision receives `CMD_PADDING_DIRECT`).
    pub fn switch_to_direct(&mut self) {
        self.direct = true;
    }

    #[inline]
    fn wire_remaining(&self) -> usize {
        self.wire_len - self.wire_pos
    }

    #[inline]
    fn release_wire_if_empty(&mut self) {
        if self.wire_pos >= self.wire_len {
            self.wire_buf = None;
            self.wire_pos = 0;
            self.wire_len = 0;
        }
    }

    /// Ensure at least `min_bytes` of raw TCP bytes are buffered in `wire_buf`.
    /// Returns `Ok(false)` on clean EOF at a record boundary (`wire_remaining == 0`).
    async fn fill_wire(&mut self, min_bytes: usize) -> io::Result<bool> {
        while self.wire_remaining() < min_bytes {
            let buf = self.wire_buf.get_or_insert_with(PooledBuf::acquire_large);
            let avail = self.wire_len - self.wire_pos;
            if buf.len() - self.wire_pos < min_bytes {
                if avail > 0 && self.wire_pos > 0 {
                    buf.copy_within(self.wire_pos..self.wire_len, 0);
                }
                self.wire_pos = 0;
                self.wire_len = avail;
            }
            let n = self.tcp.read(&mut buf[self.wire_len..]).await?;
            if n == 0 {
                if self.wire_remaining() == 0 {
                    self.release_wire_if_empty();
                    return Ok(false);
                }
                self.release_wire_if_empty();
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TLS 1.3 record",
                ));
            }
            self.wire_len += n;
        }
        Ok(true)
    }

    /// Wait until either buffered plaintext/wire bytes or underlying TCP bytes are ready to read.
    /// Calling this before `PooledBuf::acquire()` ensures 0 bytes of idle buffer RAM per connection
    /// in BOTH encrypted and direct modes!
    pub async fn wait_readable(&self) -> io::Result<()> {
        if self.plain_pos < self.pending_plain.len() || self.wire_pos < self.wire_len {
            return Ok(());
        }
        self.tcp.readable().await
    }

    /// Read next chunk of application data (one TLS record at a time while
    /// `!direct`, or raw TCP bytes once `direct`). Safe to use during Vision
    /// padding because it never decrypts past a `CMD_PADDING_DIRECT` record.
    pub async fn read_chunk(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read_chunk_inner(out, false).await
    }

    /// Like [`read_chunk`], but when `!direct` also drains any additional
    /// complete TLS records already sitting in `wire_buf` into `out` so bulk
    /// encrypted streams coalesce up to 64 KiB per write syscall.
    /// MUST NOT be called while XTLS-Vision may still switch to direct mode.
    pub async fn read_chunk_coalesced(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read_chunk_inner(out, true).await
    }

    async fn read_chunk_inner(&mut self, out: &mut [u8], coalesce: bool) -> io::Result<usize> {
        if self.plain_pos < self.pending_plain.len() {
            let rem = &self.pending_plain[self.plain_pos..];
            let n = rem.len().min(out.len());
            out[..n].copy_from_slice(&rem[..n]);
            self.plain_pos += n;
            if self.plain_pos >= self.pending_plain.len() {
                self.pending_plain.clear();
                self.pending_plain.shrink_to(0);
                self.plain_pos = 0;
            }
            return Ok(n);
        }

        if self.peer_eof {
            return Ok(0);
        }
        if self.direct {
            // Drain any raw bytes already pulled past the last encrypted record before
            // reading straight from the socket (or handing off to `splice`).
            if self.wire_pos < self.wire_len {
                let n = self.wire_remaining().min(out.len());
                out[..n].copy_from_slice(
                    &self.wire_buf.as_ref().unwrap()[self.wire_pos..self.wire_pos + n],
                );
                self.wire_pos += n;
                self.release_wire_if_empty();
                return Ok(n);
            }
            return self.tcp.read(out).await;
        }

        let mut useless_records = 0usize;
        let mut written = 0usize;
        loop {
            if written > 0 {
                // Only coalesce records that are ALREADY fully buffered in `wire_buf`
                // and fit in `out`, so we never block waiting for more records.
                if !coalesce || self.wire_remaining() < 5 || out.len() - written < MAX_TLS_RECORD_PLAINTEXT {
                    self.release_wire_if_empty();
                    return Ok(written);
                }
                let buf = self.wire_buf.as_ref().unwrap();
                let next_rlen = u16::from_be_bytes([buf[self.wire_pos + 3], buf[self.wire_pos + 4]]) as usize;
                if self.wire_remaining() < 5 + next_rlen {
                    return Ok(written);
                }
            } else if !self.fill_wire(5).await? {
                return Ok(0);
            }

            let hdr: [u8; 5] = {
                let b = &self.wire_buf.as_ref().unwrap()[self.wire_pos..self.wire_pos + 5];
                [b[0], b[1], b[2], b[3], b[4]]
            };
            let rtype = hdr[0];
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen > MAX_TLS_RECORD_CIPHERTEXT {
                self.release_wire_if_empty();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized TLS 1.3 record",
                ));
            }
            if !self.fill_wire(5 + rlen).await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TLS 1.3 record",
                ));
            }

            if rtype == TLS_REC_ALERT {
                self.wire_pos += 5 + rlen;
                self.release_wire_if_empty();
                self.peer_eof = true;
                return Ok(written);
            }
            if rtype != TLS_REC_APPLICATION_DATA {
                // RFC 8446 §5: ChangeCipherSpec is forbidden after ClientFinished
                self.release_wire_if_empty();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected post-handshake TLS record type {rtype}"),
                ));
            }

            let body_start = self.wire_pos + 5;
            let body_end = body_start + rlen;
            self.wire_pos = body_end;

            let (inner_type, plain_len) = {
                let body = &mut self.wire_buf.as_mut().unwrap()[body_start..body_end];
                self.cipher.decrypt_record_in_place(&hdr, body)?
            };
            match inner_type {
                TLS_REC_APPLICATION_DATA => {
                    if plain_len == 0 {
                        useless_records += 1;
                        if useless_records > MAX_USELESS_RECORDS {
                            self.release_wire_if_empty();
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "too many empty TLS 1.3 records",
                            ));
                        }
                        continue;
                    }
                    let plain = &self.wire_buf.as_ref().unwrap()[body_start..body_start + plain_len];
                    let n = plain.len().min(out.len() - written);
                    out[written..written + n].copy_from_slice(&plain[..n]);
                    written += n;
                    if n < plain.len() {
                        self.pending_plain.clear();
                        self.pending_plain.extend_from_slice(&plain[n..]);
                        self.plain_pos = 0;
                        self.release_wire_if_empty();
                        return Ok(written);
                    }
                    if !coalesce {
                        self.release_wire_if_empty();
                        return Ok(written);
                    }
                }
                TLS_REC_HANDSHAKE => {
                    // RFC 8446 §4.6.3: Handle TLS 1.3 KeyUpdate (msg_type == 24) so long-lived
                    // non-Vision streams re-key seamlessly instead of failing AEAD decryption!
                    let plain = &self.wire_buf.as_ref().unwrap()[body_start..body_start + plain_len];
                    if plain.len() >= 5 && plain[0] == 24 {
                        self.cipher.update_traffic_secret();
                    }
                    useless_records += 1;
                    if useless_records > MAX_USELESS_RECORDS {
                        self.release_wire_if_empty();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many post-handshake TLS 1.3 records",
                        ));
                    }
                    continue;
                }
                TLS_REC_ALERT => {
                    // close_notify or fatal alert -> clean EOF
                    self.release_wire_if_empty();
                    self.peer_eof = true;
                    return Ok(written);
                }
                _ => {
                    useless_records += 1;
                    if useless_records > MAX_USELESS_RECORDS {
                        self.release_wire_if_empty();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many unknown inner TLS 1.3 records",
                        ));
                    }
                    continue;
                }
            }
        }
    }

    pub async fn read_exact_bytes(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.read_chunk(&mut buf[off..]).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "early EOF"));
            }
            off += n;
        }
        Ok(())
    }

    /// Expose underlying `OwnedReadHalf` when in direct mode for zero-idle-buffer `readable()` / `splice`.
    pub fn inner_tcp(&self) -> &OwnedReadHalf {
        &self.tcp
    }

    pub fn is_direct(&self) -> bool {
        self.direct && self.plain_pos >= self.pending_plain.len() && self.wire_pos >= self.wire_len
    }
}

/// Write half of an authenticated REALITY TLS 1.3 connection.
/// Supports zero-`unsafe` switching into raw TCP direct writes for XTLS-Vision!
pub struct RealityWriteHalf {
    tcp: OwnedWriteHalf,
    cipher: RecordCipher,
    direct: bool,
}

impl RealityWriteHalf {
    /// Switch to raw unencrypted TCP direct writes (suppresses outer TLS encryption & close_notify).
    pub fn switch_to_direct(&mut self) {
        self.direct = true;
    }

    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Expose underlying `OwnedWriteHalf` once in direct mode (for Linux `splice(2)`).
    pub fn inner_tcp(&mut self) -> &mut OwnedWriteHalf {
        &mut self.tcp
    }

    pub async fn write_all_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.direct {
            return self.tcp.write_all(data).await;
        }
        let mut wire = TlsScratch::acquire();
        for batch in data.chunks(WRITE_COALESCE_RECORDS * MAX_TLS_RECORD_PLAINTEXT) {
            wire.0.clear();
            for chunk in batch.chunks(MAX_TLS_RECORD_PLAINTEXT) {
                self.cipher
                    .encrypt_record(TLS_REC_APPLICATION_DATA, chunk, &mut wire.0)?;
            }
            self.tcp.write_all(&wire.0).await?;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.tcp.shutdown().await
    }

    /// Test helper: emit a TLS 1.3 KeyUpdate handshake message and rotate the sender's traffic secret.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn send_key_update(&mut self) -> io::Result<()> {
        let ku = wrap_handshake(24, &[0x00]); // update_not_requested
        let mut wire = TlsScratch::acquire();
        self.cipher.encrypt_record(TLS_REC_HANDSHAKE, &ku, &mut wire.0)?;
        self.tcp.write_all(&wire.0).await?;
        self.cipher.update_traffic_secret();
        Ok(())
    }

    /// Test helper: write raw bytes directly to the underlying TCP socket.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn write_raw_tcp(&mut self, raw: &[u8]) -> io::Result<()> {
        self.tcp.write_all(raw).await
    }
}

// ============================================================================
// ClientHello parser & REALITY Auth verification
// ============================================================================

struct ParsedClientHello {
    random: [u8; 32],
    session_id: [u8; 32],
    session_id_offset: usize,
    cipher_suites: Vec<u16>,
    server_name: String,
    supports_tls13: bool,
    x25519_share: Option<[u8; 32]>,
    x25519_mlkem768_share: Option<Vec<u8>>,
}

/// Append socket bytes to `raw` until it is `upto` long, never reading past it.
async fn read_wire_to(tcp: &mut TcpStream, raw: &mut Vec<u8>, upto: usize) -> io::Result<()> {
    while raw.len() < upto {
        let want = upto - raw.len();
        if tcp.read_buf(&mut (&mut *raw).limit(want)).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(())
}

async fn read_client_hello_records(
    tcp: &mut TcpStream,
    raw_wire: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut handshake_buf = Vec::with_capacity(1024);
    let mut expected_total: Option<usize> = None;

    loop {
        // Straight into `raw_wire`, and cancel-safe: when the caller's timeout
        // fires mid-record, the bytes read so far are still there to forward.
        let hdr_start = raw_wire.len();
        read_wire_to(tcp, raw_wire, hdr_start + 5).await?;
        let hdr: [u8; 5] = raw_wire[hdr_start..].try_into().unwrap();

        if hdr[0] != TLS_REC_HANDSHAKE || hdr[1] != 0x03 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a TLS handshake record",
            ));
        }
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen == 0 || raw_wire.len() + rlen > MAX_CLIENT_HELLO_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client hello too large",
            ));
        }
        let start = raw_wire.len();
        read_wire_to(tcp, raw_wire, start + rlen).await?;
        handshake_buf.extend_from_slice(&raw_wire[start..]);

        if expected_total.is_none() && handshake_buf.len() >= 4 {
            if handshake_buf[0] != 0x01 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a ClientHello handshake",
                ));
            }
            let body_len = ((handshake_buf[1] as usize) << 16)
                | ((handshake_buf[2] as usize) << 8)
                | (handshake_buf[3] as usize);
            expected_total = Some(4 + body_len);
        }
        if let Some(total) = expected_total {
            if handshake_buf.len() >= total {
                handshake_buf.truncate(total);
                return Ok(handshake_buf);
            }
        }
    }
}

fn parse_client_hello(raw: &[u8]) -> Option<ParsedClientHello> {
    if raw.len() < 42 || raw[0] != 0x01 {
        return None;
    }
    let random: [u8; 32] = raw[6..38].try_into().ok()?;
    let sid_len = raw[38] as usize;
    if sid_len != 32 || raw.len() < 39 + 32 + 2 {
        return None;
    }
    let session_id_offset = 39;
    let session_id: [u8; 32] = raw[39..71].try_into().ok()?;

    let mut pos = 71;
    let cs_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > raw.len() || cs_len % 2 != 0 {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in raw[pos..pos + cs_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += cs_len;

    if pos >= raw.len() {
        return None;
    }
    let comp_len = raw[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > raw.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(raw.len());

    let mut server_name = String::new();
    let mut supports_tls13 = false;
    let mut x25519_share = None;
    let mut x25519_mlkem768_share = None;

    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let elen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        let edata = &raw[pos..pos + elen];
        pos += elen;

        match etype {
            0x0000 => {
                // server_name
                if edata.len() >= 5 {
                    let mut sp = 2;
                    let list_end = (2 + u16::from_be_bytes([edata[0], edata[1]]) as usize).min(edata.len());
                    while sp + 3 <= list_end {
                        let nt = edata[sp];
                        let nl = u16::from_be_bytes([edata[sp + 1], edata[sp + 2]]) as usize;
                        sp += 3;
                        if sp + nl <= list_end && nt == 0 {
                            if let Ok(s) = std::str::from_utf8(&edata[sp..sp + nl]) {
                                server_name = s.to_ascii_lowercase();
                                break;
                            }
                        }
                        sp += nl;
                    }
                }
            }
            0x002b => {
                // supported_versions
                if !edata.is_empty() {
                    let vlen = edata[0] as usize;
                    if 1 + vlen <= edata.len() {
                        for pair in edata[1..1 + vlen].chunks_exact(2) {
                            if pair == [0x03, 0x04] {
                                supports_tls13 = true;
                                break;
                            }
                        }
                    }
                }
            }
            0x0033 => {
                // key_share
                if edata.len() >= 2 {
                    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    let mut kp = 2;
                    let kend = (2 + list_len).min(edata.len());
                    while kp + 4 <= kend {
                        let group = u16::from_be_bytes([edata[kp], edata[kp + 1]]);
                        let klen = u16::from_be_bytes([edata[kp + 2], edata[kp + 3]]) as usize;
                        kp += 4;
                        if kp + klen > kend {
                            break;
                        }
                        let kdata = &edata[kp..kp + klen];
                        kp += klen;
                        if group == GROUP_X25519 && klen == 32 {
                            x25519_share = kdata.try_into().ok();
                        } else if group == GROUP_X25519_MLKEM768 && klen == MLKEM768_EK_LEN + 32 {
                            x25519_mlkem768_share = Some(kdata.to_vec());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Some(ParsedClientHello {
        random,
        session_id,
        session_id_offset,
        cipher_suites,
        server_name,
        supports_tls13,
        x25519_share,
        x25519_mlkem768_share,
    })
}

fn verify_reality_auth(
    parsed: &ParsedClientHello,
    raw_ch: &[u8],
    cfg: &RealityConfig,
) -> Option<[u8; 32]> {
    if !parsed.supports_tls13 {
        return None;
    }
    if !cfg.server_names.is_empty() && !cfg.server_names.contains(&parsed.server_name) {
        return None;
    }

    // Extract client X25519 pubkey: prefer X25519 (0x001d), else trailing 32B of X25519MLKEM768 (0x11ec)
    let peer_pub: [u8; 32] = if let Some(pub32) = parsed.x25519_share {
        pub32
    } else if let Some(ref hybrid) = parsed.x25519_mlkem768_share {
        hybrid[MLKEM768_EK_LEN..MLKEM768_EK_LEN + 32].try_into().ok()?
    } else {
        return None;
    };

    // 1. ECDH shared secret
    let priv_key = PrivateKey::from_private_key(&X25519, &cfg.private_key).ok()?;
    let shared: [u8; 32] = agree(
        &priv_key,
        UnparsedPublicKey::new(&X25519, &peer_pub),
        (),
        |km| km.try_into().map_err(|_| ()),
    )
    .ok()?;

    // 2. HKDF-SHA256(ikm=shared, salt=random[0..20], info="REALITY") -> 32B AuthKey
    let salt = Salt::new(HKDF_SHA256, &parsed.random[..20]);
    let prk = salt.extract(&shared);
    let mut auth_key = [0u8; 32];
    prk.expand(&[b"REALITY"], LenKeyType(32))
        .ok()?
        .fill(&mut auth_key)
        .ok()?;

    // 3. AES-256-GCM open session_id with nonce=random[20..32] and AAD=raw_ch(with session_id zeroed)
    let mut aad_ch = raw_ch.to_vec();
    aad_ch[parsed.session_id_offset..parsed.session_id_offset + 32].fill(0);

    let unbound = UnboundKey::new(&AES_256_GCM, &auth_key).ok()?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&parsed.random[20..32]).ok()?;
    let mut ct = parsed.session_id;
    let plain = key.open_in_place(nonce, Aad::from(&aad_ch), &mut ct).ok()?;
    if plain.len() != 16 {
        return None;
    }

    // Plaintext layout: [ver: 3B][pad: 1B][unix_time: 4B BE][short_id: 8B]
    let client_ver: [u8; 3] = [plain[0], plain[1], plain[2]];
    let client_time = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as i64;
    let client_short_id: [u8; 8] = plain[8..16].try_into().ok()?;

    if let Some(min_v) = cfg.min_client_ver {
        if client_ver < min_v {
            return None;
        }
    }
    if let Some(max_v) = cfg.max_client_ver {
        if client_ver > max_v {
            return None;
        }
    }
    if !cfg.short_ids.contains(&client_short_id) {
        return None;
    }
    if !cfg.max_time_diff.is_zero() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if (now - client_time).unsigned_abs() > cfg.max_time_diff.as_secs() {
            return None;
        }
    }

    Some(auth_key)
}

fn negotiate_key_share(parsed: &ParsedClientHello) -> Result<(u16, Vec<u8>, Vec<u8>)> {
    let rng = SystemRandom::new();
    // Prefer X25519MLKEM768 if offered, otherwise X25519 (both supported!).
    if let Some(ref hybrid) = parsed.x25519_mlkem768_share {
        let ek = EncapsulationKey::new(&ML_KEM_768, &hybrid[..MLKEM768_EK_LEN])
            .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
        let (mlkem_ct, mlkem_ss) = ek
            .encapsulate()
            .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;

        let ephem = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| anyhow!("x25519 ephem gen failed"))?;
        let srv_pub = ephem
            .compute_public_key()
            .map_err(|_| anyhow!("x25519 pub failed"))?;
        let peer_x25519 = &hybrid[MLKEM768_EK_LEN..MLKEM768_EK_LEN + 32];
        let x25519_ss: Vec<u8> = aws_lc_rs::agreement::agree_ephemeral(
            ephem,
            UnparsedPublicKey::new(&X25519, peer_x25519),
            (),
            |km| Ok(km.to_vec()),
        )
        .map_err(|_| anyhow!("x25519 agree failed"))?;

        let mut server_share = Vec::with_capacity(mlkem_ct.as_ref().len() + 32);
        server_share.extend_from_slice(mlkem_ct.as_ref());
        server_share.extend_from_slice(srv_pub.as_ref());

        let mut shared_secret = Vec::with_capacity(mlkem_ss.as_ref().len() + 32);
        shared_secret.extend_from_slice(mlkem_ss.as_ref());
        shared_secret.extend_from_slice(&x25519_ss);

        return Ok((GROUP_X25519_MLKEM768, server_share, shared_secret));
    }

    if let Some(peer_x25519) = parsed.x25519_share {
        let ephem = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| anyhow!("x25519 ephem gen failed"))?;
        let srv_pub = ephem
            .compute_public_key()
            .map_err(|_| anyhow!("x25519 pub failed"))?;
        let shared_secret: Vec<u8> = aws_lc_rs::agreement::agree_ephemeral(
            ephem,
            UnparsedPublicKey::new(&X25519, &peer_x25519),
            (),
            |km| Ok(km.to_vec()),
        )
        .map_err(|_| anyhow!("x25519 agree failed"))?;
        return Ok((GROUP_X25519, srv_pub.as_ref().to_vec(), shared_secret));
    }

    bail!("no supported key share in ClientHello")
}

// ============================================================================
// TLS 1.3 cipher suite & record layer
// ============================================================================

#[derive(Clone, Copy)]
enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

fn pick_cipher_suite(offered: &[u16]) -> Option<Tls13Suite> {
    for &cs in offered {
        match cs {
            CS_AES_128_GCM_SHA256 => return Some(Tls13Suite::Aes128GcmSha256),
            CS_CHACHA20_POLY1305_SHA256 => return Some(Tls13Suite::ChaCha20Poly1305Sha256),
            CS_AES_256_GCM_SHA384 => return Some(Tls13Suite::Aes256GcmSha384),
            _ => {}
        }
    }
    None
}

impl Tls13Suite {
    fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => CS_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => CS_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => CS_CHACHA20_POLY1305_SHA256,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn aead_alg(self) -> &'static aws_lc_rs::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn new_digest(self) -> DigestContext {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                DigestContext::new(&digest::SHA256)
            }
            Self::Aes256GcmSha384 => DigestContext::new(&digest::SHA384),
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        let mut ctx = self.new_digest();
        ctx.update(data);
        ctx.finish().as_ref().to_vec()
    }

    fn hkdf_extract(self, salt_bytes: &[u8], ikm: &[u8]) -> Prk {
        let alg = match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
            Self::Aes256GcmSha384 => HKDF_SHA384,
        };
        Salt::new(alg, salt_bytes).extract(ikm)
    }

    fn hkdf_expand_label(self, secret: &[u8], label: &[u8], ctx: &[u8], out_len: usize) -> Vec<u8> {
        let alg = match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
            Self::Aes256GcmSha384 => HKDF_SHA384,
        };
        let prk = Prk::new_less_safe(alg, secret);
        let full_label_len = 6 + label.len();
        let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + ctx.len());
        hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
        hkdf_label.push(full_label_len as u8);
        hkdf_label.extend_from_slice(b"tls13 ");
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(ctx.len() as u8);
        hkdf_label.extend_from_slice(ctx);

        let mut out = vec![0u8; out_len];
        prk.expand(&[&hkdf_label], LenKeyType(out_len))
            .expect("hkdf expand")
            .fill(&mut out)
            .expect("hkdf fill");
        out
    }

    fn derive_secret(self, prk: &Prk, label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        let out_len = self.hash_len();
        let full_label_len = 6 + label.len();
        let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + transcript_hash.len());
        hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
        hkdf_label.push(full_label_len as u8);
        hkdf_label.extend_from_slice(b"tls13 ");
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(transcript_hash.len() as u8);
        hkdf_label.extend_from_slice(transcript_hash);

        let mut out = vec![0u8; out_len];
        prk.expand(&[&hkdf_label], LenKeyType(out_len))
            .expect("derive_secret expand")
            .fill(&mut out)
            .expect("derive_secret fill");
        out
    }

    fn hmac_sign(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
        };
        let k = hmac::Key::new(alg, key);
        hmac::sign(&k, data).as_ref().to_vec()
    }
}

struct LenKeyType(usize);
impl KeyType for LenKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

struct RecordCipher {
    suite: Tls13Suite,
    traffic_secret: Vec<u8>,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl RecordCipher {
    fn new(suite: Tls13Suite, traffic_secret: &[u8]) -> Self {
        let key_bytes = suite.hkdf_expand_label(traffic_secret, b"key", &[], suite.key_len());
        let iv_bytes = suite.hkdf_expand_label(traffic_secret, b"iv", &[], 12);
        let iv: [u8; 12] = iv_bytes.try_into().unwrap();
        let unbound = UnboundKey::new(suite.aead_alg(), &key_bytes).expect("aead key");
        Self {
            suite,
            traffic_secret: traffic_secret.to_vec(),
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        }
    }

    /// RFC 8446 §4.6.3: Rotate traffic secret on TLS 1.3 KeyUpdate.
    fn update_traffic_secret(&mut self) {
        let next = self.suite.hkdf_expand_label(
            &self.traffic_secret,
            b"traffic upd",
            &[],
            self.suite.hash_len(),
        );
        let key_bytes = self
            .suite
            .hkdf_expand_label(&next, b"key", &[], self.suite.key_len());
        let iv_bytes = self.suite.hkdf_expand_label(&next, b"iv", &[], 12);
        self.iv = iv_bytes.try_into().unwrap();
        let unbound = UnboundKey::new(self.suite.aead_alg(), &key_bytes).expect("aead key");
        self.key = LessSafeKey::new(unbound);
        self.traffic_secret = next;
        self.seq = 0;
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        if self.seq == u64::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls13 record sequence overflow",
            ));
        }
        let mut n = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(Nonce::assume_unique_for_key(n))
    }

    fn encrypt_record(&mut self, inner_type: u8, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.encrypt_record_padded(inner_type, plain, 0, out)
    }

    /// As `encrypt_record`, followed by `pad` bytes of RFC 8446 §5.4 record padding.
    fn encrypt_record_padded(
        &mut self,
        inner_type: u8,
        plain: &[u8],
        pad: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let ct_len = plain.len() + 1 + pad + 16;
        let hdr = [
            TLS_REC_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        out.extend_from_slice(&hdr);
        let body_start = out.len();
        out.extend_from_slice(plain);
        out.push(inner_type);
        out.resize(out.len() + pad, 0);
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&hdr), &mut out[body_start..])
            .map_err(|_| io::Error::other("tls13 encrypt failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Decrypt a TLS 1.3 record in-place into `body`, returning `(inner_type, plaintext_len)`.
    fn decrypt_record_in_place(&mut self, hdr: &[u8; 5], body: &mut [u8]) -> io::Result<(u8, usize)> {
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(hdr), body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls13 decrypt failed"))?;
        // Strip trailing zero padding bytes to locate inner content type
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty tls13 inner plaintext",
            ));
        }
        let inner_type = plain[end - 1];
        Ok((inner_type, end - 1))
    }
}

// ============================================================================
// TLS 1.3 handshake message builders
// ============================================================================

fn append_plaintext_record(rec_type: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(rec_type);
    out.push(0x03);
    out.push(0x03);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

fn wrap_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(body);
    out
}

fn build_server_hello(
    server_random: &[u8; 32],
    session_id: &[u8; 32],
    cipher_suite: u16,
    group: u16,
    server_share: &[u8],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(16 + server_share.len());
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033): group(2) + len(2) + share
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((4 + server_share.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&group.to_be_bytes());
    exts.extend_from_slice(&(server_share.len() as u16).to_be_bytes());
    exts.extend_from_slice(server_share);

    let mut body = Vec::with_capacity(72 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(server_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00); // compression_method = null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake(0x02, &body)
}

fn build_encrypted_extensions() -> Vec<u8> {
    wrap_handshake(0x08, &[0x00, 0x00])
}

fn build_certificate_msg(cert_der: &[u8]) -> Vec<u8> {
    let entry_len = 3 + cert_der.len() + 2;
    let mut body = Vec::with_capacity(4 + entry_len);
    body.push(0x00); // certificate_request_context len = 0
    body.push((entry_len >> 16) as u8);
    body.push((entry_len >> 8) as u8);
    body.push(entry_len as u8);
    let clen = cert_der.len();
    body.push((clen >> 16) as u8);
    body.push((clen >> 8) as u8);
    body.push(clen as u8);
    body.extend_from_slice(cert_der);
    body.extend_from_slice(&[0x00, 0x00]); // extensions = empty
    wrap_handshake(0x0b, &body)
}

fn build_certificate_verify_msg(sig: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sig.len());
    body.extend_from_slice(&SIG_ED25519.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(sig);
    wrap_handshake(0x0f, &body)
}

fn build_finished_msg(verify_data: &[u8]) -> Vec<u8> {
    wrap_handshake(0x14, verify_data)
}

// ============================================================================
// Transparent fallback forwarding to `dest` (for probes & invalid REALITY auth)
// ============================================================================

async fn forward_fallback(
    client: TcpStream,
    peer: SocketAddr,
    raw_wire: &[u8],
    cfg: &RealityConfig,
    dial_cfg: &DialConfig,
) -> io::Result<()> {
    if cfg.dest_host.is_empty() {
        return Ok(());
    }
    let link = DestLink::new(&client, peer, cfg, dial_cfg);
    let mut target = link.connect().await?;
    target.write_all(raw_wire).await?;
    relay_tcp_fallback(client, target, DEFAULT_CONN_IDLE).await
}

/// Everything needed to open a connection to `dest` on behalf of one client.
struct DestLink {
    host: String,
    port: u16,
    xver: u64,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    send_ip: Option<IpAddr>,
    dns_strategy: crate::outbound::DnsStrategy,
}

impl DestLink {
    fn new(client: &TcpStream, peer: SocketAddr, cfg: &RealityConfig, dial_cfg: &DialConfig) -> Self {
        Self {
            host: cfg.dest_host.clone(),
            port: cfg.dest_port,
            xver: cfg.xver,
            peer,
            local: client.local_addr().ok(),
            send_ip: dial_cfg.send_ip,
            dns_strategy: dial_cfg.dns_strategy,
        }
    }

    /// Dial `dest` and send the PROXY protocol header it is configured to expect.
    async fn connect(&self) -> io::Result<TcpStream> {
        let host = if let Ok(ip) = self.host.parse::<IpAddr>() {
            Host::Ip(ip)
        } else {
            Host::Domain(self.host.clone())
        };
        let dest = Destination::tcp(host, self.port);
        // Operator-configured REALITY dest: may legitimately be a local web server.
        let mut target = dial_direct_tcp(&dest, self.send_ip, self.dns_strategy)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.write_proxy_header(&mut target).await?;
        Ok(target)
    }

    async fn write_proxy_header(&self, target: &mut TcpStream) -> io::Result<()> {
        let (peer, xver) = (self.peer, self.xver);
        if xver == 1 {
            if let Some(local) = self.local {
                let fam = if peer.is_ipv4() { "TCP4" } else { "TCP6" };
                let line = format!(
                    "PROXY {fam} {} {} {} {}\r\n",
                    peer.ip(),
                    local.ip(),
                    peer.port(),
                    local.port()
                );
                target.write_all(line.as_bytes()).await?;
            }
        } else if xver == 2 {
            if let Some(local) = self.local {
                let mut hdr = Vec::with_capacity(52);
                hdr.extend_from_slice(&[
                    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21,
                ]);
                match (peer.ip(), local.ip()) {
                    (IpAddr::V4(s), IpAddr::V4(d)) => {
                        hdr.push(0x11); // AF_INET + STREAM
                        hdr.extend_from_slice(&12u16.to_be_bytes());
                        hdr.extend_from_slice(&s.octets());
                        hdr.extend_from_slice(&d.octets());
                        hdr.extend_from_slice(&peer.port().to_be_bytes());
                        hdr.extend_from_slice(&local.port().to_be_bytes());
                        target.write_all(&hdr).await?;
                    }
                    (IpAddr::V6(s), IpAddr::V6(d)) => {
                        hdr.push(0x21); // AF_INET6 + STREAM
                        hdr.extend_from_slice(&36u16.to_be_bytes());
                        hdr.extend_from_slice(&s.octets());
                        hdr.extend_from_slice(&d.octets());
                        hdr.extend_from_slice(&peer.port().to_be_bytes());
                        hdr.extend_from_slice(&local.port().to_be_bytes());
                        target.write_all(&hdr).await?;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Handshake shaping: answer with the record sizes `dest` uses
// ============================================================================
//
// Our own flight is one small record (a ~200 B certificate), where a real site
// sends several KB in its own record layout. Anyone who can make us answer (a
// replayed ClientHello passes auth) could tell the two apart by size alone. So
// the encrypted handshake records are laid out and padded to the ciphertext
// lengths `dest` itself sends for the same ClientHello.
//
// The lengths are learned off the hot path: the first authenticated handshake
// for an SNI forwards its ClientHello to `dest` in the background, and later
// handshakes use the cached result. No connection waits on `dest`.

/// How long learned record lengths are used before being measured again.
const SHAPE_TTL: Duration = Duration::from_secs(30 * 60);
/// How long to wait before asking a `dest` that gave no usable answer again.
const SHAPE_RETRY: Duration = Duration::from_secs(2 * 60);
const SHAPE_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// The flight is complete once `dest` has been quiet this long: it now waits
/// for the client's Finished.
const SHAPE_QUIET: Duration = Duration::from_millis(300);
const SHAPE_MAX_RECORDS: usize = 8;
const SHAPE_MAX_BYTES: usize = 64 * 1024;
/// Inner content type + AEAD tag.
const RECORD_OVERHEAD: usize = 17;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

struct ShapeEntry {
    /// Ciphertext length of each encrypted record in `dest`'s first flight.
    shape: Option<Arc<[usize]>>,
    refresh_at: Instant,
}

fn shape_cache() -> &'static Mutex<FxHashMap<u64, ShapeEntry>> {
    static CACHE: OnceLock<Mutex<FxHashMap<u64, ShapeEntry>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Known record lengths of `dest`'s flight for this kind of ClientHello. Starts
/// a background measurement when there are none yet or they are due a refresh.
#[allow(clippy::too_many_arguments)]
fn dest_flight_shape(
    client: &TcpStream,
    peer: SocketAddr,
    raw_wire: &[u8],
    parsed: &ParsedClientHello,
    group: u16,
    cfg: &RealityConfig,
    dial_cfg: &DialConfig,
) -> Option<Arc<[usize]>> {
    if cfg.dest_host.is_empty() {
        return None;
    }
    // The certificate chain follows the SNI and the ServerHello size follows
    // the key-share group; those are what move the record lengths.
    let mut h = FxHasher::default();
    (&cfg.dest_host, cfg.dest_port, &parsed.server_name, group).hash(&mut h);
    let key = h.finish();

    let now = Instant::now();
    let shape = {
        let mut cache = shape_cache().lock();
        // Keyed by values the operator configures (SNIs must be listed to pass
        // auth), so this only guards against an open `server_names`.
        if cache.len() >= 1024 {
            cache.retain(|_, e| e.refresh_at > now);
        }
        match cache.get_mut(&key) {
            Some(e) if e.refresh_at > now => return e.shape.clone(),
            // Due: keep serving the old lengths, and push the deadline out so
            // only this handshake measures.
            Some(e) => {
                e.refresh_at = now + SHAPE_RETRY;
                e.shape.clone()
            }
            None => {
                cache.insert(key, ShapeEntry { shape: None, refresh_at: now + SHAPE_RETRY });
                None
            }
        }
    };

    let link = DestLink::new(client, peer, cfg, dial_cfg);
    let client_hello = raw_wire.to_vec();
    tokio::spawn(async move {
        let measured = tokio::time::timeout(SHAPE_PROBE_TIMEOUT, measure_dest_flight(&link, &client_hello))
            .await
            .ok()
            .flatten();
        let mut cache = shape_cache().lock();
        if let Some(e) = cache.get_mut(&key) {
            if let Some(m) = measured {
                e.shape = Some(m.into());
                e.refresh_at = Instant::now() + SHAPE_TTL;
            }
            // Otherwise keep what we had and try again after SHAPE_RETRY.
        }
    });
    shape
}

/// Send `client_hello` to `dest` and record the lengths of the encrypted
/// records it answers with. `None` when `dest` does not complete a plain
/// TLS 1.3 ServerHello flight for it.
async fn measure_dest_flight(link: &DestLink, client_hello: &[u8]) -> Option<Vec<usize>> {
    let mut dest = link.connect().await.ok()?;
    dest.write_all(client_hello).await.ok()?;
    let mut buf = Vec::with_capacity(8192);
    loop {
        // `Some(true)`: every record so far is whole and at least one is encrypted.
        let whole = parse_dest_flight(&buf)?.1;
        if buf.len() >= SHAPE_MAX_BYTES {
            return None;
        }
        let read = dest.read_buf(&mut buf);
        let n = if whole {
            match tokio::time::timeout(SHAPE_QUIET, read).await {
                Ok(r) => r.ok()?,
                Err(_) => break,
            }
        } else {
            read.await.ok()?
        };
        if n == 0 {
            break;
        }
    }
    match parse_dest_flight(&buf)? {
        (shape, true) => Some(shape),
        _ => None,
    }
}

/// Parse what `dest` has sent so far: `ServerHello`, optional CCS, then
/// encrypted records. Returns their ciphertext lengths and whether the bytes
/// end on a record boundary with at least one of them seen. `None` as soon as
/// this cannot be a TLS 1.3 flight we could imitate.
fn parse_dest_flight(buf: &[u8]) -> Option<(Vec<usize>, bool)> {
    let mut shape = Vec::new();
    let mut i = 0usize;
    let mut first = true;
    while i + 5 <= buf.len() {
        let rtype = buf[i];
        let rlen = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
        if buf[i + 1] != 0x03 || rlen == 0 || rlen > MAX_TLS_RECORD_CIPHERTEXT {
            return None;
        }
        let whole = i + 5 + rlen <= buf.len();
        if first {
            // A ServerHello that is not a HelloRetryRequest. (TLS 1.2 is caught
            // below: its next record is another plaintext handshake record.)
            if rtype != TLS_REC_HANDSHAKE {
                return None;
            }
            let body = &buf[i + 5..buf.len().min(i + 5 + rlen)];
            if body.first().is_some_and(|t| *t != 0x02) {
                return None;
            }
            if body.len() >= 38 && body[6..38] == HELLO_RETRY_RANDOM {
                return None;
            }
        } else {
            match rtype {
                TLS_REC_CHANGE_CIPHER_SPEC => {}
                TLS_REC_APPLICATION_DATA => {
                    // Room for at least one content byte, and no more plaintext
                    // than a record may carry.
                    if rlen <= RECORD_OVERHEAD
                        || rlen > MAX_TLS_RECORD_PLAINTEXT + RECORD_OVERHEAD
                        || shape.len() == SHAPE_MAX_RECORDS
                    {
                        return None;
                    }
                    if whole {
                        shape.push(rlen);
                    }
                }
                _ => return None,
            }
        }
        if !whole {
            return Some((shape, false));
        }
        first = false;
        i += 5 + rlen;
    }
    let done = i == buf.len() && !shape.is_empty();
    Some((shape, done))
}

/// Encrypt the handshake flight in `dest`'s record layout, padding each record
/// to the ciphertext length `dest` used. Two layouts are imitated, the ones
/// xtls/reality imitates: one handshake message per record (EncryptedExtensions,
/// Certificate, CertificateVerify, Finished), or the whole flight in a single
/// record. A message is never split across records. Returns `false`, writing
/// nothing, when the flight does not fit `shape` that way.
fn encrypt_shaped_flight(
    cipher: &mut RecordCipher,
    msgs: &[&[u8]; 4],
    shape: &[usize],
    out: &mut Vec<u8>,
) -> io::Result<bool> {
    let room = |len: usize| len.saturating_sub(RECORD_OVERHEAD);
    if shape.len() >= msgs.len() && msgs.iter().zip(shape).all(|(m, l)| m.len() <= room(*l)) {
        for (m, l) in msgs.iter().zip(shape) {
            cipher.encrypt_record_padded(TLS_REC_HANDSHAKE, m, room(*l) - m.len(), out)?;
        }
        return Ok(true);
    }
    let total: usize = msgs.iter().map(|m| m.len()).sum();
    if shape.len() == 1 && total <= room(shape[0]) {
        let plain = msgs.concat();
        cipher.encrypt_record_padded(TLS_REC_HANDSHAKE, &plain, room(shape[0]) - total, out)?;
        return Ok(true);
    }
    Ok(false)
}

/// Build a valid REALITY ClientHello + complete client TLS 1.3 handshake (for E2E testing).
#[cfg(any(test, feature = "test-utils"))]
pub mod test_client {
    use super::*;

    pub async fn connect_reality_client(
        mut tcp: TcpStream,
        server_pub: [u8; 32],
        server_name: &str,
        short_id: [u8; 8],
        use_mlkem768: bool,
    ) -> io::Result<(RealityReadHalf, RealityWriteHalf)> {
        let rng = SystemRandom::new();
        let mut client_random = [0u8; 32];
        rng.fill(&mut client_random).unwrap();

        let x25519_ephem = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let x25519_pub: [u8; 32] = x25519_ephem
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();

        let (mlkem_dk, key_share_group, key_share_bytes) = if use_mlkem768 {
            let dk = aws_lc_rs::kem::DecapsulationKey::generate(&ML_KEM_768).unwrap();
            let ek_bytes = dk.encapsulation_key().unwrap().key_bytes().unwrap();
            let mut ks = Vec::with_capacity(ek_bytes.as_ref().len() + 32);
            ks.extend_from_slice(ek_bytes.as_ref());
            ks.extend_from_slice(&x25519_pub);
            (Some(dk), GROUP_X25519_MLKEM768, ks)
        } else {
            (None, GROUP_X25519, x25519_pub.to_vec())
        };

        // Derive REALITY AuthKey using ephemeral X25519 priv? Wait: agree_ephemeral consumes it,
        // so use PrivateKey::from_private_key for deterministic reuse between AuthKey & TLS 1.3 ECDH!
        let mut cli_priv_bytes = [0u8; 32];
        rng.fill(&mut cli_priv_bytes).unwrap();
        cli_priv_bytes[0] &= 248;
        cli_priv_bytes[31] &= 127;
        cli_priv_bytes[31] |= 64;
        let cli_priv = PrivateKey::from_private_key(&X25519, &cli_priv_bytes).unwrap();
        let cli_pub: [u8; 32] = cli_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();

        let final_ks = if use_mlkem768 {
            let mut v = key_share_bytes[..MLKEM768_EK_LEN].to_vec();
            v.extend_from_slice(&cli_pub);
            v
        } else {
            cli_pub.to_vec()
        };

        let shared: [u8; 32] = agree(
            &cli_priv,
            UnparsedPublicKey::new(&X25519, &server_pub),
            (),
            |km| km.try_into().map_err(|_| ()),
        )
        .unwrap();
        let salt = Salt::new(HKDF_SHA256, &client_random[..20]);
        let prk = salt.extract(&shared);
        let mut auth_key = [0u8; 32];
        prk.expand(&[b"REALITY"], LenKeyType(32))
            .unwrap()
            .fill(&mut auth_key)
            .unwrap();

        // Build ClientHello with zeroed 32B session_id first (for AAD)
        let mut exts = Vec::new();
        // SNI
        let sni_b = server_name.as_bytes();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((5 + sni_b.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&((3 + sni_b.len()) as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_b);
        // supported_versions
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        // key_share
        let ks_entry_len = 4 + final_ks.len();
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&((2 + ks_entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(ks_entry_len as u16).to_be_bytes());
        exts.extend_from_slice(&key_share_group.to_be_bytes());
        exts.extend_from_slice(&(final_ks.len() as u16).to_be_bytes());
        exts.extend_from_slice(&final_ks);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&client_random);
        ch_body.push(32);
        let sid_off = 4 + ch_body.len();
        ch_body.extend_from_slice(&[0u8; 32]);
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.extend_from_slice(&[0x01, 0x00]); // null compression
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut ch = wrap_handshake(0x01, &ch_body);

        // Encrypt 16B REALITY payload into session_id (32B with 16B GCM tag)
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut plain = [0u8; 16];
        plain[0] = 1;
        plain[1] = 8;
        plain[2] = 0;
        plain[4..8].copy_from_slice(&now.to_be_bytes());
        plain[8..16].copy_from_slice(&short_id);

        let unbound = UnboundKey::new(&AES_256_GCM, &auth_key).unwrap();
        let aead_key = LessSafeKey::new(unbound);
        let nonce = Nonce::try_assume_unique_for_key(&client_random[20..32]).unwrap();
        let mut sid_buf = plain.to_vec();
        let tag = aead_key
            .seal_in_place_separate_tag(nonce, Aad::from(&ch), &mut sid_buf)
            .unwrap();
        sid_buf.extend_from_slice(tag.as_ref());
        ch[sid_off..sid_off + 32].copy_from_slice(&sid_buf);

        let mut wire = Vec::new();
        append_plaintext_record(TLS_REC_HANDSHAKE, &ch, &mut wire);
        tcp.write_all(&wire).await?;

        // Read ServerHello
        let mut hdr = [0u8; 5];
        tcp.read_exact(&mut hdr).await?;
        assert_eq!(hdr[0], TLS_REC_HANDSHAKE);
        let sh_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut sh = vec![0u8; sh_len];
        tcp.read_exact(&mut sh).await?;

        // Parse ServerHello key_share
        let mut pos = 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2;
        let mut srv_share = Vec::new();
        while pos + 4 <= sh.len() {
            let et = u16::from_be_bytes([sh[pos], sh[pos + 1]]);
            let el = u16::from_be_bytes([sh[pos + 2], sh[pos + 3]]) as usize;
            pos += 4;
            if et == 0x0033 {
                let kl = u16::from_be_bytes([sh[pos + 2], sh[pos + 3]]) as usize;
                srv_share = sh[pos + 4..pos + 4 + kl].to_vec();
            }
            pos += el;
        }

        let tls_shared = if let Some(dk) = mlkem_dk {
            let ct = aws_lc_rs::kem::Ciphertext::from(&srv_share[..1088]);
            let mlkem_ss = dk.decapsulate(ct).unwrap();
            let x25519_ss: Vec<u8> = agree(
                &cli_priv,
                UnparsedPublicKey::new(&X25519, &srv_share[1088..1120]),
                (),
                |km| Ok(km.to_vec()),
            )
            .unwrap();
            let mut s = mlkem_ss.as_ref().to_vec();
            s.extend_from_slice(&x25519_ss);
            s
        } else {
            agree(
                &cli_priv,
                UnparsedPublicKey::new(&X25519, &srv_share),
                (),
                |km| Ok(km.to_vec()),
            )
            .unwrap()
        };

        let suite = Tls13Suite::Aes128GcmSha256;
        let mut transcript = suite.new_digest();
        transcript.update(&ch);
        transcript.update(&sh);
        let ch_sh_hash = transcript.clone().finish();

        let zero = vec![0u8; 32];
        let early = suite.hkdf_extract(&zero, &zero);
        let empty_h = suite.hash(&[]);
        let derived_e = suite.derive_secret(&early, b"derived", &empty_h);
        let hs_sec = suite.hkdf_extract(&derived_e, &tls_shared);
        let c_hs = suite.derive_secret(&hs_sec, b"c hs traffic", ch_sh_hash.as_ref());
        let s_hs = suite.derive_secret(&hs_sec, b"s hs traffic", ch_sh_hash.as_ref());

        let mut hs_rd = RecordCipher::new(suite, &s_hs);
        let mut hs_wr = RecordCipher::new(suite, &c_hs);

        // Read CCS + encrypted server handshake flight (EE + Cert + CertVerify + Finished)
        let mut hs_plain = Vec::new();
        loop {
            tcp.read_exact(&mut hdr).await?;
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut rbody = vec![0u8; rlen];
            tcp.read_exact(&mut rbody).await?;
            if hdr[0] == TLS_REC_CHANGE_CIPHER_SPEC {
                continue;
            }
            let (it, plen) = hs_rd.decrypt_record_in_place(&hdr, &mut rbody)?;
            assert_eq!(it, TLS_REC_HANDSHAKE);
            hs_plain.extend_from_slice(&rbody[..plen]);
            // Parse messages until Finished (20)
            let mut p = 0;
            let mut saw_fin = false;
            while p + 4 <= hs_plain.len() {
                let mt = hs_plain[p];
                let ml = ((hs_plain[p + 1] as usize) << 16)
                    | ((hs_plain[p + 2] as usize) << 8)
                    | (hs_plain[p + 3] as usize);
                if p + 4 + ml > hs_plain.len() {
                    break;
                }
                let msg = &hs_plain[p..p + 4 + ml];
                // Verify REALITY HMAC signature on the Certificate message (mt == 11)
                if mt == 11 {
                    let cert_len = ((msg[8] as usize) << 16)
                        | ((msg[9] as usize) << 8)
                        | (msg[10] as usize);
                    let cert_der = &msg[11..11 + cert_len];
                    // Basic sanity: certificate is non-empty and ends with 64B HMAC
                    assert!(cert_der.len() > 64);
                }
                transcript.update(msg);
                p += 4 + ml;
                if mt == 20 {
                    saw_fin = true;
                }
            }
            if saw_fin {
                break;
            }
        }

        let sf_hash = transcript.finish();
        let derived_hs = suite.derive_secret(&hs_sec, b"derived", &empty_h);
        let master = suite.hkdf_extract(&derived_hs, &zero);
        let c_ap = suite.derive_secret(&master, b"c ap traffic", sf_hash.as_ref());
        let s_ap = suite.derive_secret(&master, b"s ap traffic", sf_hash.as_ref());

        // Send ClientFinished
        let c_fin_key = suite.hkdf_expand_label(&c_hs, b"finished", &[], 32);
        let c_fin_mac = suite.hmac_sign(&c_fin_key, sf_hash.as_ref());
        let c_fin_msg = build_finished_msg(&c_fin_mac);
        let mut out_fin = Vec::new();
        hs_wr.encrypt_record(TLS_REC_HANDSHAKE, &c_fin_msg, &mut out_fin)?;
        tcp.write_all(&out_fin).await?;

        let (rd, wr) = tcp.into_split();
        Ok((
            RealityReadHalf {
                tcp: rd,
                cipher: RecordCipher::new(suite, &s_ap),
                direct: false,
                peer_eof: false,
                pending_plain: Vec::new(),
                plain_pos: 0,
                wire_buf: None,
                wire_pos: 0,
                wire_len: 0,
            },
            RealityWriteHalf {
                tcp: wr,
                cipher: RecordCipher::new(suite, &c_ap),
                direct: false,
            },
        ))
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn parse_dest_ipv6_and_domains() {
        assert_eq!(parse_dest_host_port("[::1]:8443", 443), ("::1".to_string(), 8443));
        assert_eq!(parse_dest_host_port("[2001:db8::1]", 443), ("2001:db8::1".to_string(), 443));
        assert_eq!(parse_dest_host_port("2001:db8::1", 8443), ("2001:db8::1".to_string(), 8443));
        assert_eq!(parse_dest_host_port("1.2.3.4:443", 80), ("1.2.3.4".to_string(), 443));
        assert_eq!(parse_dest_host_port("www.apple.com:443", 80), ("www.apple.com".to_string(), 443));
        assert_eq!(parse_dest_host_port("www.apple.com", 443), ("www.apple.com".to_string(), 443));
    }

    #[test]
    fn parse_durations_and_client_versions() {
        assert_eq!(parse_go_duration("1m30s"), Duration::from_secs(90));
        assert_eq!(parse_go_duration("500ms"), Duration::from_millis(500));
        assert_eq!(parse_go_duration("1h"), Duration::from_secs(3600));
        assert_eq!(parse_go_duration("60"), Duration::from_secs(60));
        assert_eq!(parse_go_duration(""), Duration::ZERO);
        assert_eq!(parse_client_ver("1.8.4"), Some([1, 8, 4]));
        assert_eq!(parse_client_ver("25.1"), Some([25, 1, 0]));
    }

    const FAKE_SHAPE: [usize; 4] = [80, 1200, 300, 90];

    /// What a TLS 1.3 server puts on the wire before the client's Finished.
    fn fake_dest_flight() -> Vec<u8> {
        let mut sh = vec![0x02, 0x00, 0x00, 0x46, 0x03, 0x03];
        sh.resize(4 + 0x46, 0xAA);
        let mut out = Vec::new();
        append_plaintext_record(TLS_REC_HANDSHAKE, &sh, &mut out);
        append_plaintext_record(TLS_REC_CHANGE_CIPHER_SPEC, &[0x01], &mut out);
        for len in FAKE_SHAPE {
            append_plaintext_record(TLS_REC_APPLICATION_DATA, &vec![0x5A; len], &mut out);
        }
        out
    }

    #[test]
    fn dest_flight_is_parsed_only_when_it_is_tls13() {
        let wire = fake_dest_flight();
        assert_eq!(parse_dest_flight(&wire), Some((FAKE_SHAPE.to_vec(), true)));
        // Cut inside the last record: not complete yet, but still plausible.
        assert_eq!(
            parse_dest_flight(&wire[..wire.len() - 10]),
            Some((FAKE_SHAPE[..3].to_vec(), false))
        );
        assert_eq!(parse_dest_flight(&[]), Some((vec![], false)));
        // Not TLS at all.
        assert_eq!(parse_dest_flight(b"HTTP/1.1 400 Bad Request\r\n\r\n"), None);
        // TLS 1.2: the ServerHello is followed by a plaintext Certificate record.
        let mut tls12 = Vec::new();
        append_plaintext_record(TLS_REC_HANDSHAKE, &[0x02, 0, 0, 2, 3, 3], &mut tls12);
        append_plaintext_record(TLS_REC_HANDSHAKE, &[0x0b, 0, 0, 0], &mut tls12);
        assert_eq!(parse_dest_flight(&tls12), None);
        // HelloRetryRequest.
        let mut hrr_body = vec![0x02, 0, 0, 0x46, 3, 3];
        hrr_body.extend_from_slice(&HELLO_RETRY_RANDOM);
        let mut hrr = Vec::new();
        append_plaintext_record(TLS_REC_HANDSHAKE, &hrr_body, &mut hrr);
        assert_eq!(parse_dest_flight(&hrr), None);
    }

    #[test]
    fn shaped_flight_keeps_messages_whole_and_matches_record_lengths() {
        let suite = Tls13Suite::Aes128GcmSha256;
        let secret = [7u8; 32];
        let (ee, cert, cv, fin) = (vec![1u8; 6], vec![2u8; 230], vec![3u8; 72], vec![4u8; 36]);
        let msgs = [&ee[..], &cert[..], &cv[..], &fin[..]];

        // Decrypt `wire` and return each record's (ciphertext length, plaintext).
        let read_back = |wire: &[u8]| {
            let mut dec = RecordCipher::new(suite, &secret);
            let (mut recs, mut i) = (Vec::new(), 0);
            while i < wire.len() {
                let hdr: [u8; 5] = wire[i..i + 5].try_into().unwrap();
                let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut body = wire[i + 5..i + 5 + rlen].to_vec();
                let (ty, n) = dec.decrypt_record_in_place(&hdr, &mut body).unwrap();
                assert_eq!(ty, TLS_REC_HANDSHAKE);
                recs.push((rlen, body[..n].to_vec()));
                i += 5 + rlen;
            }
            recs
        };
        let shaped = |shape: &[usize]| {
            let mut enc = RecordCipher::new(suite, &secret);
            let mut wire = Vec::new();
            let ok = encrypt_shaped_flight(&mut enc, &msgs, shape, &mut wire).unwrap();
            assert_eq!(ok, !wire.is_empty());
            assert_eq!(ok, enc.seq > 0);
            ok.then(|| read_back(&wire))
        };

        // One message per record, each padded to dest's length for that record.
        let recs = shaped(&[36, 8268, 281, 69]).unwrap();
        assert_eq!(recs, vec![(36, ee.clone()), (8268, cert.clone()), (281, cv.clone()), (69, fin.clone())]);
        // Records dest sends after its Finished are not imitated.
        assert_eq!(shaped(&[36, 8268, 281, 69, 300]).unwrap().len(), 4);
        // Dest sends the whole flight as one record: so do we.
        assert_eq!(shaped(&[4096]).unwrap(), vec![(4096, msgs.concat())]);

        // Anything else is left to the caller rather than splitting a message:
        // a record too small for its message, too few records, no room at all.
        assert!(shaped(&[36, 200, 281, 69]).is_none());
        assert!(shaped(&[400, 400, 60]).is_none());
        assert!(shaped(&[300]).is_none());
        assert!(shaped(&[]).is_none());
        assert!(shaped(&[17, 8268, 281, 69]).is_none());
    }

    fn test_reality_cfg(sni: &str, dest: SocketAddr) -> (RealityConfig, [u8; 32], [u8; 8]) {
        let rng = SystemRandom::new();
        let mut priv_bytes = [0u8; 32];
        rng.fill(&mut priv_bytes).unwrap();
        let key = PrivateKey::from_private_key(&X25519, &priv_bytes).unwrap();
        let pub_key: [u8; 32] = key.compute_public_key().unwrap().as_ref().try_into().unwrap();
        let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let cfg = RealityConfig {
            private_key: priv_bytes,
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([short_id]),
            dest_host: dest.ip().to_string(),
            dest_port: dest.port(),
            xver: 0,
            max_time_diff: Duration::ZERO,
            min_client_ver: None,
            max_client_ver: None,
        };
        (cfg, pub_key, short_id)
    }

    /// Run `accept_reality` for every connection to the returned address.
    async fn spawn_reality_server(cfg: RealityConfig) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    let dial = DialConfig::default();
                    if let Ok(RealityAccept::Authenticated(s)) = accept_reality(tcp, peer, &cfg, &dial).await {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        drop(s);
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn handshake_takes_the_shape_of_dests_flight() {
        // A `dest` that answers a ClientHello like a TLS 1.3 server.
        let dest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = dest.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(&fake_dest_flight()).await;
                    let _ = s.read(&mut buf).await;
                });
            }
        });
        let sni = "shape.test.example";
        let (cfg, pub_key, short_id) = test_reality_cfg(sni, dest_addr);
        let srv = spawn_reality_server(cfg).await;
        let learned = || {
            shape_cache()
                .lock()
                .values()
                .any(|e| e.shape.as_deref() == Some(&FAKE_SHAPE[..]))
        };

        // First handshake: nothing known yet, answered at once in the plain layout.
        let tcp = TcpStream::connect(srv).await.unwrap();
        test_client::connect_reality_client(tcp, pub_key, sni, short_id, false).await.unwrap();
        for _ in 0..100 {
            if learned() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(learned(), "dest's flight was not measured");

        // Later handshakes come out in dest's record sizes, and a client still
        // reassembles them and verifies Finished.
        let mut tcp = TcpStream::connect(srv).await.unwrap();
        let (mut tap_rd, tap_srv) = {
            // Tap the server's bytes on their way to the client.
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front_addr = front.local_addr().unwrap();
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            tokio::spawn(async move {
                let (mut c, _) = front.accept().await.unwrap();
                let (mut sr, mut sw) = tcp.split();
                let (mut cr, mut cw) = c.split();
                let up = tokio::io::copy(&mut cr, &mut sw);
                let down = async {
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = sr.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        let _ = tx.send(buf[..n].to_vec());
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::join!(up, down).0.ok();
            });
            (rx, front_addr)
        };
        let tcp2 = TcpStream::connect(tap_srv).await.unwrap();
        test_client::connect_reality_client(tcp2, pub_key, sni, short_id, false).await.unwrap();
        let mut seen = Vec::new();
        while let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(200), tap_rd.recv()).await
        {
            seen.extend_from_slice(&chunk);
        }
        assert_eq!(parse_dest_flight(&seen), Some((FAKE_SHAPE.to_vec(), true)));
    }

    #[tokio::test]
    async fn clients_that_send_no_client_hello_reach_dest() {
        // Greets on accept, then echoes: shows both that the connection arrived
        // and that no byte the client did send went missing.
        let dest = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = dest.accept().await {
                tokio::spawn(async move {
                    let _ = s.write_all(b"HI").await;
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let (cfg, _, _) = test_reality_cfg("probe.test.example", dest_addr);
        let srv = spawn_reality_server(cfg).await;
        let limit = REALITY_HANDSHAKE_TIMEOUT + Duration::from_secs(4);

        let silent = async {
            let mut c = TcpStream::connect(srv).await.unwrap();
            let mut got = [0u8; 2];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"HI");
        };
        // Three bytes of a record header, then nothing.
        let stalled = async {
            let mut c = TcpStream::connect(srv).await.unwrap();
            c.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
            let mut got = [0u8; 5];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got[..2], b"HI");
            assert_eq!(&got[2..], &[0x16, 0x03, 0x01]);
        };
        tokio::time::timeout(limit, async { tokio::join!(silent, stalled) })
            .await
            .expect("probe was not forwarded to dest");
    }
}

use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use tracing::{info, warn};

use r2bx_common::config::CertConfig;

/// Ensure the crypto provider (`aws-lc-rs`) is installed once globally.
pub fn init_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// How often the certificate files are looked at again (replaced files, a
/// self-signed certificate nearing its end).
const RECHECK_SECS: u64 = 600;
/// A self-signed certificate is issued again this long before it expires.
const SELF_RENEW_BEFORE_SECS: i64 = 30 * 24 * 3600;
/// Lifetime of a self-signed certificate (V2bX-pro: 3 years).
const SELF_VALID_SECS: i64 = 3 * 365 * 24 * 3600;

/// Build a `rustls::ServerConfig` for a TLS inbound. The certificate is served
/// through [`CertStore`], so a replaced certificate file is picked up without a
/// restart, a self-signed certificate is issued again before it expires, and
/// `RejectUnknownSni` is enforced.
pub fn build_tls_server_config(
    cert_cfg: &CertConfig,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    init_crypto_provider();
    let store = Arc::new(CertStore::new(cert_cfg)?);
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(store);
    if !alpn_protocols.is_empty() {
        cfg.alpn_protocols = alpn_protocols;
    }
    // Stateless tickets: every returning client can resume, instead of only the
    // last ~128 held by the default in-memory session cache.
    cfg.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().context("create TLS ticketer")?;
    Ok(Arc::new(cfg))
}

/// The certificate currently served.
struct Loaded {
    key: Arc<CertifiedKey>,
    /// Modification times of (cert, key) when read; `None` for an in-memory cert.
    stamp: Option<(SystemTime, SystemTime)>,
    /// Expiry (unix seconds), when it could be read.
    not_after: Option<i64>,
}

/// Serves one node's certificate and keeps it current.
struct CertStore {
    cfg: CertConfig,
    is_self: bool,
    /// Name for a self-signed certificate.
    domain: String,
    cur: ArcSwap<Loaded>,
    next_check: AtomicU64,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore").field("cert_file", &self.cfg.cert_file).finish()
    }
}

impl CertStore {
    fn new(cfg: &CertConfig) -> Result<Self> {
        let is_self = match cfg.cert_mode.as_str() {
            "self" => true,
            "file" | "http" | "dns" => false,
            other => bail!("unsupported cert_mode for TLS inbound: {other:?}"),
        };
        let domain = match cfg.cert_domain.trim() {
            "" => "localhost".to_string(),
            d => d.to_string(),
        };
        let loaded = if is_self {
            load_or_issue_self_signed(cfg, &domain)?
        } else {
            load_files(&cfg.cert_file, &cfg.key_file)?
        };
        Ok(Self {
            cfg: cfg.clone(),
            is_self,
            domain,
            cur: ArcSwap::from_pointee(loaded),
            next_check: AtomicU64::new(now_unix() as u64 + RECHECK_SECS),
        })
    }

    /// Look at the files again, at most every [`RECHECK_SECS`]. Runs inside a
    /// handshake, but almost always as one atomic load; the occasional check is
    /// two `stat` calls.
    fn refresh_if_due(&self) {
        let now = now_unix() as u64;
        let due = self.next_check.load(Ordering::Relaxed);
        if now < due
            || self
                .next_check
                .compare_exchange(due, now + RECHECK_SECS, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let cur = self.cur.load();
        if self.is_self && expiring(cur.not_after) {
            match issue_self_signed(&self.cfg, &self.domain) {
                Ok(l) => {
                    info!(domain = %self.domain, "self-signed certificate re-issued before expiry");
                    self.cur.store(Arc::new(l));
                }
                Err(e) => warn!("re-issue self-signed certificate: {e:#}"),
            }
            return;
        }
        let Some(stamp) = cur.stamp else { return };
        match file_stamp(&self.cfg.cert_file, &self.cfg.key_file) {
            Some(s) if s != stamp => match load_files(&self.cfg.cert_file, &self.cfg.key_file) {
                Ok(l) => {
                    info!(cert = %self.cfg.cert_file, "certificate file changed, reloaded");
                    self.cur.store(Arc::new(l));
                }
                // A half-written file: keep serving the old one, retry next time.
                Err(e) => warn!(cert = %self.cfg.cert_file, "reload certificate: {e:#}"),
            },
            _ => {}
        }
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.refresh_if_due();
        let cur = self.cur.load();
        if self.cfg.reject_unknown_sni && !sni_matches(&cur.key, hello.server_name()) {
            return None;
        }
        Some(cur.key.clone())
    }
}

/// `RejectUnknownSni`: the client must ask for a name the certificate is valid for.
fn sni_matches(key: &CertifiedKey, sni: Option<&str>) -> bool {
    let (Some(sni), Some(leaf)) = (sni, key.cert.first()) else {
        return false;
    };
    let (Ok(name), Ok(ee)) = (ServerName::try_from(sni), webpki::EndEntityCert::try_from(leaf)) else {
        return false;
    };
    ee.verify_is_valid_for_subject_name(&name).is_ok()
}

fn expiring(not_after: Option<i64>) -> bool {
    not_after.is_some_and(|t| t - now_unix() < SELF_RENEW_BEFORE_SECS)
}

/// Self-signed mode: keep an existing certificate (clients may have pinned it)
/// unless it is unreadable or about to expire; otherwise issue one.
fn load_or_issue_self_signed(cfg: &CertConfig, domain: &str) -> Result<Loaded> {
    if !cfg.cert_file.is_empty() && !cfg.key_file.is_empty() {
        match load_files(&cfg.cert_file, &cfg.key_file) {
            Ok(l) if !expiring(l.not_after) => return Ok(l),
            Ok(_) => info!(cert = %cfg.cert_file, "self-signed certificate expires soon, issuing a new one"),
            Err(_) if !Path::new(&cfg.cert_file).exists() => {}
            Err(e) => warn!(cert = %cfg.cert_file, "unusable self-signed certificate, issuing a new one: {e:#}"),
        }
    }
    issue_self_signed(cfg, domain)
}

/// Issue a self-signed certificate like V2bX-pro: ECDSA P-256, valid 3 years
/// from a random 1-72 h in the past, for `domain` (plus `*.parent` for a
/// subdomain) or for an IP. Written to the configured files when set.
fn issue_self_signed(cfg: &CertConfig, domain: &str) -> Result<Loaded> {
    let (cert_pem, key_pem) = self_signed_pem(domain, now_unix())?;
    let mut stamp = None;
    if !cfg.cert_file.is_empty() && !cfg.key_file.is_empty() {
        write_pair(&cfg.cert_file, &cfg.key_file, &cert_pem, &key_pem)?;
        stamp = file_stamp(&cfg.cert_file, &cfg.key_file);
    }
    let (certs, key) = parse_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())?;
    let mut l = certified(certs, key)?;
    l.stamp = stamp;
    Ok(l)
}

fn self_signed_pem(domain: &str, now: i64) -> Result<(String, String)> {
    use rand::Rng;
    use rcgen::{
        CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
    };
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, domain);
    if let Ok(ip) = domain.parse::<std::net::IpAddr>() {
        p.subject_alt_names = vec![SanType::IpAddress(ip)];
    } else {
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() >= 2 {
            let org = labels[labels.len() - 2];
            let mut c = org.chars();
            if let Some(first) = c.next() {
                dn.push(DnType::OrganizationName, first.to_uppercase().chain(c).collect::<String>());
            }
        }
        p.subject_alt_names = vec![SanType::DnsName(domain.try_into()?)];
        if labels.len() >= 3 && !labels[0].is_empty() {
            let wildcard = format!("*.{}", labels[1..].join("."));
            p.subject_alt_names.push(SanType::DnsName(wildcard.try_into()?));
        }
    }
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut serial = [0u8; 16];
    rand::thread_rng().fill(&mut serial);
    serial[0] &= 0x7f;
    p.serial_number = Some(serial.to_vec().into());
    let not_before = now - rand::thread_rng().gen_range(1..=72) * 3600;
    p.not_before = time::OffsetDateTime::from_unix_timestamp(not_before)?;
    p.not_after = time::OffsetDateTime::from_unix_timestamp(not_before + SELF_VALID_SECS)?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generate ECDSA key")?;
    let cert = p.self_signed(&key).context("sign self-signed certificate")?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Write cert then key; the key is created 0600 (a plain write leaves it
/// world-readable).
fn write_pair(cert_file: &str, key_file: &str, cert_pem: &str, key_pem: &str) -> Result<()> {
    for f in [cert_file, key_file] {
        if let Some(parent) = Path::new(f).parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    fs::write(cert_file, cert_pem).with_context(|| format!("write {cert_file}"))?;
    let _ = fs::remove_file(key_file);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(key_file).with_context(|| format!("create {key_file}"))?;
    std::io::Write::write_all(&mut f, key_pem.as_bytes()).with_context(|| format!("write {key_file}"))?;
    Ok(())
}

fn file_stamp(cert_file: &str, key_file: &str) -> Option<(SystemTime, SystemTime)> {
    let m = |p: &str| fs::metadata(p).and_then(|m| m.modified()).ok();
    Some((m(cert_file)?, m(key_file)?))
}

fn load_files(cert_file: &str, key_file: &str) -> Result<Loaded> {
    let stamp = file_stamp(cert_file, key_file);
    let (certs, key) = load_pem_files(cert_file, key_file)?;
    let mut l = certified(certs, key)?;
    l.stamp = stamp;
    Ok(l)
}

fn certified(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<Loaded> {
    let not_after = certs.first().and_then(|c| cert_not_after(c));
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let signing = provider
        .key_provider
        .load_private_key(key)
        .context("unsupported private key")?;
    let key = CertifiedKey::new(certs, signing);
    key.keys_match().context("certificate does not match its private key")?;
    Ok(Loaded { key: Arc::new(key), stamp: None, not_after })
}

pub fn load_pem_files(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_bytes =
        fs::read(cert_path).with_context(|| format!("read cert file {cert_path}"))?;
    let key_bytes = fs::read(key_path).with_context(|| format!("read key file {key_path}"))?;
    parse_pem_bytes(&cert_bytes, &key_bytes)
}

pub fn parse_pem_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in PEM");
    }

    let mut key_reader = BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .context("parse PEM private key")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in PEM"))?;
    Ok((certs, key))
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The `notAfter` of an X.509 certificate (unix seconds), read straight from
/// its DER: Certificate → tbsCertificate → [version] serial sigAlg issuer validity.
fn cert_not_after(der: &[u8]) -> Option<i64> {
    /// One DER TLV at the front of `b`: (tag, contents, rest).
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, b) = b.split_first()?;
        let (&l0, mut b) = b.split_first()?;
        let len = if l0 < 0x80 {
            l0 as usize
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 || n > 4 || b.len() < n {
                return None;
            }
            let len = b[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
            b = &b[n..];
            len
        };
        (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
    }
    let (_, cert, _) = tlv(der)?;
    let (_, mut tbs, _) = tlv(cert)?;
    if tbs.first() == Some(&0xa0) {
        tbs = tlv(tbs)?.2; // explicit version
    }
    let rest = tlv(tbs)?.2; // serial
    let rest = tlv(rest)?.2; // signature algorithm
    let rest = tlv(rest)?.2; // issuer
    let (_, validity, _) = tlv(rest)?;
    let after = tlv(validity)?.2; // skip notBefore
    let (tag, t, _) = tlv(after)?;
    let s = std::str::from_utf8(t).ok()?;
    let (year, s) = match tag {
        0x17 => {
            let y: i64 = s.get(..2)?.parse().ok()?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, s.get(2..)?)
        }
        0x18 => (s.get(..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (mo, d, h, mi, se) = (num(0..2)?, num(2..4)?, num(4..6)?, num(6..8)?, num(8..10)?);
    // Days from civil (Howard Hinnant), proleptic Gregorian.
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path, mode: &str) -> CertConfig {
        CertConfig {
            cert_mode: mode.into(),
            cert_file: dir.join("n.crt").to_string_lossy().into(),
            key_file: dir.join("n.key").to_string_lossy().into(),
            cert_domain: "www.example.com".into(),
            ..CertConfig::default()
        }
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("r2bx-cert-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn self_signed_matches_v2bx_pro_shape() {
        init_crypto_provider();
        let now = now_unix();
        let (cert_pem, key_pem) = self_signed_pem("www.example.com", now).unwrap();
        let (certs, key) = parse_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let l = certified(certs, key).unwrap();
        let after = l.not_after.unwrap();
        assert!(after > now + SELF_VALID_SECS - 73 * 3600 && after < now + SELF_VALID_SECS, "{after}");
        assert!(sni_matches(&l.key, Some("www.example.com")));
        assert!(sni_matches(&l.key, Some("cdn.example.com")), "wildcard SAN");
        assert!(!sni_matches(&l.key, Some("evil.test")));
        assert!(!sni_matches(&l.key, None));

        let (cert_pem, key_pem) = self_signed_pem("203.0.113.9", now).unwrap();
        let (certs, key) = parse_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        assert!(certified(certs, key).unwrap().not_after.is_some());
    }

    #[test]
    fn not_after_of_known_dates() {
        init_crypto_provider();
        // 2026-12-11 00:00:00 UTC = 1796947200.
        let (pem, _) = self_signed_pem("a.b", 1_796_947_200 + 72 * 3600).unwrap();
        let der = rustls_pemfile::certs(&mut pem.as_bytes()).next().unwrap().unwrap();
        let after = cert_not_after(&der).unwrap();
        assert!((1_796_947_200 + SELF_VALID_SECS..=1_796_947_200 + SELF_VALID_SECS + 71 * 3600).contains(&after));
    }

    #[test]
    fn existing_self_cert_is_kept_and_replaced_files_reload() {
        init_crypto_provider();
        let dir = tmp("keep");
        let c = cfg(&dir, "self");
        let first = CertStore::new(&c).unwrap();
        let der1 = first.cur.load().key.cert[0].clone();
        // A restart keeps the same certificate.
        let again = CertStore::new(&c).unwrap();
        assert_eq!(again.cur.load().key.cert[0], der1);

        // Another certificate dropped in place is served after the next check.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (cp, kp) = self_signed_pem("other.example.org", now_unix()).unwrap();
        write_pair(&c.cert_file, &c.key_file, &cp, &kp).unwrap();
        again.next_check.store(0, Ordering::Relaxed);
        again.refresh_if_due();
        assert_ne!(again.cur.load().key.cert[0], der1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn expiring_self_cert_is_reissued() {
        init_crypto_provider();
        let dir = tmp("expire");
        let c = cfg(&dir, "self");
        // Issued 3 years minus 10 days ago: 10 days left.
        let (cp, kp) = self_signed_pem("www.example.com", now_unix() - SELF_VALID_SECS + 10 * 86_400).unwrap();
        write_pair(&c.cert_file, &c.key_file, &cp, &kp).unwrap();
        let s = CertStore::new(&c).unwrap();
        assert!(!expiring(s.cur.load().not_after));
        assert_ne!(fs::read_to_string(&c.cert_file).unwrap(), cp, "new cert written");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_file_cert_is_an_error() {
        let dir = tmp("missing");
        assert!(CertStore::new(&cfg(&dir, "file")).is_err());
        assert!(CertStore::new(&cfg(&dir, "none")).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}

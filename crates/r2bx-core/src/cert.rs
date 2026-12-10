use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

use r2bx_common::config::CertConfig;

/// Ensure the crypto provider (`aws-lc-rs`) is installed once globally.
pub fn init_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Ensure certificate & key files exist (generating self-signed cert when `cert_mode == "self"`),
/// then build a `rustls::ServerConfig` with optional ALPN protocols.
pub fn build_tls_server_config(
    cert_cfg: &CertConfig,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    init_crypto_provider();

    let (certs, key) = match cert_cfg.cert_mode.as_str() {
        "self" => load_or_generate_self_signed(cert_cfg)?,
        "file" | "http" | "dns" => load_pem_files(&cert_cfg.cert_file, &cert_cfg.key_file)?,
        other => bail!("unsupported cert_mode for TLS inbound: {other:?}"),
    };

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls ServerConfig")?;
    if !alpn_protocols.is_empty() {
        cfg.alpn_protocols = alpn_protocols;
    }
    // Stateless tickets: every returning client can resume, instead of only the
    // last ~128 held by the default in-memory session cache.
    cfg.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().context("create TLS ticketer")?;
    Ok(Arc::new(cfg))
}

fn load_or_generate_self_signed(
    cert_cfg: &CertConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    if !cert_cfg.cert_file.is_empty()
        && !cert_cfg.key_file.is_empty()
        && Path::new(&cert_cfg.cert_file).exists()
        && Path::new(&cert_cfg.key_file).exists()
    {
        if let Ok(pair) = load_pem_files(&cert_cfg.cert_file, &cert_cfg.key_file) {
            return Ok(pair);
        }
    }

    let domain = if cert_cfg.cert_domain.is_empty() {
        "localhost".to_string()
    } else {
        cert_cfg.cert_domain.clone()
    };
    let certified = rcgen::generate_simple_self_signed(vec![domain])
        .context("generate self-signed certificate")?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    if !cert_cfg.cert_file.is_empty() && !cert_cfg.key_file.is_empty() {
        if let Some(parent) = Path::new(&cert_cfg.cert_file).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&cert_cfg.cert_file, &cert_pem);
        // The private key is created 0600 (a plain write leaves it world-readable).
        let _ = fs::remove_file(&cert_cfg.key_file);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        if let Ok(mut f) = opts.open(&cert_cfg.key_file) {
            let _ = std::io::Write::write_all(&mut f, key_pem.as_bytes());
        }
    }

    parse_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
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

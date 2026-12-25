//! Constant-time Bearer token, admin token, and HMAC-SHA256 session cookie auth.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::AuditdConfig;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE: &str = "r2bx_audit_sid";
const SESSION_TTL_SECS: u64 = 86_400;

pub struct AuthGuard {
    ingest_tokens: Vec<String>,
    admin_user: String,
    admin_pass: String,
    admin_token: String,
    session_key: [u8; 32],
}

impl AuthGuard {
    pub fn from_config(cfg: &AuditdConfig) -> Self {
        let mut h = Sha256::new();
        h.update(b"r2bx-auditd-session-v1:");
        h.update(cfg.web.username.as_bytes());
        h.update(b":");
        h.update(cfg.web.password.as_bytes());
        h.update(b":");
        h.update(cfg.web.admin_token.as_bytes());
        if let Some(first) = cfg.ingest_tokens.first() {
            h.update(b":");
            h.update(first.as_bytes());
        }
        let session_key: [u8; 32] = h.finalize().into();

        Self {
            ingest_tokens: cfg
                .ingest_tokens
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            admin_user: cfg.web.username.clone(),
            admin_pass: cfg.web.password.clone(),
            admin_token: cfg.web.admin_token.trim().to_string(),
            session_key,
        }
    }

    pub fn verify_ingest_headers(&self, headers: &HeaderMap) -> bool {
        let Some(val) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(token) = val.strip_prefix("Bearer ").map(str::trim) else {
            return false;
        };
        self.ingest_tokens.iter().any(|t| ct_eq(token, t))
    }

    pub fn verify_login(&self, user: &str, pass: &str) -> bool {
        if self.admin_pass.is_empty() {
            return false;
        }
        ct_eq(user, &self.admin_user) && ct_eq(pass, &self.admin_pass)
    }

    pub fn issue_session_cookie(&self) -> String {
        let exp = now_secs() + SESSION_TTL_SECS;
        let sig = self.sign_exp(exp);
        format!(
            "{SESSION_COOKIE}={exp}.{sig}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}"
        )
    }

    pub fn clear_session_cookie() -> String {
        format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
    }

    pub fn verify_admin_headers(&self, headers: &HeaderMap) -> bool {
        if !self.admin_token.is_empty() {
            if let Some(tok) = headers
                .get("x-admin-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
            {
                if ct_eq(tok, &self.admin_token) {
                    return true;
                }
            }
            if let Some(tok) = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::trim)
            {
                if ct_eq(tok, &self.admin_token) {
                    return true;
                }
            }
        }
        if let Some(cookie_hdr) = headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
        {
            for part in cookie_hdr.split(';') {
                let Some((k, v)) = part.trim().split_once('=') else {
                    continue;
                };
                if k.trim() == SESSION_COOKIE && self.verify_session_token(v.trim()) {
                    return true;
                }
            }
        }
        false
    }

    fn verify_session_token(&self, token: &str) -> bool {
        let Some((exp_s, sig_hex)) = token.split_once('.') else {
            return false;
        };
        let Ok(exp) = exp_s.parse::<u64>() else {
            return false;
        };
        if exp < now_secs() {
            return false;
        }
        let expected = self.sign_exp(exp);
        ct_eq(sig_hex, &expected)
    }

    fn sign_exp(&self, exp: u64) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.session_key).expect("hmac key");
        mac.update(exp.to_string().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

#[inline]
fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

#[inline]
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

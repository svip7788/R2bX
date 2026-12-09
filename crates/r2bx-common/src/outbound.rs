use std::net::IpAddr;

use anyhow::{anyhow, bail, Result};
use base64::Engine;

/// Parsed panel relay/egress outbound descriptor.
/// Supports:
/// - `bind:IP` (direct freedom outbound bound to local source IP)
/// - `socks5://[user:pass@]host:port` / `socks://...`
/// - `http://[user:pass@]host:port`
/// - `ss://method:password@host:port` (or base64 userinfo)
/// - `tag` (reference to a named outbound)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedOutbound {
    BindIp(IpAddr),
    Socks5 {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Http {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: String,
        password: String,
    },
    Ref(String),
}

pub fn parse_outbound(raw: &str) -> Result<ParsedOutbound> {
    let v = raw.trim();
    if v.is_empty() {
        bail!("empty outbound");
    }
    if let Some(ip_str) = v.strip_prefix("bind:") {
        let cleaned = ip_str.trim().trim_matches(|c| c == '[' || c == ']');
        let ip: IpAddr = cleaned
            .parse()
            .map_err(|_| anyhow!("invalid bind ip {ip_str:?}"))?;
        return Ok(ParsedOutbound::BindIp(crate::addr::normalize_ip(ip)));
    }
    let Some((scheme, rest)) = v.split_once("://") else {
        return Ok(ParsedOutbound::Ref(v.to_string()));
    };
    let rest = rest.split(['#', '?']).next().unwrap_or(rest).trim_end_matches('/');
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", rest),
    };
    let (server, port) = split_host_port(hostport)?;
    match scheme.to_ascii_lowercase().as_str() {
        "socks" | "socks5" => {
            let (username, password) = split_userinfo(userinfo);
            Ok(ParsedOutbound::Socks5 {
                server,
                port,
                username,
                password,
            })
        }
        "http" => {
            let (username, password) = split_userinfo(userinfo);
            Ok(ParsedOutbound::Http {
                server,
                port,
                username,
                password,
            })
        }
        "ss" => {
            let cred = decode_base64_str(userinfo)
                .filter(|s| s.contains(':'))
                .unwrap_or_else(|| percent_decode(userinfo));
            let (method, password) = cred
                .split_once(':')
                .ok_or_else(|| anyhow!("ss outbound requires method:password"))?;
            if method.is_empty() || password.is_empty() {
                bail!("ss outbound requires non-empty method and password");
            }
            Ok(ParsedOutbound::Shadowsocks {
                server,
                port,
                method: method.to_string(),
                password: password.to_string(),
            })
        }
        other => bail!("unsupported outbound scheme {other:?}"),
    }
}

fn split_host_port(hp: &str) -> Result<(String, u16)> {
    if let Some(rest) = hp.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("invalid ipv6 host:port {hp:?}"))?;
        let port: u16 = port_part.parse().map_err(|_| anyhow!("invalid port {port_part:?}"))?;
        if port == 0 {
            bail!("port cannot be 0");
        }
        return Ok((host.to_string(), port));
    }
    let (host, port_part) = hp
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid host:port {hp:?}"))?;
    let port: u16 = port_part.parse().map_err(|_| anyhow!("invalid port {port_part:?}"))?;
    if port == 0 {
        bail!("port cannot be 0");
    }
    Ok((host.to_string(), port))
}

fn split_userinfo(s: &str) -> (Option<String>, Option<String>) {
    if s.is_empty() {
        return (None, None);
    }
    match s.split_once(':') {
        Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
        None => (Some(percent_decode(s)), None),
    }
}

fn decode_base64_str(s: &str) -> Option<String> {
    let engines = [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(bytes) = eng.decode(s) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

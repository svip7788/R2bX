use std::net::IpAddr;

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use serde_json::{Map, Value};

/// Parsed panel relay/egress outbound descriptor.
/// Supports:
/// - `bind:IP` (direct freedom outbound bound to local source IP)
/// - `socks5://[user:pass@]host:port` / `socks://...`
/// - `http://[user:pass@]host:port`
/// - `ss://method:password@host:port` (or base64 userinfo)
/// - a native outbound JSON object (xray `protocol` / sing-box `type`) for
///   socks / http / shadowsocks / freedom(direct) with a bind address, mapped onto
///   the variants above.
///
/// Anything else (a bare outbound tag, a JSON outbound using features R2bX can't
/// honour) is a parse error: R2bX has no named outbounds, and silently sending
/// such traffic out directly would leak the node IP / bypass a paid exit.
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
    /// An outbound the node could not parse or does not support. Never produced
    /// by [`parse_outbound`]; holders of a panel rule keep it in place of the
    /// rule's outbound so matching traffic is refused instead of going direct.
    Invalid(String),
    /// Not a proxy: a panel `dns` route matched. Go out directly, resolving the
    /// target domain through this DNS server (DoH / DoT / TCP / UDP syntax).
    /// Never produced by [`parse_outbound`].
    Dns(String),
}

/// Shadowsocks methods the core can dial (lower-case, canonical names).
pub const SHADOWSOCKS_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

pub fn parse_outbound(raw: &str) -> Result<ParsedOutbound> {
    let v = raw.trim();
    if v.is_empty() {
        bail!("empty outbound");
    }
    if let Some(ip_str) = v.strip_prefix("bind:") {
        return Ok(ParsedOutbound::BindIp(parse_bind_ip(ip_str)?));
    }
    if v.starts_with('{') {
        return parse_json_outbound(v);
    }
    let Some((scheme, rest)) = v.split_once("://") else {
        bail!("outbound tag reference {v:?} is not supported (R2bX has no named outbounds)");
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
            shadowsocks(server, port, method, password)
        }
        other => bail!("unsupported outbound scheme {other:?}"),
    }
}

fn parse_bind_ip(ip_str: &str) -> Result<IpAddr> {
    let cleaned = ip_str.trim().trim_matches(|c| c == '[' || c == ']');
    let ip: IpAddr = cleaned
        .parse()
        .map_err(|_| anyhow!("invalid bind ip {ip_str:?}"))?;
    // Binding the unspecified address is "let the kernel pick" = the node IP.
    if ip.is_unspecified() {
        bail!("bind ip {ip_str:?} is unspecified");
    }
    Ok(crate::addr::normalize_ip(ip))
}

fn shadowsocks(server: String, port: u16, method: &str, password: &str) -> Result<ParsedOutbound> {
    let mut method = method.trim().to_ascii_lowercase();
    if method.is_empty() || password.is_empty() {
        bail!("ss outbound requires non-empty method and password");
    }
    // xray spelling of the IETF ChaCha20-Poly1305 AEAD.
    if method == "chacha20-poly1305" {
        method = "chacha20-ietf-poly1305".into();
    }
    if !SHADOWSOCKS_METHODS.contains(&method.as_str()) {
        bail!("unsupported shadowsocks method {method:?}");
    }
    Ok(ParsedOutbound::Shadowsocks {
        server,
        port,
        method,
        password: password.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Native outbound JSON (xray / sing-box)
// ---------------------------------------------------------------------------
//
// Only the subset that maps exactly onto a `ParsedOutbound` is accepted, and
// fields are whitelisted: an unknown field may chain to another outbound
// (`proxySettings`, `sockopt.dialerProxy`, `detour`), add a TLS/transport layer
// or otherwise change where traffic leaves, and ignoring it would silently route
// differently from what the panel asked for.

fn parse_json_outbound(v: &str) -> Result<ParsedOutbound> {
    let val: Value =
        serde_json::from_str(v).map_err(|e| anyhow!("invalid outbound json: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("outbound json must be an object"))?;
    if obj.contains_key("protocol") {
        parse_xray_outbound(obj)
    } else if obj.contains_key("type") {
        parse_singbox_outbound(obj)
    } else {
        bail!("outbound json has neither \"protocol\" (xray) nor \"type\" (sing-box)")
    }
}

fn check_keys(obj: &Map<String, Value>, allowed: &[&str], ctx: &str) -> Result<()> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            bail!("{ctx}: unsupported field {k:?}");
        }
    }
    Ok(())
}

fn json_str<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<Option<&'a str>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => bail!("{ctx}: field {key:?} must be a string"),
    }
}

fn json_req_str<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<&'a str> {
    match json_str(obj, key, ctx)? {
        Some(s) if !s.trim().is_empty() => Ok(s.trim()),
        _ => bail!("{ctx}: missing {key:?}"),
    }
}

fn json_port(obj: &Map<String, Value>, key: &str, ctx: &str) -> Result<u16> {
    let port = match obj.get(key) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => bail!("{ctx}: missing {key:?}"),
    };
    match port {
        Some(p) if (1..=u64::from(u16::MAX)).contains(&p) => Ok(p as u16),
        _ => bail!("{ctx}: invalid {key:?}"),
    }
}

/// `true` when a feature value is absent or off (`false` / `null` / `""` /
/// `{}` / `{"enabled": false, ...}`).
fn json_off(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Object(o)) => {
            o.is_empty() || matches!(o.get("enabled"), Some(Value::Bool(false)))
        }
        _ => false,
    }
}

fn opt_string(s: Option<&str>) -> Option<String> {
    s.filter(|v| !v.is_empty()).map(str::to_string)
}

fn parse_xray_outbound(obj: &Map<String, Value>) -> Result<ParsedOutbound> {
    const CTX: &str = "xray outbound";
    check_keys(
        obj,
        &["protocol", "tag", "settings", "sendThrough", "streamSettings", "mux"],
        CTX,
    )?;
    let protocol = json_req_str(obj, "protocol", CTX)?.to_ascii_lowercase();
    if !json_off(obj.get("mux")) {
        bail!("{CTX}: mux is not supported");
    }
    if let Some(ss) = obj.get("streamSettings") {
        let ss = ss
            .as_object()
            .ok_or_else(|| anyhow!("{CTX}: streamSettings must be an object"))?;
        check_keys(ss, &["network", "security"], "xray streamSettings")?;
        let network = json_str(ss, "network", CTX)?.unwrap_or("tcp");
        let security = json_str(ss, "security", CTX)?.unwrap_or("none");
        if !matches!(network, "tcp" | "raw") || !matches!(security, "" | "none") {
            bail!("{CTX}: streamSettings transport/security is not supported");
        }
    }
    let empty = Map::new();
    let settings = match obj.get("settings") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(o)) => o,
        Some(_) => bail!("{CTX}: settings must be an object"),
    };
    let send_through = json_str(obj, "sendThrough", CTX)?.filter(|s| !s.is_empty());

    match protocol.as_str() {
        "freedom" | "direct" => {
            check_keys(settings, &["domainStrategy", "userLevel"], "xray freedom settings")?;
            let Some(ip) = send_through else {
                bail!("{CTX}: freedom without sendThrough would exit from the node IP (not supported)");
            };
            Ok(ParsedOutbound::BindIp(parse_bind_ip(ip)?))
        }
        "socks" | "http" | "shadowsocks" => {
            if send_through.is_some() {
                bail!("{CTX}: sendThrough on a {protocol} outbound is not supported");
            }
            let server = xray_server(settings, &protocol)?;
            let address = json_req_str(server, "address", CTX)?.to_string();
            let port = json_port(server, "port", CTX)?;
            if protocol == "shadowsocks" {
                check_keys(
                    server,
                    &["address", "port", "method", "password", "level", "email", "uot", "UoTVersion"],
                    "xray shadowsocks server",
                )?;
                if !json_off(server.get("uot")) {
                    bail!("{CTX}: shadowsocks UDP-over-TCP is not supported");
                }
                let method = json_req_str(server, "method", CTX)?;
                let password = json_str(server, "password", CTX)?.unwrap_or("");
                return shadowsocks(address, port, method, password);
            }
            check_keys(
                server,
                &["address", "port", "users", "user", "pass", "level", "email"],
                &format!("xray {protocol} server"),
            )?;
            let (username, password) = match server.get("users") {
                Some(Value::Array(users)) if !users.is_empty() => {
                    let u = users[0]
                        .as_object()
                        .ok_or_else(|| anyhow!("{CTX}: users[0] must be an object"))?;
                    check_keys(u, &["user", "pass", "level", "email"], "xray user")?;
                    (json_str(u, "user", CTX)?, json_str(u, "pass", CTX)?)
                }
                Some(Value::Array(_)) | Some(Value::Null) | None => {
                    (json_str(server, "user", CTX)?, json_str(server, "pass", CTX)?)
                }
                Some(_) => bail!("{CTX}: users must be an array"),
            };
            let (username, password) = (opt_string(username), opt_string(password));
            Ok(if protocol == "socks" {
                ParsedOutbound::Socks5 { server: address, port, username, password }
            } else {
                ParsedOutbound::Http { server: address, port, username, password }
            })
        }
        other => bail!("{CTX}: unsupported protocol {other:?}"),
    }
}

/// xray proxy settings come either as `{"servers": [{...}]}` or (newer xray)
/// flattened into `settings` itself.
fn xray_server<'a>(settings: &'a Map<String, Value>, protocol: &str) -> Result<&'a Map<String, Value>> {
    match settings.get("servers") {
        Some(Value::Array(servers)) => {
            if settings.len() != 1 {
                bail!("xray {protocol} settings: fields besides \"servers\" are not supported");
            }
            if servers.len() != 1 {
                bail!("xray {protocol} settings: exactly one server is supported");
            }
            servers[0]
                .as_object()
                .ok_or_else(|| anyhow!("xray {protocol} settings: servers[0] must be an object"))
        }
        Some(_) => bail!("xray {protocol} settings: servers must be an array"),
        None => Ok(settings),
    }
}

/// sing-box outbound fields that don't change where traffic leaves from.
const SINGBOX_COMMON: &[&str] = &[
    "type",
    "tag",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "domain_strategy",
    "fallback_delay",
];

fn parse_singbox_outbound(obj: &Map<String, Value>) -> Result<ParsedOutbound> {
    const CTX: &str = "sing-box outbound";
    let typ = json_req_str(obj, "type", CTX)?.to_ascii_lowercase();
    let allowed = |extra: &[&'static str]| -> Vec<&'static str> {
        SINGBOX_COMMON.iter().chain(extra).copied().collect()
    };
    match typ.as_str() {
        "direct" => {
            check_keys(obj, &allowed(&["inet4_bind_address", "inet6_bind_address"]), CTX)?;
            let v4 = json_str(obj, "inet4_bind_address", CTX)?.filter(|s| !s.is_empty());
            let v6 = json_str(obj, "inet6_bind_address", CTX)?.filter(|s| !s.is_empty());
            let (raw, want_v4) = match (v4, v6) {
                (Some(ip), None) => (ip, true),
                (None, Some(ip)) => (ip, false),
                (Some(_), Some(_)) => {
                    bail!("{CTX}: binding both inet4 and inet6 addresses is not supported")
                }
                (None, None) => bail!(
                    "{CTX}: direct without a bind address would exit from the node IP (not supported)"
                ),
            };
            let ip = parse_bind_ip(raw)?;
            if ip.is_ipv4() != want_v4 {
                bail!("{CTX}: bind address {raw:?} has the wrong address family");
            }
            Ok(ParsedOutbound::BindIp(ip))
        }
        "socks" => {
            check_keys(
                obj,
                &allowed(&[
                    "server",
                    "server_port",
                    "version",
                    "username",
                    "password",
                    "network",
                    "udp_over_tcp",
                ]),
                CTX,
            )?;
            if let Some(ver) = json_str(obj, "version", CTX)?
                && !matches!(ver, "" | "5")
            {
                bail!("{CTX}: socks version {ver:?} is not supported");
            }
            if !json_off(obj.get("udp_over_tcp")) {
                bail!("{CTX}: socks udp_over_tcp is not supported");
            }
            Ok(ParsedOutbound::Socks5 {
                server: json_req_str(obj, "server", CTX)?.to_string(),
                port: json_port(obj, "server_port", CTX)?,
                username: opt_string(json_str(obj, "username", CTX)?),
                password: opt_string(json_str(obj, "password", CTX)?),
            })
        }
        "http" => {
            check_keys(
                obj,
                &allowed(&["server", "server_port", "username", "password", "tls"]),
                CTX,
            )?;
            if !json_off(obj.get("tls")) {
                bail!("{CTX}: http over TLS is not supported");
            }
            Ok(ParsedOutbound::Http {
                server: json_req_str(obj, "server", CTX)?.to_string(),
                port: json_port(obj, "server_port", CTX)?,
                username: opt_string(json_str(obj, "username", CTX)?),
                password: opt_string(json_str(obj, "password", CTX)?),
            })
        }
        "shadowsocks" => {
            check_keys(
                obj,
                &allowed(&[
                    "server",
                    "server_port",
                    "method",
                    "password",
                    "network",
                    "plugin",
                    "plugin_opts",
                    "udp_over_tcp",
                    "multiplex",
                ]),
                CTX,
            )?;
            if !json_off(obj.get("plugin")) {
                bail!("{CTX}: shadowsocks plugins are not supported");
            }
            if !json_off(obj.get("udp_over_tcp")) {
                bail!("{CTX}: shadowsocks udp_over_tcp is not supported");
            }
            if !json_off(obj.get("multiplex")) {
                bail!("{CTX}: multiplex is not supported");
            }
            shadowsocks(
                json_req_str(obj, "server", CTX)?.to_string(),
                json_port(obj, "server_port", CTX)?,
                json_req_str(obj, "method", CTX)?,
                json_str(obj, "password", CTX)?.unwrap_or(""),
            )
        }
        other => bail!("{CTX}: unsupported type {other:?}"),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(raw: &str) -> ParsedOutbound {
        parse_outbound(raw).unwrap_or_else(|e| panic!("{raw}: {e}"))
    }

    fn err(raw: &str) -> String {
        match parse_outbound(raw) {
            Ok(v) => panic!("{raw} unexpectedly parsed as {v:?}"),
            Err(e) => e.to_string(),
        }
    }

    fn ss(server: &str, port: u16, method: &str, password: &str) -> ParsedOutbound {
        ParsedOutbound::Shadowsocks {
            server: server.into(),
            port,
            method: method.into(),
            password: password.into(),
        }
    }

    fn socks(server: &str, port: u16, user: Option<&str>, pass: Option<&str>) -> ParsedOutbound {
        ParsedOutbound::Socks5 {
            server: server.into(),
            port,
            username: user.map(Into::into),
            password: pass.map(Into::into),
        }
    }

    #[test]
    fn uri_forms() {
        assert_eq!(ok("bind:1.2.3.4"), ParsedOutbound::BindIp("1.2.3.4".parse().unwrap()));
        assert_eq!(ok("bind:[2001:db8::1]"), ParsedOutbound::BindIp("2001:db8::1".parse().unwrap()));
        assert_eq!(ok("bind:::ffff:1.2.3.4"), ParsedOutbound::BindIp("1.2.3.4".parse().unwrap()));
        assert!(err("bind:0.0.0.0").contains("unspecified"));
        assert_eq!(ok("socks5://u:p%40ss@h.example:1080"), socks("h.example", 1080, Some("u"), Some("p@ss")));
        assert_eq!(ok("ss://aes-256-gcm:pw@1.2.3.4:8388#name"), ss("1.2.3.4", 8388, "aes-256-gcm", "pw"));
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pw");
        assert_eq!(
            ok(&format!("ss://{b64}@[2001:db8::2]:443")),
            ss("2001:db8::2", 443, "chacha20-ietf-poly1305", "pw")
        );
        // SS2022 multi-user `iPSK:uPSK` keeps the whole password.
        assert_eq!(
            ok("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB==@h:1"),
            ss("h", 1, "2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB==")
        );
        assert!(err("ss://rc4-md5:pw@h:1").contains("unsupported shadowsocks method"));
        assert!(err("vmess://x@h:1").contains("unsupported outbound scheme"));
    }

    #[test]
    fn bare_tag_is_rejected() {
        assert!(err("my-exit").contains("not supported"));
        assert!(err("direct").contains("not supported"));
        assert!(err("  ").contains("empty"));
    }

    #[test]
    fn xray_json() {
        assert_eq!(
            ok(r#"{"protocol":"socks","tag":"x","settings":{"servers":[{"address":"1.1.1.1","port":1080,"users":[{"user":"a","pass":"b"}]}]}}"#),
            socks("1.1.1.1", 1080, Some("a"), Some("b"))
        );
        // Flattened settings (newer xray), port as a string.
        assert_eq!(
            ok(r#"{"protocol":"http","settings":{"address":"p.example","port":"8080"}}"#),
            ParsedOutbound::Http { server: "p.example".into(), port: 8080, username: None, password: None }
        );
        assert_eq!(
            ok(r#"{"protocol":"shadowsocks","settings":{"servers":[{"address":"2.2.2.2","port":8388,"method":"chacha20-poly1305","password":"pw"}]}}"#),
            ss("2.2.2.2", 8388, "chacha20-ietf-poly1305", "pw")
        );
        assert_eq!(
            ok(r#"{"protocol":"freedom","sendThrough":"5.6.7.8","settings":{"domainStrategy":"UseIPv4"}}"#),
            ParsedOutbound::BindIp("5.6.7.8".parse().unwrap())
        );
        assert_eq!(
            ok(r#"{"protocol":"socks","settings":{"servers":[{"address":"1.1.1.1","port":1}]},"streamSettings":{"network":"tcp","security":"none"},"mux":{"enabled":false}}"#),
            socks("1.1.1.1", 1, None, None)
        );

        // Fail closed on anything that would route differently than asked.
        assert!(err(r#"{"protocol":"freedom"}"#).contains("sendThrough"));
        assert!(err(r#"{"protocol":"freedom","sendThrough":"origin"}"#).contains("invalid bind ip"));
        assert!(err(r#"{"protocol":"freedom","sendThrough":"1.2.3.4","settings":{"redirect":"9.9.9.9:53"}}"#).contains("redirect"));
        assert!(err(r#"{"protocol":"vmess","settings":{}}"#).contains("unsupported protocol"));
        assert!(err(r#"{"protocol":"socks","settings":{"address":"1.1.1.1","port":1},"proxySettings":{"tag":"other"}}"#).contains("proxySettings"));
        assert!(err(r#"{"protocol":"socks","settings":{"address":"1.1.1.1","port":1},"streamSettings":{"sockopt":{"dialerProxy":"x"}}}"#).contains("sockopt"));
        assert!(err(r#"{"protocol":"http","settings":{"address":"1.1.1.1","port":1},"streamSettings":{"security":"tls"}}"#).contains("not supported"));
        assert!(err(r#"{"protocol":"socks","settings":{"address":"1.1.1.1","port":1},"mux":{"enabled":true}}"#).contains("mux"));
        assert!(err(r#"{"protocol":"socks","sendThrough":"1.2.3.4","settings":{"address":"1.1.1.1","port":1}}"#).contains("sendThrough"));
        assert!(err(r#"{"protocol":"shadowsocks","settings":{"servers":[{"address":"h","port":1,"method":"aes-128-gcm","password":"p","uot":true}]}}"#).contains("UDP-over-TCP"));
        assert!(err(r#"{"protocol":"socks","settings":{"servers":[{"address":"a","port":1},{"address":"b","port":2}]}}"#).contains("exactly one"));
        assert!(err(r#"{"protocol":"socks","settings":{"address":"1.1.1.1","port":0}}"#).contains("invalid"));
        assert!(err(r#"{"protocol":"socks""#).contains("invalid outbound json"));
        assert!(err(r#"{"tag":"x"}"#).contains("neither"));
    }

    #[test]
    fn singbox_json() {
        assert_eq!(
            ok(r#"{"type":"socks","tag":"s","server":"1.1.1.1","server_port":1080,"version":"5","username":"a","password":"b"}"#),
            socks("1.1.1.1", 1080, Some("a"), Some("b"))
        );
        assert_eq!(
            ok(r#"{"type":"http","server":"h","server_port":3128}"#),
            ParsedOutbound::Http { server: "h".into(), port: 3128, username: None, password: None }
        );
        assert_eq!(
            ok(r#"{"type":"shadowsocks","server":"3.3.3.3","server_port":443,"method":"2022-blake3-aes-256-gcm","password":"k1:k2","multiplex":{"enabled":false}}"#),
            ss("3.3.3.3", 443, "2022-blake3-aes-256-gcm", "k1:k2")
        );
        assert_eq!(
            ok(r#"{"type":"direct","inet4_bind_address":"9.8.7.6","domain_strategy":"ipv4_only"}"#),
            ParsedOutbound::BindIp("9.8.7.6".parse().unwrap())
        );
        assert_eq!(
            ok(r#"{"type":"direct","inet6_bind_address":"2001:db8::9"}"#),
            ParsedOutbound::BindIp("2001:db8::9".parse().unwrap())
        );

        assert!(err(r#"{"type":"direct"}"#).contains("bind address"));
        assert!(err(r#"{"type":"direct","inet4_bind_address":"2001:db8::9"}"#).contains("family"));
        assert!(err(r#"{"type":"direct","inet4_bind_address":"1.1.1.1","inet6_bind_address":"2001:db8::9"}"#).contains("both"));
        assert!(err(r#"{"type":"socks","server":"h","server_port":1,"detour":"other"}"#).contains("detour"));
        assert!(err(r#"{"type":"socks","server":"h","server_port":1,"version":"4a"}"#).contains("version"));
        assert!(err(r#"{"type":"http","server":"h","server_port":1,"tls":{"enabled":true}}"#).contains("TLS"));
        assert!(err(r#"{"type":"shadowsocks","server":"h","server_port":1,"method":"aes-128-gcm","password":"p","plugin":"obfs-local"}"#).contains("plugin"));
        assert!(err(r#"{"type":"shadowsocks","server":"h","server_port":1,"method":"aes-128-gcm","password":"p","udp_over_tcp":true}"#).contains("udp_over_tcp"));
        assert!(err(r#"{"type":"shadowsocks","server":"h","server_port":1,"method":"none","password":"p"}"#).contains("method"));
        assert!(err(r#"{"type":"socks","server":"h","server_port":1,"bind_interface":"eth1"}"#).contains("bind_interface"));
        assert!(err(r#"{"type":"vless","server":"h","server_port":1}"#).contains("unsupported type"));
        assert!(err(r#"{"type":"socks","server_port":1}"#).contains("server"));
    }
}

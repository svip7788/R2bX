/// Fast local responder for plaintext HTTP latency probes (port 80 `/generate_204`,
/// Cloudflare/Apple/Firefox/Microsoft/GNOME captive portal checks) so mihomo/Shadowrocket
/// delay tests complete in 1 RTT without dialing external endpoints.

pub const PROBE_PORT: u16 = 80;

pub fn match_probe_response(target_host: &str, data: &[u8]) -> Option<Vec<u8>> {
    let line_end = data.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&data[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let mut path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if method != "GET" && method != "HEAD" {
        return None;
    }

    let mut host = target_host.to_string();
    if let Some(rest) = path.strip_prefix("http://") {
        if let Some((h, p)) = rest.split_once('/') {
            host = h.to_string();
            path = &rest[h.len()..];
            let _ = p;
        } else {
            host = rest.to_string();
            path = "/";
        }
    }
    if let Some((p, _)) = path.split_once('?') {
        path = p;
    }
    if host.is_empty() {
        host = extract_header_host(&data[line_end + 2..]).unwrap_or_default();
    }
    let host = host.trim().to_ascii_lowercase();
    let host = host.strip_suffix(":80").unwrap_or(&host);

    let key = format!("{host}{path}");
    let (status, content_type, body) = match key.as_str() {
        "cp.cloudflare.com/" => ("204 No Content", "", ""),
        "captive.apple.com/"
        | "captive.apple.com/hotspot-detect.html"
        | "www.apple.com/library/test/success.html" => (
            "200 OK",
            "text/html",
            "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
        ),
        "detectportal.firefox.com/success.txt" => ("200 OK", "text/plain", "success\n"),
        "www.msftconnecttest.com/connecttest.txt" => {
            ("200 OK", "text/plain", "Microsoft Connect Test")
        }
        "www.msftncsi.com/ncsi.txt" => ("200 OK", "text/plain", "Microsoft NCSI"),
        "nmcheck.gnome.org/check_network_status.txt" | "network-test.debian.org/nm" => {
            ("200 OK", "text/plain", "NetworkManager is online\n")
        }
        _ if path == "/generate_204" || path == "/gen_204" => ("204 No Content", "", ""),
        _ => return None,
    };

    let mut resp = format!("HTTP/1.1 {status}\r\nConnection: keep-alive\r\n");
    if !content_type.is_empty() {
        resp.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    resp.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    if method != "HEAD" {
        resp.push_str(body);
    }
    Some(resp.into_bytes())
}

fn extract_header_host(headers: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(headers).ok()?;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_generate_204_and_cloudflare() {
        let req = b"GET /generate_204 HTTP/1.1\r\nHost: gstatic.com\r\n\r\n";
        let resp = String::from_utf8(match_probe_response("gstatic.com", req).unwrap()).unwrap();
        assert!(resp.starts_with("HTTP/1.1 204 No Content"));

        let req2 = b"GET / HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n";
        assert!(match_probe_response("", req2).is_some());

        let normal = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(match_probe_response("example.com", normal).is_none());
    }
}

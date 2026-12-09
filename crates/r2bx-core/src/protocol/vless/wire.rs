use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt};

use r2bx_common::addr::{Destination, Host};

pub const VLESS_VERSION: u8 = 0;
pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

#[derive(Debug, Clone)]
pub struct VlessRequest {
    pub uuid: [u8; 16],
    pub flow: String,
    pub seed: Vec<u8>,
    pub command: u8,
    pub dest: Destination,
}

impl VlessRequest {
    pub fn is_vision(&self) -> bool {
        self.flow == "xtls-rprx-vision" || self.flow == "xtls-rprx-vision-udp443"
    }

    pub fn is_valid_flow(&self) -> bool {
        self.flow.is_empty()
            || self.flow == "xtls-rprx-vision"
            || self.flow == "xtls-rprx-vision-udp443"
    }

    /// Enforce the node's configured flow the way xray-core's VLESS inbound does.
    ///
    /// - `node_vision`: the node (panel) requires `xtls-rprx-vision`.
    /// - `vision_supported`: this transport implements Vision (only REALITY here;
    ///   TLS/plain would forward the client's padding bytes as payload).
    pub fn check_flow(&self, node_vision: bool, vision_supported: bool) -> Result<(), &'static str> {
        if !self.is_valid_flow() {
            return Err("unknown vless flow");
        }
        if self.is_vision() {
            if !vision_supported {
                return Err("xtls-rprx-vision is only supported with REALITY security");
            }
            if !node_vision {
                return Err("client flow xtls-rprx-vision is not enabled on this node");
            }
            if self.command == CMD_UDP {
                // xray clients carry UDP over XUDP (CMD_MUX) with Vision; raw UDP is rejected.
                return Err("xtls-rprx-vision does not support the UDP command");
            }
        } else if node_vision && vision_supported && self.command == CMD_TCP {
            // Only where Vision actually works: on TLS/plain nodes configured with
            // Vision, plain-flow clients are the only ones that can connect.
            return Err("client flow is empty but node requires xtls-rprx-vision");
        }
        Ok(())
    }
}

/// Xray Mux / XUDP session status codes (`third_party/xray-core/common/mux/frame.go`).
pub const MUX_STATUS_NEW: u8 = 0x01;
pub const MUX_STATUS_KEEP: u8 = 0x02;
pub const MUX_STATUS_END: u8 = 0x03;
pub const MUX_STATUS_KEEPALIVE: u8 = 0x04;
pub const MUX_OPT_DATA: u8 = 0x01;
pub const MUX_NET_TCP: u8 = 0x01;
pub const MUX_NET_UDP: u8 = 0x02;

#[derive(Debug, Clone)]
pub struct XudpFrame {
    pub session_id: u16,
    pub status: u8,
    pub is_tcp: bool,
    pub dest: Option<Destination>,
    pub payload: Option<Vec<u8>>,
}

/// Try to parse one complete XUDP/Mux frame from `buf`, returning `Ok(Some((frame, consumed)))`
/// if complete, `Ok(None)` if more bytes are needed, or `Err` on malformed framing.
pub fn try_parse_xudp_frame(buf: &[u8]) -> io::Result<Option<(XudpFrame, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if meta_len < 4 || meta_len > 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid xudp meta_len {meta_len}"),
        ));
    }
    if buf.len() < 2 + meta_len {
        return Ok(None);
    }
    let meta = &buf[2..2 + meta_len];
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];

    let mut is_tcp = false;
    let mut dest = None;
    if status == MUX_STATUS_NEW
        || (status == MUX_STATUS_KEEP && meta.len() > 4 && meta[4] == MUX_NET_UDP)
    {
        if meta.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated xudp address header",
            ));
        }
        let network = meta[4];
        let port = u16::from_be_bytes([meta[5], meta[6]]);
        let atyp = meta[7];
        let host = match atyp {
            1 => {
                if meta.len() < 12 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short xudp ipv4"));
                }
                let ip: [u8; 4] = meta[8..12].try_into().unwrap();
                Host::Ip(IpAddr::V4(Ipv4Addr::from(ip)))
            }
            2 => {
                if meta.len() < 9 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short xudp dom len"));
                }
                let dlen = meta[8] as usize;
                if meta.len() < 9 + dlen {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short xudp dom"));
                }
                let dom = std::str::from_utf8(&meta[9..9 + dlen])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad xudp domain"))?;
                Host::Domain(dom.to_string())
            }
            3 => {
                if meta.len() < 24 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short xudp ipv6"));
                }
                let ip: [u8; 16] = meta[8..24].try_into().unwrap();
                Host::Ip(IpAddr::V6(Ipv6Addr::from(ip)))
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid xudp atyp {other}"),
                ));
            }
        };
        match network {
            MUX_NET_TCP => {
                is_tcp = true;
                dest = Some(Destination::tcp(host, port));
            }
            MUX_NET_UDP => {
                dest = Some(Destination::udp(host, port));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid xudp network {other}"),
                ));
            }
        }
    }

    let mut consumed = 2 + meta_len;
    let payload = if (option & MUX_OPT_DATA) != 0 {
        if buf.len() < consumed + 2 {
            return Ok(None);
        }
        let dlen = u16::from_be_bytes([buf[consumed], buf[consumed + 1]]) as usize;
        if buf.len() < consumed + 2 + dlen {
            return Ok(None);
        }
        let data = buf[consumed + 2..consumed + 2 + dlen].to_vec();
        consumed += 2 + dlen;
        Some(data)
    } else {
        None
    };

    Ok(Some((
        XudpFrame {
            session_id,
            status,
            is_tcp,
            dest,
            payload,
        },
        consumed,
    )))
}

/// Encode an XUDP downlink response frame matching `third_party/xray-core/common/xudp/xudp.go`.
pub fn encode_xudp_response(session_id: u16, src_ip: IpAddr, src_port: u16, payload: &[u8], out: &mut Vec<u8>) {
    let ip = r2bx_common::addr::normalize_ip(src_ip);
    let addr_len = match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    let meta_len = 2 + 1 + 1 + 1 + 2 + 1 + addr_len; // sid + status + opt + net + port + atyp + ip
    out.extend_from_slice(&(meta_len as u16).to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(MUX_STATUS_KEEP);
    out.push(MUX_OPT_DATA);
    out.push(MUX_NET_UDP);
    out.extend_from_slice(&src_port.to_be_bytes());
    match ip {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(3);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Parse a VLESS v0 request header from an async reader.
pub async fn read_vless_request<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<VlessRequest> {
    let ver = r.read_u8().await?;
    if ver != VLESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported vless version: {ver}"),
        ));
    }

    let mut uuid = [0u8; 16];
    r.read_exact(&mut uuid).await?;

    let addons_len = r.read_u8().await? as usize;
    let (flow, seed) = if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        r.read_exact(&mut addons).await?;
        parse_vless_addons(&addons)
    } else {
        (String::new(), Vec::new())
    };

    let command = r.read_u8().await?;
    let dest = match command {
        CMD_TCP | CMD_UDP => {
            let port = r.read_u16().await?;
            let atyp = r.read_u8().await?;
            let host = match atyp {
                1 => {
                    let mut b = [0u8; 4];
                    r.read_exact(&mut b).await?;
                    Host::Ip(IpAddr::V4(Ipv4Addr::from(b)))
                }
                2 => {
                    let len = r.read_u8().await? as usize;
                    let mut b = vec![0u8; len];
                    r.read_exact(&mut b).await?;
                    let d = String::from_utf8(b).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid vless domain utf8")
                    })?;
                    Host::Domain(d)
                }
                3 => {
                    let mut b = [0u8; 16];
                    r.read_exact(&mut b).await?;
                    Host::Ip(IpAddr::V6(Ipv6Addr::from(b)))
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid vless atyp: {atyp}"),
                    ))
                }
            };
            if command == CMD_TCP {
                Destination::tcp(host, port)
            } else {
                Destination::udp(host, port)
            }
        }
        CMD_MUX => Destination::tcp(Host::Domain("v1.mux.cool".to_string()), 0),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported vless command: {other}"),
            ))
        }
    };

    Ok(VlessRequest {
        uuid,
        flow,
        seed,
        command,
        dest,
    })
}

/// Parse VLESS protobuf Addons:
/// `message Addons { string Flow = 1; bytes Seed = 2; }`
fn parse_vless_addons(data: &[u8]) -> (String, Vec<u8>) {
    let mut flow = String::new();
    let mut seed = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let Some((tag, n1)) = read_proto_varint(&data[pos..]) else {
            break;
        };
        pos += n1;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            2 => {
                // length-delimited
                let Some((len, n2)) = read_proto_varint(&data[pos..]) else {
                    break;
                };
                pos += n2;
                // Attacker-controlled u64: never add it to `pos` (would wrap in release).
                let Ok(len) = usize::try_from(len) else {
                    break;
                };
                if len > data.len() - pos {
                    break;
                }
                let val = &data[pos..pos + len];
                pos += len;
                match field_num {
                    1 => flow = String::from_utf8_lossy(val).into_owned(),
                    2 => seed = val.to_vec(),
                    _ => {}
                }
            }
            0 => {
                let Some((_, n2)) = read_proto_varint(&data[pos..]) else {
                    break;
                };
                pos += n2;
            }
            _ => break,
        }
    }
    (flow, seed)
}

fn read_proto_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate().take(10) {
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

/// Standard VLESS v0 response header (`version=0, addons_len=0`).
pub const VLESS_RESPONSE_HEADER: [u8; 2] = [0x00, 0x00];

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parse_vless_vision_header() {
        let uuid = [0x11u8; 16];
        let flow = b"xtls-rprx-vision";
        let mut addons = vec![0x0a, flow.len() as u8];
        addons.extend_from_slice(flow);

        let mut raw = vec![0u8];
        raw.extend_from_slice(&uuid);
        raw.push(addons.len() as u8);
        raw.extend_from_slice(&addons);
        raw.push(CMD_TCP);
        raw.extend_from_slice(&443u16.to_be_bytes());
        raw.push(2); // domain
        raw.push(11);
        raw.extend_from_slice(b"example.com");

        let mut slice = raw.as_slice();
        let req = read_vless_request(&mut slice).await.unwrap();
        assert_eq!(req.uuid, uuid);
        assert_eq!(req.flow, "xtls-rprx-vision");
        assert!(req.is_vision());
        assert_eq!(req.dest.port, 443);
        assert_eq!(req.dest.host, Host::Domain("example.com".to_string()));
    }

    fn req(flow: &str, command: u8) -> VlessRequest {
        VlessRequest {
            uuid: [0; 16],
            flow: flow.to_string(),
            seed: Vec::new(),
            command,
            dest: Destination::tcp(Host::Domain("example.com".to_string()), 443),
        }
    }

    #[test]
    fn flow_enforcement_matches_xray() {
        const V: &str = "xtls-rprx-vision";
        // REALITY node with Vision
        assert!(req(V, CMD_TCP).check_flow(true, true).is_ok());
        assert!(req(V, CMD_MUX).check_flow(true, true).is_ok());
        assert!(req(V, CMD_UDP).check_flow(true, true).is_err());
        assert!(req("", CMD_TCP).check_flow(true, true).is_err());
        assert!(req("", CMD_MUX).check_flow(true, true).is_ok());
        // Node without Vision
        assert!(req(V, CMD_TCP).check_flow(false, true).is_err());
        assert!(req("", CMD_TCP).check_flow(false, true).is_ok());
        assert!(req("", CMD_UDP).check_flow(false, false).is_ok());
        // TLS / plain transport: Vision not implemented, plain flow still served
        assert!(req(V, CMD_TCP).check_flow(true, false).is_err());
        assert!(req("", CMD_TCP).check_flow(true, false).is_ok());
        assert!(req("bogus", CMD_TCP).check_flow(false, true).is_err());
    }

    #[test]
    fn addons_huge_length_does_not_panic() {
        // field 1, wire type 2, length = u64::MAX (10-byte varint)
        let mut addons = vec![0x0a];
        addons.extend_from_slice(&[0xff; 9]);
        addons.push(0x01);
        addons.extend_from_slice(b"xx");
        let (flow, seed) = parse_vless_addons(&addons);
        assert!(flow.is_empty());
        assert!(seed.is_empty());

        // length one past the end
        let (flow, _) = parse_vless_addons(&[0x0a, 0x03, b'a', b'b']);
        assert!(flow.is_empty());
    }
}

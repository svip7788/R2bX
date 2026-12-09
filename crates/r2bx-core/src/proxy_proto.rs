use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

const PP2_SIG: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// Read an optional PROXY protocol v1 or v2 header from a freshly accepted TCP stream.
/// Returns the real client `SocketAddr` (falling back to `peer_addr` if LOCAL command).
pub async fn read_proxy_protocol<R: AsyncRead + Unpin>(
    stream: &mut R,
    peer_addr: SocketAddr,
) -> io::Result<SocketAddr> {
    let mut prefix = [0u8; 12];
    stream.read_exact(&mut prefix).await?;

    if prefix == PP2_SIG {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        let ver_cmd = hdr[0];
        let fam_proto = hdr[1];
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if (ver_cmd >> 4) != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid proxy protocol v2 version",
            ));
        }
        let mut body = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut body).await?;
        }
        if (ver_cmd & 0x0f) == 0 {
            // LOCAL health-check
            return Ok(peer_addr);
        }
        match fam_proto >> 4 {
            1 if body.len() >= 12 => {
                let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
                let port = u16::from_be_bytes([body[8], body[9]]);
                return Ok(SocketAddr::new(IpAddr::V4(ip), port));
            }
            2 if body.len() >= 36 => {
                let octets: [u8; 16] = body[0..16].try_into().unwrap();
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([body[32], body[33]]);
                return Ok(SocketAddr::new(IpAddr::V6(ip), port));
            }
            _ => return Ok(peer_addr),
        }
    }

    if prefix.starts_with(b"PROXY ") {
        let mut line = prefix.to_vec();
        let mut b = [0u8; 1];
        while line.len() < 108 {
            stream.read_exact(&mut b).await?;
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        let s = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pp v1 utf8"))?;
        let parts: Vec<&str> = s.trim_end().split(' ').collect();
        if parts.len() >= 6 {
            if let (Ok(ip), Ok(port)) = (parts[2].parse::<IpAddr>(), parts[4].parse::<u16>()) {
                return Ok(SocketAddr::new(ip, port));
            }
        }
        return Ok(peer_addr);
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid PROXY protocol header",
    ))
}

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

/// Compact network destination (IP or Domain + Port).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Destination {
    pub network: Network,
    pub host: Host,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Destination {
    pub fn tcp(host: Host, port: u16) -> Self {
        Self {
            network: Network::Tcp,
            host,
            port,
        }
    }

    pub fn udp(host: Host, port: u16) -> Self {
        Self {
            network: Network::Udp,
            host,
            port,
        }
    }

    pub fn from_socket_addr(network: Network, addr: SocketAddr) -> Self {
        Self {
            network,
            host: Host::Ip(addr.ip()),
            port: addr.port(),
        }
    }

    pub fn host_str(&self) -> String {
        match &self.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.clone(),
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match &self.host {
            Host::Domain(d) => Some(d.as_str()),
            Host::Ip(_) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match &self.host {
            Host::Ip(ip) => Some(*ip),
            Host::Domain(_) => None,
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Ip(ip) => write!(f, "{ip}"),
            Host::Domain(d) => write!(f, "{d}"),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]:{}", self.port),
            Host::Ip(IpAddr::V4(v4)) => write!(f, "{v4}:{}", self.port),
            Host::Domain(d) => write!(f, "{d}:{}", self.port),
        }
    }
}

/// Parse SOCKS5 address (ATYP 1=IPv4, 3=Domain, 4=IPv6 + 2B BE port) from a byte slice.
/// Returns `(Host, port, consumed_bytes)`.
pub fn parse_socksaddr(buf: &[u8]) -> io::Result<(Host, u16, usize)> {
    if buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty socksaddr"));
    }
    match buf[0] {
        1 => {
            if buf.len() < 7 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv4 socksaddr"));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Host::Ip(IpAddr::V4(ip)), port, 7))
        }
        3 => {
            if buf.len() < 2 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain len"));
            }
            let len = buf[1] as usize;
            let total = 2 + len + 2;
            if buf.len() < total {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain socksaddr"));
            }
            let domain = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((Host::Domain(domain), port, total))
        }
        4 => {
            if buf.len() < 19 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv6 socksaddr"));
            }
            let octets: [u8; 16] = buf[1..17].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Host::Ip(IpAddr::V6(ip)), port, 19))
        }
        atyp => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid socksaddr atyp: {atyp}"),
        )),
    }
}

/// Write SOCKS5 address into `out`.
pub fn write_socksaddr(host: &Host, port: u16, out: &mut Vec<u8>) -> io::Result<()> {
    match host {
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Host::Domain(d) => {
            if d.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "domain too long"));
            }
            out.push(3);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Parse sing-box UoT v2 address (`0=IPv4, 1=IPv6, 2=Domain + 2B BE port`).
/// Distinct from standard SOCKS5 ATYP (`1=IPv4, 3=Domain, 4=IPv6`)!
pub fn parse_uot_addr(buf: &[u8]) -> io::Result<(Host, u16, usize)> {
    if buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty uot addr"));
    }
    match buf[0] {
        0 => {
            if buf.len() < 7 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv4 uot addr"));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Host::Ip(IpAddr::V4(ip)), port, 7))
        }
        1 => {
            if buf.len() < 19 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv6 uot addr"));
            }
            let octets: [u8; 16] = buf[1..17].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Host::Ip(IpAddr::V6(ip)), port, 19))
        }
        2 => {
            if buf.len() < 2 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short uot domain len"));
            }
            let len = buf[1] as usize;
            let total = 2 + len + 2;
            if buf.len() < total {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short uot domain addr"));
            }
            let domain = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((Host::Domain(domain), port, total))
        }
        atyp => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid uot atyp: {atyp}"),
        )),
    }
}

/// Write sing-box UoT v2 address (`0=IPv4, 1=IPv6, 2=Domain + 2B BE port`) into `out`.
pub fn write_uot_addr(host: &Host, port: u16, out: &mut Vec<u8>) -> io::Result<()> {
    match host {
        Host::Ip(IpAddr::V4(v4)) => {
            out.push(0);
            out.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.push(1);
            out.extend_from_slice(&v6.octets());
        }
        Host::Domain(d) => {
            if d.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "domain too long"));
            }
            out.push(2);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Read VLESS address format (1=IPv4, 2=Domain, 3=IPv6; note port precedes atyp in VLESS header).
pub async fn read_vless_host<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Host> {
    let atyp = r.read_u8().await?;
    match atyp {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ok(Host::Ip(IpAddr::V4(Ipv4Addr::from(b))))
        }
        2 => {
            let len = r.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            let domain = String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?;
            Ok(Host::Domain(domain))
        }
        3 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ok(Host::Ip(IpAddr::V6(Ipv6Addr::from(b))))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid vless atyp: {atyp}"),
        )),
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) to plain IPv4.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{MpError, Result};

/// Transport network type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    Udp,
    Unix,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Network::Tcp => write!(f, "tcp"),
            Network::Udp => write!(f, "udp"),
            Network::Unix => write!(f, "unix"),
        }
    }
}

/// Network address: IPv4, IPv6, or Domain name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

impl Address {
    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => Address::Ipv4(v4),
                IpAddr::V6(v6) => Address::Ipv6(v6),
            }
        } else {
            Address::Domain(trimmed.to_string())
        }
    }

    pub fn is_ip(&self) -> bool {
        matches!(self, Address::Ipv4(_) | Address::Ipv6(_))
    }

    pub fn is_domain(&self) -> bool {
        matches!(self, Address::Domain(_))
    }

    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Address::Ipv4(v4) => Some(IpAddr::V4(*v4)),
            Address::Ipv6(v6) => Some(IpAddr::V6(*v6)),
            Address::Domain(_) => None,
        }
    }

    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Address::Domain(d) => Some(d.as_str()),
            _ => None,
        }
    }

    /// Encode address using SOCKS5 / Trojan / Shadowsocks ATYP format:
    /// 0x01 = IPv4 (4 bytes), 0x03 = Domain (1-byte len + bytes), 0x04 = IPv6 (16 bytes).
    pub fn write_socks5(&self, buf: &mut BytesMut) -> Result<()> {
        match self {
            Address::Ipv4(ip) => {
                buf.put_u8(0x01);
                buf.put_slice(&ip.octets());
            }
            Address::Domain(domain) => {
                let b = domain.as_bytes();
                if b.len() > 255 {
                    return Err(MpError::InvalidAddress(format!(
                        "domain too long: {}",
                        b.len()
                    )));
                }
                buf.put_u8(0x03);
                buf.put_u8(b.len() as u8);
                buf.put_slice(b);
            }
            Address::Ipv6(ip) => {
                buf.put_u8(0x04);
                buf.put_slice(&ip.octets());
            }
        }
        Ok(())
    }

    /// Encode address using VLESS / VMess ATYP format:
    /// 0x01 = IPv4 (4 bytes), 0x02 = Domain (1-byte len + bytes), 0x03 = IPv6 (16 bytes).
    pub fn write_vless(&self, buf: &mut BytesMut) -> Result<()> {
        match self {
            Address::Ipv4(ip) => {
                buf.put_u8(0x01);
                buf.put_slice(&ip.octets());
            }
            Address::Domain(domain) => {
                let b = domain.as_bytes();
                if b.len() > 255 {
                    return Err(MpError::InvalidAddress(format!(
                        "domain too long: {}",
                        b.len()
                    )));
                }
                buf.put_u8(0x02);
                buf.put_u8(b.len() as u8);
                buf.put_slice(b);
            }
            Address::Ipv6(ip) => {
                buf.put_u8(0x03);
                buf.put_slice(&ip.octets());
            }
        }
        Ok(())
    }

    /// Read SOCKS5 / Trojan / Shadowsocks ATYP address from an async reader.
    pub async fn read_socks5<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let atyp = reader.read_u8().await?;
        match atyp {
            0x01 => {
                let mut octets = [0u8; 4];
                reader.read_exact(&mut octets).await?;
                Ok(Address::Ipv4(Ipv4Addr::from(octets)))
            }
            0x03 => {
                let len = reader.read_u8().await? as usize;
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).await?;
                let domain = String::from_utf8(buf)
                    .map_err(|_| MpError::InvalidAddress("non-UTF8 domain".into()))?;
                Ok(Address::Domain(domain))
            }
            0x04 => {
                let mut octets = [0u8; 16];
                reader.read_exact(&mut octets).await?;
                Ok(Address::Ipv6(Ipv6Addr::from(octets)))
            }
            other => Err(MpError::InvalidAddress(format!(
                "unknown SOCKS5 ATYP: {other:#x}"
            ))),
        }
    }

    /// Read VLESS / VMess ATYP address from an async reader.
    pub async fn read_vless<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let atyp = reader.read_u8().await?;
        match atyp {
            0x01 => {
                let mut octets = [0u8; 4];
                reader.read_exact(&mut octets).await?;
                Ok(Address::Ipv4(Ipv4Addr::from(octets)))
            }
            0x02 => {
                let len = reader.read_u8().await? as usize;
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).await?;
                let domain = String::from_utf8(buf)
                    .map_err(|_| MpError::InvalidAddress("non-UTF8 domain".into()))?;
                Ok(Address::Domain(domain))
            }
            0x03 => {
                let mut octets = [0u8; 16];
                reader.read_exact(&mut octets).await?;
                Ok(Address::Ipv6(Ipv6Addr::from(octets)))
            }
            other => Err(MpError::InvalidAddress(format!(
                "unknown VLESS/VMess ATYP: {other:#x}"
            ))),
        }
    }

    /// Parse SOCKS5 ATYP address from a byte slice, returning `(Address, bytes_consumed)`.
    pub fn parse_socks5_slice(data: &[u8]) -> Result<(Self, usize)> {
        if data.is_empty() {
            return Err(MpError::InvalidAddress("empty address buffer".into()));
        }
        match data[0] {
            0x01 => {
                if data.len() < 5 {
                    return Err(MpError::InvalidAddress("truncated IPv4".into()));
                }
                let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
                Ok((Address::Ipv4(ip), 5))
            }
            0x03 => {
                if data.len() < 2 {
                    return Err(MpError::InvalidAddress("truncated domain len".into()));
                }
                let len = data[1] as usize;
                if data.len() < 2 + len {
                    return Err(MpError::InvalidAddress("truncated domain".into()));
                }
                let domain = String::from_utf8(data[2..2 + len].to_vec())
                    .map_err(|_| MpError::InvalidAddress("non-UTF8 domain".into()))?;
                Ok((Address::Domain(domain), 2 + len))
            }
            0x04 => {
                if data.len() < 17 {
                    return Err(MpError::InvalidAddress("truncated IPv6".into()));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[1..17]);
                Ok((Address::Ipv6(Ipv6Addr::from(octets)), 17))
            }
            other => Err(MpError::InvalidAddress(format!(
                "unknown SOCKS5 ATYP: {other:#x}"
            ))),
        }
    }
}

impl From<IpAddr> for Address {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Address::Ipv4(v4),
            IpAddr::V6(v6) => Address::Ipv6(v6),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ipv4(ip) => write!(f, "{ip}"),
            Address::Ipv6(ip) => write!(f, "[{ip}]"),
            Address::Domain(d) => write!(f, "{d}"),
        }
    }
}

/// Complete network destination: protocol + address + port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Destination {
    pub network: Network,
    pub address: Address,
    pub port: u16,
}

impl Destination {
    pub fn tcp(address: Address, port: u16) -> Self {
        Self {
            network: Network::Tcp,
            address,
            port,
        }
    }

    pub fn udp(address: Address, port: u16) -> Self {
        Self {
            network: Network::Udp,
            address,
            port,
        }
    }

    pub fn from_socket_addr(network: Network, addr: SocketAddr) -> Self {
        Self {
            network,
            address: Address::from(addr.ip()),
            port: addr.port(),
        }
    }

    pub fn host_port(&self) -> String {
        match &self.address {
            Address::Ipv6(ip) => format!("[{ip}]:{}", self.port),
            Address::Ipv4(ip) => format!("{ip}:{}", self.port),
            Address::Domain(d) => format!("{d}:{}", self.port),
        }
    }

    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        self.address
            .as_ip()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    /// Encode SOCKS5 `ATYP + ADDR + PORT` (big-endian).
    pub fn write_socks5(&self, buf: &mut BytesMut) -> Result<()> {
        self.address.write_socks5(buf)?;
        buf.put_u16(self.port);
        Ok(())
    }

    /// Read SOCKS5 `ATYP + ADDR + PORT` from an async reader.
    pub async fn read_socks5<R: AsyncRead + Unpin>(
        reader: &mut R,
        network: Network,
    ) -> Result<Self> {
        let address = Address::read_socks5(reader).await?;
        let port = reader.read_u16().await?;
        Ok(Self {
            network,
            address,
            port,
        })
    }

    /// Encode VLESS/VMess `PORT + ATYP + ADDR`.
    pub fn write_port_then_vless_addr(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u16(self.port);
        self.address.write_vless(buf)?;
        Ok(())
    }

    /// Read VLESS/VMess `PORT + ATYP + ADDR`.
    pub async fn read_port_then_vless_addr<R: AsyncRead + Unpin>(
        reader: &mut R,
        network: Network,
    ) -> Result<Self> {
        let port = reader.read_u16().await?;
        let address = Address::read_vless(reader).await?;
        Ok(Self {
            network,
            address,
            port,
        })
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.network, self.host_port())
    }
}

/// Inclusive port range `[from, to]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

impl PortRange {
    pub fn single(port: u16) -> Self {
        Self {
            from: port,
            to: port,
        }
    }

    pub fn contains(&self, port: u16) -> bool {
        port >= self.from && port <= self.to
    }
}

/// List of port ranges (supports Xray format like `"80,443,1000-2000"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortList {
    pub ranges: Vec<PortRange>,
}

impl PortList {
    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|r| r.contains(port))
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        let mut ranges = Vec::new();
        for part in s.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((a, b)) = p.split_once('-') {
                let from = a
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| MpError::Config(format!("invalid port: {a}")))?;
                let to = b
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| MpError::Config(format!("invalid port: {b}")))?;
                if from > to {
                    return Err(MpError::Config(format!("invalid port range: {p}")));
                }
                ranges.push(PortRange { from, to });
            } else {
                let port = p
                    .parse::<u16>()
                    .map_err(|_| MpError::Config(format!("invalid port: {p}")))?;
                ranges.push(PortRange::single(port));
            }
        }
        Ok(Self { ranges })
    }
}

impl FromStr for PortList {
    type Err = MpError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
}

/// A single UDP datagram with optional source/destination metadata.
#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub data: Bytes,
    pub src: Option<Destination>,
    pub dst: Destination,
}

/// Unified async bidirectional stream trait for all transports and proxies.
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized> ProxyStream for T {}

pub type BoxedStream = Box<dyn ProxyStream>;

/// Helper to write all bytes and flush.
pub async fn write_all_and_flush<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

/// Prefixed stream: reads from an in-memory buffer first, then delegates to the inner stream.
/// Essential for traffic sniffing, fallbacks, and TLS/REALITY peeking.
pub struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: BytesMut, inner: S) -> Self {
        Self { prefix, inner }
    }

    pub fn into_inner(self) -> (BytesMut, S) {
        (self.prefix, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let to_copy = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(to_copy);
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

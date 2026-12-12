//! Shared utilities for inbound/outbound proxy handlers: bind address resolution,
//! fallback matching, PROXY protocol v1/v2 encoding, and stream bridging helpers.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::{BufMut, BytesMut};
use mp_common::net::PrefixedStream;
use mp_common::{Address, BoxedStream, Destination, MpError, Network, Result};
use mp_config::schema::{InboundConfig, StringOrU16};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Resolve the listening `SocketAddr` for an `InboundConfig`.
pub fn resolve_inbound_bind_addr(cfg: &InboundConfig) -> Result<SocketAddr> {
    let ip_str = cfg.listen.as_deref().unwrap_or("0.0.0.0").trim();
    let ip: IpAddr = if ip_str.is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        ip_str
            .parse()
            .map_err(|e| MpError::Config(format!("invalid listen address '{ip_str}': {e}")))?
    };
    let port = match &cfg.port {
        Some(spec) => spec.first_port()?,
        None => 0,
    };
    Ok(SocketAddr::new(ip, port))
}

/// Shared fallback configuration used by VLESS and Trojan inbounds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FallbackConfig {
    pub name: String,
    pub alpn: String,
    pub path: String,
    pub dest: Option<StringOrU16>,
    pub xver: u8,
}

impl FallbackConfig {
    /// Parse `dest` into a `Destination` (port-only defaults to `127.0.0.1:<port>`).
    pub fn target_destination(&self) -> Result<Destination> {
        let raw = self
            .dest
            .as_ref()
            .map(StringOrU16::as_string)
            .ok_or_else(|| MpError::Config("fallback missing 'dest'".into()))?;
        parse_dest_string(&raw, Network::Tcp)
    }
}

/// Parse `"host:port"`, `"[::1]:port"`, or `"port"` (defaults to `127.0.0.1:port`) into `Destination`.
pub fn parse_dest_string(raw: &str, network: Network) -> Result<Destination> {
    let s = raw.trim();
    if let Ok(port) = s.parse::<u16>() {
        return Ok(Destination {
            network,
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port,
        });
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(Destination::from_socket_addr(network, sa));
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| MpError::InvalidAddress(format!("invalid port in '{s}'")))?;
            return Ok(Destination {
                network,
                address: Address::parse(host),
                port,
            });
        }
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| MpError::InvalidAddress(format!("invalid port in '{s}'")))?;
        return Ok(Destination {
            network,
            address: Address::parse(host),
            port,
        });
    }
    Err(MpError::InvalidAddress(format!(
        "cannot parse destination '{s}'"
    )))
}

/// Match the most specific fallback rule by `alpn` and `path` (prefix match on HTTP path).
pub fn match_fallback<'a>(
    fallbacks: &'a [FallbackConfig],
    alpn: &str,
    path: &str,
) -> Option<&'a FallbackConfig> {
    // 1. Exact alpn + path
    if !path.is_empty() {
        if let Some(fb) = fallbacks
            .iter()
            .find(|f| !f.path.is_empty() && f.alpn == alpn && path.starts_with(&f.path))
        {
            return Some(fb);
        }
        if let Some(fb) = fallbacks
            .iter()
            .find(|f| !f.path.is_empty() && f.alpn.is_empty() && path.starts_with(&f.path))
        {
            return Some(fb);
        }
    }
    // 2. Matching alpn with empty path
    if !alpn.is_empty() {
        if let Some(fb) = fallbacks
            .iter()
            .find(|f| f.alpn == alpn && f.path.is_empty())
        {
            return Some(fb);
        }
    }
    // 3. Default catch-all fallback (empty alpn & empty path)
    fallbacks
        .iter()
        .find(|f| f.alpn.is_empty() && f.path.is_empty())
        .or_else(|| fallbacks.first())
}

/// Extract the HTTP request path if `prefix` starts with an HTTP/1.x request line.
pub fn extract_http_path(prefix: &[u8]) -> Option<String> {
    let line_end = prefix.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&prefix[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    if matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT"
    ) {
        Some(path.to_string())
    } else {
        None
    }
}

/// Encode a HAProxy PROXY protocol v1 or v2 header.
pub fn encode_proxy_protocol(xver: u8, src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    match xver {
        1 => match (src, dst) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                s.ip(),
                d.ip(),
                s.port(),
                d.port()
            )
            .into_bytes(),
            (SocketAddr::V6(s), SocketAddr::V6(d)) => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                s.ip(),
                d.ip(),
                s.port(),
                d.port()
            )
            .into_bytes(),
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        2 => {
            let mut buf = BytesMut::with_capacity(52);
            // 12-byte v2 signature
            buf.put_slice(b"\r\n\r\n\x00\r\nQUIT\n");
            // version 2 (0x20) | command PROXY (0x01)
            buf.put_u8(0x21);
            match (src, dst) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                    buf.put_u8(0x11); // AF_INET | STREAM
                    buf.put_u16(12);
                    buf.put_slice(&s.ip().octets());
                    buf.put_slice(&d.ip().octets());
                    buf.put_u16(s.port());
                    buf.put_u16(d.port());
                }
                (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                    buf.put_u8(0x21); // AF_INET6 | STREAM
                    buf.put_u16(36);
                    buf.put_slice(&s.ip().octets());
                    buf.put_slice(&d.ip().octets());
                    buf.put_u16(s.port());
                    buf.put_u16(d.port());
                }
                _ => {
                    buf.put_u8(0x00); // AF_UNSPEC
                    buf.put_u16(0);
                }
            }
            buf.to_vec()
        }
        _ => Vec::new(),
    }
}

/// Forward a client stream (with already-read `prefix` bytes) to a fallback destination,
/// optionally prepending a PROXY protocol v1/v2 header.
pub async fn forward_to_fallback(
    fb: &FallbackConfig,
    prefix: BytesMut,
    client: BoxedStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Result<()> {
    let target = fb.target_destination()?;
    let mut remote = TcpStream::connect(target.host_port()).await?;
    if fb.xver == 1 || fb.xver == 2 {
        let pp = encode_proxy_protocol(fb.xver, peer_addr, local_addr);
        remote.write_all(&pp).await?;
    }
    let client_stream = PrefixedStream::new(prefix, client);
    let _ =
        mp_common::crypto::copy_bidirectional_with_stats(client_stream, remote, None, None).await;
    Ok(())
}

/// Constant-time comparison helper for slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_protocol_v1_and_v2() {
        let src: SocketAddr = "192.0.2.10:54321".parse().unwrap();
        let dst: SocketAddr = "198.51.100.20:443".parse().unwrap();

        let v1 = encode_proxy_protocol(1, src, dst);
        assert_eq!(v1, b"PROXY TCP4 192.0.2.10 198.51.100.20 54321 443\r\n");

        let v2 = encode_proxy_protocol(2, src, dst);
        assert_eq!(&v2[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(u16::from_be_bytes([v2[14], v2[15]]), 12);
        assert_eq!(v2.len(), 28);
    }

    #[test]
    fn fallback_matching_specificity() {
        let fbs = vec![
            FallbackConfig {
                dest: Some(StringOrU16::Port(8000)),
                ..Default::default()
            },
            FallbackConfig {
                path: "/ws".into(),
                dest: Some(StringOrU16::Port(8001)),
                ..Default::default()
            },
            FallbackConfig {
                alpn: "h2".into(),
                dest: Some(StringOrU16::Port(8002)),
                ..Default::default()
            },
        ];
        assert_eq!(
            match_fallback(&fbs, "", "/ws/chat").unwrap().dest,
            Some(StringOrU16::Port(8001))
        );
        assert_eq!(
            match_fallback(&fbs, "h2", "").unwrap().dest,
            Some(StringOrU16::Port(8002))
        );
        assert_eq!(
            match_fallback(&fbs, "http/1.1", "/index").unwrap().dest,
            Some(StringOrU16::Port(8000))
        );
    }
}

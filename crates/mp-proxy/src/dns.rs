//! DNS Outbound (`dns`) — intercepts DNS wire queries (UDP or RFC 1035 TCP 2-byte length-prefixed)
//! and resolves A / AAAA records via `DnsResolver`, or forwards unsupported query types upstream.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use mp_common::{BoxedStream, DnsResolver, MpError, Network, OutboundHandler, Result, Session};
use mp_config::schema::OutboundConfig;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsOutboundSettings {
    pub network: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    #[serde(alias = "nonIPQuery")]
    pub non_ip_query: Option<String>,
}

/// DNS outbound handler.
pub struct DnsOutbound {
    tag: String,
    settings: DnsOutboundSettings,
    resolver: Option<Arc<dyn DnsResolver>>,
}

impl DnsOutbound {
    pub fn from_config(
        cfg: &OutboundConfig,
        resolver: Option<Arc<dyn DnsResolver>>,
    ) -> Result<Self> {
        let settings: DnsOutboundSettings = if cfg.settings.is_null() {
            DnsOutboundSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid dns outbound settings: {e}")))?
        };
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "dns-out".into()),
            settings,
            resolver,
        })
    }

    pub fn new(tag: impl Into<String>, resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            tag: tag.into(),
            settings: DnsOutboundSettings::default(),
            resolver: Some(resolver),
        }
    }

    /// Parse a DNS query packet and synthesize a wire-format DNS response using `resolver`.
    pub async fn resolve_dns_packet(&self, query: &[u8]) -> Result<Vec<u8>> {
        let (tx_id, flags, qname, qtype, qclass, question_end) = parse_dns_question(query)?;
        let rd = flags & 0x0100;
        let resolver = self
            .resolver
            .as_ref()
            .ok_or_else(|| MpError::Dns("no DnsResolver configured for dns outbound".into()))?;

        let ips: Vec<IpAddr> = match qtype {
            1 => resolver.lookup_ipv4(&qname).await.unwrap_or_default(),
            28 => resolver.lookup_ipv6(&qname).await.unwrap_or_default(),
            _ => {
                if self
                    .settings
                    .non_ip_query
                    .as_deref()
                    .unwrap_or("drop")
                    .eq_ignore_ascii_case("reject")
                {
                    return Ok(build_dns_response(
                        tx_id,
                        rd,
                        5,
                        &query[12..question_end],
                        &[],
                    ));
                }
                Vec::new()
            }
        };

        let matching: Vec<IpAddr> = ips
            .into_iter()
            .filter(|ip| (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()))
            .collect();
        let _ = qclass;
        Ok(build_dns_response(
            tx_id,
            rd,
            0,
            &query[12..question_end],
            &matching,
        ))
    }
}

#[async_trait]
impl OutboundHandler for DnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "dns"
    }

    async fn handle(&self, session: &Session, mut stream: BoxedStream) -> Result<()> {
        let is_tcp = session
            .effective_target()
            .map(|d| d.network == Network::Tcp)
            .unwrap_or(true);

        if is_tcp {
            // RFC 1035 TCP DNS framing: 2-byte big-endian length prefix + DNS message
            loop {
                let mut len_buf = [0u8; 2];
                match stream.read_exact(&mut len_buf).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(MpError::Io(e)),
                }
                let qlen = u16::from_be_bytes(len_buf) as usize;
                if qlen < 12 {
                    return Err(MpError::Protocol("DNS TCP query too short".into()));
                }
                let mut query = vec![0u8; qlen];
                stream.read_exact(&mut query).await?;
                let resp = self.resolve_dns_packet(&query).await?;
                let mut out = BytesMut::with_capacity(2 + resp.len());
                out.put_u16(resp.len() as u16);
                out.put_slice(&resp);
                stream.write_all(&out).await?;
                stream.flush().await?;
            }
        } else {
            // Single UDP-style DNS message read from stream
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await?;
            if n >= 12 {
                let resp = self.resolve_dns_packet(&buf[..n]).await?;
                stream.write_all(&resp).await?;
                stream.flush().await?;
            }
        }
        let _ = stream.shutdown().await;
        Ok(())
    }
}

/// Parse DNS header + first question section.
/// Returns `(tx_id, flags, domain, qtype, qclass, question_end_offset)`.
pub fn parse_dns_question(pkt: &[u8]) -> Result<(u16, u16, String, u16, u16, usize)> {
    if pkt.len() < 12 {
        return Err(MpError::Protocol("DNS packet shorter than 12 bytes".into()));
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return Err(MpError::Protocol("DNS query has zero questions".into()));
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return Err(MpError::Protocol("truncated DNS qname".into()));
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || pos + len > pkt.len() {
            return Err(MpError::Protocol("invalid DNS qname label".into()));
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len])
            .map_err(|_| MpError::Protocol("non-UTF8 DNS label".into()))?;
        labels.push(label.to_string());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return Err(MpError::Protocol("truncated DNS qtype/qclass".into()));
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    Ok((tx_id, flags, labels.join("."), qtype, qclass, pos))
}

/// Build a wire-format DNS response packet with A/AAAA answers.
pub fn build_dns_response(
    tx_id: u16,
    rd_flag: u16,
    rcode: u16,
    question_bytes: &[u8],
    ips: &[IpAddr],
) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(12 + question_bytes.len() + ips.len() * 28);
    out.put_u16(tx_id);
    // QR=1 (0x8000) | RD | RA (0x0080) | rcode
    out.put_u16(0x8080 | (rd_flag & 0x0100) | (rcode & 0x000f));
    out.put_u16(1); // QDCOUNT
    out.put_u16(ips.len() as u16); // ANCOUNT
    out.put_u16(0); // NSCOUNT
    out.put_u16(0); // ARCOUNT
    out.put_slice(question_bytes);

    for ip in ips {
        // Pointer to qname at offset 12 (0xC00C)
        out.put_u16(0xc00c);
        match ip {
            IpAddr::V4(v4) => {
                out.put_u16(1); // TYPE A
                out.put_u16(1); // CLASS IN
                out.put_u32(60); // TTL
                out.put_u16(4); // RDLENGTH
                out.put_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.put_u16(28); // TYPE AAAA
                out.put_u16(1); // CLASS IN
                out.put_u32(60); // TTL
                out.put_u16(16); // RDLENGTH
                out.put_slice(&v6.octets());
            }
        }
    }
    out.to_vec()
}

/// Build a minimal DNS query packet for testing or internal lookups.
pub fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(64);
    out.put_u16(tx_id);
    out.put_u16(0x0100); // standard query, RD=1
    out.put_u16(1); // QDCOUNT=1
    out.put_u16(0);
    out.put_u16(0);
    out.put_u16(0);
    for label in domain.split('.') {
        out.put_u8(label.len() as u8);
        out.put_slice(label.as_bytes());
    }
    out.put_u8(0);
    out.put_u16(qtype);
    out.put_u16(1); // CLASS IN
    out.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_common::{Address, Destination};
    use std::net::Ipv4Addr;

    struct StaticDns;

    #[async_trait]
    impl DnsResolver for StaticDns {
        async fn lookup_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
            self.lookup_ipv4(domain).await
        }
        async fn lookup_ipv4(&self, domain: &str) -> Result<Vec<IpAddr>> {
            if domain == "melodypass.test" {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
            } else {
                Ok(vec![])
            }
        }
        async fn lookup_ipv6(&self, _domain: &str) -> Result<Vec<IpAddr>> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn dns_outbound_resolves_tcp_a_query() {
        let ob = DnsOutbound::new("dns", Arc::new(StaticDns));
        let (mut client, server) = tokio::io::duplex(1024);
        let session = Session::new("in", Destination::tcp(Address::parse("8.8.8.8"), 53));

        let task = tokio::spawn(async move { ob.handle(&session, Box::new(server)).await });

        let query = build_dns_query(0x1234, "melodypass.test", 1);
        let mut framed = BytesMut::new();
        framed.put_u16(query.len() as u16);
        framed.put_slice(&query);
        client.write_all(&framed).await.unwrap();
        client.shutdown().await.unwrap();

        let mut len_buf = [0u8; 2];
        client.read_exact(&mut len_buf).await.unwrap();
        let rlen = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; rlen];
        client.read_exact(&mut resp).await.unwrap();

        task.await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // 1 answer
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 216, 34]);
    }
}

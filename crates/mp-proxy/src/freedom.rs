//! Freedom Outbound (`freedom`) — direct TCP/UDP dialer supporting Xray `domainStrategy`
//! (`AsIs`, `UseIP`, `UseIPv4`, `UseIPv6`, `UseIPv4v6`, `UseIPv6v4`, `ForceIP`), `redirect`,
//! TLS ClientHello `fragment`, UDP `noises`, and `sendThrough`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use mp_common::{
    Address, BoxedStream, Destination, DnsResolver, MpError, Network, OutboundHandler, Result,
    Session,
};
use mp_config::schema::{OutboundConfig, SockOptConfig};
use mp_transport::sockopt::{bind_udp_socket, dial_tcp};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::util::parse_dest_string;

/// TLS ClientHello fragmentation configuration (`settings.fragment`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FragmentConfig {
    /// `"tlshello"` or `"1-3"` (packet indices).
    pub packets: String,
    /// Fragment size range in bytes, e.g. `"10-20"` or `"16"`.
    pub length: String,
    /// Delay range between fragments in ms, e.g. `"1-5"` or `"0"`.
    pub interval: String,
}

/// UDP noise packet configuration (`settings.noises[]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NoiseConfig {
    #[serde(rename = "type")]
    pub noise_type: String,
    pub packet: String,
    pub delay: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FreedomSettings {
    pub domain_strategy: Option<String>,
    pub redirect: Option<String>,
    pub user_level: u32,
    pub fragment: Option<FragmentConfig>,
    pub noises: Vec<NoiseConfig>,
}

/// Freedom direct outbound handler.
pub struct FreedomOutbound {
    tag: String,
    settings: FreedomSettings,
    send_through: Option<String>,
    sockopt: Option<SockOptConfig>,
    dns: Option<Arc<dyn DnsResolver>>,
}

impl FreedomOutbound {
    pub fn from_config(cfg: &OutboundConfig, dns: Option<Arc<dyn DnsResolver>>) -> Result<Self> {
        let settings: FreedomSettings = if cfg.settings.is_null() {
            FreedomSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid freedom settings: {e}")))?
        };
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "direct".into()),
            settings,
            send_through: cfg.send_through.clone(),
            sockopt: cfg.stream_settings.as_ref().and_then(|s| s.sockopt.clone()),
            dns,
        })
    }

    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            settings: FreedomSettings::default(),
            send_through: None,
            sockopt: None,
            dns: None,
        }
    }

    /// Resolve destination according to `redirect` and `domainStrategy`.
    async fn resolve_target(&self, orig: &Destination) -> Result<Destination> {
        let mut dest = if let Some(ref redir) = self.settings.redirect {
            if !redir.trim().is_empty() {
                parse_dest_string(redir, orig.network)?
            } else {
                orig.clone()
            }
        } else {
            orig.clone()
        };

        let strategy = self
            .settings
            .domain_strategy
            .as_deref()
            .unwrap_or("AsIs")
            .to_ascii_lowercase();

        if let Address::Domain(ref domain) = dest.address {
            if strategy != "asis" && !strategy.is_empty() {
                if let Some(ip) = self.resolve_domain_with_strategy(domain, &strategy).await? {
                    dest.address = Address::from(ip);
                } else if strategy.starts_with("force") {
                    return Err(MpError::Dns(format!(
                        "freedom ForceIP failed to resolve '{domain}'"
                    )));
                }
            }
        }
        Ok(dest)
    }

    async fn resolve_domain_with_strategy(
        &self,
        domain: &str,
        strategy: &str,
    ) -> Result<Option<IpAddr>> {
        if let Some(ref dns) = self.dns {
            let ips = match strategy {
                "useipv4" | "forceipv4" => dns.lookup_ipv4(domain).await?,
                "useipv6" | "forceipv6" => dns.lookup_ipv6(domain).await?,
                "useipv4v6" | "forceipv4v6" => {
                    let mut v4 = dns.lookup_ipv4(domain).await.unwrap_or_default();
                    if v4.is_empty() {
                        v4 = dns.lookup_ipv6(domain).await.unwrap_or_default();
                    }
                    v4
                }
                "useipv6v4" | "forceipv6v4" => {
                    let mut v6 = dns.lookup_ipv6(domain).await.unwrap_or_default();
                    if v6.is_empty() {
                        v6 = dns.lookup_ipv4(domain).await.unwrap_or_default();
                    }
                    v6
                }
                _ => dns.lookup_ip(domain).await?,
            };
            return Ok(ips.into_iter().next());
        }

        // Fallback to system DNS resolution
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, 0)).await?.collect();
        let picked = match strategy {
            "useipv4" | "forceipv4" => addrs.iter().find(|a| a.is_ipv4()).map(|a| a.ip()),
            "useipv6" | "forceipv6" => addrs.iter().find(|a| a.is_ipv6()).map(|a| a.ip()),
            "useipv4v6" | "forceipv4v6" => addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| addrs.first())
                .map(|a| a.ip()),
            "useipv6v4" | "forceipv6v4" => addrs
                .iter()
                .find(|a| a.is_ipv6())
                .or_else(|| addrs.first())
                .map(|a| a.ip()),
            _ => addrs.first().map(|a| a.ip()),
        };
        Ok(picked)
    }

    async fn handle_udp(&self, dest: &Destination, stream: BoxedStream) -> Result<()> {
        let target_addr: SocketAddr = match dest.to_socket_addr() {
            Some(sa) => sa,
            None => tokio::net::lookup_host(dest.host_port())
                .await?
                .next()
                .ok_or_else(|| MpError::Dns(format!("cannot resolve UDP target {dest}")))?,
        };
        let bind_addr: SocketAddr = if target_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = bind_udp_socket(bind_addr, self.sockopt.as_ref())?;
        sock.connect(target_addr).await?;

        // Emit configured UDP noises before real payload
        for noise in &self.settings.noises {
            let pkt = build_noise_packet(noise);
            if !pkt.is_empty() {
                let _ = sock.send(&pkt).await;
            }
            if let Some(ref delay_spec) = noise.delay {
                let ms = sample_range(delay_spec, 0, 0);
                if ms > 0 {
                    tokio::time::sleep(Duration::from_millis(ms as u64)).await;
                }
            }
        }

        let sock = Arc::new(sock);
        let (mut sr, mut sw) = tokio::io::split(stream);
        let sock_up = sock.clone();
        let up = async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let n = sr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sock_up.send(&buf[..n]).await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let down = async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let n = sock.recv(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sw.write_all(&buf[..n]).await?;
                sw.flush().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        tokio::select! {
            r = up => { r?; }
            r = down => { r?; }
        }
        Ok(())
    }
}

#[async_trait]
impl OutboundHandler for FreedomOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "freedom"
    }

    async fn handle(&self, session: &Session, mut stream: BoxedStream) -> Result<()> {
        let orig = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("freedom outbound: missing session target".into()))?;
        let dest = self.resolve_target(orig).await?;

        if dest.network == Network::Udp {
            return self.handle_udp(&dest, stream).await;
        }

        let mut remote =
            dial_tcp(&dest, self.sockopt.as_ref(), self.send_through.as_deref()).await?;

        // Apply TLS ClientHello fragmentation on the first uplink chunk if configured
        if let Some(ref frag) = self.settings.fragment {
            let mut first = vec![0u8; 16384];
            let n = stream.read(&mut first).await?;
            if n == 0 {
                let _ = remote.shutdown().await;
                return Ok(());
            }
            let data = &first[..n];
            if should_fragment(frag, data) {
                write_fragmented(&mut remote, data, frag).await?;
            } else {
                remote.write_all(data).await?;
            }
            remote.flush().await?;
        }

        let _ = mp_common::crypto::copy_bidirectional_with_stats(stream, remote, None, None).await;
        Ok(())
    }
}

/// Parse an inclusive range string like `"10-20"` or `"16"` and sample a value inside it.
pub fn sample_range(spec: &str, default_min: usize, default_max: usize) -> usize {
    let s = spec.trim();
    if s.is_empty() {
        return default_min;
    }
    let (min_v, max_v) = if let Some((a, b)) = s.split_once('-') {
        let lo = a.trim().parse::<usize>().unwrap_or(default_min);
        let hi = b.trim().parse::<usize>().unwrap_or(default_max).max(lo);
        (lo, hi)
    } else {
        let v = s.parse::<usize>().unwrap_or(default_min);
        (v, v)
    };
    if min_v == max_v {
        min_v
    } else {
        rand::thread_rng().gen_range(min_v..=max_v)
    }
}

/// Check whether `data` should be fragmented (e.g. TLS ClientHello record: `0x16 0x03 ...`).
pub fn should_fragment(frag: &FragmentConfig, data: &[u8]) -> bool {
    if frag.packets.eq_ignore_ascii_case("tlshello") {
        data.len() > 5 && data[0] == 0x16 && data[1] == 0x03
    } else {
        !data.is_empty()
    }
}

/// Split `data` into TLS record fragments (if `tlshello`) or raw TCP chunks and write with delays.
pub async fn write_fragmented<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    frag: &FragmentConfig,
) -> Result<()> {
    let is_tls_hello = frag.packets.eq_ignore_ascii_case("tlshello")
        && data.len() > 5
        && data[0] == 0x16
        && data[1] == 0x03;

    if is_tls_hello {
        let rec_ver_hi = data[1];
        let rec_ver_lo = data[2];
        let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        let payload_end = (5 + rec_len).min(data.len());
        let payload = &data[5..payload_end];
        let mut offset = 0usize;
        while offset < payload.len() {
            let chunk_len = sample_range(&frag.length, 16, 64)
                .max(1)
                .min(payload.len() - offset);
            let mut rec = Vec::with_capacity(5 + chunk_len);
            rec.push(0x16);
            rec.push(rec_ver_hi);
            rec.push(rec_ver_lo);
            rec.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            rec.extend_from_slice(&payload[offset..offset + chunk_len]);
            writer.write_all(&rec).await?;
            writer.flush().await?;
            offset += chunk_len;
            let delay_ms = sample_range(&frag.interval, 0, 0);
            if delay_ms > 0 && offset < payload.len() {
                tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
            }
        }
        if payload_end < data.len() {
            writer.write_all(&data[payload_end..]).await?;
            writer.flush().await?;
        }
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = sample_range(&frag.length, 16, 64)
                .max(1)
                .min(data.len() - offset);
            writer.write_all(&data[offset..offset + chunk_len]).await?;
            writer.flush().await?;
            offset += chunk_len;
            let delay_ms = sample_range(&frag.interval, 0, 0);
            if delay_ms > 0 && offset < data.len() {
                tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
            }
        }
    }
    Ok(())
}

fn build_noise_packet(noise: &NoiseConfig) -> Vec<u8> {
    match noise.noise_type.to_ascii_lowercase().as_str() {
        "rand" => {
            let len = sample_range(&noise.packet, 16, 64);
            mp_common::crypto::random_bytes(len)
        }
        "str" => noise.packet.as_bytes().to_vec(),
        "base64" => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(noise.packet.trim())
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn freedom_tls_client_hello_fragment_reconstructs() {
        // Fake TLS ClientHello record: header [0x16, 0x03, 0x01, 0x00, 0x20] + 32 bytes payload
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        hello.extend_from_slice(&[0xab; 32]);

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut received = Vec::new();
            sock.read_to_end(&mut received).await.unwrap();
            received
        });

        let cfg = OutboundConfig {
            protocol: "freedom".into(),
            tag: Some("direct".into()),
            settings: serde_json::json!({
                "fragment": {
                    "packets": "tlshello",
                    "length": "8-12",
                    "interval": "0"
                }
            }),
            ..Default::default()
        };
        let freedom = FreedomOutbound::from_config(&cfg, None).unwrap();
        let (mut client, server) = tokio::io::duplex(1024);
        let session = Session::new("in", Destination::from_socket_addr(Network::Tcp, echo_addr));

        let ob_task = tokio::spawn(async move { freedom.handle(&session, Box::new(server)).await });
        client.write_all(&hello).await.unwrap();
        client.shutdown().await.unwrap();
        ob_task.await.unwrap().unwrap();

        let received = srv.await.unwrap();
        // Reassemble fragmented TLS handshake records and verify payload matches original 32 bytes
        let mut pos = 0;
        let mut reassembled = Vec::new();
        let mut record_count = 0;
        while pos < received.len() {
            assert_eq!(received[pos], 0x16);
            assert_eq!(received[pos + 1], 0x03);
            assert_eq!(received[pos + 2], 0x01);
            let len = u16::from_be_bytes([received[pos + 3], received[pos + 4]]) as usize;
            reassembled.extend_from_slice(&received[pos + 5..pos + 5 + len]);
            pos += 5 + len;
            record_count += 1;
        }
        assert!(
            record_count >= 3,
            "expected >= 3 TLS fragments, got {record_count}"
        );
        assert_eq!(reassembled, vec![0xab; 32]);
    }
}

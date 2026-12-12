//! MASQUE Outbound (`masque`) — RFC 9298 CONNECT-UDP & RFC 9484 CONNECT-IP framing.

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use mp_common::{
    Address, BoxedStream, Destination, MpError, Network, OutboundHandler, Result, Session,
};
use mp_config::schema::{OutboundConfig, StreamSettings};
use mp_transport::hysteria::{decode_quic_varint, encode_quic_varint};
use mp_transport::TransportDialer;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MasqueSettings {
    pub endpoint: String,
    pub port: Option<u16>,
    /// `"connect-udp"` (RFC 9298) or `"connect-ip"` (RFC 9484).
    pub mode: Option<String>,
    pub uri_template: Option<String>,
    pub auth_token: Option<String>,
}

/// Encode an RFC 9298 / RFC 9484 HTTP Capsule (`[varint type][varint len][payload]`).
pub fn encode_masque_capsule(capsule_type: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = BytesMut::with_capacity(16 + payload.len());
    encode_quic_varint(capsule_type, &mut out)?;
    encode_quic_varint(payload.len() as u64, &mut out)?;
    out.put_slice(payload);
    Ok(out.to_vec())
}

/// Decode an HTTP Capsule, returning `(capsule_type, payload, bytes_consumed)`.
pub fn decode_masque_capsule(buf: &[u8]) -> Result<(u64, Vec<u8>, usize)> {
    let (ctype, mut pos) = decode_quic_varint(buf)
        .ok_or_else(|| MpError::Protocol("truncated MASQUE capsule type".into()))?;
    let (len, n) = decode_quic_varint(&buf[pos..])
        .ok_or_else(|| MpError::Protocol("truncated MASQUE capsule len".into()))?;
    pos += n;
    let len = len as usize;
    if pos + len > buf.len() {
        return Err(MpError::Protocol("truncated MASQUE capsule payload".into()));
    }
    Ok((ctype, buf[pos..pos + len].to_vec(), pos + len))
}

/// Encode an RFC 9298 CONNECT-UDP datagram payload (`[varint context_id=0][udp_payload]`).
pub fn encode_connect_udp_datagram(context_id: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = BytesMut::with_capacity(8 + payload.len());
    encode_quic_varint(context_id, &mut out)?;
    out.put_slice(payload);
    Ok(out.to_vec())
}

/// Decode an RFC 9298 CONNECT-UDP datagram payload.
pub fn decode_connect_udp_datagram(buf: &[u8]) -> Result<(u64, Vec<u8>)> {
    let (ctx_id, pos) = decode_quic_varint(buf)
        .ok_or_else(|| MpError::Protocol("truncated CONNECT-UDP context ID".into()))?;
    Ok((ctx_id, buf[pos..].to_vec()))
}

/// MASQUE Outbound Handler.
pub struct MasqueOutbound {
    tag: String,
    server: Destination,
    mode: String,
    uri_template: String,
    auth_token: Option<String>,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl MasqueOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: MasqueSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid masque settings: {e}")))?;
        let (host, port) = if let Some((h, p)) = settings.endpoint.rsplit_once(':') {
            (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| MpError::Config("invalid masque endpoint port".into()))?,
            )
        } else {
            (settings.endpoint.clone(), settings.port.unwrap_or(443))
        };
        let mode = settings
            .mode
            .unwrap_or_else(|| "connect-udp".into())
            .to_ascii_lowercase();
        let uri_template = settings.uri_template.unwrap_or_else(|| {
            if mode == "connect-ip" {
                "/.well-known/masque/ip/*/*/".into()
            } else {
                "/.well-known/masque/udp/{target_host}/{target_port}/".into()
            }
        });
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "masque".into()),
            server: Destination::tcp(Address::parse(&host), port),
            mode,
            uri_template,
            auth_token: settings.auth_token,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }

    pub fn build_connect_request(&self, target: &Destination) -> String {
        let path = self
            .uri_template
            .replace("{target_host}", &target.address.to_string())
            .replace("{target_port}", &target.port.to_string());
        let upgrade_proto = if self.mode == "connect-ip" {
            "connect-ip"
        } else {
            "connect-udp"
        };
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: {upgrade_proto}\r\nCapsule-Protocol: ?1\r\n",
            self.server.host_port()
        );
        if let Some(ref tok) = self.auth_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        req
    }
}

#[async_trait]
impl OutboundHandler for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "masque"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("masque outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        let req = self.build_connect_request(target);
        remote.write_all(req.as_bytes()).await?;
        remote.flush().await?;

        // Read HTTP upgrade response header
        let mut hdr = Vec::with_capacity(512);
        let mut tmp = [0u8; 256];
        loop {
            if hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            let n = remote.read(&mut tmp).await?;
            if n == 0 {
                return Err(MpError::Closed);
            }
            hdr.extend_from_slice(&tmp[..n]);
            if hdr.len() > 8192 {
                return Err(MpError::Protocol("MASQUE response header too large".into()));
            }
        }
        let status_line = String::from_utf8_lossy(&hdr);
        if !status_line.contains(" 101 ") && !status_line.contains(" 200 ") {
            return Err(MpError::Protocol(format!(
                "MASQUE upgrade rejected: {}",
                status_line.lines().next().unwrap_or("")
            )));
        }

        if target.network == Network::Udp || self.mode == "connect-udp" {
            // Capsule-framed bidirectional UDP relay (DATAGRAM capsule type = 0x00)
            let (mut rr, mut rw) = tokio::io::split(remote);
            let (mut sr, mut sw) = tokio::io::split(stream);
            let up = async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let n = sr.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    let dgram = encode_connect_udp_datagram(0, &buf[..n])?;
                    let cap = encode_masque_capsule(0x00, &dgram)?;
                    rw.write_all(&cap).await?;
                    rw.flush().await?;
                }
                let _ = rw.shutdown().await;
                Ok::<(), MpError>(())
            };
            let down = async move {
                let mut acc = BytesMut::new();
                let mut buf = vec![0u8; 65535];
                loop {
                    let n = rr.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                    while let Ok((ctype, payload, consumed)) = decode_masque_capsule(&acc) {
                        let _ = acc.split_to(consumed);
                        if ctype == 0x00 {
                            if let Ok((_ctx, udp_data)) = decode_connect_udp_datagram(&payload) {
                                sw.write_all(&udp_data).await?;
                                sw.flush().await?;
                            }
                        }
                    }
                }
                let _ = sw.shutdown().await;
                Ok::<(), MpError>(())
            };
            let _ = tokio::join!(up, down);
            Ok(())
        } else {
            let _ =
                mp_common::crypto::copy_bidirectional_with_stats(stream, remote, None, None).await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masque_capsule_and_connect_udp_roundtrip() {
        let dgram = encode_connect_udp_datagram(0, b"dns-over-masque").unwrap();
        let cap = encode_masque_capsule(0x00, &dgram).unwrap();
        let (ctype, payload, consumed) = decode_masque_capsule(&cap).unwrap();
        assert_eq!(ctype, 0x00);
        assert_eq!(consumed, cap.len());
        let (ctx_id, inner) = decode_connect_udp_datagram(&payload).unwrap();
        assert_eq!(ctx_id, 0);
        assert_eq!(inner, b"dns-over-masque");
    }
}

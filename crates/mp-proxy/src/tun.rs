#![allow(clippy::type_complexity)]
//! TUN Inbound (`tun`) — configuration, IPv4/IPv6 packet header parser, and virtual packet
//! routing handler for L3 TUN device traffic.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use async_trait::async_trait;
use mp_common::{
    Address, Destination, Dispatcher, InboundHandler, MpError, Network, Result, Session,
};
use mp_config::schema::InboundConfig;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TunSettings {
    pub name: String,
    pub mtu: u32,
    pub user_level: u32,
    pub address: Vec<String>,
    pub auto_route: bool,
    pub strict_route: bool,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            name: "xray0".into(),
            mtu: 1500,
            user_level: 0,
            address: vec!["172.19.0.1/30".into()],
            auto_route: false,
            strict_route: false,
        }
    }
}

/// Parsed L3/L4 header metadata from a raw IP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpPacket {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub network: Network,
    pub payload_offset: usize,
}

/// Parse an IPv4 or IPv6 packet carrying TCP (proto 6) or UDP (proto 17).
pub fn parse_ip_packet(pkt: &[u8]) -> Result<ParsedIpPacket> {
    if pkt.is_empty() {
        return Err(MpError::Protocol("empty IP packet".into()));
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return Err(MpError::Protocol("truncated IPv4 header".into()));
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 4 {
                return Err(MpError::Protocol("invalid IPv4 IHL".into()));
            }
            let proto = pkt[9];
            let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            let (network, payload_offset) = match proto {
                6 => {
                    if pkt.len() < ihl + 20 {
                        return Err(MpError::Protocol("truncated TCP header".into()));
                    }
                    let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
                    (Network::Tcp, (ihl + data_off).min(pkt.len()))
                }
                17 => {
                    if pkt.len() < ihl + 8 {
                        return Err(MpError::Protocol("truncated UDP header".into()));
                    }
                    (Network::Udp, ihl + 8)
                }
                other => {
                    return Err(MpError::Unsupported(format!(
                        "unsupported IPv4 L4 protocol: {other}"
                    )))
                }
            };
            Ok(ParsedIpPacket {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                network,
                payload_offset,
            })
        }
        6 => {
            if pkt.len() < 44 {
                return Err(MpError::Protocol("truncated IPv6 header".into()));
            }
            let next_hdr = pkt[6];
            let mut src_oct = [0u8; 16];
            let mut dst_oct = [0u8; 16];
            src_oct.copy_from_slice(&pkt[8..24]);
            dst_oct.copy_from_slice(&pkt[24..40]);
            let src_ip = IpAddr::V6(Ipv6Addr::from(src_oct));
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_oct));
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            let (network, payload_offset) = match next_hdr {
                6 => {
                    if pkt.len() < 60 {
                        return Err(MpError::Protocol("truncated IPv6 TCP header".into()));
                    }
                    let data_off = ((pkt[52] >> 4) as usize) * 4;
                    (Network::Tcp, (40 + data_off).min(pkt.len()))
                }
                17 => {
                    if pkt.len() < 48 {
                        return Err(MpError::Protocol("truncated IPv6 UDP header".into()));
                    }
                    (Network::Udp, 48)
                }
                other => {
                    return Err(MpError::Unsupported(format!(
                        "unsupported IPv6 next header: {other}"
                    )))
                }
            };
            Ok(ParsedIpPacket {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                network,
                payload_offset,
            })
        }
        other => Err(MpError::Protocol(format!("unknown IP version: {other}"))),
    }
}

/// TUN Inbound Handler with a virtual packet injection channel for user-space routing and testing.
pub struct TunInbound {
    tag: String,
    settings: TunSettings,
    packet_tx: Mutex<Option<mpsc::Sender<(Vec<u8>, mpsc::Sender<Vec<u8>>)>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl TunInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: TunSettings = if cfg.settings.is_null() {
            TunSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid tun settings: {e}")))?
        };
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "tun-in".into()),
            settings,
            packet_tx: Mutex::new(None),
            task: Mutex::new(None),
        })
    }

    pub fn settings(&self) -> &TunSettings {
        &self.settings
    }

    /// Inject a raw IP packet into the virtual TUN router and await an optional reply payload.
    pub async fn inject_packet(&self, packet: Vec<u8>) -> Result<Option<Vec<u8>>> {
        let tx = self
            .packet_tx
            .lock()
            .clone()
            .ok_or_else(|| MpError::Protocol("TUN inbound not started".into()))?;
        let (reply_tx, mut reply_rx) = mpsc::channel(1);
        tx.send((packet, reply_tx))
            .await
            .map_err(|_| MpError::Closed)?;
        Ok(reply_rx.recv().await)
    }
}

#[async_trait]
impl InboundHandler for TunInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "tun"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let (tx, mut rx) = mpsc::channel::<(Vec<u8>, mpsc::Sender<Vec<u8>>)>(256);
        *self.packet_tx.lock() = Some(tx);
        let tag = self.tag.clone();

        let handle = tokio::spawn(async move {
            while let Some((pkt, reply_tx)) = rx.recv().await {
                let Ok(parsed) = parse_ip_packet(&pkt) else {
                    continue;
                };
                let payload = pkt[parsed.payload_offset..].to_vec();
                let dest = Destination {
                    network: parsed.network,
                    address: Address::from(parsed.dst_ip),
                    port: parsed.dst_port,
                };
                let src = Destination {
                    network: parsed.network,
                    address: Address::from(parsed.src_ip),
                    port: parsed.src_port,
                };
                let mut session = Session::new(tag.clone(), dest);
                session.inbound.source = Some(src);
                let disp = dispatcher.clone();

                tokio::spawn(async move {
                    let (mut local, remote) = tokio::io::duplex(65535);
                    let dt =
                        tokio::spawn(async move { disp.dispatch(session, Box::new(remote)).await });
                    let _ = local.write_all(&payload).await;
                    let _ = local.shutdown().await;
                    let mut resp = Vec::new();
                    if local.read_to_end(&mut resp).await.is_ok() && !resp.is_empty() {
                        let _ = reply_tx.send(resp).await;
                    }
                    let _ = dt.await;
                });
            }
        });
        *self.task.lock() = Some(handle);
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        *self.packet_tx.lock() = None;
        if let Some(h) = self.task.lock().take() {
            h.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_common::BoxedStream;

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            let tgt = session.effective_target().unwrap().to_string();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await?;
            stream
                .write_all(format!("tun:{tgt}:{}", String::from_utf8_lossy(&buf)).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn tun_inbound_routes_virtual_ipv4_udp_packet() {
        let cfg = InboundConfig {
            protocol: "tun".into(),
            tag: Some("tun0".into()),
            settings: serde_json::json!({ "name": "mp0", "mtu": 1400 }),
            ..Default::default()
        };
        let tun = TunInbound::from_config(&cfg).unwrap();
        assert_eq!(tun.settings().name, "mp0");
        assert_eq!(tun.settings().mtu, 1400);
        tun.start(Arc::new(EchoDispatcher)).await.unwrap();

        // Construct minimal IPv4 (20B) + UDP (8B) + payload ("ping")
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[172, 19, 0, 2]); // src
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]); // dst
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(b"ping");

        let reply = tun.inject_packet(pkt).await.unwrap().unwrap();
        assert_eq!(reply, b"tun:udp:1.1.1.1:53:ping");
        tun.stop().await.unwrap();
    }
}

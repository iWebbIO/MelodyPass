//! Hysteria2 Inbound & Outbound (`hysteria`)
//! Uses `mp-transport::hysteria` (`HysteriaListener`, `connect_hysteria`, QUIC-varint TCP request
//! framing `encode_tcp_request`/`decode_tcp_request`, and `HysteriaUdpMessage`).

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::BytesMut;
use mp_common::net::PrefixedStream;
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User,
};
use mp_config::schema::{HysteriaTransportConfig, InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::hysteria::{decode_tcp_request, encode_tcp_request};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::{parse_dest_string, resolve_inbound_bind_addr};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HysteriaClientConfig {
    pub auth: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HysteriaInboundSettings {
    pub version: Option<i32>,
    pub auth: Option<String>,
    pub clients: Vec<HysteriaClientConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HysteriaOutboundSettings {
    pub version: Option<i32>,
    pub address: String,
    pub port: u16,
    pub auth: Option<String>,
}

/// Hysteria2 Inbound Handler.
pub struct HysteriaInbound {
    tag: String,
    bind_addr: SocketAddr,
    stream_settings: StreamSettings,
    user: User,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl HysteriaInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: HysteriaInboundSettings = if cfg.settings.is_null() {
            HysteriaInboundSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid hysteria inbound settings: {e}")))?
        };
        let mut ss = cfg.stream_settings.clone().unwrap_or_default();
        ss.network = "hysteria".into();
        let auth = settings
            .auth
            .or_else(|| settings.clients.first().map(|c| c.auth.clone()))
            .or_else(|| ss.hysteria_settings.as_ref().and_then(|h| h.auth.clone()));
        ss.hysteria_settings = Some(HysteriaTransportConfig {
            version: settings.version.or(Some(2)),
            auth,
            ..ss.hysteria_settings.unwrap_or_default()
        });
        let user = settings
            .clients
            .first()
            .map(|c| User {
                email: c.email.clone(),
                level: c.level,
            })
            .unwrap_or_default();
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "hysteria-in".into()),
            bind_addr,
            stream_settings: ss,
            user,
            bound_addr: Arc::new(Mutex::new(None)),
            task: Mutex::new(None),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }
}

#[async_trait]
impl InboundHandler for HysteriaInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "hysteria"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, Some(self.stream_settings.clone())).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let user = self.user.clone();

        let handle = tokio::spawn(async move {
            loop {
                let (mut stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let tag_c = tag.clone();
                let user_c = user.clone();
                tokio::spawn(async move {
                    if let Err(e) = async {
                        let mut buf = BytesMut::with_capacity(512);
                        let mut tmp = [0u8; 512];
                        let (addr_str, consumed) = loop {
                            let n = stream.read(&mut tmp).await?;
                            if n == 0 {
                                return Err(MpError::Closed);
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Ok(parsed) = decode_tcp_request(&buf) {
                                break parsed;
                            }
                            if buf.len() > 4096 {
                                return Err(MpError::Protocol(
                                    "Hysteria2 request too large".into(),
                                ));
                            }
                        };
                        let _ = buf.split_to(consumed);
                        let dest = parse_dest_string(&addr_str, Network::Tcp)?;
                        // Hysteria2 TCP response: [status=0x00][msg_len=0][pad_len=0]
                        stream.write_all(&[0x00, 0x00, 0x00]).await?;
                        stream.flush().await?;

                        let mut session = Session::new(tag_c, dest);
                        session.inbound.source =
                            Some(Destination::from_socket_addr(Network::Udp, peer));
                        session.inbound.user = Some(user_c);
                        let final_stream: BoxedStream = if buf.is_empty() {
                            stream
                        } else {
                            Box::new(PrefixedStream::new(buf, stream))
                        };
                        disp.dispatch(session, final_stream).await
                    }
                    .await
                    {
                        debug!("Hysteria2 inbound error from {peer}: {e}");
                    }
                });
            }
        });
        *self.task.lock() = Some(handle);
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        if let Some(h) = self.task.lock().take() {
            h.abort();
        }
        Ok(())
    }
}

/// Hysteria2 Outbound Handler.
pub struct HysteriaOutbound {
    tag: String,
    server: Destination,
    stream_settings: StreamSettings,
    send_through: Option<String>,
}

impl HysteriaOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: HysteriaOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid hysteria outbound settings: {e}")))?;
        let mut ss = cfg.stream_settings.clone().unwrap_or_default();
        ss.network = "hysteria".into();
        let auth = settings
            .auth
            .or_else(|| ss.hysteria_settings.as_ref().and_then(|h| h.auth.clone()));
        ss.hysteria_settings = Some(HysteriaTransportConfig {
            version: settings.version.or(Some(2)),
            auth,
            ..ss.hysteria_settings.unwrap_or_default()
        });
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "hysteria-out".into()),
            server: Destination::udp(Address::parse(&settings.address), settings.port),
            stream_settings: ss,
            send_through: cfg.send_through.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for HysteriaOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "hysteria"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("hysteria outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            Some(&self.stream_settings),
            self.send_through.as_deref(),
        )
        .await?;

        let req = encode_tcp_request(&target.host_port(), b"hy2pad")?;
        remote.write_all(&req).await?;
        remote.flush().await?;

        // Read Hysteria2 TCP response: [status][msg_len][pad_len]
        let mut resp = [0u8; 3];
        remote.read_exact(&mut resp).await?;
        if resp[0] != 0x00 {
            return Err(MpError::Protocol(format!(
                "Hysteria2 server rejected TCP request: status={}",
                resp[0]
            )));
        }
        let skip_len = resp[1] as usize + resp[2] as usize;
        if skip_len > 0 {
            let mut skip = vec![0u8; skip_len];
            remote.read_exact(&mut skip).await?;
        }

        let _ = mp_common::crypto::copy_bidirectional_with_stats(stream, remote, None, None).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_config::schema::PortSpec;

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            let tgt = session.effective_target().unwrap().host_port();
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("hy2:{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn hysteria2_inbound_outbound_loopback() {
        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "hysteria".into(),
            settings: serde_json::json!({
                "version": 2,
                "auth": "hy2-loopback-secret"
            }),
            tag: Some("hy2-in".into()),
            ..Default::default()
        };
        let inbound = HysteriaInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "hysteria".into(),
            tag: Some("hy2-out".into()),
            settings: serde_json::json!({
                "version": 2,
                "address": "127.0.0.1",
                "port": addr.port(),
                "auth": "hy2-loopback-secret"
            }),
            ..Default::default()
        };
        let outbound = HysteriaOutbound::from_config(&out_cfg).unwrap();

        let (mut client, server) = tokio::io::duplex(2048);
        let session = Session::new("t", Destination::tcp(Address::parse("hy2.test"), 443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });
        client.write_all(b"hysteria2-data").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"hy2:hy2.test:443:hysteria2-data");
        inbound.stop().await.unwrap();
    }
}

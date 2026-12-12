//! Dokodemo-door Inbound (`dokodemo-door`) — transparent port forwarder / TPROXY inbound
//! supporting fixed address+port, `followRedirect`, and TCP/UDP networks.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use mp_common::{
    Address, Destination, Dispatcher, InboundHandler, MpError, Network, Result, Session,
};
use mp_config::schema::{InboundConfig, StreamSettings};
use mp_transport::TransportListener;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::resolve_inbound_bind_addr;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DokodemoSettings {
    pub address: Option<String>,
    pub port: Option<u16>,
    pub network: Option<String>,
    pub timeout: Option<u32>,
    pub follow_redirect: bool,
    pub user_level: u32,
}

/// Dokodemo-door inbound handler.
pub struct DokodemoInbound {
    tag: String,
    bind_addr: SocketAddr,
    settings: DokodemoSettings,
    stream_settings: Option<StreamSettings>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl DokodemoInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: DokodemoSettings = if cfg.settings.is_null() {
            DokodemoSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid dokodemo-door settings: {e}")))?
        };
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "dokodemo-door".into()),
            bind_addr,
            settings,
            stream_settings: cfg.stream_settings.clone(),
            bound_addr: Arc::new(Mutex::new(None)),
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }

    fn fixed_destination(&self, network: Network) -> Result<Destination> {
        let addr_str = self
            .settings
            .address
            .as_deref()
            .ok_or_else(|| MpError::Config("dokodemo-door requires 'address'".into()))?;
        let port = self
            .settings
            .port
            .ok_or_else(|| MpError::Config("dokodemo-door requires 'port'".into()))?;
        Ok(Destination {
            network,
            address: Address::parse(addr_str),
            port,
        })
    }
}

#[async_trait]
impl InboundHandler for DokodemoInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "dokodemo-door"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let net_spec = self
            .settings
            .network
            .as_deref()
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        let enable_tcp = net_spec.contains("tcp");
        let enable_udp = net_spec.contains("udp");

        if enable_tcp {
            let listener =
                TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
            let local = listener.local_addr()?;
            *self.bound_addr.lock() = Some(local);

            let tag = self.tag.clone();
            let target = if self.settings.address.is_some() && self.settings.port.is_some() {
                Some(self.fixed_destination(Network::Tcp)?)
            } else {
                None
            };
            let follow_redirect = self.settings.follow_redirect;
            let disp = dispatcher.clone();

            let handle = tokio::spawn(async move {
                loop {
                    let (stream, peer) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let dest = match &target {
                        Some(d) => d.clone(),
                        None if follow_redirect => {
                            Destination::from_socket_addr(Network::Tcp, local)
                        }
                        None => continue,
                    };
                    let mut session = Session::new(tag.clone(), dest);
                    session.inbound.source =
                        Some(Destination::from_socket_addr(Network::Tcp, peer));
                    let disp_c = disp.clone();
                    tokio::spawn(async move {
                        if let Err(e) = disp_c.dispatch(session, stream).await {
                            debug!("dokodemo-door TCP dispatch error: {e}");
                        }
                    });
                }
            });
            self.tasks.lock().push(handle);
        }

        if enable_udp {
            let udp_bind = self.bound_addr.lock().unwrap_or(self.bind_addr);
            let sock = Arc::new(UdpSocket::bind(udp_bind).await?);
            let local = sock.local_addr()?;
            if self.bound_addr.lock().is_none() {
                *self.bound_addr.lock() = Some(local);
            }
            let target = self.fixed_destination(Network::Udp)?;
            let tag = self.tag.clone();
            let disp = dispatcher.clone();

            let handle = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let (n, peer) = match sock.recv_from(&mut buf).await {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let payload = buf[..n].to_vec();
                    let sock_c = sock.clone();
                    let disp_c = disp.clone();
                    let mut session = Session::new(tag.clone(), target.clone());
                    session.inbound.source =
                        Some(Destination::from_socket_addr(Network::Udp, peer));

                    tokio::spawn(async move {
                        let (mut local_side, remote_side) = tokio::io::duplex(65535);
                        let dispatch_task = tokio::spawn(async move {
                            disp_c.dispatch(session, Box::new(remote_side)).await
                        });
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let _ = local_side.write_all(&payload).await;
                        let _ = local_side.shutdown().await;
                        let mut resp = vec![0u8; 65535];
                        if let Ok(rn) = local_side.read(&mut resp).await {
                            if rn > 0 {
                                let _ = sock_c.send_to(&resp[..rn], peer).await;
                            }
                        }
                        let _ = dispatch_task.await;
                    });
                }
            });
            self.tasks.lock().push(handle);
        }

        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        for handle in self.tasks.lock().drain(..) {
            handle.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_common::BoxedStream;
    use mp_config::schema::PortSpec;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            let target = session.effective_target().unwrap().host_port();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("{target}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn dokodemo_forwards_tcp_to_fixed_target() {
        let cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "dokodemo-door".into(),
            settings: serde_json::json!({
                "address": "10.0.0.1",
                "port": 8080,
                "network": "tcp"
            }),
            tag: Some("doko".into()),
            ..Default::default()
        };
        let inbound = DokodemoInbound::from_config(&cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"10.0.0.1:8080:hello");
        inbound.stop().await.unwrap();
    }
}

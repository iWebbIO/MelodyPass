//! Trojan Inbound & Outbound (`trojan`)
//! Exact wire format:
//! - Request: `HEX(SHA224(password))` (56 lowercase ASCII bytes) + `\r\n`
//!   + `CMD` (`0x01` TCP / `0x03` UDP) + SOCKS5 `ATYP + ADDR + PORT` + `\r\n` + payload
//! - UDP packet framing: `ATYP + ADDR + PORT + 2B LEN (BE) + \r\n + PAYLOAD`
//! - Inbound supports fallbacks (`alpn`, `path`, `dest`, `xver`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use mp_common::net::PrefixedStream;
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::{
    extract_http_path, forward_to_fallback, match_fallback, resolve_inbound_bind_addr,
    FallbackConfig,
};

pub const TROJAN_CMD_TCP: u8 = 0x01;
pub const TROJAN_CMD_UDP: u8 = 0x03;

/// Compute Trojan 56-byte lowercase hex SHA-224 password hash.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let hex_str = hex::encode(digest);
    let mut out = [0u8; 56];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

/// Encode a Trojan UDP packet frame: `ATYP + ADDR + PORT + 2B LEN + \r\n + PAYLOAD`.
pub fn encode_trojan_udp_packet(dest: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(MpError::Protocol(
            "Trojan UDP payload exceeds 65535 bytes".into(),
        ));
    }
    let mut buf = BytesMut::with_capacity(32 + payload.len());
    dest.write_socks5(&mut buf)?;
    buf.put_u16(payload.len() as u16);
    buf.put_slice(b"\r\n");
    buf.put_slice(payload);
    Ok(buf.to_vec())
}

/// Decode a Trojan UDP packet frame from an async reader.
pub async fn decode_trojan_udp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Destination, Vec<u8>)> {
    let dest = Destination::read_socks5(reader, Network::Udp).await?;
    let len = reader.read_u16().await? as usize;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(MpError::Protocol("invalid Trojan UDP CRLF".into()));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((dest, payload))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrojanClientConfig {
    pub password: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrojanInboundSettings {
    pub clients: Vec<TrojanClientConfig>,
    pub fallbacks: Vec<FallbackConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrojanServerEntry {
    pub address: String,
    pub port: u16,
    pub password: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrojanOutboundSettings {
    pub servers: Vec<TrojanServerEntry>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub password: Option<String>,
}

/// Trojan Inbound Handler.
pub struct TrojanInbound {
    tag: String,
    bind_addr: SocketAddr,
    users: Arc<HashMap<[u8; 56], User>>,
    fallbacks: Arc<Vec<FallbackConfig>>,
    stream_settings: Option<StreamSettings>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl TrojanInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: TrojanInboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid trojan inbound settings: {e}")))?;
        let mut users = HashMap::new();
        for c in &settings.clients {
            users.insert(
                trojan_password_hash(&c.password),
                User {
                    email: c.email.clone(),
                    level: c.level,
                },
            );
        }
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "trojan-in".into()),
            bind_addr,
            users: Arc::new(users),
            fallbacks: Arc::new(settings.fallbacks),
            stream_settings: cfg.stream_settings.clone(),
            bound_addr: Arc::new(Mutex::new(None)),
            task: Mutex::new(None),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }
}

#[async_trait]
impl InboundHandler for TrojanInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "trojan"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let users = self.users.clone();
        let fallbacks = self.fallbacks.clone();

        let handle = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let users_c = users.clone();
                let fbs_c = fallbacks.clone();
                let tag_c = tag.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_trojan_inbound(stream, peer, local, &tag_c, &users_c, &fbs_c, disp)
                            .await
                    {
                        debug!("Trojan inbound error from {peer}: {e}");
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

async fn handle_trojan_inbound(
    mut stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    tag: &str,
    users: &HashMap<[u8; 56], User>,
    fallbacks: &[FallbackConfig],
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    // Read initial chunk (at least 58 bytes for valid Trojan, or fewer if fallback probe)
    let mut prefix = BytesMut::with_capacity(512);
    let mut tmp = [0u8; 512];
    while prefix.len() < 58 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&tmp[..n]);
        // If it already looks like HTTP and doesn't match 56 hex chars, fall back immediately
        if prefix.len() >= 4 && extract_http_path(&prefix).is_some() {
            break;
        }
    }

    let authed_user = if prefix.len() >= 58 && &prefix[56..58] == b"\r\n" {
        let mut key = [0u8; 56];
        key.copy_from_slice(&prefix[..56]);
        users.get(&key).cloned()
    } else {
        None
    };

    let Some(user) = authed_user else {
        if !fallbacks.is_empty() {
            let path = extract_http_path(&prefix).unwrap_or_default();
            if let Some(fb) = match_fallback(fallbacks, "", &path) {
                return forward_to_fallback(fb, prefix, stream, peer, local_addr).await;
            }
        }
        return Err(MpError::Auth("Trojan authentication failed".into()));
    };

    // Consume the 56-byte hash + CRLF
    let _ = prefix.split_to(58);
    let mut prefixed = PrefixedStream::new(prefix, stream);

    let cmd = prefixed.read_u8().await?;
    let network = match cmd {
        TROJAN_CMD_TCP => Network::Tcp,
        TROJAN_CMD_UDP => Network::Udp,
        other => {
            return Err(MpError::Protocol(format!(
                "unsupported Trojan command: {other:#x}"
            )))
        }
    };
    let dest = Destination::read_socks5(&mut prefixed, network).await?;
    let mut crlf = [0u8; 2];
    prefixed.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(MpError::Protocol("invalid Trojan request CRLF".into()));
    }

    let mut session = Session::new(tag, dest.clone());
    session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
    session.inbound.user = Some(user);

    if network == Network::Tcp {
        dispatcher.dispatch(session, Box::new(prefixed)).await
    } else {
        // UDP over Trojan stream: decode Trojan UDP frames into raw payload stream and re-frame responses
        let (local_side, remote_side) = tokio::io::duplex(65535);
        let dispatch_task =
            tokio::spawn(async move { dispatcher.dispatch(session, Box::new(remote_side)).await });

        let (mut pr, mut pw) = tokio::io::split(prefixed);
        let (mut lr, mut lw) = tokio::io::split(local_side);
        let dest_c = dest.clone();

        let up = async move {
            while let Ok((_pkt_dest, payload)) = decode_trojan_udp_packet(&mut pr).await {
                lw.write_all(&payload).await?;
                lw.flush().await?;
            }
            let _ = lw.shutdown().await;
            Ok::<(), MpError>(())
        };
        let down = async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let n = lr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let frame = encode_trojan_udp_packet(&dest_c, &buf[..n])?;
                pw.write_all(&frame).await?;
                pw.flush().await?;
            }
            let _ = pw.shutdown().await;
            Ok::<(), MpError>(())
        };
        let _ = tokio::join!(up, down);
        let _ = dispatch_task.await;
        Ok(())
    }
}

/// Trojan Outbound Handler.
pub struct TrojanOutbound {
    tag: String,
    server: Destination,
    password_hash: [u8; 56],
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl TrojanOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: TrojanOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid trojan outbound settings: {e}")))?;
        let (addr, port, password) = if let Some(srv) = settings.servers.first() {
            (srv.address.clone(), srv.port, srv.password.clone())
        } else if let (Some(addr), Some(port), Some(password)) =
            (settings.address, settings.port, settings.password)
        {
            (addr, port, password)
        } else {
            return Err(MpError::Config(
                "trojan outbound requires 'servers' or 'address'+'port'+'password'".into(),
            ));
        };
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "trojan-out".into()),
            server: Destination::tcp(Address::parse(&addr), port),
            password_hash: trojan_password_hash(&password),
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }

    /// Encode the Trojan request header for `target`.
    pub fn encode_request_header(&self, target: &Destination) -> Result<Vec<u8>> {
        let mut hdr = BytesMut::with_capacity(96);
        hdr.put_slice(&self.password_hash);
        hdr.put_slice(b"\r\n");
        let cmd = match target.network {
            Network::Udp => TROJAN_CMD_UDP,
            _ => TROJAN_CMD_TCP,
        };
        hdr.put_u8(cmd);
        target.write_socks5(&mut hdr)?;
        hdr.put_slice(b"\r\n");
        Ok(hdr.to_vec())
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "trojan"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("trojan outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        let hdr = self.encode_request_header(target)?;
        remote.write_all(&hdr).await?;
        remote.flush().await?;

        if target.network == Network::Udp {
            let (mut rr, mut rw) = tokio::io::split(remote);
            let (mut sr, mut sw) = tokio::io::split(stream);
            let tgt = target.clone();
            let up = async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let n = sr.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    let frame = encode_trojan_udp_packet(&tgt, &buf[..n])?;
                    rw.write_all(&frame).await?;
                    rw.flush().await?;
                }
                let _ = rw.shutdown().await;
                Ok::<(), MpError>(())
            };
            let down = async move {
                while let Ok((_d, payload)) = decode_trojan_udp_packet(&mut rr).await {
                    sw.write_all(&payload).await?;
                    sw.flush().await?;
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

/// Helper for writing a single Trojan UDP packet directly to an `AsyncWrite`.
pub async fn write_trojan_udp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dest: &Destination,
    payload: &[u8],
) -> Result<()> {
    let frame = encode_trojan_udp_packet(dest, payload)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_config::schema::PortSpec;
    use tokio::net::{TcpListener, TcpStream};

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            let tgt = session.effective_target().unwrap().to_string();
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn trojan_tcp_udp_and_fallback_loopback() {
        // Fallback target server
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_task = tokio::spawn(async move {
            let (mut s, _) = fb_listener.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /health HTTP/1.1"));
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nFALLBACK_OK")
                .await
                .unwrap();
            s.shutdown().await.unwrap();
        });

        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "trojan".into(),
            settings: serde_json::json!({
                "clients": [{ "password": "trojan-secret-password", "email": "u@t.io" }],
                "fallbacks": [{ "dest": fb_addr.port() }]
            }),
            tag: Some("trojan-in".into()),
            ..Default::default()
        };
        let inbound = TrojanInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "trojan".into(),
            tag: Some("trojan-out".into()),
            settings: serde_json::json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "password": "trojan-secret-password"
                }]
            }),
            ..Default::default()
        };
        let outbound = TrojanOutbound::from_config(&out_cfg).unwrap();

        // 1. TCP loopback
        let (mut client, server) = tokio::io::duplex(1024);
        let session = Session::new("t", Destination::tcp(Address::parse("example.org"), 443));
        let ob_clone = TrojanOutbound::from_config(&out_cfg).unwrap();
        let ob_task =
            tokio::spawn(async move { ob_clone.handle(&session, Box::new(server)).await });
        client.write_all(b"trojan-tcp").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"tcp:example.org:443:trojan-tcp");

        // 2. UDP framing loopback
        let (mut uclient, userver) = tokio::io::duplex(1024);
        let usession = Session::new("t", Destination::udp(Address::parse("1.1.1.1"), 53));
        let u_task =
            tokio::spawn(async move { outbound.handle(&usession, Box::new(userver)).await });
        uclient.write_all(b"trojan-udp").await.unwrap();
        uclient.shutdown().await.unwrap();
        let mut uresp = Vec::new();
        uclient.read_to_end(&mut uresp).await.unwrap();
        u_task.await.unwrap().unwrap();
        assert_eq!(uresp, b"udp:1.1.1.1:53:trojan-udp");

        // 3. Fallback when non-Trojan HTTP arrives
        let mut probe = TcpStream::connect(addr).await.unwrap();
        probe
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        probe.shutdown().await.unwrap();
        let mut fb_resp = Vec::new();
        probe.read_to_end(&mut fb_resp).await.unwrap();
        assert_eq!(fb_resp, b"HTTP/1.1 200 OK\r\n\r\nFALLBACK_OK");
        fb_task.await.unwrap();

        inbound.stop().await.unwrap();
    }
}

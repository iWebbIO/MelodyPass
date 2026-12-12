//! SOCKS4 / SOCKS4a / SOCKS5 Inbound & Outbound (`socks`)
//! Supports no-auth & RFC 1929 username/password auth, TCP CONNECT, and UDP ASSOCIATE.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::{ct_eq, resolve_inbound_bind_addr};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SocksAccount {
    pub user: String,
    pub pass: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SocksInboundSettings {
    pub auth: Option<String>,
    pub accounts: Vec<SocksAccount>,
    pub udp: bool,
    pub ip: Option<String>,
    pub user_level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SocksServerEntry {
    pub address: String,
    pub port: u16,
    pub users: Vec<SocksAccount>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SocksOutboundSettings {
    pub servers: Vec<SocksServerEntry>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub pass: Option<String>,
}

/// SOCKS4 / SOCKS4a / SOCKS5 Inbound Handler.
pub struct SocksInbound {
    tag: String,
    bind_addr: SocketAddr,
    settings: SocksInboundSettings,
    stream_settings: Option<StreamSettings>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl SocksInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: SocksInboundSettings = if cfg.settings.is_null() {
            SocksInboundSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid socks inbound settings: {e}")))?
        };
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "socks-in".into()),
            bind_addr,
            settings,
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
impl InboundHandler for SocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "socks"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let settings = Arc::new(self.settings.clone());

        let handle = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let settings_c = settings.clone();
                let tag_c = tag.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_socks_client(stream, peer, local, &tag_c, &settings_c, disp).await
                    {
                        debug!("SOCKS inbound client error from {peer}: {e}");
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

async fn handle_socks_client(
    mut stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    tag: &str,
    settings: &SocksInboundSettings,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let ver = stream.read_u8().await?;
    match ver {
        0x04 => handle_socks4(stream, peer, tag, settings, dispatcher).await,
        0x05 => handle_socks5(stream, peer, local_addr, tag, settings, dispatcher).await,
        other => Err(MpError::Protocol(format!(
            "unsupported SOCKS version: {other:#x}"
        ))),
    }
}

/// Handle SOCKS4 / SOCKS4a CONNECT request.
async fn handle_socks4(
    mut stream: BoxedStream,
    peer: SocketAddr,
    tag: &str,
    settings: &SocksInboundSettings,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    if settings
        .auth
        .as_deref()
        .map(|a| a.eq_ignore_ascii_case("password"))
        .unwrap_or(false)
    {
        // Reject SOCKS4 when password auth is required
        let _ = stream.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]).await;
        return Err(MpError::Auth(
            "SOCKS4 rejected: password auth required".into(),
        ));
    }
    let cmd = stream.read_u8().await?;
    if cmd != 0x01 {
        let _ = stream.write_all(&[0x00, 0x5b, 0, 0, 0, 0, 0, 0]).await;
        return Err(MpError::Unsupported(format!(
            "unsupported SOCKS4 command: {cmd:#x}"
        )));
    }
    let port = stream.read_u16().await?;
    let mut ip_bytes = [0u8; 4];
    stream.read_exact(&mut ip_bytes).await?;

    // Read NUL-terminated userid
    let mut userid = Vec::new();
    loop {
        let b = stream.read_u8().await?;
        if b == 0 {
            break;
        }
        if userid.len() > 256 {
            return Err(MpError::Protocol("SOCKS4 userid too long".into()));
        }
        userid.push(b);
    }

    // SOCKS4a: 0.0.0.x (x != 0) followed by NUL-terminated domain name
    let address = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0 {
        let mut dom = Vec::new();
        loop {
            let b = stream.read_u8().await?;
            if b == 0 {
                break;
            }
            if dom.len() > 255 {
                return Err(MpError::Protocol("SOCKS4a domain too long".into()));
            }
            dom.push(b);
        }
        let domain = String::from_utf8(dom)
            .map_err(|_| MpError::InvalidAddress("non-UTF8 SOCKS4a domain".into()))?;
        Address::Domain(domain)
    } else {
        Address::Ipv4(Ipv4Addr::from(ip_bytes))
    };

    // Reply granted: VN=0x00, CD=0x5A
    let mut reply = [0u8; 8];
    reply[0] = 0x00;
    reply[1] = 0x5a;
    reply[2..4].copy_from_slice(&port.to_be_bytes());
    reply[4..8].copy_from_slice(&ip_bytes);
    stream.write_all(&reply).await?;
    stream.flush().await?;

    let mut session = Session::new(tag, Destination::tcp(address, port));
    session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
    dispatcher.dispatch(session, stream).await
}

/// Handle SOCKS5 (RFC 1928 & RFC 1929) CONNECT and UDP ASSOCIATE.
async fn handle_socks5(
    mut stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    tag: &str,
    settings: &SocksInboundSettings,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let nmethods = stream.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let require_password = settings
        .auth
        .as_deref()
        .map(|a| a.eq_ignore_ascii_case("password"))
        .unwrap_or(!settings.accounts.is_empty());

    let mut authed_user: Option<User> = None;

    if require_password {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err(MpError::Auth(
                "client does not support SOCKS5 user/pass auth".into(),
            ));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        stream.flush().await?;

        // RFC 1929 subnegotiation: [0x01][ulen][uname][plen][passwd]
        let sub_ver = stream.read_u8().await?;
        if sub_ver != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(MpError::Auth(
                "invalid RFC 1929 subnegotiation version".into(),
            ));
        }
        let ulen = stream.read_u8().await? as usize;
        let mut uname = vec![0u8; ulen];
        stream.read_exact(&mut uname).await?;
        let plen = stream.read_u8().await? as usize;
        let mut passwd = vec![0u8; plen];
        stream.read_exact(&mut passwd).await?;

        let matched = settings
            .accounts
            .iter()
            .find(|acc| ct_eq(acc.user.as_bytes(), &uname) && ct_eq(acc.pass.as_bytes(), &passwd));
        match matched {
            Some(acc) => {
                stream.write_all(&[0x01, 0x00]).await?;
                stream.flush().await?;
                authed_user = Some(User {
                    email: acc.user.clone(),
                    level: acc.level,
                });
            }
            None => {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                let _ = stream.flush().await;
                return Err(MpError::Auth("SOCKS5 authentication failed".into()));
            }
        }
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err(MpError::Auth(
                "client does not support no-auth SOCKS5".into(),
            ));
        }
        stream.write_all(&[0x05, 0x00]).await?;
        stream.flush().await?;
    }

    // Request: [0x05][CMD][RSV=0x00][ATYP][DST.ADDR][DST.PORT]
    let mut hdr = [0u8; 3];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(MpError::Protocol("invalid SOCKS5 request version".into()));
    }
    let cmd = hdr[1];
    let dest = Destination::read_socks5(&mut stream, Network::Tcp).await?;

    match cmd {
        0x01 => {
            // CONNECT
            let mut reply = BytesMut::with_capacity(16);
            reply.put_slice(&[0x05, 0x00, 0x00]);
            Destination::from_socket_addr(Network::Tcp, local_addr).write_socks5(&mut reply)?;
            stream.write_all(&reply).await?;
            stream.flush().await?;

            let mut session = Session::new(tag, dest);
            session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
            session.inbound.user = authed_user;
            dispatcher.dispatch(session, stream).await
        }
        0x03 => {
            // UDP ASSOCIATE
            if !settings.udp {
                let _ = stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(MpError::Unsupported("SOCKS5 UDP ASSOCIATE disabled".into()));
            }
            let udp_ip: IpAddr = settings
                .ip
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| local_addr.ip());
            let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(udp_ip, 0)).await?);
            let udp_addr = udp_sock.local_addr()?;

            let mut reply = BytesMut::with_capacity(22);
            reply.put_slice(&[0x05, 0x00, 0x00]);
            Destination::from_socket_addr(Network::Udp, udp_addr).write_socks5(&mut reply)?;
            stream.write_all(&reply).await?;
            stream.flush().await?;

            // Relay UDP packets until the TCP control stream closes
            let tag_s = tag.to_string();
            let udp_relay = async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let (n, src_peer) = udp_sock.recv_from(&mut buf).await?;
                    if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                        continue; // Ignore invalid/fragmented SOCKS5 UDP headers
                    }
                    let (addr, consumed) = match Address::parse_socks5_slice(&buf[3..n]) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if 3 + consumed + 2 > n {
                        continue;
                    }
                    let port = u16::from_be_bytes([buf[3 + consumed], buf[3 + consumed + 1]]);
                    let payload = buf[3 + consumed + 2..n].to_vec();
                    let target = Destination::udp(addr, port);

                    let disp_c = dispatcher.clone();
                    let sock_c = udp_sock.clone();
                    let tag_c = tag_s.clone();
                    let user_c = authed_user.clone();
                    tokio::spawn(async move {
                        let (mut local_side, remote_side) = tokio::io::duplex(65535);
                        let mut session = Session::new(tag_c, target.clone());
                        session.inbound.source =
                            Some(Destination::from_socket_addr(Network::Udp, src_peer));
                        session.inbound.user = user_c;
                        let dt = tokio::spawn(async move {
                            disp_c.dispatch(session, Box::new(remote_side)).await
                        });
                        let _ = local_side.write_all(&payload).await;
                        let _ = local_side.shutdown().await;
                        let mut resp_buf = vec![0u8; 65535];
                        if let Ok(rn) = local_side.read(&mut resp_buf).await {
                            if rn > 0 {
                                let mut pkt = BytesMut::with_capacity(32 + rn);
                                pkt.put_slice(&[0x00, 0x00, 0x00]);
                                if target.write_socks5(&mut pkt).is_ok() {
                                    pkt.put_slice(&resp_buf[..rn]);
                                    let _ = sock_c.send_to(&pkt, src_peer).await;
                                }
                            }
                        }
                        let _ = dt.await;
                    });
                }
                #[allow(unreachable_code)]
                Ok::<(), MpError>(())
            };

            let tcp_watch = async move {
                let mut tmp = [0u8; 64];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            };

            tokio::select! {
                _ = tcp_watch => {}
                _ = udp_relay => {}
            }
            Ok(())
        }
        other => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(MpError::Unsupported(format!(
                "unsupported SOCKS5 command: {other:#x}"
            )))
        }
    }
}

/// SOCKS5 Outbound Handler.
pub struct SocksOutbound {
    tag: String,
    server: Destination,
    account: Option<SocksAccount>,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl SocksOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: SocksOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid socks outbound settings: {e}")))?;
        let (addr, port, account) = if let Some(srv) = settings.servers.first() {
            (srv.address.clone(), srv.port, srv.users.first().cloned())
        } else if let (Some(addr), Some(port)) = (settings.address, settings.port) {
            let acc = match (settings.user, settings.pass) {
                (Some(user), Some(pass)) => Some(SocksAccount {
                    user,
                    pass,
                    level: 0,
                }),
                _ => None,
            };
            (addr, port, acc)
        } else {
            return Err(MpError::Config(
                "socks outbound requires 'servers' or 'address'+'port'".into(),
            ));
        };

        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "socks-out".into()),
            server: Destination::tcp(Address::parse(&addr), port),
            account,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for SocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "socks"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("socks outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        // Greeting
        if let Some(ref acc) = self.account {
            remote.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            remote.flush().await?;
            let mut choice = [0u8; 2];
            remote.read_exact(&mut choice).await?;
            if choice[0] != 0x05 {
                return Err(MpError::Protocol("invalid SOCKS5 server version".into()));
            }
            match choice[1] {
                0x00 => {}
                0x02 => {
                    let mut auth = BytesMut::new();
                    auth.put_u8(0x01);
                    auth.put_u8(acc.user.len() as u8);
                    auth.put_slice(acc.user.as_bytes());
                    auth.put_u8(acc.pass.len() as u8);
                    auth.put_slice(acc.pass.as_bytes());
                    remote.write_all(&auth).await?;
                    remote.flush().await?;
                    let mut resp = [0u8; 2];
                    remote.read_exact(&mut resp).await?;
                    if resp[1] != 0x00 {
                        return Err(MpError::Auth("SOCKS5 server rejected credentials".into()));
                    }
                }
                _ => return Err(MpError::Auth("SOCKS5 server rejected auth methods".into())),
            }
        } else {
            remote.write_all(&[0x05, 0x01, 0x00]).await?;
            remote.flush().await?;
            let mut choice = [0u8; 2];
            remote.read_exact(&mut choice).await?;
            if choice != [0x05, 0x00] {
                return Err(MpError::Auth("SOCKS5 server rejected no-auth".into()));
            }
        }

        // CONNECT request
        let mut req = BytesMut::with_capacity(32);
        req.put_slice(&[0x05, 0x01, 0x00]);
        target.write_socks5(&mut req)?;
        remote.write_all(&req).await?;
        remote.flush().await?;

        let mut rep = [0u8; 3];
        remote.read_exact(&mut rep).await?;
        if rep[0] != 0x05 || rep[1] != 0x00 {
            return Err(MpError::Protocol(format!(
                "SOCKS5 CONNECT failed with REP={:#x}",
                rep[1]
            )));
        }
        let _bound = Destination::read_socks5(&mut remote, Network::Tcp).await?;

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
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("echo:{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    async fn run_socks5_loopback(auth_user: Option<(&str, &str)>) {
        let in_settings = match auth_user {
            Some((u, p)) => serde_json::json!({
                "auth": "password",
                "accounts": [{ "user": u, "pass": p }]
            }),
            None => serde_json::json!({ "auth": "noauth" }),
        };
        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "socks".into(),
            settings: in_settings,
            tag: Some("socks-in".into()),
            ..Default::default()
        };
        let inbound = SocksInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_settings = match auth_user {
            Some((u, p)) => serde_json::json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "users": [{ "user": u, "pass": p }]
                }]
            }),
            None => serde_json::json!({
                "servers": [{ "address": "127.0.0.1", "port": addr.port() }]
            }),
        };
        let out_cfg = OutboundConfig {
            protocol: "socks".into(),
            tag: Some("socks-out".into()),
            settings: out_settings,
            ..Default::default()
        };
        let outbound = SocksOutbound::from_config(&out_cfg).unwrap();

        let (mut client, server) = tokio::io::duplex(1024);
        let session = Session::new("test", Destination::tcp(Address::parse("example.com"), 443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });

        client.write_all(b"ping-socks").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"echo:example.com:443:ping-socks");
        inbound.stop().await.unwrap();
    }

    #[tokio::test]
    async fn socks5_noauth_and_password_loopback() {
        run_socks5_loopback(None).await;
        run_socks5_loopback(Some(("alice", "s3cr3t"))).await;
    }
}

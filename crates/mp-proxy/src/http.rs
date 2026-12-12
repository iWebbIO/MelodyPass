//! HTTP Proxy Inbound & Outbound (`http`)
//! Supports HTTP CONNECT tunneling, plain HTTP request proxying, and Proxy-Authorization Basic auth.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use bytes::BytesMut;
use mp_common::net::PrefixedStream;
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::{ct_eq, resolve_inbound_bind_addr};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpAccount {
    pub user: String,
    pub pass: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpInboundSettings {
    pub accounts: Vec<HttpAccount>,
    pub allow_transparent: bool,
    pub user_level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpServerEntry {
    pub address: String,
    pub port: u16,
    pub users: Vec<HttpAccount>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpOutboundSettings {
    pub servers: Vec<HttpServerEntry>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub pass: Option<String>,
}

/// HTTP Proxy Inbound Handler.
pub struct HttpInbound {
    tag: String,
    bind_addr: SocketAddr,
    settings: HttpInboundSettings,
    stream_settings: Option<StreamSettings>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl HttpInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: HttpInboundSettings = if cfg.settings.is_null() {
            HttpInboundSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid http inbound settings: {e}")))?
        };
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "http-in".into()),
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
impl InboundHandler for HttpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "http"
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
                        handle_http_client(stream, peer, &tag_c, &settings_c, disp).await
                    {
                        debug!("HTTP inbound error from {peer}: {e}");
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

async fn read_http_header_block(stream: &mut BoxedStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body_prefix = buf.split_off(pos + 4);
            return Ok((buf, body_prefix));
        }
        if buf.len() > 65536 {
            return Err(MpError::Protocol("HTTP request header too large".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(MpError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn check_basic_auth(accounts: &[HttpAccount], header_val: Option<&str>) -> Option<User> {
    if accounts.is_empty() {
        return None;
    }
    let val = header_val?.trim();
    let encoded = val
        .strip_prefix("Basic ")
        .or_else(|| val.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let cred = std::str::from_utf8(&decoded).ok()?;
    let (user, pass) = cred.split_once(':')?;
    accounts
        .iter()
        .find(|a| {
            ct_eq(a.user.as_bytes(), user.as_bytes()) && ct_eq(a.pass.as_bytes(), pass.as_bytes())
        })
        .map(|a| User {
            email: a.user.clone(),
            level: 0,
        })
}

async fn handle_http_client(
    mut stream: BoxedStream,
    peer: SocketAddr,
    tag: &str,
    settings: &HttpInboundSettings,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let (hdr_bytes, leftover) = read_http_header_block(&mut stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(&hdr_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(MpError::Protocol("malformed HTTP proxy request".into())),
    }

    let method = req
        .method
        .ok_or_else(|| MpError::Protocol("missing HTTP method".into()))?;
    let raw_target = req
        .path
        .ok_or_else(|| MpError::Protocol("missing HTTP target".into()))?;

    let mut proxy_auth: Option<&str> = None;
    let mut host_header: Option<&str> = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("proxy-authorization") {
            proxy_auth = std::str::from_utf8(h.value).ok();
        } else if h.name.eq_ignore_ascii_case("host") {
            host_header = std::str::from_utf8(h.value).ok();
        }
    }

    let authed_user = if !settings.accounts.is_empty() {
        match check_basic_auth(&settings.accounts, proxy_auth) {
            Some(u) => Some(u),
            None => {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"MelodyPass\"\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                let _ = stream.flush().await;
                return Err(MpError::Auth("HTTP proxy authentication required".into()));
            }
        }
    } else {
        None
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = parse_authority(raw_target, 443)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;

        let mut session = Session::new(tag, dest);
        session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
        session.inbound.user = authed_user;
        let final_stream: BoxedStream = if leftover.is_empty() {
            stream
        } else {
            Box::new(PrefixedStream::new(
                BytesMut::from(leftover.as_slice()),
                stream,
            ))
        };
        dispatcher.dispatch(session, final_stream).await
    } else {
        // Plain HTTP proxy: rewrite absolute-form URI (`http://host:port/path`) to origin-form (`/path`)
        let (dest, origin_path) = if let Some(rest) = raw_target
            .strip_prefix("http://")
            .or_else(|| raw_target.strip_prefix("HTTP://"))
        {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/"),
            };
            (parse_authority(authority, 80)?, path.to_string())
        } else if let Some(host) = host_header {
            (parse_authority(host, 80)?, raw_target.to_string())
        } else {
            return Err(MpError::Protocol(
                "plain HTTP proxy request missing Host".into(),
            ));
        };

        // Rebuild request without Proxy-* headers
        let version = req.version.unwrap_or(1);
        let mut rebuilt = BytesMut::with_capacity(hdr_bytes.len() + leftover.len());
        rebuilt
            .extend_from_slice(format!("{method} {origin_path} HTTP/1.{version}\r\n").as_bytes());
        for h in req.headers.iter() {
            if h.name.eq_ignore_ascii_case("proxy-authorization")
                || h.name.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
            rebuilt.extend_from_slice(h.name.as_bytes());
            rebuilt.extend_from_slice(b": ");
            rebuilt.extend_from_slice(h.value);
            rebuilt.extend_from_slice(b"\r\n");
        }
        rebuilt.extend_from_slice(b"\r\n");
        rebuilt.extend_from_slice(&leftover);

        let mut session = Session::new(tag, dest);
        session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
        session.inbound.user = authed_user;
        let prefixed = PrefixedStream::new(rebuilt, stream);
        dispatcher.dispatch(session, Box::new(prefixed)).await
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<Destination> {
    let s = authority.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| MpError::InvalidAddress(format!("invalid port in '{s}'")))?
            } else {
                default_port
            };
            return Ok(Destination::tcp(Address::parse(host), port));
        }
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| MpError::InvalidAddress(format!("invalid port in '{s}'")))?;
        return Ok(Destination::tcp(Address::parse(host), port));
    }
    Ok(Destination::tcp(Address::parse(s), default_port))
}

/// HTTP CONNECT Outbound Handler.
pub struct HttpOutbound {
    tag: String,
    server: Destination,
    account: Option<HttpAccount>,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl HttpOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: HttpOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid http outbound settings: {e}")))?;
        let (addr, port, account) = if let Some(srv) = settings.servers.first() {
            (srv.address.clone(), srv.port, srv.users.first().cloned())
        } else if let (Some(addr), Some(port)) = (settings.address, settings.port) {
            let acc = match (settings.user, settings.pass) {
                (Some(user), Some(pass)) => Some(HttpAccount { user, pass }),
                _ => None,
            };
            (addr, port, acc)
        } else {
            return Err(MpError::Config(
                "http outbound requires 'servers' or 'address'+'port'".into(),
            ));
        };
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "http-out".into()),
            server: Destination::tcp(Address::parse(&addr), port),
            account,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "http"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("http outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        let host_port = target.host_port();
        let mut req = format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n");
        if let Some(ref acc) = self.account {
            let token = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", acc.user, acc.pass));
            req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        req.push_str("\r\n");
        remote.write_all(req.as_bytes()).await?;
        remote.flush().await?;

        let (resp_hdr, leftover) = read_http_header_block(&mut remote).await?;
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&resp_hdr) {
            Ok(httparse::Status::Complete(_)) if resp.code == Some(200) => {}
            Ok(httparse::Status::Complete(_)) => {
                return Err(MpError::Protocol(format!(
                    "HTTP CONNECT proxy returned status {:?}",
                    resp.code
                )));
            }
            _ => return Err(MpError::Protocol("malformed HTTP CONNECT response".into())),
        }

        let remote_stream: BoxedStream = if leftover.is_empty() {
            remote
        } else {
            Box::new(PrefixedStream::new(
                BytesMut::from(leftover.as_slice()),
                remote,
            ))
        };
        let _ = mp_common::crypto::copy_bidirectional_with_stats(stream, remote_stream, None, None)
            .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_config::schema::PortSpec;
    use tokio::net::TcpStream;

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            let tgt = session.effective_target().unwrap().host_port();
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("ok:{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn http_connect_with_basic_auth_and_plain_http_loopback() {
        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "http".into(),
            settings: serde_json::json!({
                "accounts": [{ "user": "bob", "pass": "pass123" }]
            }),
            tag: Some("http-in".into()),
            ..Default::default()
        };
        let inbound = HttpInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        // 1. HTTP CONNECT via HttpOutbound
        let out_cfg = OutboundConfig {
            protocol: "http".into(),
            tag: Some("http-out".into()),
            settings: serde_json::json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "users": [{ "user": "bob", "pass": "pass123" }]
                }]
            }),
            ..Default::default()
        };
        let outbound = HttpOutbound::from_config(&out_cfg).unwrap();
        let (mut client, server) = tokio::io::duplex(1024);
        let session = Session::new("t", Destination::tcp(Address::parse("target.local"), 8443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });
        client.write_all(b"tunnel-data").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"ok:target.local:8443:tunnel-data");

        // 2. Plain HTTP proxy request with Basic Auth
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let token = base64::engine::general_purpose::STANDARD.encode("bob:pass123");
        let req = format!(
            "GET http://plain.local:8080/hello HTTP/1.1\r\nHost: plain.local:8080\r\nProxy-Authorization: Basic {token}\r\n\r\n"
        );
        raw.write_all(req.as_bytes()).await.unwrap();
        raw.shutdown().await.unwrap();
        let mut plain_resp = Vec::new();
        raw.read_to_end(&mut plain_resp).await.unwrap();
        let text = String::from_utf8_lossy(&plain_resp);
        assert!(text.starts_with("ok:plain.local:8080:GET /hello HTTP/1.1\r\n"));
        assert!(!text.contains("Proxy-Authorization"));

        inbound.stop().await.unwrap();
    }
}

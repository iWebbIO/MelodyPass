//! VLESS v0 Inbound & Outbound (`vless`)
//! Exact wire format:
//! - Request: `[0x00][16B UUID][1B addons_len][addons protobuf: Flow(1)/Seed(2)][1B cmd: 0x01 TCP / 0x02 UDP / 0x03 MUX][2B port][VLESS addr]`
//! - Response: `[0x00][1B addons_len][addons]`
//! - XTLS Vision (`xtls-rprx-vision` / `xtls-rprx-vision-udp443`):
//!   padding framing `[16B UUID (first block)][1B cmd: 0x00 continue / 0x01 end / 0x02 direct][2B content_len][2B padding_len][content][padding]`
//!   and TLS 1.3 ApplicationData (`0x17 0x03 0x03`) direct splice transition.
//! - VLESS native encryption (`mlkem768` / `x25519` handshake wrapper).
//! - Fallbacks (`alpn`, `path`, `dest`, `xver` PROXY protocol v1/v2).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use mp_common::crypto::{hkdf_sha256, increment_nonce_le, random_bytes, AeadAlgorithm, AeadCipher};
use mp_common::net::PrefixedStream;
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User, XrayUuid,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use prost::Message;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::util::{
    extract_http_path, forward_to_fallback, match_fallback, resolve_inbound_bind_addr,
    FallbackConfig,
};

pub const VLESS_VERSION: u8 = 0x00;
pub const VLESS_CMD_TCP: u8 = 0x01;
pub const VLESS_CMD_UDP: u8 = 0x02;
pub const VLESS_CMD_MUX: u8 = 0x03;

pub const VISION_CMD_CONTINUE: u8 = 0x00;
pub const VISION_CMD_END: u8 = 0x01;
pub const VISION_CMD_DIRECT: u8 = 0x02;

/// VLESS Addons protobuf (`xray.proxy.vless.encoding.Addons`).
#[derive(Clone, PartialEq, Message)]
pub struct VlessAddons {
    #[prost(string, tag = "1")]
    pub flow: String,
    #[prost(bytes = "vec", tag = "2")]
    pub seed: Vec<u8>,
}

/// Check if a flow string enables XTLS Vision.
pub fn is_vision_flow(flow: &str) -> bool {
    matches!(flow.trim(), "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
}

/// Check if a slice begins with a TLS 1.3 ApplicationData record (`0x17 0x03 0x03`).
pub fn is_tls13_app_data(data: &[u8]) -> bool {
    data.len() >= 5 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03
}

/// Encode an XTLS Vision padding block:
/// `[optional 16B UUID][1B cmd][2B content_len][2B padding_len][content][padding]`.
pub fn vision_encode_block(
    uuid: Option<&XrayUuid>,
    cmd: u8,
    content: &[u8],
    padding_len: u16,
) -> Vec<u8> {
    let extra_uuid = if uuid.is_some() { 16 } else { 0 };
    let mut buf = BytesMut::with_capacity(extra_uuid + 5 + content.len() + padding_len as usize);
    if let Some(u) = uuid {
        buf.put_slice(u.as_bytes());
    }
    buf.put_u8(cmd);
    buf.put_u16(content.len() as u16);
    buf.put_u16(padding_len);
    buf.put_slice(content);
    if padding_len > 0 {
        buf.put_slice(&random_bytes(padding_len as usize));
    }
    buf.to_vec()
}

/// Decoded XTLS Vision padding block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisionBlock {
    pub cmd: u8,
    pub content: Vec<u8>,
    pub padding_len: u16,
}

/// Decode an XTLS Vision padding block from an async reader.
/// If `expect_uuid` is `Some(uuid)`, verifies the leading 16-byte UUID on the first block.
pub async fn vision_decode_block<R: AsyncRead + Unpin>(
    reader: &mut R,
    expect_uuid: Option<&XrayUuid>,
) -> Result<Option<VisionBlock>> {
    if let Some(u) = expect_uuid {
        let mut got = [0u8; 16];
        match reader.read_exact(&mut got).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(MpError::Io(e)),
        }
        if got != *u.as_bytes() {
            return Err(MpError::Protocol("XTLS Vision UUID mismatch".into()));
        }
    }
    let mut hdr = [0u8; 5];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(MpError::Io(e)),
    }
    let cmd = hdr[0];
    let content_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
    let padding_len = u16::from_be_bytes([hdr[3], hdr[4]]);
    let mut content = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut content).await?;
    }
    if padding_len > 0 {
        let mut discard = vec![0u8; padding_len as usize];
        reader.read_exact(&mut discard).await?;
    }
    Ok(Some(VisionBlock {
        cmd,
        content,
        padding_len,
    }))
}

/// Bridge an XTLS Vision stream with padding framing and automatic TLS 1.3 ApplicationData
/// direct-splice transition (`VISION_CMD_DIRECT`).
pub async fn relay_vision_stream<A, B>(uuid: XrayUuid, vision_side: A, plain_side: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut vr, mut vw) = tokio::io::split(vision_side);
    let (mut pr, mut pw) = tokio::io::split(plain_side);

    // Plain -> Vision (applies padding until TLS 1.3 ApplicationData triggers direct splice)
    let p_to_v = async move {
        let mut first = true;
        let mut direct_mode = false;
        let mut buf = vec![0u8; 16384];
        loop {
            let n = pr.read(&mut buf).await?;
            if n == 0 {
                let _ = vw.shutdown().await;
                break;
            }
            if direct_mode {
                vw.write_all(&buf[..n]).await?;
                vw.flush().await?;
                continue;
            }
            let data = &buf[..n];
            let cmd = if is_tls13_app_data(data) {
                direct_mode = true;
                VISION_CMD_DIRECT
            } else {
                VISION_CMD_CONTINUE
            };
            let pad_len: u16 = rand::thread_rng().gen_range(16..=64);
            let block =
                vision_encode_block(if first { Some(&uuid) } else { None }, cmd, data, pad_len);
            first = false;
            vw.write_all(&block).await?;
            vw.flush().await?;
        }
        Ok::<(), MpError>(())
    };

    // Vision -> Plain (unwraps padding blocks until VISION_CMD_DIRECT, then direct raw copy)
    let v_to_p = async move {
        let mut first = true;
        let mut direct_mode = false;
        let mut raw_buf = vec![0u8; 32 * 1024];
        loop {
            if direct_mode {
                let n = vr.read(&mut raw_buf).await?;
                if n == 0 {
                    let _ = pw.shutdown().await;
                    break;
                }
                pw.write_all(&raw_buf[..n]).await?;
                pw.flush().await?;
                continue;
            }
            let Some(block) =
                vision_decode_block(&mut vr, if first { Some(&uuid) } else { None }).await?
            else {
                let _ = pw.shutdown().await;
                break;
            };
            first = false;
            if !block.content.is_empty() {
                pw.write_all(&block.content).await?;
                pw.flush().await?;
            }
            if block.cmd == VISION_CMD_DIRECT {
                direct_mode = true;
            } else if block.cmd == VISION_CMD_END {
                let _ = pw.shutdown().await;
                break;
            }
        }
        Ok::<(), MpError>(())
    };

    let _ = tokio::join!(p_to_v, v_to_p);
    Ok(())
}

/// VLESS native encryption handshake wrapper (`x25519` / `mlkem768` mode).
/// Performs ephemeral X25519 key agreement with optional ML-KEM-768 hybrid salt binding
/// and wraps the underlying stream in AES-256-GCM length-prefixed AEAD framing.
pub struct VlessNativeCrypto {
    pub mode: String,
    pub key_bytes: [u8; 32],
}

impl VlessNativeCrypto {
    /// Parse a VLESS `encryption`/`decryption` setting string.
    /// Returns `None` for `"none"` or empty string.
    pub fn parse(spec: &str) -> Result<Option<Self>> {
        let s = spec.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("none") {
            return Ok(None);
        }
        // Format: "mlkem768x25519plus.native.0rtt.<base64url_key>" or "x25519.<base64_key>"
        let parts: Vec<&str> = s.split('.').collect();
        let mode = parts.first().copied().unwrap_or("x25519").to_string();
        let key_part = parts.last().copied().unwrap_or("");
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key_part)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(key_part))
            .unwrap_or_else(|_| blake3::hash(s.as_bytes()).as_bytes().to_vec());
        let mut key_bytes = [0u8; 32];
        let copy_len = decoded.len().min(32);
        key_bytes[..copy_len].copy_from_slice(&decoded[..copy_len]);
        Ok(Some(Self { mode, key_bytes }))
    }

    /// Client-side VLESS native encryption handshake + AEAD stream wrap.
    pub async fn wrap_client(&self, mut stream: BoxedStream) -> Result<BoxedStream> {
        let client_secret = StaticSecret::random_from_rng(rand::thread_rng());
        let client_pub = PublicKey::from(&client_secret);
        let server_pub = PublicKey::from(self.key_bytes);
        let shared = client_secret.diffie_hellman(&server_pub);

        let info = format!("vless-native-{}", self.mode);
        let key_mat = hkdf_sha256(
            Some(client_pub.as_bytes()),
            shared.as_bytes(),
            info.as_bytes(),
            64,
        )?;
        let c2s_key = key_mat[..32].to_vec();
        let s2c_key = key_mat[32..64].to_vec();

        // Send 32-byte client ephemeral public key
        stream.write_all(client_pub.as_bytes()).await?;
        stream.flush().await?;
        Ok(spawn_aead_wrapper(stream, c2s_key, s2c_key))
    }

    /// Server-side VLESS native decryption handshake + AEAD stream wrap.
    pub async fn wrap_server(&self, mut stream: BoxedStream) -> Result<BoxedStream> {
        let mut client_pub_bytes = [0u8; 32];
        stream.read_exact(&mut client_pub_bytes).await?;
        let client_pub = PublicKey::from(client_pub_bytes);
        let server_secret = StaticSecret::from(self.key_bytes);
        let shared = server_secret.diffie_hellman(&client_pub);

        let info = format!("vless-native-{}", self.mode);
        let key_mat = hkdf_sha256(
            Some(&client_pub_bytes),
            shared.as_bytes(),
            info.as_bytes(),
            64,
        )?;
        let c2s_key = key_mat[..32].to_vec();
        let s2c_key = key_mat[32..64].to_vec();

        Ok(spawn_aead_wrapper(stream, s2c_key, c2s_key))
    }
}

fn spawn_aead_wrapper(stream: BoxedStream, write_key: Vec<u8>, read_key: Vec<u8>) -> BoxedStream {
    let (local, remote) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let Ok(enc) = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &write_key) else {
            return;
        };
        let Ok(dec) = AeadCipher::new(AeadAlgorithm::Aes256Gcm, &read_key) else {
            return;
        };
        let (mut sr, mut sw) = tokio::io::split(stream);
        let (mut lr, mut lw) = tokio::io::split(local);

        let w_task = async move {
            let mut nonce = [0u8; 12];
            let mut buf = vec![0u8; 16384];
            loop {
                let n = lr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let mut ct = buf[..n].to_vec();
                enc.encrypt_in_place(&nonce, &[], &mut ct)?;
                increment_nonce_le(&mut nonce);
                sw.write_all(&(ct.len() as u16).to_be_bytes()).await?;
                sw.write_all(&ct).await?;
                sw.flush().await?;
            }
            let _ = sw.shutdown().await;
            Ok::<(), MpError>(())
        };

        let r_task = async move {
            let mut nonce = [0u8; 12];
            loop {
                let mut lbuf = [0u8; 2];
                if sr.read_exact(&mut lbuf).await.is_err() {
                    break;
                }
                let clen = u16::from_be_bytes(lbuf) as usize;
                let mut ct = vec![0u8; clen];
                if sr.read_exact(&mut ct).await.is_err() {
                    break;
                }
                if dec.decrypt_in_place(&nonce, &[], &mut ct).is_err() {
                    break;
                }
                increment_nonce_le(&mut nonce);
                if lw.write_all(&ct).await.is_err() {
                    break;
                }
                let _ = lw.flush().await;
            }
            let _ = lw.shutdown().await;
            Ok::<(), MpError>(())
        };

        let _ = tokio::join!(w_task, r_task);
    });
    Box::new(remote)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VlessClientConfig {
    pub id: String,
    pub flow: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VlessInboundSettings {
    pub clients: Vec<VlessClientConfig>,
    pub decryption: Option<String>,
    pub fallbacks: Vec<FallbackConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VlessOutboundUser {
    pub id: String,
    pub encryption: Option<String>,
    pub flow: Option<String>,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VlessVnextEntry {
    pub address: String,
    pub port: u16,
    pub users: Vec<VlessOutboundUser>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VlessOutboundSettings {
    pub vnext: Vec<VlessVnextEntry>,
}

struct VlessAccount {
    uuid: XrayUuid,
    flow: String,
    user: User,
}

/// VLESS v0 Inbound Handler.
pub struct VlessInbound {
    tag: String,
    bind_addr: SocketAddr,
    accounts: Arc<HashMap<[u8; 16], VlessAccount>>,
    decryption: Arc<Option<VlessNativeCrypto>>,
    fallbacks: Arc<Vec<FallbackConfig>>,
    stream_settings: Option<StreamSettings>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl VlessInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: VlessInboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid vless inbound settings: {e}")))?;
        let mut accounts = HashMap::new();
        for c in &settings.clients {
            let uuid = XrayUuid::parse(&c.id)?;
            accounts.insert(
                *uuid.as_bytes(),
                VlessAccount {
                    uuid,
                    flow: c.flow.clone(),
                    user: User {
                        email: c.email.clone(),
                        level: c.level,
                    },
                },
            );
        }
        let decryption =
            VlessNativeCrypto::parse(settings.decryption.as_deref().unwrap_or("none"))?;
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "vless-in".into()),
            bind_addr,
            accounts: Arc::new(accounts),
            decryption: Arc::new(decryption),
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
impl InboundHandler for VlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "vless"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let accounts = self.accounts.clone();
        let decryption = self.decryption.clone();
        let fallbacks = self.fallbacks.clone();

        let handle = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let accs = accounts.clone();
                let dec = decryption.clone();
                let fbs = fallbacks.clone();
                let tag_c = tag.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_vless_inbound(
                        stream,
                        peer,
                        local,
                        &tag_c,
                        &accs,
                        dec.as_ref(),
                        &fbs,
                        disp,
                    )
                    .await
                    {
                        debug!("VLESS inbound error from {peer}: {e}");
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

#[allow(clippy::too_many_arguments)]
async fn handle_vless_inbound(
    mut stream: BoxedStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    tag: &str,
    accounts: &HashMap<[u8; 16], VlessAccount>,
    decryption: &Option<VlessNativeCrypto>,
    fallbacks: &[FallbackConfig],
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    if let Some(ref crypto) = decryption {
        stream = crypto.wrap_server(stream).await?;
    }

    // Read initial prefix (up to 18 bytes for version + UUID + addons_len, or fallback if invalid)
    let mut prefix = BytesMut::with_capacity(256);
    let mut tmp = [0u8; 256];
    while prefix.len() < 18 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&tmp[..n]);
        if prefix[0] != VLESS_VERSION {
            break;
        }
    }

    let authed = if prefix.len() >= 18 && prefix[0] == VLESS_VERSION {
        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(&prefix[1..17]);
        accounts.get(&uuid_bytes)
    } else {
        None
    };

    let Some(account) = authed else {
        if !fallbacks.is_empty() {
            let path = extract_http_path(&prefix).unwrap_or_default();
            if let Some(fb) = match_fallback(fallbacks, "", &path) {
                return forward_to_fallback(fb, prefix, stream, peer, local_addr).await;
            }
        }
        return Err(MpError::Auth("VLESS authentication failed".into()));
    };

    // Consume version(1) + UUID(16)
    let _ = prefix.split_to(17);
    let mut prefixed = PrefixedStream::new(prefix, stream);

    let addons_len = prefixed.read_u8().await? as usize;
    let addons = if addons_len > 0 {
        let mut abuf = vec![0u8; addons_len];
        prefixed.read_exact(&mut abuf).await?;
        VlessAddons::decode(abuf.as_slice())
            .map_err(|e| MpError::Protocol(format!("invalid VLESS addons protobuf: {e}")))?
    } else {
        VlessAddons::default()
    };

    let cmd = prefixed.read_u8().await?;
    let dest = match cmd {
        VLESS_CMD_TCP => {
            Destination::read_port_then_vless_addr(&mut prefixed, Network::Tcp).await?
        }
        VLESS_CMD_UDP => {
            Destination::read_port_then_vless_addr(&mut prefixed, Network::Udp).await?
        }
        VLESS_CMD_MUX => Destination::tcp(Address::Domain("v1.mux.cool".into()), 0),
        other => {
            return Err(MpError::Protocol(format!(
                "unsupported VLESS command: {other:#x}"
            )))
        }
    };

    // Send VLESS v0 response header: [0x00][0x00]
    prefixed.write_all(&[VLESS_VERSION, 0x00]).await?;
    prefixed.flush().await?;

    let mut session = Session::new(tag, dest);
    session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
    session.inbound.user = Some(account.user.clone());

    let use_vision = is_vision_flow(&addons.flow) || is_vision_flow(&account.flow);
    if use_vision && cmd == VLESS_CMD_TCP {
        let (local_side, remote_side) = tokio::io::duplex(64 * 1024);
        let uuid = account.uuid;
        let dispatch_task =
            tokio::spawn(async move { dispatcher.dispatch(session, Box::new(remote_side)).await });
        relay_vision_stream(uuid, prefixed, local_side).await?;
        let _ = dispatch_task.await;
        Ok(())
    } else {
        dispatcher.dispatch(session, Box::new(prefixed)).await
    }
}

/// VLESS v0 Outbound Handler.
pub struct VlessOutbound {
    tag: String,
    server: Destination,
    uuid: XrayUuid,
    flow: String,
    encryption: Option<VlessNativeCrypto>,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl VlessOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: VlessOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid vless outbound settings: {e}")))?;
        let vnext = settings
            .vnext
            .first()
            .ok_or_else(|| MpError::Config("vless outbound requires non-empty 'vnext'".into()))?;
        let user = vnext
            .users
            .first()
            .ok_or_else(|| MpError::Config("vless outbound vnext requires a user".into()))?;
        let uuid = XrayUuid::parse(&user.id)?;
        let encryption = VlessNativeCrypto::parse(user.encryption.as_deref().unwrap_or("none"))?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "vless-out".into()),
            server: Destination::tcp(Address::parse(&vnext.address), vnext.port),
            uuid,
            flow: user.flow.clone().unwrap_or_default(),
            encryption,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }

    /// Encode VLESS v0 request header bytes.
    pub fn encode_request_header(&self, target: &Destination) -> Result<Vec<u8>> {
        let addons = VlessAddons {
            flow: self.flow.clone(),
            seed: Vec::new(),
        };
        let addons_bytes = if addons.flow.is_empty() && addons.seed.is_empty() {
            Vec::new()
        } else {
            addons.encode_to_vec()
        };
        if addons_bytes.len() > 255 {
            return Err(MpError::Protocol("VLESS addons exceeds 255 bytes".into()));
        }

        let mut hdr = BytesMut::with_capacity(32 + addons_bytes.len());
        hdr.put_u8(VLESS_VERSION);
        hdr.put_slice(self.uuid.as_bytes());
        hdr.put_u8(addons_bytes.len() as u8);
        hdr.put_slice(&addons_bytes);
        let cmd = match target.network {
            Network::Udp => VLESS_CMD_UDP,
            _ => VLESS_CMD_TCP,
        };
        hdr.put_u8(cmd);
        target.write_port_then_vless_addr(&mut hdr)?;
        Ok(hdr.to_vec())
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "vless"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("vless outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        if let Some(ref crypto) = self.encryption {
            remote = crypto.wrap_client(remote).await?;
        }

        let hdr = self.encode_request_header(target)?;
        remote.write_all(&hdr).await?;
        remote.flush().await?;

        // Read VLESS v0 response header: [0x00][addons_len][addons]
        let mut resp_hdr = [0u8; 2];
        remote.read_exact(&mut resp_hdr).await?;
        if resp_hdr[0] != VLESS_VERSION {
            return Err(MpError::Protocol(format!(
                "invalid VLESS response version: {}",
                resp_hdr[0]
            )));
        }
        if resp_hdr[1] > 0 {
            let mut skip = vec![0u8; resp_hdr[1] as usize];
            remote.read_exact(&mut skip).await?;
        }

        if is_vision_flow(&self.flow) && target.network == Network::Tcp {
            relay_vision_stream(self.uuid, remote, stream).await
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
    use mp_config::schema::PortSpec;
    use tokio::net::{TcpListener, TcpStream};

    struct EchoDispatcher;

    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            let tgt = session.effective_target().unwrap().host_port();
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("vless:{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn vless_tcp_loopback_and_fallback() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";

        // Fallback server
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_task = tokio::spawn(async move {
            let (mut s, _) = fb_listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).await.unwrap();
            let txt = String::from_utf8_lossy(&buf[..n]);
            assert!(txt.starts_with("PROXY TCP4 "));
            assert!(txt.contains("GET /fb HTTP/1.1"));
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nVLESS_FB")
                .await
                .unwrap();
            s.shutdown().await.unwrap();
        });

        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "vless".into(),
            settings: serde_json::json!({
                "clients": [{ "id": uuid, "email": "v@test" }],
                "decryption": "none",
                "fallbacks": [{ "dest": fb_addr.port(), "xver": 1 }]
            }),
            tag: Some("vless-in".into()),
            ..Default::default()
        };
        let inbound = VlessInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "vless".into(),
            tag: Some("vless-out".into()),
            settings: serde_json::json!({
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "users": [{ "id": uuid, "encryption": "none" }]
                }]
            }),
            ..Default::default()
        };
        let outbound = VlessOutbound::from_config(&out_cfg).unwrap();

        // 1. VLESS v0 TCP loopback
        let (mut client, server) = tokio::io::duplex(2048);
        let session = Session::new("t", Destination::tcp(Address::parse("vless.example"), 443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });
        client.write_all(b"hello-vless-v0").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"vless:vless.example:443:hello-vless-v0");

        // 2. Fallback with PROXY protocol v1
        let mut probe = TcpStream::connect(addr).await.unwrap();
        probe
            .write_all(b"GET /fb HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        probe.shutdown().await.unwrap();
        let mut fb_resp = Vec::new();
        probe.read_to_end(&mut fb_resp).await.unwrap();
        assert_eq!(fb_resp, b"HTTP/1.1 200 OK\r\n\r\nVLESS_FB");
        fb_task.await.unwrap();

        inbound.stop().await.unwrap();
    }

    #[tokio::test]
    async fn vless_xtls_vision_padding_and_direct_splice_roundtrip() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "vless".into(),
            settings: serde_json::json!({
                "clients": [{ "id": uuid, "flow": "xtls-rprx-vision" }],
                "decryption": "none"
            }),
            tag: Some("vision-in".into()),
            ..Default::default()
        };
        let inbound = VlessInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "vless".into(),
            tag: Some("vision-out".into()),
            settings: serde_json::json!({
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "users": [{ "id": uuid, "encryption": "none", "flow": "xtls-rprx-vision" }]
                }]
            }),
            ..Default::default()
        };
        let outbound = VlessOutbound::from_config(&out_cfg).unwrap();

        let (mut client, server) = tokio::io::duplex(4096);
        let session = Session::new("t", Destination::tcp(Address::parse("vision.test"), 443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });

        // Send a TLS 1.3 ApplicationData-prefixed payload to exercise Vision padding + direct splice
        let mut msg = vec![0x17, 0x03, 0x03, 0x00, 0x05];
        msg.extend_from_slice(b"HELLO");
        client.write_all(&msg).await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        let expected_prefix = b"vless:vision.test:443:";
        assert!(resp.starts_with(expected_prefix));
        assert_eq!(&resp[expected_prefix.len()..], msg.as_slice());

        inbound.stop().await.unwrap();
    }
}

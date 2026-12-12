//! Classic Shadowsocks AEAD Inbound & Outbound (`shadowsocks`)
//! Supports `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, and `none`.
//! Uses `EVP_BytesToKey` + `HKDF-SHA1("ss-subkey")`, TCP chunk framing (`[enc_len(2+16)][enc_payload(len+16)]`),
//! UDP packet AEAD (`[salt][AEAD(addr+port+payload)]`), and rolling anti-replay on salts.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use mp_common::crypto::{
    evp_bytes_to_key, hkdf_sha1, increment_nonce_le, random_bytes, AeadAlgorithm, AeadCipher,
    AntiReplayFilter,
};
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::resolve_inbound_bind_addr;

const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";
const SS_MAX_CHUNK_LEN: usize = 0x3fff; // 16383 bytes

/// Classic Shadowsocks cipher selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    XChaCha20IetfPoly1305,
    None,
}

impl SsCipher {
    pub fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Ok(Self::ChaCha20IetfPoly1305)
            }
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" | "aead_xchacha20_poly1305" => {
                Ok(Self::XChaCha20IetfPoly1305)
            }
            "none" | "plain" => Ok(Self::None),
            other => Err(MpError::Unsupported(format!(
                "unsupported Shadowsocks method: '{other}'"
            ))),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 | Self::XChaCha20IetfPoly1305 => 32,
            Self::None => 0,
        }
    }

    pub fn salt_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 | Self::XChaCha20IetfPoly1305 => 32,
            Self::None => 0,
        }
    }

    pub fn aead_alg(self) -> Option<AeadAlgorithm> {
        match self {
            Self::Aes128Gcm => Some(AeadAlgorithm::Aes128Gcm),
            Self::Aes256Gcm => Some(AeadAlgorithm::Aes256Gcm),
            Self::ChaCha20IetfPoly1305 => Some(AeadAlgorithm::ChaCha20Poly1305),
            Self::XChaCha20IetfPoly1305 => Some(AeadAlgorithm::XChaCha20Poly1305),
            Self::None => None,
        }
    }

    pub fn derive_master_key(self, password: &str) -> Vec<u8> {
        if self == Self::None {
            Vec::new()
        } else {
            evp_bytes_to_key(password.as_bytes(), self.key_len())
        }
    }

    pub fn derive_subkey(self, master_key: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
        if self == Self::None {
            return Ok(Vec::new());
        }
        hkdf_sha1(Some(salt), master_key, SS_SUBKEY_INFO, self.key_len())
    }
}

/// Encrypt a classic Shadowsocks UDP packet: `[salt][AEAD(SOCKS5 addr+port+payload)]`.
pub fn encrypt_ss_udp_packet(
    cipher: SsCipher,
    master_key: &[u8],
    dest: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut plain = BytesMut::with_capacity(32 + payload.len());
    dest.write_socks5(&mut plain)?;
    plain.put_slice(payload);

    let Some(alg) = cipher.aead_alg() else {
        return Ok(plain.to_vec());
    };
    let salt = random_bytes(cipher.salt_len());
    let subkey = cipher.derive_subkey(master_key, &salt)?;
    let aead = AeadCipher::new(alg, &subkey)?;
    let nonce = vec![0u8; alg.nonce_len()];
    let mut data = plain.to_vec();
    aead.encrypt_in_place(&nonce, &[], &mut data)?;

    let mut out = Vec::with_capacity(salt.len() + data.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&data);
    Ok(out)
}

/// Decrypt a classic Shadowsocks UDP packet.
pub fn decrypt_ss_udp_packet(
    cipher: SsCipher,
    master_key: &[u8],
    packet: &[u8],
) -> Result<(Destination, Vec<u8>)> {
    let plain = if let Some(alg) = cipher.aead_alg() {
        let salt_len = cipher.salt_len();
        if packet.len() <= salt_len + 16 {
            return Err(MpError::Protocol("Shadowsocks UDP packet too short".into()));
        }
        let salt = &packet[..salt_len];
        let subkey = cipher.derive_subkey(master_key, salt)?;
        let aead = AeadCipher::new(alg, &subkey)?;
        let nonce = vec![0u8; alg.nonce_len()];
        let mut data = packet[salt_len..].to_vec();
        aead.decrypt_in_place(&nonce, &[], &mut data)?;
        data
    } else {
        packet.to_vec()
    };

    let (addr, consumed) = Address::parse_socks5_slice(&plain)?;
    if consumed + 2 > plain.len() {
        return Err(MpError::Protocol("truncated Shadowsocks UDP port".into()));
    }
    let port = u16::from_be_bytes([plain[consumed], plain[consumed + 1]]);
    let payload = plain[consumed + 2..].to_vec();
    Ok((Destination::udp(addr, port), payload))
}

/// Bidirectional AEAD-framed Shadowsocks TCP stream wrapper.
pub struct SsAeadStream {
    inner: BoxedStream,
    cipher_kind: SsCipher,
    master_key: Vec<u8>,
    anti_replay: Option<Arc<AntiReplayFilter>>,
    // Reader state
    dec_cipher: Option<AeadCipher>,
    dec_nonce: Vec<u8>,
    dec_buf: BytesMut,
    // Writer state
    enc_cipher: Option<AeadCipher>,
    enc_nonce: Vec<u8>,
    write_buf: BytesMut,
    // Internal async helpers via duplex-like state machine? We use helper methods for chunk I/O
    // and bridge via tokio::io::duplex in inbound/outbound for clean, cancellation-safe async I/O.
    _private: (),
}

impl SsAeadStream {
    pub fn new(
        inner: BoxedStream,
        cipher_kind: SsCipher,
        master_key: Vec<u8>,
        anti_replay: Option<Arc<AntiReplayFilter>>,
    ) -> Self {
        let nonce_len = cipher_kind.aead_alg().map(|a| a.nonce_len()).unwrap_or(12);
        Self {
            inner,
            cipher_kind,
            master_key,
            anti_replay,
            dec_cipher: None,
            dec_nonce: vec![0u8; nonce_len],
            dec_buf: BytesMut::new(),
            enc_cipher: None,
            enc_nonce: vec![0u8; nonce_len],
            write_buf: BytesMut::new(),
            _private: (),
        }
    }

    pub async fn write_encrypted(&mut self, mut data: &[u8]) -> Result<()> {
        let Some(alg) = self.cipher_kind.aead_alg() else {
            self.inner.write_all(data).await?;
            self.inner.flush().await?;
            return Ok(());
        };
        if self.enc_cipher.is_none() {
            let salt = random_bytes(self.cipher_kind.salt_len());
            let subkey = self.cipher_kind.derive_subkey(&self.master_key, &salt)?;
            self.enc_cipher = Some(AeadCipher::new(alg, &subkey)?);
            self.inner.write_all(&salt).await?;
        }
        let aead = self.enc_cipher.as_ref().unwrap();
        while !data.is_empty() {
            let chunk_len = data.len().min(SS_MAX_CHUNK_LEN);
            let chunk = &data[..chunk_len];
            data = &data[chunk_len..];

            let mut len_block = (chunk_len as u16).to_be_bytes().to_vec();
            aead.encrypt_in_place(&self.enc_nonce, &[], &mut len_block)?;
            increment_nonce_le(&mut self.enc_nonce);

            let mut body_block = chunk.to_vec();
            aead.encrypt_in_place(&self.enc_nonce, &[], &mut body_block)?;
            increment_nonce_le(&mut self.enc_nonce);

            self.write_buf.clear();
            self.write_buf.extend_from_slice(&len_block);
            self.write_buf.extend_from_slice(&body_block);
            self.inner.write_all(&self.write_buf).await?;
        }
        self.inner.flush().await?;
        Ok(())
    }

    pub async fn read_decrypted(&mut self, out: &mut [u8]) -> Result<usize> {
        let Some(alg) = self.cipher_kind.aead_alg() else {
            return Ok(self.inner.read(out).await?);
        };
        if !self.dec_buf.is_empty() {
            let n = out.len().min(self.dec_buf.len());
            out[..n].copy_from_slice(&self.dec_buf.split_to(n));
            return Ok(n);
        }

        if self.dec_cipher.is_none() {
            let mut salt = vec![0u8; self.cipher_kind.salt_len()];
            match self.inner.read_exact(&mut salt).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(MpError::Io(e)),
            }
            if let Some(ref filter) = self.anti_replay {
                if !filter.check_and_insert(&salt) {
                    return Err(MpError::Auth("Shadowsocks salt replay detected".into()));
                }
            }
            let subkey = self.cipher_kind.derive_subkey(&self.master_key, &salt)?;
            self.dec_cipher = Some(AeadCipher::new(alg, &subkey)?);
        }

        let aead = self.dec_cipher.as_ref().unwrap();
        let mut enc_len = vec![0u8; 2 + 16];
        match self.inner.read_exact(&mut enc_len).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(0),
            Err(e) => return Err(MpError::Io(e)),
        }
        aead.decrypt_in_place(&self.dec_nonce, &[], &mut enc_len)?;
        increment_nonce_le(&mut self.dec_nonce);

        let payload_len = (u16::from_be_bytes([enc_len[0], enc_len[1]]) & 0x3fff) as usize;
        if payload_len == 0 {
            return Err(MpError::Protocol("Shadowsocks zero-length chunk".into()));
        }
        let mut enc_body = vec![0u8; payload_len + 16];
        self.inner.read_exact(&mut enc_body).await?;
        aead.decrypt_in_place(&self.dec_nonce, &[], &mut enc_body)?;
        increment_nonce_le(&mut self.dec_nonce);

        self.dec_buf.extend_from_slice(&enc_body);
        let n = out.len().min(self.dec_buf.len());
        out[..n].copy_from_slice(&self.dec_buf.split_to(n));
        Ok(n)
    }

    /// Spawn a bidirectional bridge between this encrypted stream and an in-memory `BoxedStream`.
    pub fn into_boxed_stream(self) -> BoxedStream {
        let (mut local, remote) = tokio::io::duplex(64 * 1024);
        let (mut r_inner, mut w_inner) = tokio::io::split(self.inner);
        let cipher_kind = self.cipher_kind;
        let master_key_r = self.master_key.clone();
        let master_key_w = self.master_key;
        let anti_replay = self.anti_replay;
        let mut dec_cipher = self.dec_cipher;
        let mut dec_nonce = self.dec_nonce;
        let mut dec_buf = self.dec_buf;
        let mut enc_cipher = self.enc_cipher;
        let mut enc_nonce = self.enc_nonce;

        tokio::spawn(async move {
            let (mut lr, mut lw) = tokio::io::split(&mut local);

            let read_task = async move {
                if !dec_buf.is_empty() {
                    lw.write_all(&dec_buf).await?;
                    dec_buf.clear();
                }
                let Some(alg) = cipher_kind.aead_alg() else {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        let n = r_inner.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        lw.write_all(&buf[..n]).await?;
                    }
                    let _ = lw.shutdown().await;
                    return Ok::<(), MpError>(());
                };
                if dec_cipher.is_none() {
                    let mut salt = vec![0u8; cipher_kind.salt_len()];
                    if r_inner.read_exact(&mut salt).await.is_err() {
                        let _ = lw.shutdown().await;
                        return Ok(());
                    }
                    if let Some(ref f) = anti_replay {
                        if !f.check_and_insert(&salt) {
                            return Err(MpError::Auth("Shadowsocks salt replay".into()));
                        }
                    }
                    let subkey = cipher_kind.derive_subkey(&master_key_r, &salt)?;
                    dec_cipher = Some(AeadCipher::new(alg, &subkey)?);
                }
                let aead = dec_cipher.as_ref().unwrap();
                loop {
                    let mut enc_len = vec![0u8; 2 + 16];
                    if r_inner.read_exact(&mut enc_len).await.is_err() {
                        break;
                    }
                    if aead
                        .decrypt_in_place(&dec_nonce, &[], &mut enc_len)
                        .is_err()
                    {
                        break;
                    }
                    increment_nonce_le(&mut dec_nonce);
                    let plen = (u16::from_be_bytes([enc_len[0], enc_len[1]]) & 0x3fff) as usize;
                    if plen == 0 {
                        break;
                    }
                    let mut enc_body = vec![0u8; plen + 16];
                    if r_inner.read_exact(&mut enc_body).await.is_err() {
                        break;
                    }
                    if aead
                        .decrypt_in_place(&dec_nonce, &[], &mut enc_body)
                        .is_err()
                    {
                        break;
                    }
                    increment_nonce_le(&mut dec_nonce);
                    if lw.write_all(&enc_body).await.is_err() {
                        break;
                    }
                    let _ = lw.flush().await;
                }
                let _ = lw.shutdown().await;
                Ok(())
            };

            let write_task = async move {
                let mut buf = vec![0u8; SS_MAX_CHUNK_LEN];
                let Some(alg) = cipher_kind.aead_alg() else {
                    loop {
                        let n = lr.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        w_inner.write_all(&buf[..n]).await?;
                        w_inner.flush().await?;
                    }
                    let _ = w_inner.shutdown().await;
                    return Ok::<(), MpError>(());
                };
                loop {
                    let n = lr.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    if enc_cipher.is_none() {
                        let salt = random_bytes(cipher_kind.salt_len());
                        let subkey = cipher_kind.derive_subkey(&master_key_w, &salt)?;
                        enc_cipher = Some(AeadCipher::new(alg, &subkey)?);
                        w_inner.write_all(&salt).await?;
                    }
                    let aead = enc_cipher.as_ref().unwrap();
                    let mut len_block = (n as u16).to_be_bytes().to_vec();
                    aead.encrypt_in_place(&enc_nonce, &[], &mut len_block)?;
                    increment_nonce_le(&mut enc_nonce);
                    let mut body_block = buf[..n].to_vec();
                    aead.encrypt_in_place(&enc_nonce, &[], &mut body_block)?;
                    increment_nonce_le(&mut enc_nonce);
                    w_inner.write_all(&len_block).await?;
                    w_inner.write_all(&body_block).await?;
                    w_inner.flush().await?;
                }
                let _ = w_inner.shutdown().await;
                Ok(())
            };

            let _ = tokio::join!(read_task, write_task);
        });

        Box::new(remote)
    }
}

/// Thin wrapper implementing `AsyncRead`/`AsyncWrite` over a `tokio::io::DuplexStream` isn't needed
/// because `tokio::io::DuplexStream` already implements `ProxyStream`. Keep an unused import guard clear.
#[allow(dead_code)]
fn _assert_stream_traits<S: AsyncRead + AsyncWrite + Unpin + Send + Sync>(
    _p: Pin<&mut S>,
    _cx: &mut Context<'_>,
    _rb: &mut ReadBuf<'_>,
) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SsClientConfig {
    pub method: Option<String>,
    pub password: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SsInboundSettings {
    pub method: Option<String>,
    pub password: Option<String>,
    pub email: Option<String>,
    pub level: u32,
    pub network: Option<String>,
    pub clients: Vec<SsClientConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SsServerEntry {
    pub address: String,
    pub port: u16,
    pub method: String,
    pub password: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SsOutboundSettings {
    pub servers: Vec<SsServerEntry>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub password: Option<String>,
}

/// Classic Shadowsocks AEAD Inbound Handler.
pub struct ShadowsocksInbound {
    tag: String,
    bind_addr: SocketAddr,
    cipher: SsCipher,
    master_key: Vec<u8>,
    user: User,
    stream_settings: Option<StreamSettings>,
    anti_replay: Arc<AntiReplayFilter>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ShadowsocksInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: SsInboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid shadowsocks inbound settings: {e}")))?;

        let (method, password, email, level) = if let Some(c) = settings.clients.first() {
            (
                c.method
                    .clone()
                    .or(settings.method.clone())
                    .unwrap_or_else(|| "aes-256-gcm".into()),
                c.password.clone(),
                c.email.clone(),
                c.level,
            )
        } else {
            (
                settings.method.unwrap_or_else(|| "aes-256-gcm".into()),
                settings.password.unwrap_or_default(),
                settings.email.unwrap_or_default(),
                settings.level,
            )
        };

        let cipher = SsCipher::parse(&method)?;
        let master_key = cipher.derive_master_key(&password);
        let bind_addr = resolve_inbound_bind_addr(cfg)?;

        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "ss-in".into()),
            bind_addr,
            cipher,
            master_key,
            user: User { email, level },
            stream_settings: cfg.stream_settings.clone(),
            anti_replay: Arc::new(AntiReplayFilter::new(16384)),
            bound_addr: Arc::new(Mutex::new(None)),
            task: Mutex::new(None),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }
}

#[async_trait]
impl InboundHandler for ShadowsocksInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "shadowsocks"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let cipher = self.cipher;
        let master_key = self.master_key.clone();
        let user = self.user.clone();
        let anti_replay = self.anti_replay.clone();

        let handle = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let mk = master_key.clone();
                let u = user.clone();
                let ar = anti_replay.clone();
                let tag_c = tag.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_ss_inbound(stream, peer, &tag_c, cipher, mk, u, ar, disp).await
                    {
                        debug!("Shadowsocks inbound error from {peer}: {e}");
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
async fn handle_ss_inbound(
    stream: BoxedStream,
    peer: SocketAddr,
    tag: &str,
    cipher: SsCipher,
    master_key: Vec<u8>,
    user: User,
    anti_replay: Arc<AntiReplayFilter>,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let mut ss_stream =
        SsAeadStream::new(stream, cipher, master_key, Some(anti_replay)).into_boxed_stream();
    let dest = Destination::read_socks5(&mut ss_stream, Network::Tcp).await?;
    let mut session = Session::new(tag, dest);
    session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
    session.inbound.user = Some(user);
    dispatcher.dispatch(session, ss_stream).await
}

/// Classic Shadowsocks AEAD Outbound Handler.
pub struct ShadowsocksOutbound {
    tag: String,
    server: Destination,
    cipher: SsCipher,
    master_key: Vec<u8>,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl ShadowsocksOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: SsOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid shadowsocks outbound settings: {e}")))?;
        let (addr, port, method, password) = if let Some(srv) = settings.servers.first() {
            (
                srv.address.clone(),
                srv.port,
                srv.method.clone(),
                srv.password.clone(),
            )
        } else if let (Some(addr), Some(port), Some(method), Some(password)) = (
            settings.address,
            settings.port,
            settings.method,
            settings.password,
        ) {
            (addr, port, method, password)
        } else {
            return Err(MpError::Config(
                "shadowsocks outbound requires 'servers' or 'address'+'port'+'method'+'password'"
                    .into(),
            ));
        };
        let cipher = SsCipher::parse(&method)?;
        let master_key = cipher.derive_master_key(&password);
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "ss-out".into()),
            server: Destination::tcp(Address::parse(&addr), port),
            cipher,
            master_key,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "shadowsocks"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("shadowsocks outbound: missing target".into()))?;
        let remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;
        let mut ss_remote = SsAeadStream::new(remote, self.cipher, self.master_key.clone(), None)
            .into_boxed_stream();

        let mut hdr = BytesMut::with_capacity(32);
        target.write_socks5(&mut hdr)?;
        ss_remote.write_all(&hdr).await?;
        ss_remote.flush().await?;

        let _ =
            mp_common::crypto::copy_bidirectional_with_stats(stream, ss_remote, None, None).await;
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
                .write_all(format!("ss:{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    async fn run_ss_tcp_loopback(method: &str) {
        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "shadowsocks".into(),
            settings: serde_json::json!({
                "method": method,
                "password": "my-ss-password-123"
            }),
            tag: Some("ss-in".into()),
            ..Default::default()
        };
        let inbound = ShadowsocksInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "shadowsocks".into(),
            tag: Some("ss-out".into()),
            settings: serde_json::json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "method": method,
                    "password": "my-ss-password-123"
                }]
            }),
            ..Default::default()
        };
        let outbound = ShadowsocksOutbound::from_config(&out_cfg).unwrap();

        let (mut client, server) = tokio::io::duplex(2048);
        let session = Session::new("t", Destination::tcp(Address::parse("ss.example.com"), 443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });

        client.write_all(b"hello-shadowsocks-aead").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"ss:ss.example.com:443:hello-shadowsocks-aead");
        inbound.stop().await.unwrap();
    }

    #[tokio::test]
    async fn shadowsocks_aead_loopback_ciphers() {
        run_ss_tcp_loopback("aes-256-gcm").await;
        run_ss_tcp_loopback("chacha20-ietf-poly1305").await;
        run_ss_tcp_loopback("aes-128-gcm").await;
    }

    #[test]
    fn shadowsocks_udp_aead_roundtrip() {
        for method in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            let cipher = SsCipher::parse(method).unwrap();
            let mk = cipher.derive_master_key("udp-pass");
            let dst = Destination::udp(Address::parse("8.8.8.8"), 53);
            let enc = encrypt_ss_udp_packet(cipher, &mk, &dst, b"dns-payload").unwrap();
            let (dec_dst, dec_payload) = decrypt_ss_udp_packet(cipher, &mk, &enc).unwrap();
            assert_eq!(dec_dst, dst);
            assert_eq!(dec_payload, b"dns-payload");
        }
    }
}

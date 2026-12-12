//! Shadowsocks 2022 (SIP022) Inbound & Outbound (`shadowsocks_2022`)
//! Supports:
//! - `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`
//! - BLAKE3 key derivation (`"shadowsocks 2022 session subkey"`, `"shadowsocks 2022 identity subkey"`)
//! - TCP request/response fixed + variable headers with 8-byte Unix timestamp anti-replay (+-30s)
//! - Variable header padding, multi-user EIH (Extensible Identity Headers via AES-ECB)
//! - UDP separate-header (AES-ECB for AES ciphers, XChaCha20-Poly1305 for ChaCha20) + AEAD body framing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use mp_common::crypto::{
    increment_nonce_le, random_bytes, AeadAlgorithm, AeadCipher, AntiReplayFilter,
};
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::resolve_inbound_bind_addr;

pub const CONTEXT_SESSION_SUBKEY: &str = "shadowsocks 2022 session subkey";
pub const CONTEXT_IDENTITY_SUBKEY: &str = "shadowsocks 2022 identity subkey";
pub const HEADER_TYPE_CLIENT: u8 = 0x00;
pub const HEADER_TYPE_SERVER: u8 = 0x01;
pub const MAX_PADDING_LENGTH: usize = 900;
pub const MAX_PACKET_SIZE: usize = 0xffff;
pub const AEAD_TAG_SIZE: usize = 16;
pub const AES_BLOCK_SIZE: usize = 16;
pub const TIMESTAMP_TOLERANCE_SECS: i64 = 30;

/// Supported SIP022 cipher methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Method {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(MpError::Unsupported(format!(
                "unsupported Shadowsocks 2022 method: '{other}'"
            ))),
        }
    }

    pub fn key_salt_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn aead_alg(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }

    pub fn supports_eih(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }

    pub fn aes_ecb_encrypt(self, key: &[u8], block: &[u8; 16]) -> Result<[u8; 16]> {
        let mut out = *block;
        match self {
            Self::Aes128Gcm => {
                let c = Aes128::new_from_slice(key).map_err(|e| MpError::Crypto(e.to_string()))?;
                c.encrypt_block((&mut out).into());
            }
            Self::Aes256Gcm => {
                let c = Aes256::new_from_slice(key).map_err(|e| MpError::Crypto(e.to_string()))?;
                c.encrypt_block((&mut out).into());
            }
            Self::ChaCha20Poly1305 => {
                return Err(MpError::Unsupported(
                    "EIH / AES-ECB is only supported for AES SIP022 methods".into(),
                ));
            }
        }
        Ok(out)
    }

    pub fn aes_ecb_decrypt(self, key: &[u8], block: &[u8; 16]) -> Result<[u8; 16]> {
        let mut out = *block;
        match self {
            Self::Aes128Gcm => {
                let c = Aes128::new_from_slice(key).map_err(|e| MpError::Crypto(e.to_string()))?;
                c.decrypt_block((&mut out).into());
            }
            Self::Aes256Gcm => {
                let c = Aes256::new_from_slice(key).map_err(|e| MpError::Crypto(e.to_string()))?;
                c.decrypt_block((&mut out).into());
            }
            Self::ChaCha20Poly1305 => {
                return Err(MpError::Unsupported(
                    "EIH / AES-ECB is only supported for AES SIP022 methods".into(),
                ));
            }
        }
        Ok(out)
    }
}

/// Decode a single base64-encoded (or raw) PSK and verify length.
pub fn parse_psk(key: &str, expected_len: usize) -> Result<Vec<u8>> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key.trim())
        .unwrap_or_else(|_| key.as_bytes().to_vec());
    if raw.len() != expected_len {
        return Err(MpError::Config(format!(
            "SIP022 PSK length mismatch: expected {expected_len}, got {}",
            raw.len()
        )));
    }
    Ok(raw)
}

/// Parse colon-separated PSK chain (e.g. `"server_psk:user_psk"` for EIH multi-user).
pub fn parse_psk_list(password: &str, expected_len: usize) -> Result<Vec<Vec<u8>>> {
    password
        .split(':')
        .map(|part| parse_psk(part, expected_len))
        .collect()
}

/// BLAKE3 derive_key for SIP022 session/identity subkeys.
pub fn derive_subkey(context: &str, psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let derived = blake3::derive_key(context, &material);
    derived[..out_len].to_vec()
}

pub fn derive_session_subkey(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    derive_subkey(CONTEXT_SESSION_SUBKEY, psk, salt, out_len)
}

pub fn derive_identity_subkey(psk: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    derive_subkey(CONTEXT_IDENTITY_SUBKEY, psk, salt, out_len)
}

/// User PSK hash for SIP022 EIH: `BLAKE3(user_psk)[0..16]`.
pub fn derive_user_psk_hash(user_psk: &[u8]) -> [u8; 16] {
    let hash = blake3::hash(user_psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Encrypt a SIP022 UDP packet (AES-GCM separate-header or XChaCha20-Poly1305).
pub fn encrypt_ss2022_udp_packet(
    method: Ss2022Method,
    psk: &[u8],
    session_id: u64,
    packet_id: u64,
    header_type: u8,
    dest: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut body = BytesMut::with_capacity(64 + payload.len());
    body.put_u8(header_type);
    body.put_u64(unix_now());
    if header_type == HEADER_TYPE_SERVER {
        body.put_u64(session_id); // client_session_id
    }
    body.put_u16(0); // padding_len
    dest.write_socks5(&mut body)?;
    body.put_slice(payload);

    match method {
        Ss2022Method::Aes128Gcm | Ss2022Method::Aes256Gcm => {
            // Separate header: 16-byte [session_id(8B) || packet_id(8B)] encrypted with AES-ECB(psk)
            let mut sep = [0u8; 16];
            sep[..8].copy_from_slice(&session_id.to_be_bytes());
            sep[8..16].copy_from_slice(&packet_id.to_be_bytes());
            let enc_sep = method.aes_ecb_encrypt(psk, &sep)?;

            let session_key = derive_session_subkey(psk, &sep[..8], method.key_salt_len());
            let aead = AeadCipher::new(method.aead_alg(), &session_key)?;
            // 12-byte nonce = sep[4..16]
            let nonce = &sep[4..16];
            let mut ct = body.to_vec();
            aead.encrypt_in_place(nonce, &[], &mut ct)?;

            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&enc_sep);
            out.extend_from_slice(&ct);
            Ok(out)
        }
        Ss2022Method::ChaCha20Poly1305 => {
            // 24-byte random nonce + XChaCha20-Poly1305(psk, [session_id || packet_id || body])
            let nonce = random_bytes(24);
            let aead = AeadCipher::new(AeadAlgorithm::XChaCha20Poly1305, psk)?;
            let mut plain = BytesMut::with_capacity(16 + body.len());
            plain.put_u64(session_id);
            plain.put_u64(packet_id);
            plain.put_slice(&body);
            let mut ct = plain.to_vec();
            aead.encrypt_in_place(&nonce, &[], &mut ct)?;
            let mut out = Vec::with_capacity(24 + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Decrypt a SIP022 UDP packet, returning `(session_id, packet_id, dest, payload)`.
pub fn decrypt_ss2022_udp_packet(
    method: Ss2022Method,
    psk: &[u8],
    expected_header_type: u8,
    packet: &[u8],
) -> Result<(u64, u64, Destination, Vec<u8>)> {
    let (session_id, packet_id, body) = match method {
        Ss2022Method::Aes128Gcm | Ss2022Method::Aes256Gcm => {
            if packet.len() < 16 + AEAD_TAG_SIZE + 12 {
                return Err(MpError::Protocol("SIP022 AES UDP packet too short".into()));
            }
            let mut enc_sep = [0u8; 16];
            enc_sep.copy_from_slice(&packet[..16]);
            let sep = method.aes_ecb_decrypt(psk, &enc_sep)?;
            let session_id = u64::from_be_bytes(sep[..8].try_into().unwrap());
            let packet_id = u64::from_be_bytes(sep[8..16].try_into().unwrap());
            let session_key = derive_session_subkey(psk, &sep[..8], method.key_salt_len());
            let aead = AeadCipher::new(method.aead_alg(), &session_key)?;
            let mut body = packet[16..].to_vec();
            aead.decrypt_in_place(&sep[4..16], &[], &mut body)?;
            (session_id, packet_id, body)
        }
        Ss2022Method::ChaCha20Poly1305 => {
            if packet.len() < 24 + AEAD_TAG_SIZE + 28 {
                return Err(MpError::Protocol(
                    "SIP022 ChaCha UDP packet too short".into(),
                ));
            }
            let nonce = &packet[..24];
            let aead = AeadCipher::new(AeadAlgorithm::XChaCha20Poly1305, psk)?;
            let mut plain = packet[24..].to_vec();
            aead.decrypt_in_place(nonce, &[], &mut plain)?;
            let session_id = u64::from_be_bytes(plain[..8].try_into().unwrap());
            let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
            (session_id, packet_id, plain[16..].to_vec())
        }
    };

    if body.len() < 11 {
        return Err(MpError::Protocol("SIP022 UDP body too short".into()));
    }
    if body[0] != expected_header_type {
        return Err(MpError::Protocol("SIP022 UDP header type mismatch".into()));
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().unwrap()) as i64;
    if (unix_now() as i64 - ts).abs() > TIMESTAMP_TOLERANCE_SECS {
        return Err(MpError::Auth("SIP022 UDP timestamp out of range".into()));
    }
    let mut pos = 9usize;
    if expected_header_type == HEADER_TYPE_SERVER {
        if body.len() < pos + 8 {
            return Err(MpError::Protocol(
                "SIP022 UDP missing client session id".into(),
            ));
        }
        pos += 8;
    }
    let pad_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + pad_len;
    if pos >= body.len() {
        return Err(MpError::Protocol(
            "SIP022 UDP truncated before address".into(),
        ));
    }
    let (addr, consumed) = Address::parse_socks5_slice(&body[pos..])?;
    pos += consumed;
    if pos + 2 > body.len() {
        return Err(MpError::Protocol("SIP022 UDP truncated port".into()));
    }
    let port = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    let payload = body[pos..].to_vec();
    Ok((session_id, packet_id, Destination::udp(addr, port), payload))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Ss2022ClientEntry {
    pub password: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Ss2022InboundSettings {
    pub method: String,
    pub password: String,
    pub clients: Vec<Ss2022ClientEntry>,
    pub network: Option<String>,
    pub email: Option<String>,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Ss2022ServerEntry {
    pub address: String,
    pub port: u16,
    pub method: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Ss2022OutboundSettings {
    pub servers: Vec<Ss2022ServerEntry>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub password: Option<String>,
}

struct Ss2022UserRecord {
    psk: Vec<u8>,
    user: User,
}

/// Shadowsocks 2022 (SIP022) Inbound Handler (single-user & multi-user EIH).
pub struct Shadowsocks2022Inbound {
    tag: String,
    bind_addr: SocketAddr,
    method: Ss2022Method,
    server_psk: Vec<u8>,
    /// Multi-user EIH map: `BLAKE3(user_psk)[0..16] -> Ss2022UserRecord`.
    users_by_hash: Arc<HashMap<[u8; 16], Ss2022UserRecord>>,
    default_user: User,
    stream_settings: Option<StreamSettings>,
    anti_replay: Arc<AntiReplayFilter>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Shadowsocks2022Inbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: Ss2022InboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid ss2022 inbound settings: {e}")))?;
        let method = Ss2022Method::parse(&settings.method)?;
        let server_psk = parse_psk(&settings.password, method.key_salt_len())?;
        let mut users_by_hash = HashMap::new();
        for c in &settings.clients {
            let upsk = parse_psk(&c.password, method.key_salt_len())?;
            let hash = derive_user_psk_hash(&upsk);
            users_by_hash.insert(
                hash,
                Ss2022UserRecord {
                    psk: upsk,
                    user: User {
                        email: c.email.clone(),
                        level: c.level,
                    },
                },
            );
        }
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "ss2022-in".into()),
            bind_addr,
            method,
            server_psk,
            users_by_hash: Arc::new(users_by_hash),
            default_user: User {
                email: settings.email.unwrap_or_default(),
                level: settings.level,
            },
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
impl InboundHandler for Shadowsocks2022Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "shadowsocks-2022"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let method = self.method;
        let server_psk = self.server_psk.clone();
        let users = self.users_by_hash.clone();
        let default_user = self.default_user.clone();
        let anti_replay = self.anti_replay.clone();

        let handle = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let sp = server_psk.clone();
                let umap = users.clone();
                let du = default_user.clone();
                let ar = anti_replay.clone();
                let tag_c = tag.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_ss2022_inbound(
                        stream, peer, &tag_c, method, &sp, &umap, du, &ar, disp,
                    )
                    .await
                    {
                        debug!("SS2022 inbound error from {peer}: {e}");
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
async fn handle_ss2022_inbound(
    mut stream: BoxedStream,
    peer: SocketAddr,
    tag: &str,
    method: Ss2022Method,
    server_psk: &[u8],
    users_by_hash: &HashMap<[u8; 16], Ss2022UserRecord>,
    default_user: User,
    anti_replay: &AntiReplayFilter,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let salt_len = method.key_salt_len();
    let mut client_salt = vec![0u8; salt_len];
    stream.read_exact(&mut client_salt).await?;

    if !anti_replay.check_and_insert(&client_salt) {
        return Err(MpError::Auth("SIP022 client salt replay detected".into()));
    }

    // If multi-user mode (users_by_hash non-empty), read 16-byte EIH and decrypt with identity subkey
    let (active_psk, active_user) = if !users_by_hash.is_empty() {
        let mut eih = [0u8; AES_BLOCK_SIZE];
        stream.read_exact(&mut eih).await?;
        let identity_subkey = derive_identity_subkey(server_psk, &client_salt, salt_len);
        let psk_hash = method.aes_ecb_decrypt(&identity_subkey, &eih)?;
        let rec = users_by_hash
            .get(&psk_hash)
            .ok_or_else(|| MpError::Auth("SIP022 EIH user not found".into()))?;
        (rec.psk.clone(), rec.user.clone())
    } else {
        (server_psk.to_vec(), default_user)
    };

    let req_session_key = derive_session_subkey(&active_psk, &client_salt, salt_len);
    let req_aead = AeadCipher::new(method.aead_alg(), &req_session_key)?;
    let mut req_nonce = [0u8; 12];

    // Fixed request header: 11 bytes plaintext + 16 bytes tag = 27 bytes
    let mut fixed_chunk = vec![0u8; 11 + AEAD_TAG_SIZE];
    stream.read_exact(&mut fixed_chunk).await?;
    req_aead.decrypt_in_place(&req_nonce, &[], &mut fixed_chunk)?;
    increment_nonce_le(&mut req_nonce);

    if fixed_chunk[0] != HEADER_TYPE_CLIENT {
        return Err(MpError::Protocol(
            "SIP022 invalid client header type".into(),
        ));
    }
    let ts = u64::from_be_bytes(fixed_chunk[1..9].try_into().unwrap()) as i64;
    if (unix_now() as i64 - ts).abs() > TIMESTAMP_TOLERANCE_SECS {
        return Err(MpError::Auth(
            "SIP022 timestamp outside +-30s window".into(),
        ));
    }
    let var_len = u16::from_be_bytes([fixed_chunk[9], fixed_chunk[10]]) as usize;
    if var_len == 0 {
        return Err(MpError::Protocol(
            "SIP022 zero variable header length".into(),
        ));
    }

    // Variable request header: var_len + 16 bytes tag
    let mut var_chunk = vec![0u8; var_len + AEAD_TAG_SIZE];
    stream.read_exact(&mut var_chunk).await?;
    req_aead.decrypt_in_place(&req_nonce, &[], &mut var_chunk)?;
    increment_nonce_le(&mut req_nonce);

    let (addr, consumed) = Address::parse_socks5_slice(&var_chunk)?;
    if consumed + 4 > var_chunk.len() {
        return Err(MpError::Protocol("SIP022 truncated variable header".into()));
    }
    let port = u16::from_be_bytes([var_chunk[consumed], var_chunk[consumed + 1]]);
    let pad_len = u16::from_be_bytes([var_chunk[consumed + 2], var_chunk[consumed + 3]]) as usize;
    let payload_start = consumed + 4 + pad_len;
    if payload_start > var_chunk.len() {
        return Err(MpError::Protocol("SIP022 invalid padding length".into()));
    }
    let early_data = var_chunk[payload_start..].to_vec();
    if pad_len == 0 && early_data.is_empty() {
        return Err(MpError::Protocol(
            "SIP022 requires non-zero padding when no early data is present".into(),
        ));
    }

    let dest = Destination::tcp(addr, port);
    let mut session = Session::new(tag, dest);
    session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
    session.inbound.user = Some(active_user);

    // Bridge AEAD stream <-> duplex for dispatcher
    let (mut local_side, remote_side) = tokio::io::duplex(64 * 1024);
    let dispatch_task =
        tokio::spawn(async move { dispatcher.dispatch(session, Box::new(remote_side)).await });

    let (mut sr, mut sw) = tokio::io::split(stream);
    let (mut lr, mut lw) = tokio::io::split(&mut local_side);

    let up = async move {
        if !early_data.is_empty() {
            lw.write_all(&early_data).await?;
            lw.flush().await?;
        }
        loop {
            let mut len_buf = vec![0u8; 2 + AEAD_TAG_SIZE];
            if sr.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            if req_aead
                .decrypt_in_place(&req_nonce, &[], &mut len_buf)
                .is_err()
            {
                break;
            }
            increment_nonce_le(&mut req_nonce);
            let plen = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
            if plen == 0 {
                break;
            }
            let mut body = vec![0u8; plen + AEAD_TAG_SIZE];
            if sr.read_exact(&mut body).await.is_err() {
                break;
            }
            if req_aead
                .decrypt_in_place(&req_nonce, &[], &mut body)
                .is_err()
            {
                break;
            }
            increment_nonce_le(&mut req_nonce);
            if lw.write_all(&body).await.is_err() {
                break;
            }
            let _ = lw.flush().await;
        }
        let _ = lw.shutdown().await;
        Ok::<(), MpError>(())
    };

    let down = async move {
        let mut resp_header_sent = false;
        let server_salt = random_bytes(salt_len);
        let resp_session_key = derive_session_subkey(&active_psk, &server_salt, salt_len);
        let resp_aead = AeadCipher::new(method.aead_alg(), &resp_session_key)?;
        let mut resp_nonce = [0u8; 12];

        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = lr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if !resp_header_sent {
                // SIP022 Response fixed header: [0x01][8B ts][salt_len client_salt][2B initial_payload_len]
                let mut fixed = BytesMut::with_capacity(1 + 8 + salt_len + 2);
                fixed.put_u8(HEADER_TYPE_SERVER);
                fixed.put_u64(unix_now());
                fixed.put_slice(&client_salt);
                fixed.put_u16(n as u16);
                let mut enc_fixed = fixed.to_vec();
                resp_aead.encrypt_in_place(&resp_nonce, &[], &mut enc_fixed)?;
                increment_nonce_le(&mut resp_nonce);

                let mut enc_first = buf[..n].to_vec();
                resp_aead.encrypt_in_place(&resp_nonce, &[], &mut enc_first)?;
                increment_nonce_le(&mut resp_nonce);

                let mut out =
                    Vec::with_capacity(server_salt.len() + enc_fixed.len() + enc_first.len());
                out.extend_from_slice(&server_salt);
                out.extend_from_slice(&enc_fixed);
                out.extend_from_slice(&enc_first);
                sw.write_all(&out).await?;
                sw.flush().await?;
                resp_header_sent = true;
            } else {
                let mut len_block = (n as u16).to_be_bytes().to_vec();
                resp_aead.encrypt_in_place(&resp_nonce, &[], &mut len_block)?;
                increment_nonce_le(&mut resp_nonce);
                let mut body = buf[..n].to_vec();
                resp_aead.encrypt_in_place(&resp_nonce, &[], &mut body)?;
                increment_nonce_le(&mut resp_nonce);
                sw.write_all(&len_block).await?;
                sw.write_all(&body).await?;
                sw.flush().await?;
            }
        }
        let _ = sw.shutdown().await;
        Ok::<(), MpError>(())
    };

    let _ = tokio::join!(up, down);
    let _ = dispatch_task.await;
    Ok(())
}

/// Shadowsocks 2022 (SIP022) Outbound Handler (single-user & multi-user EIH).
pub struct Shadowsocks2022Outbound {
    tag: String,
    server: Destination,
    method: Ss2022Method,
    psk_list: Vec<Vec<u8>>,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl Shadowsocks2022Outbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: Ss2022OutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid ss2022 outbound settings: {e}")))?;
        let (addr, port, method_s, password) = if let Some(srv) = settings.servers.first() {
            (
                srv.address.clone(),
                srv.port,
                srv.method.clone(),
                srv.password.clone(),
            )
        } else if let (Some(addr), Some(port), Some(method_s), Some(password)) = (
            settings.address,
            settings.port,
            settings.method,
            settings.password,
        ) {
            (addr, port, method_s, password)
        } else {
            return Err(MpError::Config(
                "ss2022 outbound requires 'servers' or 'address'+'port'+'method'+'password'".into(),
            ));
        };

        let method = Ss2022Method::parse(&method_s)?;
        let psk_list = parse_psk_list(&password, method.key_salt_len())?;
        if psk_list.is_empty() {
            return Err(MpError::Config(
                "ss2022 outbound requires at least one PSK".into(),
            ));
        }
        if psk_list.len() > 1 && !method.supports_eih() {
            return Err(MpError::Config(
                "multi-user EIH requires an AES SIP022 method".into(),
            ));
        }

        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "ss2022-out".into()),
            server: Destination::tcp(Address::parse(&addr), port),
            method,
            psk_list,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for Shadowsocks2022Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "shadowsocks-2022"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("ss2022 outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        let salt_len = self.method.key_salt_len();
        let client_salt = random_bytes(salt_len);
        let final_psk = self.psk_list.last().unwrap().clone();
        let req_session_key = derive_session_subkey(&final_psk, &client_salt, salt_len);
        let req_aead = AeadCipher::new(self.method.aead_alg(), &req_session_key)?;
        let mut req_nonce = [0u8; 12];

        // Build variable header: [SOCKS5 addr+port][2B pad_len][padding]
        let pad_len: usize = rand::thread_rng().gen_range(1..=64);
        let mut var_plain = BytesMut::with_capacity(64 + pad_len);
        target.write_socks5(&mut var_plain)?;
        var_plain.put_u16(pad_len as u16);
        var_plain.put_bytes(0, pad_len);

        // Build fixed header: [0x00][8B ts][2B var_len]
        let mut fixed_plain = BytesMut::with_capacity(11);
        fixed_plain.put_u8(HEADER_TYPE_CLIENT);
        fixed_plain.put_u64(unix_now());
        fixed_plain.put_u16(var_plain.len() as u16);

        let mut enc_fixed = fixed_plain.to_vec();
        req_aead.encrypt_in_place(&req_nonce, &[], &mut enc_fixed)?;
        increment_nonce_le(&mut req_nonce);

        let mut enc_var = var_plain.to_vec();
        req_aead.encrypt_in_place(&req_nonce, &[], &mut enc_var)?;
        increment_nonce_le(&mut req_nonce);

        let mut handshake = BytesMut::with_capacity(
            salt_len + (self.psk_list.len() - 1) * AES_BLOCK_SIZE + enc_fixed.len() + enc_var.len(),
        );
        handshake.put_slice(&client_salt);
        // Write EIH blocks for multi-user chain
        for i in 0..(self.psk_list.len() - 1) {
            let id_subkey = derive_identity_subkey(&self.psk_list[i], &client_salt, salt_len);
            let next_hash = derive_user_psk_hash(&self.psk_list[i + 1]);
            let eih = self.method.aes_ecb_encrypt(&id_subkey, &next_hash)?;
            handshake.put_slice(&eih);
        }
        handshake.put_slice(&enc_fixed);
        handshake.put_slice(&enc_var);
        remote.write_all(&handshake).await?;
        remote.flush().await?;

        let (mut rr, mut rw) = tokio::io::split(remote);
        let (mut sr, mut sw) = tokio::io::split(stream);
        let method = self.method;

        let up = async move {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = sr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let mut len_block = (n as u16).to_be_bytes().to_vec();
                req_aead.encrypt_in_place(&req_nonce, &[], &mut len_block)?;
                increment_nonce_le(&mut req_nonce);
                let mut body = buf[..n].to_vec();
                req_aead.encrypt_in_place(&req_nonce, &[], &mut body)?;
                increment_nonce_le(&mut req_nonce);
                rw.write_all(&len_block).await?;
                rw.write_all(&body).await?;
                rw.flush().await?;
            }
            let _ = rw.shutdown().await;
            Ok::<(), MpError>(())
        };

        let down = async move {
            // Read server salt + encrypted fixed response header
            let mut server_salt = vec![0u8; salt_len];
            if rr.read_exact(&mut server_salt).await.is_err() {
                let _ = sw.shutdown().await;
                return Ok(());
            }
            let resp_key = derive_session_subkey(&final_psk, &server_salt, salt_len);
            let resp_aead = AeadCipher::new(method.aead_alg(), &resp_key)?;
            let mut resp_nonce = [0u8; 12];

            let fixed_plain_len = 1 + 8 + salt_len + 2;
            let mut enc_fixed = vec![0u8; fixed_plain_len + AEAD_TAG_SIZE];
            rr.read_exact(&mut enc_fixed).await?;
            resp_aead.decrypt_in_place(&resp_nonce, &[], &mut enc_fixed)?;
            increment_nonce_le(&mut resp_nonce);

            if enc_fixed[0] != HEADER_TYPE_SERVER {
                return Err(MpError::Protocol("SIP022 bad server header type".into()));
            }
            let ts = u64::from_be_bytes(enc_fixed[1..9].try_into().unwrap()) as i64;
            if (unix_now() as i64 - ts).abs() > TIMESTAMP_TOLERANCE_SECS {
                return Err(MpError::Auth("SIP022 server timestamp out of range".into()));
            }
            if &enc_fixed[9..9 + salt_len] != client_salt.as_slice() {
                return Err(MpError::Auth(
                    "SIP022 server echoed wrong client salt".into(),
                ));
            }
            let first_len =
                u16::from_be_bytes([enc_fixed[9 + salt_len], enc_fixed[10 + salt_len]]) as usize;
            if first_len > 0 {
                let mut first_body = vec![0u8; first_len + AEAD_TAG_SIZE];
                rr.read_exact(&mut first_body).await?;
                resp_aead.decrypt_in_place(&resp_nonce, &[], &mut first_body)?;
                increment_nonce_le(&mut resp_nonce);
                sw.write_all(&first_body).await?;
                sw.flush().await?;
            }

            loop {
                let mut len_buf = vec![0u8; 2 + AEAD_TAG_SIZE];
                if rr.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                resp_aead.decrypt_in_place(&resp_nonce, &[], &mut len_buf)?;
                increment_nonce_le(&mut resp_nonce);
                let plen = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
                if plen == 0 {
                    break;
                }
                let mut body = vec![0u8; plen + AEAD_TAG_SIZE];
                rr.read_exact(&mut body).await?;
                resp_aead.decrypt_in_place(&resp_nonce, &[], &mut body)?;
                increment_nonce_le(&mut resp_nonce);
                sw.write_all(&body).await?;
                sw.flush().await?;
            }
            let _ = sw.shutdown().await;
            Ok::<(), MpError>(())
        };

        let _ = tokio::join!(up, down);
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
            let user = session
                .inbound
                .user
                .as_ref()
                .map(|u| u.email.as_str())
                .unwrap_or("");
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(
                    format!("ss2022:{user}:{tgt}:{}", String::from_utf8_lossy(&buf[..n]))
                        .as_bytes(),
                )
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn ss2022_single_user_aes128_and_aes256_loopback() {
        for (method, key_len) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
            ("2022-blake3-chacha20-poly1305", 32usize),
        ] {
            let psk = base64::engine::general_purpose::STANDARD.encode(random_bytes(key_len));
            let in_cfg = InboundConfig {
                listen: Some("127.0.0.1".into()),
                port: Some(PortSpec::Single(0)),
                protocol: "shadowsocks".into(),
                settings: serde_json::json!({
                    "method": method,
                    "password": psk,
                    "email": "solo@ss2022"
                }),
                tag: Some("ss2022-in".into()),
                ..Default::default()
            };
            let inbound = Shadowsocks2022Inbound::from_config(&in_cfg).unwrap();
            inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
            let addr = inbound.local_addr().unwrap();

            let out_cfg = OutboundConfig {
                protocol: "shadowsocks".into(),
                tag: Some("ss2022-out".into()),
                settings: serde_json::json!({
                    "servers": [{
                        "address": "127.0.0.1",
                        "port": addr.port(),
                        "method": method,
                        "password": psk
                    }]
                }),
                ..Default::default()
            };
            let outbound = Shadowsocks2022Outbound::from_config(&out_cfg).unwrap();

            let (mut client, server) = tokio::io::duplex(2048);
            let session = Session::new("t", Destination::tcp(Address::parse("sip022.org"), 443));
            let ob_task =
                tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });
            client.write_all(b"sip022-hello").await.unwrap();
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            ob_task.await.unwrap().unwrap();
            assert_eq!(resp, b"ss2022:solo@ss2022:sip022.org:443:sip022-hello");
            inbound.stop().await.unwrap();
        }
    }

    #[tokio::test]
    async fn ss2022_multi_user_eih_loopback() {
        let server_psk = base64::engine::general_purpose::STANDARD.encode(random_bytes(16));
        let user_psk = base64::engine::general_purpose::STANDARD.encode(random_bytes(16));

        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "shadowsocks".into(),
            settings: serde_json::json!({
                "method": "2022-blake3-aes-128-gcm",
                "password": server_psk,
                "clients": [{
                    "password": user_psk,
                    "email": "eih-user@test"
                }]
            }),
            tag: Some("ss2022-eih".into()),
            ..Default::default()
        };
        let inbound = Shadowsocks2022Inbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "shadowsocks".into(),
            tag: Some("ss2022-out".into()),
            settings: serde_json::json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "method": "2022-blake3-aes-128-gcm",
                    "password": format!("{server_psk}:{user_psk}")
                }]
            }),
            ..Default::default()
        };
        let outbound = Shadowsocks2022Outbound::from_config(&out_cfg).unwrap();

        let (mut client, server) = tokio::io::duplex(2048);
        let session = Session::new("t", Destination::tcp(Address::parse("eih.test"), 8443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });
        client.write_all(b"multi-user-eih").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"ss2022:eih-user@test:eih.test:8443:multi-user-eih");
        inbound.stop().await.unwrap();
    }

    #[test]
    fn ss2022_udp_roundtrip() {
        for (method, key_len) in [
            (Ss2022Method::Aes128Gcm, 16usize),
            (Ss2022Method::Aes256Gcm, 32usize),
            (Ss2022Method::ChaCha20Poly1305, 32usize),
        ] {
            let psk = random_bytes(key_len);
            let dst = Destination::udp(Address::parse("1.1.1.1"), 53);
            let enc = encrypt_ss2022_udp_packet(
                method,
                &psk,
                0x1122334455667788,
                42,
                HEADER_TYPE_CLIENT,
                &dst,
                b"ss2022-udp",
            )
            .unwrap();
            let (sid, pid, dec_dst, payload) =
                decrypt_ss2022_udp_packet(method, &psk, HEADER_TYPE_CLIENT, &enc).unwrap();
            assert_eq!(sid, 0x1122334455667788);
            assert_eq!(pid, 42);
            assert_eq!(dec_dst, dst);
            assert_eq!(payload, b"ss2022-udp");
        }
    }
}

//! VMess AEAD Inbound & Outbound (`vmess`)
//! Exact Xray-core VMess AEAD wire format (`proxy/vmess/encoding` & `proxy/vmess/aead`):
//! - Recursive HMAC-SHA256 KDF
//! - AuthID (`AES-128-ECB(KDF16(cmd_key, "AES Auth ID Encryption"), [8B unix_ts][4B rand][4B CRC32])`)
//! - AEAD-encrypted request header length & payload (`AES-128-GCM`, AAD = `auth_id`)
//! - AEAD-encrypted response header length & payload
//! - Data chunk framing: `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`,
//!   SHAKE-128 length masking, global padding, and AuthID anti-replay.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use md5::{Digest as Md5Digest, Md5};
use mp_common::crypto::{random_bytes, AeadAlgorithm, AeadCipher, AntiReplayFilter, Shake128Mask};
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, InboundHandler, MpError, Network,
    OutboundHandler, Result, Session, User, XrayUuid,
};
use mp_config::schema::{InboundConfig, OutboundConfig, StreamSettings};
use mp_transport::{TransportDialer, TransportListener};
use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::util::resolve_inbound_bind_addr;

const VMESS_VERSION: u8 = 1;
const VMESS_CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID_ENC_KEY: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

const MAX_CHUNK_PAYLOAD: usize = 16 * 1024;

/// VMess body security cipher types (exact Xray wire IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VmessSecurity {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
    None = 5,
    Zero = 6,
}

impl VmessSecurity {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            other => Err(MpError::Unsupported(format!(
                "unsupported VMess security: '{other}'"
            ))),
        }
    }

    pub fn from_wire(b: u8) -> Result<Self> {
        match b {
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::ChaCha20Poly1305),
            5 => Ok(Self::None),
            6 => Ok(Self::Zero),
            other => Err(MpError::Protocol(format!(
                "unsupported VMess wire security type: {other}"
            ))),
        }
    }
}

/// Compute VMess 16-byte `CmdKey = MD5(uuid_bytes || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
pub fn vmess_cmd_key(uuid: &XrayUuid) -> [u8; 16] {
    let mut hasher = Md5::new();
    Md5Digest::update(&mut hasher, uuid.as_bytes());
    Md5Digest::update(&mut hasher, VMESS_CMD_KEY_SALT);
    hasher.finalize().into()
}

/// Recursive HMAC-SHA256 KDF matching Xray-core's `proxy/vmess/aead/kdf.go` byte-for-byte.
/// Base layer: `HMAC(SHA256, "VMess AEAD KDF", msg)`.
/// Each `path` element wraps the previous hash/HMAC as the inner hash function `H` of a new
/// 64-byte-block HMAC with key `path[i]`.
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_layer(layers: &[&[u8]], data: &[u8]) -> [u8; 32] {
        if layers.is_empty() {
            return Sha256::digest(data).into();
        }
        let (&hmac_key, inner_layers) = layers.split_last().unwrap();
        let mut key_block = [0u8; 64];
        if hmac_key.len() > 64 {
            let hashed = eval_layer(inner_layers, hmac_key);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..hmac_key.len()].copy_from_slice(hmac_key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }
        let mut inner_in = Vec::with_capacity(64 + data.len());
        inner_in.extend_from_slice(&ipad);
        inner_in.extend_from_slice(data);
        let inner_digest = eval_layer(inner_layers, &inner_in);

        let mut outer_in = Vec::with_capacity(64 + 32);
        outer_in.extend_from_slice(&opad);
        outer_in.extend_from_slice(&inner_digest);
        eval_layer(inner_layers, &outer_in)
    }

    let mut layers = Vec::with_capacity(1 + path.len());
    layers.push(KDF_SALT_VMESS_AEAD_KDF);
    layers.extend_from_slice(path);
    eval_layer(&layers, key)
}

pub fn vmess_kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// FNV-1a 32-bit hash used for VMess header checksum.
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Generate 32-byte ChaCha20-Poly1305 key from 16-byte VMess body key (`MD5(k) || MD5(MD5(k))`).
pub fn generate_chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let first: [u8; 16] = Md5::digest(key16).into();
    let second: [u8; 16] = Md5::digest(first).into();
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

/// Create 16-byte VMess AEAD AuthID: `AES-128-ECB(KDF16(cmd_key, "AES Auth ID Encryption"), [8B ts][4B rand][4B CRC32])`.
pub fn create_auth_id(cmd_key: &[u8; 16], unix_ts: i64) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&unix_ts.to_be_bytes());
    let rand4 = random_bytes(4);
    plain[8..12].copy_from_slice(&rand4);
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let enc_key = vmess_kdf16(cmd_key, &[KDF_SALT_AUTH_ID_ENC_KEY]);
    let cipher = Aes128::new_from_slice(&enc_key).unwrap();
    cipher.encrypt_block((&mut plain).into());
    plain
}

/// Try to decode a 16-byte AuthID with `cmd_key`, returning `Some(unix_ts)` if CRC32 matches.
pub fn verify_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<i64> {
    let enc_key = vmess_kdf16(cmd_key, &[KDF_SALT_AUTH_ID_ENC_KEY]);
    let cipher = Aes128::new_from_slice(&enc_key).unwrap();
    let mut block = *auth_id;
    cipher.decrypt_block((&mut block).into());

    let expected_crc = crc32fast::hash(&block[..12]);
    let got_crc = u32::from_be_bytes(block[12..16].try_into().unwrap());
    if expected_crc != got_crc {
        return None;
    }
    let ts = i64::from_be_bytes(block[..8].try_into().unwrap());
    Some(ts)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Seal a VMess AEAD request header: `[16B auth_id][18B enc_len][8B conn_nonce][enc_payload]`.
pub fn seal_vmess_aead_header(cmd_key: &[u8; 16], header_plain: &[u8]) -> Result<Vec<u8>> {
    let auth_id = create_auth_id(cmd_key, unix_now());
    let conn_nonce = random_bytes(8);

    let len_key = vmess_kdf16(cmd_key, &[KDF_SALT_HEADER_LEN_KEY, &auth_id, &conn_nonce]);
    let len_iv = &vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_IV, &auth_id, &conn_nonce])[..12];
    let len_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &len_key)?;
    let mut enc_len = (header_plain.len() as u16).to_be_bytes().to_vec();
    len_aead.encrypt_in_place(len_iv, &auth_id, &mut enc_len)?;

    let body_key = vmess_kdf16(cmd_key, &[KDF_SALT_HEADER_KEY, &auth_id, &conn_nonce]);
    let body_iv = &vmess_kdf(cmd_key, &[KDF_SALT_HEADER_IV, &auth_id, &conn_nonce])[..12];
    let body_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &body_key)?;
    let mut enc_body = header_plain.to_vec();
    body_aead.encrypt_in_place(body_iv, &auth_id, &mut enc_body)?;

    let mut out = Vec::with_capacity(16 + 18 + 8 + enc_body.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&enc_body);
    Ok(out)
}

/// Open a VMess AEAD request header after `auth_id` has been read and matched to `cmd_key`.
pub async fn open_vmess_aead_header<R: AsyncRead + Unpin>(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    reader: &mut R,
) -> Result<Vec<u8>> {
    let mut enc_len = vec![0u8; 18];
    reader.read_exact(&mut enc_len).await?;
    let mut conn_nonce = [0u8; 8];
    reader.read_exact(&mut conn_nonce).await?;

    let len_key = vmess_kdf16(cmd_key, &[KDF_SALT_HEADER_LEN_KEY, auth_id, &conn_nonce]);
    let len_iv = &vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_IV, auth_id, &conn_nonce])[..12];
    let len_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &len_key)?;
    len_aead.decrypt_in_place(len_iv, auth_id, &mut enc_len)?;
    let payload_len = u16::from_be_bytes([enc_len[0], enc_len[1]]) as usize;

    let mut enc_body = vec![0u8; payload_len + 16];
    reader.read_exact(&mut enc_body).await?;
    let body_key = vmess_kdf16(cmd_key, &[KDF_SALT_HEADER_KEY, auth_id, &conn_nonce]);
    let body_iv = &vmess_kdf(cmd_key, &[KDF_SALT_HEADER_IV, auth_id, &conn_nonce])[..12];
    let body_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &body_key)?;
    body_aead.decrypt_in_place(body_iv, auth_id, &mut enc_body)?;
    Ok(enc_body)
}

/// Seal a VMess AEAD response header (4 bytes: `[resp_v, opt, 0, 0]`).
pub fn seal_vmess_response_header(
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    resp_v: u8,
) -> Result<Vec<u8>> {
    let plain = [resp_v, 0x00, 0x00, 0x00];
    let len_key = vmess_kdf16(resp_key, &[KDF_SALT_RESP_LEN_KEY]);
    let len_iv = &vmess_kdf(resp_iv, &[KDF_SALT_RESP_LEN_IV])[..12];
    let len_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &len_key)?;
    let mut enc_len = (plain.len() as u16).to_be_bytes().to_vec();
    len_aead.encrypt_in_place(len_iv, &[], &mut enc_len)?;

    let body_key = vmess_kdf16(resp_key, &[KDF_SALT_RESP_KEY]);
    let body_iv = &vmess_kdf(resp_iv, &[KDF_SALT_RESP_IV])[..12];
    let body_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &body_key)?;
    let mut enc_body = plain.to_vec();
    body_aead.encrypt_in_place(body_iv, &[], &mut enc_body)?;

    let mut out = Vec::with_capacity(enc_len.len() + enc_body.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_body);
    Ok(out)
}

/// Open a VMess AEAD response header and verify `expected_resp_v`.
pub async fn open_vmess_response_header<R: AsyncRead + Unpin>(
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    expected_resp_v: u8,
    reader: &mut R,
) -> Result<()> {
    let mut enc_len = vec![0u8; 18];
    reader.read_exact(&mut enc_len).await?;
    let len_key = vmess_kdf16(resp_key, &[KDF_SALT_RESP_LEN_KEY]);
    let len_iv = &vmess_kdf(resp_iv, &[KDF_SALT_RESP_LEN_IV])[..12];
    let len_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &len_key)?;
    len_aead.decrypt_in_place(len_iv, &[], &mut enc_len)?;
    let rlen = u16::from_be_bytes([enc_len[0], enc_len[1]]) as usize;

    let mut enc_body = vec![0u8; rlen + 16];
    reader.read_exact(&mut enc_body).await?;
    let body_key = vmess_kdf16(resp_key, &[KDF_SALT_RESP_KEY]);
    let body_iv = &vmess_kdf(resp_iv, &[KDF_SALT_RESP_IV])[..12];
    let body_aead = AeadCipher::new(AeadAlgorithm::Aes128Gcm, &body_key)?;
    body_aead.decrypt_in_place(body_iv, &[], &mut enc_body)?;
    if enc_body.len() < 4 || enc_body[0] != expected_resp_v {
        return Err(MpError::Protocol(
            "VMess response header verification failed".into(),
        ));
    }
    Ok(())
}

/// Build VMess chunk cipher & nonce generator state.
struct VmessChunkCodec {
    security: VmessSecurity,
    aead: Option<AeadCipher>,
    iv: [u8; 16],
    count: u16,
    mask: Option<Shake128Mask>,
    global_padding: bool,
}

impl VmessChunkCodec {
    fn new(security: VmessSecurity, key: &[u8; 16], iv: &[u8; 16], opt: u8) -> Result<Self> {
        let aead = match security {
            VmessSecurity::Aes128Gcm => Some(AeadCipher::new(AeadAlgorithm::Aes128Gcm, key)?),
            VmessSecurity::ChaCha20Poly1305 => {
                let k32 = generate_chacha20_key(key);
                Some(AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &k32)?)
            }
            VmessSecurity::None | VmessSecurity::Zero => None,
        };
        let masking = (opt & OPT_CHUNK_MASKING) != 0;
        let global_padding = (opt & OPT_GLOBAL_PADDING) != 0 && masking;
        let mask = if masking {
            Some(Shake128Mask::new(iv))
        } else {
            None
        };
        Ok(Self {
            security,
            aead,
            iv: *iv,
            count: 0,
            mask,
            global_padding,
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        nonce[2..12].copy_from_slice(&self.iv[2..12]);
        self.count = self.count.wrapping_add(1);
        nonce
    }

    async fn write_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
    ) -> Result<()> {
        if self.security == VmessSecurity::Zero {
            if !payload.is_empty() {
                writer.write_all(payload).await?;
                writer.flush().await?;
            }
            return Ok(());
        }

        let pad_len = if self.global_padding {
            (self.mask.as_mut().unwrap().next_u16() % 64) as usize
        } else {
            0
        };

        let mut body = payload.to_vec();
        if self.aead.is_some() {
            let nonce = self.next_nonce();
            self.aead
                .as_ref()
                .unwrap()
                .encrypt_in_place(&nonce, &[], &mut body)?;
        }
        let wire_size = (body.len() + pad_len) as u16;
        let encoded_size = match self.mask.as_mut() {
            Some(m) => m.next_u16() ^ wire_size,
            None => wire_size,
        };

        let mut frame = Vec::with_capacity(2 + body.len() + pad_len);
        frame.extend_from_slice(&encoded_size.to_be_bytes());
        frame.extend_from_slice(&body);
        if pad_len > 0 {
            frame.extend_from_slice(&random_bytes(pad_len));
        }
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn write_eof<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> Result<()> {
        if self.security == VmessSecurity::Zero {
            return Ok(());
        }
        let pad_len = if self.global_padding {
            (self.mask.as_mut().unwrap().next_u16() % 64) as usize
        } else {
            0
        };
        let wire_size = (if self.aead.is_some() { 16 } else { 0 } + pad_len) as u16;
        let encoded_size = match self.mask.as_mut() {
            Some(m) => m.next_u16() ^ wire_size,
            None => wire_size,
        };
        let mut frame = Vec::with_capacity(2 + wire_size as usize);
        frame.extend_from_slice(&encoded_size.to_be_bytes());
        if self.aead.is_some() {
            let nonce = self.next_nonce();
            let mut empty = Vec::new();
            self.aead
                .as_ref()
                .unwrap()
                .encrypt_in_place(&nonce, &[], &mut empty)?;
            frame.extend_from_slice(&empty);
        }
        if pad_len > 0 {
            frame.extend_from_slice(&random_bytes(pad_len));
        }
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn read_chunk<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>> {
        if self.security == VmessSecurity::Zero {
            let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.truncate(n);
            return Ok(Some(buf));
        }

        let mut size_buf = [0u8; 2];
        match reader.read_exact(&mut size_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(MpError::Io(e)),
        }
        let pad_len = if self.global_padding {
            (self.mask.as_mut().unwrap().next_u16() % 64) as usize
        } else {
            0
        };
        let raw_size = u16::from_be_bytes(size_buf);
        let wire_size = match self.mask.as_mut() {
            Some(m) => (m.next_u16() ^ raw_size) as usize,
            None => raw_size as usize,
        };

        if wire_size < pad_len {
            return Err(MpError::Protocol("VMess chunk smaller than padding".into()));
        }
        let mut raw_body = vec![0u8; wire_size];
        reader.read_exact(&mut raw_body).await?;
        raw_body.truncate(wire_size - pad_len);

        if self.aead.is_some() {
            if raw_body.len() < 16 {
                return Err(MpError::Protocol(
                    "VMess AEAD chunk shorter than tag".into(),
                ));
            }
            let nonce = self.next_nonce();
            let aead = self.aead.as_ref().unwrap();
            if raw_body.len() == 16 {
                // EOF marker chunk
                let _ = aead.decrypt_in_place(&nonce, &[], &mut raw_body);
                return Ok(None);
            }
            aead.decrypt_in_place(&nonce, &[], &mut raw_body)?;
            Ok(Some(raw_body))
        } else if raw_body.is_empty() {
            Ok(None)
        } else {
            Ok(Some(raw_body))
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VmessClientConfig {
    pub id: String,
    pub email: String,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VmessInboundSettings {
    pub clients: Vec<VmessClientConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VmessOutboundUser {
    pub id: String,
    pub security: Option<String>,
    pub level: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VmessVnextEntry {
    pub address: String,
    pub port: u16,
    pub users: Vec<VmessOutboundUser>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VmessOutboundSettings {
    pub vnext: Vec<VmessVnextEntry>,
}

struct VmessUserEntry {
    cmd_key: [u8; 16],
    user: User,
}

/// VMess AEAD Inbound Handler.
pub struct VmessInbound {
    tag: String,
    bind_addr: SocketAddr,
    users: Arc<Vec<VmessUserEntry>>,
    stream_settings: Option<StreamSettings>,
    anti_replay: Arc<AntiReplayFilter>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl VmessInbound {
    pub fn from_config(cfg: &InboundConfig) -> Result<Self> {
        let settings: VmessInboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid vmess inbound settings: {e}")))?;
        let mut users = Vec::with_capacity(settings.clients.len());
        for c in &settings.clients {
            let uuid = XrayUuid::parse(&c.id)?;
            users.push(VmessUserEntry {
                cmd_key: vmess_cmd_key(&uuid),
                user: User {
                    email: c.email.clone(),
                    level: c.level,
                },
            });
        }
        let bind_addr = resolve_inbound_bind_addr(cfg)?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "vmess-in".into()),
            bind_addr,
            users: Arc::new(users),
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
impl InboundHandler for VmessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "vmess"
    }

    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let listener =
            TransportListener::bind(self.bind_addr, self.stream_settings.clone()).await?;
        let local = listener.local_addr()?;
        *self.bound_addr.lock() = Some(local);

        let tag = self.tag.clone();
        let users = self.users.clone();
        let anti_replay = self.anti_replay.clone();

        let handle = tokio::spawn(async move {
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let disp = dispatcher.clone();
                let users_c = users.clone();
                let ar_c = anti_replay.clone();
                let tag_c = tag.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_vmess_inbound(stream, peer, &tag_c, &users_c, &ar_c, disp).await
                    {
                        debug!("VMess inbound error from {peer}: {e}");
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

async fn handle_vmess_inbound(
    mut stream: BoxedStream,
    peer: SocketAddr,
    tag: &str,
    users: &[VmessUserEntry],
    anti_replay: &AntiReplayFilter,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let mut auth_id = [0u8; 16];
    stream.read_exact(&mut auth_id).await?;

    let now = unix_now();
    let matched = users.iter().find_map(|u| {
        let ts = verify_auth_id(&u.cmd_key, &auth_id)?;
        if (now - ts).abs() <= 120 {
            Some(u)
        } else {
            None
        }
    });
    let entry = matched.ok_or_else(|| MpError::Auth("VMess AuthID verification failed".into()))?;
    if !anti_replay.check_and_insert(&auth_id) {
        return Err(MpError::Auth("VMess AuthID replay detected".into()));
    }

    let hdr = open_vmess_aead_header(&entry.cmd_key, &auth_id, &mut stream).await?;
    if hdr.len() < 42 {
        return Err(MpError::Protocol("VMess decrypted header too short".into()));
    }
    // Verify FNV1a checksum over header[..len-4]
    let expected_fnv = fnv1a_32(&hdr[..hdr.len() - 4]);
    let got_fnv = u32::from_be_bytes(hdr[hdr.len() - 4..].try_into().unwrap());
    if expected_fnv != got_fnv {
        return Err(MpError::Protocol("VMess header FNV1a mismatch".into()));
    }
    if hdr[0] != VMESS_VERSION {
        return Err(MpError::Protocol(format!(
            "unsupported VMess version: {}",
            hdr[0]
        )));
    }

    let mut req_iv = [0u8; 16];
    req_iv.copy_from_slice(&hdr[1..17]);
    let mut req_key = [0u8; 16];
    req_key.copy_from_slice(&hdr[17..33]);
    let resp_v = hdr[33];
    let opt = hdr[34];
    let sec_byte = hdr[35];
    let security = VmessSecurity::from_wire(sec_byte & 0x0f)?;
    let cmd = hdr[37];
    let network = match cmd {
        CMD_TCP => Network::Tcp,
        CMD_UDP => Network::Udp,
        other => {
            return Err(MpError::Protocol(format!(
                "unsupported VMess command: {other:#x}"
            )))
        }
    };

    let mut cursor = std::io::Cursor::new(&hdr[38..hdr.len() - 4]);
    let dest = Destination::read_port_then_vless_addr(&mut cursor, network).await?;

    // Derive response body key & IV: SHA256(req_key)[..16], SHA256(req_iv)[..16]
    let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
    let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();

    // Send AEAD response header immediately
    let resp_hdr = seal_vmess_response_header(&resp_key, &resp_iv, resp_v)?;
    stream.write_all(&resp_hdr).await?;
    stream.flush().await?;

    let mut dec_codec = VmessChunkCodec::new(security, &req_key, &req_iv, opt)?;
    let mut enc_codec = VmessChunkCodec::new(security, &resp_key, &resp_iv, opt)?;

    let mut session = Session::new(tag, dest);
    session.inbound.source = Some(Destination::from_socket_addr(Network::Tcp, peer));
    session.inbound.user = Some(entry.user.clone());

    let (mut local_side, remote_side) = tokio::io::duplex(64 * 1024);
    let dispatch_task =
        tokio::spawn(async move { dispatcher.dispatch(session, Box::new(remote_side)).await });

    let (mut sr, mut sw) = tokio::io::split(stream);
    let (mut lr, mut lw) = tokio::io::split(&mut local_side);

    let up = async move {
        while let Some(chunk) = dec_codec.read_chunk(&mut sr).await? {
            lw.write_all(&chunk).await?;
            lw.flush().await?;
        }
        let _ = lw.shutdown().await;
        Ok::<(), MpError>(())
    };
    let down = async move {
        let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
        loop {
            let n = lr.read(&mut buf).await?;
            if n == 0 {
                let _ = enc_codec.write_eof(&mut sw).await;
                break;
            }
            enc_codec.write_chunk(&mut sw, &buf[..n]).await?;
        }
        let _ = sw.shutdown().await;
        Ok::<(), MpError>(())
    };
    let _ = tokio::join!(up, down);
    let _ = dispatch_task.await;
    Ok(())
}

/// VMess AEAD Outbound Handler.
pub struct VmessOutbound {
    tag: String,
    server: Destination,
    cmd_key: [u8; 16],
    security: VmessSecurity,
    stream_settings: Option<StreamSettings>,
    send_through: Option<String>,
}

impl VmessOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: VmessOutboundSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid vmess outbound settings: {e}")))?;
        let vnext = settings
            .vnext
            .first()
            .ok_or_else(|| MpError::Config("vmess outbound requires non-empty 'vnext'".into()))?;
        let user = vnext
            .users
            .first()
            .ok_or_else(|| MpError::Config("vmess outbound vnext requires a user".into()))?;
        let uuid = XrayUuid::parse(&user.id)?;
        let security = VmessSecurity::parse(user.security.as_deref().unwrap_or("aes-128-gcm"))?;
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "vmess-out".into()),
            server: Destination::tcp(Address::parse(&vnext.address), vnext.port),
            cmd_key: vmess_cmd_key(&uuid),
            security,
            stream_settings: cfg.stream_settings.clone(),
            send_through: cfg.send_through.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "vmess"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let target = session
            .effective_target()
            .ok_or_else(|| MpError::Protocol("vmess outbound: missing target".into()))?;
        let mut remote = TransportDialer::dial(
            &self.server,
            self.stream_settings.as_ref(),
            self.send_through.as_deref(),
        )
        .await?;

        let req_key: [u8; 16] = random_bytes(16).try_into().unwrap();
        let req_iv: [u8; 16] = random_bytes(16).try_into().unwrap();
        let resp_v: u8 = rand::thread_rng().gen();
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();

        let opt = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING;
        let pad_len: u8 = rand::thread_rng().gen_range(0..16);
        let sec_byte = (pad_len << 4) | (self.security as u8);
        let cmd = match target.network {
            Network::Udp => CMD_UDP,
            _ => CMD_TCP,
        };

        let mut hdr = BytesMut::with_capacity(96);
        hdr.put_u8(VMESS_VERSION);
        hdr.put_slice(&req_iv);
        hdr.put_slice(&req_key);
        hdr.put_u8(resp_v);
        hdr.put_u8(opt);
        hdr.put_u8(sec_byte);
        hdr.put_u8(0x00);
        hdr.put_u8(cmd);
        target.write_port_then_vless_addr(&mut hdr)?;
        if pad_len > 0 {
            hdr.put_slice(&random_bytes(pad_len as usize));
        }
        let checksum = fnv1a_32(&hdr);
        hdr.put_u32(checksum);

        let sealed = seal_vmess_aead_header(&self.cmd_key, &hdr)?;
        remote.write_all(&sealed).await?;
        remote.flush().await?;

        let mut enc_codec = VmessChunkCodec::new(self.security, &req_key, &req_iv, opt)?;
        let mut dec_codec = VmessChunkCodec::new(self.security, &resp_key, &resp_iv, opt)?;

        let (mut rr, mut rw) = tokio::io::split(remote);
        let (mut sr, mut sw) = tokio::io::split(stream);

        let up = async move {
            let mut buf = vec![0u8; MAX_CHUNK_PAYLOAD];
            loop {
                let n = sr.read(&mut buf).await?;
                if n == 0 {
                    let _ = enc_codec.write_eof(&mut rw).await;
                    break;
                }
                enc_codec.write_chunk(&mut rw, &buf[..n]).await?;
            }
            let _ = rw.shutdown().await;
            Ok::<(), MpError>(())
        };

        let down = async move {
            open_vmess_response_header(&resp_key, &resp_iv, resp_v, &mut rr).await?;
            while let Some(chunk) = dec_codec.read_chunk(&mut rr).await? {
                sw.write_all(&chunk).await?;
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
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await?;
            stream
                .write_all(format!("vmess:{tgt}:{}", String::from_utf8_lossy(&buf[..n])).as_bytes())
                .await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    async fn run_vmess_loopback(security: &str) {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let in_cfg = InboundConfig {
            listen: Some("127.0.0.1".into()),
            port: Some(PortSpec::Single(0)),
            protocol: "vmess".into(),
            settings: serde_json::json!({
                "clients": [{ "id": uuid, "email": "vmess@test" }]
            }),
            tag: Some("vmess-in".into()),
            ..Default::default()
        };
        let inbound = VmessInbound::from_config(&in_cfg).unwrap();
        inbound.start(Arc::new(EchoDispatcher)).await.unwrap();
        let addr = inbound.local_addr().unwrap();

        let out_cfg = OutboundConfig {
            protocol: "vmess".into(),
            tag: Some("vmess-out".into()),
            settings: serde_json::json!({
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": addr.port(),
                    "users": [{ "id": uuid, "security": security }]
                }]
            }),
            ..Default::default()
        };
        let outbound = VmessOutbound::from_config(&out_cfg).unwrap();

        let (mut client, server) = tokio::io::duplex(4096);
        let session = Session::new("t", Destination::tcp(Address::parse("vmess.test"), 443));
        let ob_task =
            tokio::spawn(async move { outbound.handle(&session, Box::new(server)).await });

        client.write_all(b"vmess-aead-payload-test").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        ob_task.await.unwrap().unwrap();
        assert_eq!(resp, b"vmess:vmess.test:443:vmess-aead-payload-test");
        inbound.stop().await.unwrap();
    }

    #[tokio::test]
    async fn vmess_aead_tcp_loopback_aes128_and_chacha20() {
        run_vmess_loopback("aes-128-gcm").await;
        run_vmess_loopback("chacha20-poly1305").await;
    }

    #[test]
    fn vmess_auth_id_roundtrip() {
        let u = XrayUuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let ck = vmess_cmd_key(&u);
        let ts = 1_700_000_000i64;
        let auth_id = create_auth_id(&ck, ts);
        assert_eq!(verify_auth_id(&ck, &auth_id), Some(ts));
    }
}

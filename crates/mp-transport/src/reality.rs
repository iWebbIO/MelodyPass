//! Pure-Rust XTLS REALITY client & server implementation.
//!
//! Wire protocol:
//! - Client generates an ephemeral X25519 keypair, derives a shared secret with the server's
//!   `public_key`, derives a 32-byte `AuthKey` via HKDF-SHA256(`salt=Random[0..20]`,
//!   `info="REALITY"`), and encrypts the 16-byte plaintext
//!   `[ver_major, ver_minor, ver_patch, 0, timestamp_u32_be, short_id_8bytes]`
//!   with AES-256-GCM (`nonce=Random[20..32]`, `aad=ClientHello_with_zeroed_SessionID`)
//!   into the 32-byte TLS 1.3 ClientHello `SessionID`.
//! - Server peeks the incoming TLS ClientHello, validates SNI against `server_names`, extracts
//!   the client X25519 public key and `SessionID`, derives `AuthKey` using `private_key`,
//!   decrypts `SessionID`, validates `short_id` and `max_time_diff` (plus anti-replay).
//!   - On valid auth: completes TLS 1.3 handshake using a temporary Ed25519 certificate bound to
//!     `AuthKey` via HMAC-SHA512.
//!   - On ANY auth failure: seamlessly forwards the exact peeked ClientHello bytes + bidirectional
//!     TCP stream to `dest` / `target` (fallback target).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use bytes::{BufMut, BytesMut};
use hmac::{Hmac, Mac};
use mp_common::crypto::{hkdf_sha256, AntiReplayFilter};
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::RealityConfig;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, warn};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::tls::{crypto_provider, ensure_crypto_provider};

type HmacSha512 = Hmac<Sha512>;

/// Custom X.509 extension OID carrying the 64-byte REALITY HMAC-SHA512(auth_key, cert_pubkey) proof.
const REALITY_PROOF_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 53686, 1, 1];
/// DER-encoded OID bytes for `1.3.6.1.4.1.53686.1.1`.
const REALITY_PROOF_OID_DER: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xa3, 0x36, 0x01, 0x01,
];

const REALITY_VERSION: [u8; 3] = [25, 12, 8];

/// Generate an X25519 keypair encoded as URL-safe base64 without padding (Xray format).
pub fn generate_keypair() -> (String, String) {
    let mut secret_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret_bytes);
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes());
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.to_bytes());
    (priv_b64, pub_b64)
}

/// Decode a 32-byte X25519 key from URL-safe base64 (no-pad or padded), standard base64, or hex.
pub fn decode_key_32(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
        .or_else(|_| hex::decode(s))
        .map_err(|_| MpError::Config(format!("invalid REALITY key encoding: '{s}'")))?;
    if bytes.len() != 32 {
        return Err(MpError::Config(format!(
            "REALITY key must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decode an Xray REALITY shortId (0..=16 hex chars) into an 8-byte right-zero-padded array.
pub fn decode_short_id(raw: &str) -> Result<[u8; 8]> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok([0u8; 8]);
    }
    if s.len() > 16 || !s.len().is_multiple_of(2) {
        return Err(MpError::Config(format!(
            "invalid REALITY shortId '{s}': must be even-length hex <= 16 chars"
        )));
    }
    let decoded = hex::decode(s)
        .map_err(|_| MpError::Config(format!("invalid hex in REALITY shortId '{s}'")))?;
    let mut out = [0u8; 8];
    out[..decoded.len()].copy_from_slice(&decoded);
    Ok(out)
}

/// Derive the 32-byte REALITY AuthKey using HKDF-SHA256(salt=random[0..20], ikm=shared_secret, info="REALITY").
pub fn derive_auth_key(shared_secret: &[u8; 32], random_salt_20: &[u8]) -> Result<[u8; 32]> {
    let okm = hkdf_sha256(Some(random_salt_20), shared_secret, b"REALITY", 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    Ok(out)
}

/// Compute `HMAC-SHA512(auth_key, cert_public_key_bytes)`.
fn compute_cert_proof(auth_key: &[u8; 32], pubkey_bytes: &[u8]) -> [u8; 64] {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key).expect("HMAC accepts any key");
    mac.update(pubkey_bytes);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    out
}

/// Build a valid TLS 1.3 ClientHello record containing:
/// - `Random` (32 bytes)
/// - `SessionID` (32 bytes, encrypted with AES-256-GCM using `auth_key` and `aad = handshake_with_zeroed_sid`)
/// - `server_name` (SNI) extension
/// - `key_share` extension with `client_pub` (X25519, group 0x001d)
/// - `supported_versions` (TLS 1.3) extension
pub fn build_reality_client_hello(
    server_name: &str,
    client_pub: &[u8; 32],
    random: &[u8; 32],
    auth_key: &[u8; 32],
    short_id: &[u8; 8],
    timestamp: u32,
) -> Result<Vec<u8>> {
    let mut exts = BytesMut::new();

    // 1. SNI extension (0x0000)
    if !server_name.is_empty() {
        let sni_bytes = server_name.as_bytes();
        let entry_len = 1 + 2 + sni_bytes.len();
        let list_len = entry_len;
        exts.put_u16(0x0000);
        exts.put_u16((2 + list_len) as u16);
        exts.put_u16(list_len as u16);
        exts.put_u8(0x00); // host_name
        exts.put_u16(sni_bytes.len() as u16);
        exts.put_slice(sni_bytes);
    }

    // 2. supported_groups (0x000a): X25519 (0x001d)
    exts.put_u16(0x000a);
    exts.put_u16(4);
    exts.put_u16(2);
    exts.put_u16(0x001d);

    // 3. supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.put_u16(0x002b);
    exts.put_u16(3);
    exts.put_u8(2);
    exts.put_u16(0x0304);

    // 4. key_share (0x0033): X25519 (0x001d) + 32-byte public key
    exts.put_u16(0x0033);
    exts.put_u16(2 + 2 + 2 + 32);
    exts.put_u16(2 + 2 + 32);
    exts.put_u16(0x001d);
    exts.put_u16(32);
    exts.put_slice(client_pub);

    let mut body = BytesMut::new();
    body.put_u16(0x0303); // legacy_version = TLS 1.2
    body.put_slice(random); // 32 bytes random (offset 6..38 in handshake msg)
    body.put_u8(32); // session_id len (offset 38)
    body.put_slice(&[0u8; 32]); // placeholder zeroed session_id (offset 39..71)

    // Cipher suites
    body.put_u16(6);
    body.put_u16(0x1301);
    body.put_u16(0x1302);
    body.put_u16(0x1303);

    // Legacy compression methods: null
    body.put_u8(1);
    body.put_u8(0);

    // Extensions
    body.put_u16(exts.len() as u16);
    body.put_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let body_len = body.len();
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut plaintext = [0u8; 16];
    plaintext[0] = REALITY_VERSION[0];
    plaintext[1] = REALITY_VERSION[1];
    plaintext[2] = REALITY_VERSION[2];
    plaintext[3] = 0;
    plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[8..16].copy_from_slice(short_id);

    let cipher = Aes256Gcm::new_from_slice(auth_key)
        .map_err(|e| MpError::Crypto(format!("REALITY AES-256-GCM init failed: {e}")))?;
    let nonce = Nonce::from_slice(&random[20..32]);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &handshake,
            },
        )
        .map_err(|_| MpError::Crypto("REALITY SessionID encryption failed".into()))?;
    debug_assert_eq!(ciphertext.len(), 32);

    handshake[39..71].copy_from_slice(&ciphertext);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.push(0x03);
    record.push(0x01);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    Ok(record)
}

/// Parsed fields extracted from a TLS ClientHello record.
#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    pub raw_handshake_zeroed_sid: Vec<u8>,
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub sni: Option<String>,
    pub x25519_pubkey: Option<[u8; 32]>,
}

/// Parse a TLS ClientHello record (starting with the 5-byte TLS record header).
pub fn parse_client_hello_record(record: &[u8]) -> Result<ParsedClientHello> {
    if record.len() < 5 + 4 + 34 {
        return Err(MpError::Protocol("ClientHello too short".into()));
    }
    if record[0] != 0x16 {
        return Err(MpError::Protocol("not a TLS handshake record".into()));
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + rec_len {
        return Err(MpError::Protocol("truncated TLS record".into()));
    }
    let hs = &record[5..5 + rec_len];
    if hs.len() < 4 || hs[0] != 0x01 {
        return Err(MpError::Protocol(
            "not a ClientHello handshake message".into(),
        ));
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return Err(MpError::Protocol("truncated ClientHello body".into()));
    }
    let hs = &hs[..4 + hs_len];

    if hs.len() < 39 {
        return Err(MpError::Protocol(
            "ClientHello missing random/session_id".into(),
        ));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&hs[6..38]);

    let sid_len = hs[38] as usize;
    if sid_len != 32 || hs.len() < 39 + 32 {
        return Err(MpError::Protocol(format!(
            "ClientHello session_id length must be 32 for REALITY, got {sid_len}"
        )));
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&hs[39..71]);

    let mut raw_handshake_zeroed_sid = hs.to_vec();
    raw_handshake_zeroed_sid[39..71].fill(0);

    let mut pos = 71;
    if pos + 2 > hs.len() {
        return Err(MpError::Protocol(
            "ClientHello missing cipher suites".into(),
        ));
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;

    if pos + 1 > hs.len() {
        return Err(MpError::Protocol(
            "ClientHello missing compression methods".into(),
        ));
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;

    let mut sni = None;
    let mut x25519_pubkey = None;

    if pos + 2 <= hs.len() {
        let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(hs.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &hs[pos..pos + ext_len];
            pos += ext_len;

            match ext_type {
                0x0000 => {
                    if ext_data.len() >= 5 {
                        let name_type = ext_data[2];
                        let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                        if name_type == 0 && ext_data.len() >= 5 + name_len {
                            if let Ok(name) = std::str::from_utf8(&ext_data[5..5 + name_len]) {
                                sni = Some(name.to_string());
                            }
                        }
                    }
                }
                0x0033 if ext_data.len() >= 2 => {
                    let shares_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let mut sp = 2;
                    let s_end = (2 + shares_len).min(ext_data.len());
                    while sp + 4 <= s_end {
                        let group = u16::from_be_bytes([ext_data[sp], ext_data[sp + 1]]);
                        let klen =
                            u16::from_be_bytes([ext_data[sp + 2], ext_data[sp + 3]]) as usize;
                        sp += 4;
                        if sp + klen > s_end {
                            break;
                        }
                        if group == 0x001d && klen == 32 {
                            let mut pk = [0u8; 32];
                            pk.copy_from_slice(&ext_data[sp..sp + 32]);
                            x25519_pubkey = Some(pk);
                        }
                        sp += klen;
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedClientHello {
        raw_handshake_zeroed_sid,
        random,
        session_id,
        sni,
        x25519_pubkey,
    })
}

/// Generate a temporary Ed25519 certificate containing `HMAC-SHA512(auth_key, ed25519_pubkey)`
/// in the custom REALITY proof extension.
fn generate_reality_cert(
    auth_key: &[u8; 32],
    server_name: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| MpError::Crypto(format!("REALITY Ed25519 keygen failed: {e}")))?;
    let pubkey_raw = key_pair.public_key_raw();
    let proof = compute_cert_proof(auth_key, pubkey_raw);

    let san = if server_name.is_empty() {
        "localhost".to_string()
    } else {
        server_name.to_string()
    };
    let mut params = rcgen::CertificateParams::new(vec![san])
        .map_err(|e| MpError::Crypto(format!("REALITY cert params failed: {e}")))?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            REALITY_PROOF_OID,
            proof.to_vec(),
        ));

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| MpError::Crypto(format!("REALITY cert signing failed: {e}")))?;

    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    Ok((vec![cert_der], key_der))
}

/// Extract the 32-byte Ed25519 public key and 64-byte REALITY proof extension from a DER cert.
fn verify_reality_cert_proof(cert_der: &[u8], auth_key: &[u8; 32]) -> bool {
    const ED25519_SPKI_PREFIX: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    let Some(oid_pos) = find_subslice(cert_der, ED25519_SPKI_PREFIX) else {
        return false;
    };
    let after_oid = &cert_der[oid_pos + ED25519_SPKI_PREFIX.len()..];
    let Some(bs_pos) = find_subslice(after_oid, &[0x03, 0x21, 0x00]) else {
        return false;
    };
    let pub_start = bs_pos + 3;
    if after_oid.len() < pub_start + 32 {
        return false;
    }
    let pubkey_raw = &after_oid[pub_start..pub_start + 32];

    let Some(ext_pos) = find_subslice(cert_der, REALITY_PROOF_OID_DER) else {
        return false;
    };
    let after_ext = &cert_der[ext_pos + REALITY_PROOF_OID_DER.len()..];
    let Some(val_pos) = find_subslice(after_ext, &[0x04, 0x40]) else {
        return false;
    };
    let proof_start = val_pos + 2;
    if after_ext.len() < proof_start + 64 {
        return false;
    }
    let cert_proof = &after_ext[proof_start..proof_start + 64];

    let expected = compute_cert_proof(auth_key, pubkey_raw);
    bool::from(cert_proof.ct_eq(&expected))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Custom rustls client verifier that validates the REALITY temporary certificate's HMAC proof.
#[derive(Debug)]
struct RealityCertVerifier {
    provider: Arc<CryptoProvider>,
    auth_key: [u8; 32],
    schemes: Vec<SignatureScheme>,
}

impl RealityCertVerifier {
    fn new(auth_key: [u8; 32]) -> Self {
        let provider = crypto_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Self {
            provider,
            auth_key,
            schemes,
        }
    }
}

impl ServerCertVerifier for RealityCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if verify_reality_cert_proof(end_entity.as_ref(), &self.auth_key) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "REALITY server certificate HMAC proof verification failed".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Perform a REALITY client handshake over `stream`.
pub async fn connect_reality(
    mut stream: BoxedStream,
    cfg: &RealityConfig,
    fallback_sni: &str,
    default_alpn: &[&str],
) -> Result<BoxedStream> {
    ensure_crypto_provider();

    let pub_key_str = cfg
        .effective_public_key()
        .ok_or_else(|| MpError::Config("REALITY client missing publicKey/password".into()))?;
    let server_pub_bytes = decode_key_32(pub_key_str)?;
    let server_pub = PublicKey::from(server_pub_bytes);

    let short_id = decode_short_id(cfg.short_id.as_deref().unwrap_or(""))?;
    let server_name = cfg
        .server_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_sni);

    let mut eph_secret_bytes = [0u8; 32];
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_secret_bytes);
    rand::thread_rng().fill_bytes(&mut random);

    let eph_secret = StaticSecret::from(eph_secret_bytes);
    let eph_pub = PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&server_pub);
    let auth_key = derive_auth_key(shared.as_bytes(), &random[..20])?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    let client_hello_record = build_reality_client_hello(
        server_name,
        eph_pub.as_bytes(),
        &random,
        &auth_key,
        &short_id,
        now,
    )?;

    stream.write_all(&client_hello_record).await?;
    stream.flush().await?;

    let verifier = RealityCertVerifier::new(auth_key);
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| MpError::Crypto(format!("REALITY client TLS versions error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    tls_cfg.alpn_protocols = default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect();

    let sni = ServerName::try_from(server_name.to_string()).or_else(|_| {
        ServerName::try_from("localhost".to_string())
            .map_err(|e| MpError::Transport(format!("invalid REALITY serverName: {e}")))
    })?;

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tls_stream = connector
        .connect(sni, stream)
        .await
        .map_err(|e| MpError::Auth(format!("REALITY client TLS verification failed: {e}")))?;

    Ok(Box::new(tls_stream))
}

/// Outcome of a REALITY server accept attempt.
pub enum RealityAcceptOutcome {
    /// Client passed REALITY authentication and completed the TLS handshake.
    Authenticated(BoxedStream),
    /// Client failed REALITY authentication and was seamlessly forwarded to `dest`.
    FallbackForwarded,
}

/// Check if `sni` matches any pattern in `server_names` (exact or wildcard `*.example.com`).
fn sni_matches(sni: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let sni_lower = sni.to_ascii_lowercase();
    allowed.iter().any(|pat| {
        let p = pat.trim().to_ascii_lowercase();
        if p == "*" || p == sni_lower {
            true
        } else if let Some(suffix) = p.strip_prefix("*.") {
            sni_lower.ends_with(&format!(".{suffix}")) || sni_lower == suffix
        } else {
            false
        }
    })
}

/// Read an initial TLS record (or initial bytes if non-TLS) for peeking.
async fn peek_initial_record(stream: &mut BoxedStream) -> Result<Vec<u8>> {
    let mut header = [0u8; 5];
    let mut got = 0;
    while got < 5 {
        let n = stream.read(&mut header[got..]).await?;
        if n == 0 {
            return Ok(header[..got].to_vec());
        }
        got += n;
        if header[0] != 0x16 {
            return Ok(header[..got].to_vec());
        }
    }

    let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if rec_len > 16384 {
        return Ok(header.to_vec());
    }
    let mut full = vec![0u8; 5 + rec_len];
    full[..5].copy_from_slice(&header);
    let mut body_got = 0;
    while body_got < rec_len {
        let n = stream.read(&mut full[5 + body_got..]).await?;
        if n == 0 {
            full.truncate(5 + body_got);
            return Ok(full);
        }
        body_got += n;
    }
    Ok(full)
}

/// Forward peeked bytes and splice the connection bidirectionally to the REALITY `dest`/`target`.
async fn forward_to_fallback(
    mut client: BoxedStream,
    peeked: &[u8],
    cfg: &RealityConfig,
) -> Result<()> {
    let target = cfg.effective_target().ok_or_else(|| {
        MpError::Auth("REALITY auth failed and no fallback dest configured".into())
    })?;

    let target_addr = if target.contains(':') {
        target
    } else if target.parse::<u16>().is_ok() {
        format!("127.0.0.1:{target}")
    } else {
        format!("{target}:443")
    };

    debug!(
        "REALITY fallback forwarding to {target_addr} ({} peeked bytes)",
        peeked.len()
    );
    let mut dest_stream = TcpStream::connect(&target_addr).await.map_err(|e| {
        MpError::Transport(format!(
            "REALITY fallback connect to '{target_addr}' failed: {e}"
        ))
    })?;
    if !peeked.is_empty() {
        dest_stream.write_all(peeked).await?;
        dest_stream.flush().await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut dest_stream).await;
    Ok(())
}

/// Try to authenticate a peeked ClientHello against `RealityConfig`.
fn authenticate_client_hello(
    peeked: &[u8],
    cfg: &RealityConfig,
    anti_replay: Option<&AntiReplayFilter>,
) -> Result<([u8; 32], String)> {
    let parsed = parse_client_hello_record(peeked)?;

    let sni = parsed
        .sni
        .ok_or_else(|| MpError::Auth("ClientHello missing SNI".into()))?;
    if !sni_matches(&sni, &cfg.server_names) {
        return Err(MpError::Auth(format!("SNI '{sni}' not in serverNames")));
    }

    let client_pub_bytes = parsed
        .x25519_pubkey
        .ok_or_else(|| MpError::Auth("ClientHello missing X25519 key_share".into()))?;
    let client_pub = PublicKey::from(client_pub_bytes);

    let priv_key_str = cfg
        .private_key
        .as_deref()
        .ok_or_else(|| MpError::Config("REALITY server missing privateKey".into()))?;
    let server_priv_bytes = decode_key_32(priv_key_str)?;
    let server_secret = StaticSecret::from(server_priv_bytes);
    let shared = server_secret.diffie_hellman(&client_pub);
    let auth_key = derive_auth_key(shared.as_bytes(), &parsed.random[..20])?;

    let cipher = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|e| MpError::Crypto(format!("REALITY server AES-GCM init failed: {e}")))?;
    let nonce = Nonce::from_slice(&parsed.random[20..32]);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &parsed.session_id,
                aad: &parsed.raw_handshake_zeroed_sid,
            },
        )
        .map_err(|_| MpError::Auth("REALITY SessionID decryption failed".into()))?;
    if plaintext.len() != 16 {
        return Err(MpError::Auth("invalid REALITY plaintext length".into()));
    }

    let client_ts =
        u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]) as i64;
    if cfg.max_time_diff > 0 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let max_diff_secs = (cfg.max_time_diff / 1000).max(1) as i64;
        if (now - client_ts).abs() > max_diff_secs {
            return Err(MpError::Auth(format!(
                "REALITY timestamp drift exceeded maxTimeDiff ({}s > {}s)",
                (now - client_ts).abs(),
                max_diff_secs
            )));
        }
    }

    let client_sid = &plaintext[8..16];
    let allowed_sids: Vec<[u8; 8]> = if cfg.short_ids.is_empty() {
        vec![[0u8; 8]]
    } else {
        cfg.short_ids
            .iter()
            .filter_map(|s| decode_short_id(s).ok())
            .collect()
    };
    let sid_ok = allowed_sids
        .iter()
        .any(|allowed| bool::from(allowed.ct_eq(client_sid)));
    if !sid_ok {
        return Err(MpError::Auth("REALITY shortId mismatch".into()));
    }

    if let Some(filter) = anti_replay {
        if !filter.check_and_insert(&parsed.session_id) {
            return Err(MpError::Auth("REALITY SessionID replay detected".into()));
        }
    }

    Ok((auth_key, sni))
}

/// Accept a REALITY server connection.
pub async fn accept_reality(
    mut stream: BoxedStream,
    cfg: &RealityConfig,
    default_alpn: &[&str],
    anti_replay: Option<&AntiReplayFilter>,
) -> Result<RealityAcceptOutcome> {
    ensure_crypto_provider();

    let peeked = peek_initial_record(&mut stream).await?;
    if peeked.is_empty() {
        return Err(MpError::Closed);
    }

    match authenticate_client_hello(&peeked, cfg, anti_replay) {
        Ok((auth_key, sni)) => {
            let (certs, key) = generate_reality_cert(&auth_key, &sni)?;
            let mut server_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| MpError::Crypto(format!("REALITY server TLS versions error: {e}")))?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| MpError::Crypto(format!("REALITY server TLS config error: {e}")))?;
            server_cfg.alpn_protocols =
                default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect();

            let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
            let tls_stream = acceptor.accept(stream).await.map_err(|e| {
                MpError::Transport(format!("REALITY server TLS handshake failed: {e}"))
            })?;

            Ok(RealityAcceptOutcome::Authenticated(Box::new(tls_stream)))
        }
        Err(reason) => {
            warn!("REALITY auth rejected ({reason}); falling back to target");
            forward_to_fallback(stream, &peeked, cfg).await?;
            Ok(RealityAcceptOutcome::FallbackForwarded)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_config::schema::StringOrU16;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn reality_client_server_auth_loopback() {
        let (priv_key, pub_key) = generate_keypair();
        let short_id = "0123456789abcdef".to_string();

        let server_cfg = RealityConfig {
            server_names: vec!["example.com".to_string()],
            private_key: Some(priv_key),
            short_ids: vec![short_id.clone()],
            max_time_diff: 60_000,
            ..Default::default()
        };
        let client_cfg = RealityConfig {
            server_name: Some("example.com".to_string()),
            public_key: Some(pub_key),
            short_id: Some(short_id),
            ..Default::default()
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let anti_replay = AntiReplayFilter::new(1024);

        let srv = tokio::spawn(async move {
            match accept_reality(Box::new(server_io), &server_cfg, &[], Some(&anti_replay))
                .await
                .unwrap()
            {
                RealityAcceptOutcome::Authenticated(mut s) => {
                    let mut buf = [0u8; 64];
                    let n = s.read(&mut buf).await.unwrap();
                    s.write_all(&buf[..n]).await.unwrap();
                    s.shutdown().await.unwrap();
                }
                RealityAcceptOutcome::FallbackForwarded => {
                    panic!("expected authenticated REALITY session, got fallback");
                }
            }
        });

        let mut c = connect_reality(Box::new(client_io), &client_cfg, "example.com", &[])
            .await
            .unwrap();
        c.write_all(b"hello reality world").await.unwrap();
        c.flush().await.unwrap();
        let mut resp = [0u8; 64];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"hello reality world");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn reality_invalid_client_falls_back_to_dest_server() {
        let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_listener.local_addr().unwrap();

        let dest_task = tokio::spawn(async move {
            let (mut sock, _) = dest_listener.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            sock.write_all(b"HTTP/1.1 200 OK\r\n\r\nFALLBACK_OK")
                .await
                .unwrap();
            sock.shutdown().await.unwrap();
        });

        let (priv_key, _pub_key) = generate_keypair();
        let server_cfg = RealityConfig {
            dest: Some(StringOrU16::Str(dest_addr.to_string())),
            server_names: vec!["example.com".to_string()],
            private_key: Some(priv_key),
            short_ids: vec!["aabbccdd".to_string()],
            ..Default::default()
        };

        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let outcome = accept_reality(Box::new(server_io), &server_cfg, &[], None)
                .await
                .unwrap();
            assert!(matches!(outcome, RealityAcceptOutcome::FallbackForwarded));
        });

        client_io
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        client_io.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\nFALLBACK_OK");
        drop(client_io);

        srv.await.unwrap();
        dest_task.await.unwrap();
    }
}

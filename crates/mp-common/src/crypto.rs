use std::collections::HashSet;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex;
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake128;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{MpError, Result};

/// Supported AEAD cipher algorithms across VMess, Shadowsocks, Shadowsocks-2022, and REALITY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl AeadAlgorithm {
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }

    pub fn tag_len(self) -> usize {
        16
    }
}

#[allow(clippy::large_enum_variant)]
pub enum AeadCipher {
    Aes128Gcm(Aes128Gcm),
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
    XChaCha20Poly1305(XChaCha20Poly1305),
}

impl AeadCipher {
    pub fn new(alg: AeadAlgorithm, key: &[u8]) -> Result<Self> {
        if key.len() != alg.key_len() {
            return Err(MpError::Crypto(format!(
                "invalid key length: expected {}, got {}",
                alg.key_len(),
                key.len()
            )));
        }
        Ok(match alg {
            AeadAlgorithm::Aes128Gcm => Self::Aes128Gcm(
                Aes128Gcm::new_from_slice(key).map_err(|e| MpError::Crypto(e.to_string()))?,
            ),
            AeadAlgorithm::Aes256Gcm => Self::Aes256Gcm(
                Aes256Gcm::new_from_slice(key).map_err(|e| MpError::Crypto(e.to_string()))?,
            ),
            AeadAlgorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305(
                ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| MpError::Crypto(e.to_string()))?,
            ),
            AeadAlgorithm::XChaCha20Poly1305 => Self::XChaCha20Poly1305(
                XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| MpError::Crypto(e.to_string()))?,
            ),
        })
    }

    pub fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Aes128Gcm(c) => c
                .encrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("AES-128-GCM encrypt failed".into())),
            Self::Aes256Gcm(c) => c
                .encrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("AES-256-GCM encrypt failed".into())),
            Self::ChaCha20Poly1305(c) => c
                .encrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("ChaCha20-Poly1305 encrypt failed".into())),
            Self::XChaCha20Poly1305(c) => c
                .encrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("XChaCha20-Poly1305 encrypt failed".into())),
        }
    }

    pub fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("AES-128-GCM decrypt failed".into())),
            Self::Aes256Gcm(c) => c
                .decrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("AES-256-GCM decrypt failed".into())),
            Self::ChaCha20Poly1305(c) => c
                .decrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("ChaCha20-Poly1305 decrypt failed".into())),
            Self::XChaCha20Poly1305(c) => c
                .decrypt_in_place(nonce.into(), aad, buffer)
                .map_err(|_| MpError::Crypto("XChaCha20-Poly1305 decrypt failed".into())),
        }
    }
}

/// SHAKE-128 mask generator used by VMess AEAD for chunk length and padding masking.
pub struct Shake128Mask {
    reader: sha3::Shake128Reader,
}

impl Shake128Mask {
    pub fn new(seed: &[u8]) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(seed);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    pub fn next_u16(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.reader.read(&mut buf);
        u16::from_be_bytes(buf)
    }
}

/// HKDF-SHA256 key derivation.
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = vec![0u8; out_len];
    hk.expand(info, &mut okm)
        .map_err(|_| MpError::Crypto("HKDF-SHA256 expand failed".into()))?;
    Ok(okm)
}

/// HKDF-SHA1 key derivation (used by Shadowsocks AEAD).
pub fn hkdf_sha1(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha1>::new(salt, ikm);
    let mut okm = vec![0u8; out_len];
    hk.expand(info, &mut okm)
        .map_err(|_| MpError::Crypto("HKDF-SHA1 expand failed".into()))?;
    Ok(okm)
}

/// OpenSSL EVP_BytesToKey (MD5) used by classic Shadowsocks.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut result = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while result.len() < key_len {
        let mut hasher = Md5::new();
        Md5Digest::update(&mut hasher, &prev);
        Md5Digest::update(&mut hasher, password);
        prev = hasher.finalize().to_vec();
        result.extend_from_slice(&prev);
    }
    result.truncate(key_len);
    result
}

/// Increment a little-endian nonce in place (Shadowsocks AEAD / SIP022).
pub fn increment_nonce_le(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        let (val, carry) = b.overflowing_add(1);
        *b = val;
        if !carry {
            break;
        }
    }
}

/// Generate random bytes.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Rolling-window anti-replay filter (prevents salt/AuthID/SessionID replay attacks).
pub struct AntiReplayFilter {
    max_entries: usize,
    current: Mutex<HashSet<Vec<u8>>>,
    previous: Mutex<HashSet<Vec<u8>>>,
}

impl AntiReplayFilter {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1024),
            current: Mutex::new(HashSet::new()),
            previous: Mutex::new(HashSet::new()),
        }
    }

    /// Returns `true` if `token` is fresh (not seen before), `false` if replayed.
    pub fn check_and_insert(&self, token: &[u8]) -> bool {
        let mut cur = self.current.lock();
        if cur.contains(token) {
            return false;
        }
        let mut prev = self.previous.lock();
        if prev.contains(token) {
            return false;
        }
        if cur.len() >= self.max_entries {
            *prev = std::mem::take(&mut *cur);
        }
        cur.insert(token.to_vec());
        true
    }
}

/// Bidirectional stream copy with optional atomic uplink/downlink byte counters.
pub async fn copy_bidirectional_with_stats<A, B>(
    a: A,
    b: B,
    uplink: Option<Arc<AtomicI64>>,
    downlink: Option<Arc<AtomicI64>>,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let a_to_b = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = ar.read(&mut buf).await?;
            if n == 0 {
                let _ = bw.shutdown().await;
                break;
            }
            bw.write_all(&buf[..n]).await?;
            total += n as u64;
            if let Some(ref c) = uplink {
                c.fetch_add(n as i64, Ordering::Relaxed);
            }
        }
        Ok::<u64, std::io::Error>(total)
    };

    let b_to_a = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = br.read(&mut buf).await?;
            if n == 0 {
                let _ = aw.shutdown().await;
                break;
            }
            aw.write_all(&buf[..n]).await?;
            total += n as u64;
            if let Some(ref c) = downlink {
                c.fetch_add(n as i64, Ordering::Relaxed);
            }
        }
        Ok::<u64, std::io::Error>(total)
    };

    let (up, down) = tokio::try_join!(a_to_b, b_to_a)?;
    Ok((up, down))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aead_roundtrip() {
        for alg in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
            AeadAlgorithm::XChaCha20Poly1305,
        ] {
            let key = random_bytes(alg.key_len());
            let nonce = random_bytes(alg.nonce_len());
            let cipher = AeadCipher::new(alg, &key).unwrap();
            let mut data = b"hello melodypass".to_vec();
            cipher.encrypt_in_place(&nonce, b"aad", &mut data).unwrap();
            assert_ne!(data, b"hello melodypass");
            cipher.decrypt_in_place(&nonce, b"aad", &mut data).unwrap();
            assert_eq!(data, b"hello melodypass");
        }
    }

    #[test]
    fn test_anti_replay() {
        let filter = AntiReplayFilter::new(1024);
        assert!(filter.check_and_insert(b"nonce-1"));
        assert!(!filter.check_and_insert(b"nonce-1"));
        assert!(filter.check_and_insert(b"nonce-2"));
    }
}

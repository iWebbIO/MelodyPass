//! Pure-Rust Hysteria2 Salamander UDP obfuscation (8-byte random salt + BLAKE2b-256 XOR mask)
//! + Hysteria2 QUIC-varint stream & UDP message framing.

use std::net::SocketAddr;

use bytes::{BufMut, BytesMut};
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::{HysteriaTransportConfig, KcpConfig, SockOptConfig};
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::kcp::{connect_kcp, KcpListener};

/// Minimum password length for Salamander obfuscator.
pub const SALAMANDER_MIN_PSK_LEN: usize = 4;
/// Salt prefix length in bytes.
pub const SALAMANDER_SALT_LEN: usize = 8;

/// Pure-Rust RFC 7693 BLAKE2b-256 hash (unkeyed, 32-byte digest) for wire-compatible
/// Hysteria2 Salamander obfuscation without external crate dependencies.
pub fn blake2b_256(input: &[u8]) -> [u8; 32] {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];

    #[inline(always)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    let mut h = IV;
    // Parameter block: digest_len = 32 (0x20), fanout = 1, depth = 1 -> 0x01010020
    h[0] ^= 0x0101_0020;

    let mut offset = 0usize;
    let total = input.len();
    if total == 0 {
        compress(&mut h, &[0u8; 128], 0, true);
    } else {
        while total - offset > 128 {
            let block: &[u8; 128] = input[offset..offset + 128].try_into().unwrap();
            offset += 128;
            compress(&mut h, block, offset as u128, false);
        }
        let mut last_block = [0u8; 128];
        let rem = total - offset;
        last_block[..rem].copy_from_slice(&input[offset..]);
        compress(&mut h, &last_block, total as u128, true);
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

/// Hysteria2 Salamander UDP packet obfuscator.
/// Wire format: `[8-byte random salt][payload XOR BLAKE2b-256(psk || salt)]`.
#[derive(Debug, Clone)]
pub struct SalamanderObfuscator {
    psk: Vec<u8>,
}

impl SalamanderObfuscator {
    pub fn new(psk: &[u8]) -> Result<Self> {
        if psk.len() < SALAMANDER_MIN_PSK_LEN {
            return Err(MpError::Config(format!(
                "Salamander PSK must be at least {SALAMANDER_MIN_PSK_LEN} bytes"
            )));
        }
        Ok(Self { psk: psk.to_vec() })
    }

    fn derive_mask(&self, salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
        let mut input = Vec::with_capacity(self.psk.len() + SALAMANDER_SALT_LEN);
        input.extend_from_slice(&self.psk);
        input.extend_from_slice(salt);
        blake2b_256(&input)
    }

    /// Obfuscate `payload`, returning `[8-byte salt || masked_payload]`.
    pub fn obfuscate(&self, payload: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        self.obfuscate_with_salt(payload, &salt)
    }

    /// Deterministic obfuscation with an explicit 8-byte salt (useful for testing).
    pub fn obfuscate_with_salt(&self, payload: &[u8], salt: &[u8; SALAMANDER_SALT_LEN]) -> Vec<u8> {
        let mask = self.derive_mask(salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
        out.extend_from_slice(salt);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 32]);
        }
        out
    }

    /// Deobfuscate a Salamander packet back into the original payload.
    pub fn deobfuscate(&self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() <= SALAMANDER_SALT_LEN {
            return Err(MpError::Protocol("Salamander packet too short".into()));
        }
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        salt.copy_from_slice(&packet[..SALAMANDER_SALT_LEN]);
        let mask = self.derive_mask(&salt);
        let payload = &packet[SALAMANDER_SALT_LEN..];
        let mut out = Vec::with_capacity(payload.len());
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 32]);
        }
        Ok(out)
    }
}

/// Encode a QUIC RFC 9000 variable-length integer (up to 62 bits).
pub fn encode_quic_varint(val: u64, out: &mut BytesMut) -> Result<()> {
    if val < (1 << 6) {
        out.put_u8(val as u8);
    } else if val < (1 << 14) {
        out.put_u16((val as u16) | 0x4000);
    } else if val < (1 << 30) {
        out.put_u32((val as u32) | 0x8000_0000);
    } else if val < (1 << 62) {
        out.put_u64(val | 0xc000_0000_0000_0000);
    } else {
        return Err(MpError::Protocol(
            "QUIC varint overflow (> 2^62 - 1)".into(),
        ));
    }
    Ok(())
}

/// Decode a QUIC RFC 9000 variable-length integer, returning `(value, bytes_consumed)`.
pub fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let tag = first >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return None;
    }
    let val = match len {
        1 => (first & 0x3f) as u64,
        2 => u16::from_be_bytes([first & 0x3f, buf[1]]) as u64,
        4 => u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]]) as u64,
        8 => u64::from_be_bytes([
            first & 0x3f,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => return None,
    };
    Some((val, len))
}

/// Hysteria2 TCP stream request frame type (`0x401`).
pub const HYSTERIA2_TCP_FRAME_TYPE: u64 = 0x401;

/// Encode a Hysteria2 TCP request header:
/// `[varint(0x401)][varint(addr_len)][addr][varint(pad_len)][padding]`.
pub fn encode_tcp_request(addr: &str, padding: &[u8]) -> Result<Vec<u8>> {
    let mut buf = BytesMut::new();
    encode_quic_varint(HYSTERIA2_TCP_FRAME_TYPE, &mut buf)?;
    encode_quic_varint(addr.len() as u64, &mut buf)?;
    buf.put_slice(addr.as_bytes());
    encode_quic_varint(padding.len() as u64, &mut buf)?;
    buf.put_slice(padding);
    Ok(buf.to_vec())
}

/// Decode a Hysteria2 TCP request header, returning `(address, bytes_consumed)`.
pub fn decode_tcp_request(buf: &[u8]) -> Result<(String, usize)> {
    let (frame_type, mut pos) = decode_quic_varint(buf)
        .ok_or_else(|| MpError::Protocol("truncated Hysteria2 frame type".into()))?;
    if frame_type != HYSTERIA2_TCP_FRAME_TYPE {
        return Err(MpError::Protocol(format!(
            "unexpected Hysteria2 TCP frame type: {frame_type:#x}"
        )));
    }
    let (addr_len, n) = decode_quic_varint(&buf[pos..])
        .ok_or_else(|| MpError::Protocol("truncated Hysteria2 addr len".into()))?;
    pos += n;
    let addr_len = addr_len as usize;
    if pos + addr_len > buf.len() {
        return Err(MpError::Protocol("truncated Hysteria2 addr".into()));
    }
    let addr = String::from_utf8(buf[pos..pos + addr_len].to_vec())
        .map_err(|_| MpError::Protocol("invalid UTF-8 in Hysteria2 addr".into()))?;
    pos += addr_len;

    let (pad_len, n) = decode_quic_varint(&buf[pos..])
        .ok_or_else(|| MpError::Protocol("truncated Hysteria2 padding len".into()))?;
    pos += n + pad_len as usize;
    if pos > buf.len() {
        return Err(MpError::Protocol("truncated Hysteria2 padding".into()));
    }
    Ok((addr, pos))
}

/// Hysteria2 UDP datagram message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HysteriaUdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub address: String,
    pub payload: Vec<u8>,
}

impl HysteriaUdpMessage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = BytesMut::with_capacity(12 + self.address.len() + self.payload.len());
        buf.put_u32(self.session_id);
        buf.put_u16(self.packet_id);
        buf.put_u8(self.frag_id);
        buf.put_u8(self.frag_count);
        encode_quic_varint(self.address.len() as u64, &mut buf)?;
        buf.put_slice(self.address.as_bytes());
        buf.put_slice(&self.payload);
        Ok(buf.to_vec())
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < 9 {
            return Err(MpError::Protocol("Hysteria2 UDP message too short".into()));
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_count = raw[7];
        let (addr_len, n) = decode_quic_varint(&raw[8..])
            .ok_or_else(|| MpError::Protocol("invalid Hysteria2 UDP addr len".into()))?;
        let pos = 8 + n;
        let addr_len = addr_len as usize;
        if pos + addr_len > raw.len() {
            return Err(MpError::Protocol("truncated Hysteria2 UDP addr".into()));
        }
        let address = String::from_utf8(raw[pos..pos + addr_len].to_vec())
            .map_err(|_| MpError::Protocol("invalid UTF-8 in Hysteria2 UDP addr".into()))?;
        let payload = raw[pos + addr_len..].to_vec();
        Ok(Self {
            session_id,
            packet_id,
            frag_id,
            frag_count,
            address,
            payload,
        })
    }
}

/// Dial a Hysteria2 transport endpoint over UDP with password authentication.
pub async fn connect_hysteria(
    dest: SocketAddr,
    cfg: &HysteriaTransportConfig,
    sockopt: Option<&SockOptConfig>,
) -> Result<BoxedStream> {
    let kcp_cfg = KcpConfig {
        seed: cfg.auth.clone(),
        congestion: true,
        ..Default::default()
    };
    let mut stream = connect_kcp(dest, &kcp_cfg, sockopt).await?;

    // Send Hysteria2 auth handshake frame: [version=2, auth_len_u16, auth_bytes]
    let auth = cfg.auth.as_deref().unwrap_or("");
    let auth_bytes = auth.as_bytes();
    let mut hdr = BytesMut::with_capacity(3 + auth_bytes.len());
    hdr.put_u8(cfg.version.unwrap_or(2) as u8);
    hdr.put_u16(auth_bytes.len() as u16);
    hdr.put_slice(auth_bytes);
    stream.write_all(&hdr).await?;
    stream.flush().await?;

    let mut status = [0u8; 1];
    stream.read_exact(&mut status).await?;
    if status[0] != 0x00 {
        return Err(MpError::Auth("Hysteria2 authentication rejected".into()));
    }
    Ok(stream)
}

/// Hysteria2 UDP transport listener.
pub struct HysteriaListener {
    inner: KcpListener,
    auth: String,
    version: u8,
}

impl HysteriaListener {
    pub async fn bind(
        addr: SocketAddr,
        cfg: HysteriaTransportConfig,
        sockopt: Option<&SockOptConfig>,
    ) -> Result<Self> {
        let kcp_cfg = KcpConfig {
            seed: cfg.auth.clone(),
            congestion: true,
            ..Default::default()
        };
        let inner = KcpListener::bind(addr, kcp_cfg, sockopt).await?;
        Ok(Self {
            inner,
            auth: cfg.auth.unwrap_or_default(),
            version: cfg.version.unwrap_or(2) as u8,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        loop {
            let (mut stream, peer) = self.inner.accept().await?;
            let mut hdr = [0u8; 3];
            if stream.read_exact(&mut hdr).await.is_err() {
                continue;
            }
            let ver = hdr[0];
            let auth_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            if auth_len > 1024 {
                let _ = stream.write_all(&[0x01]).await;
                continue;
            }
            let mut auth_buf = vec![0u8; auth_len];
            if stream.read_exact(&mut auth_buf).await.is_err() {
                continue;
            }
            let ok = ver == self.version
                && (self.auth.is_empty()
                    || bool::from(auth_buf.as_slice().ct_eq(self.auth.as_bytes())));
            if ok {
                if stream.write_all(&[0x00]).await.is_ok() && stream.flush().await.is_ok() {
                    return Ok((stream, peer));
                }
            } else {
                let _ = stream.write_all(&[0x01]).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_256_rfc7693_empty_vector() {
        // RFC 7693 / standard BLAKE2b-256("") test vector:
        // 0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8
        let digest = blake2b_256(b"");
        assert_eq!(
            hex::encode(digest),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    #[test]
    fn hysteria2_salamander_roundtrip() {
        let obfs = SalamanderObfuscator::new(b"my-hysteria2-password").unwrap();
        let payload = b"QUIC initial packet payload for hysteria2 salamander test";
        let masked = obfs.obfuscate(payload);
        assert_eq!(masked.len(), payload.len() + SALAMANDER_SALT_LEN);
        assert_ne!(&masked[SALAMANDER_SALT_LEN..], payload);

        let recovered = obfs.deobfuscate(&masked).unwrap();
        assert_eq!(recovered, payload);

        // Wrong password yields different bytes
        let wrong = SalamanderObfuscator::new(b"wrong-password").unwrap();
        assert_ne!(wrong.deobfuscate(&masked).unwrap(), payload);
    }

    #[test]
    fn hysteria2_framing_roundtrip() {
        let req = encode_tcp_request("example.com:443", b"pad123").unwrap();
        let (addr, consumed) = decode_tcp_request(&req).unwrap();
        assert_eq!(addr, "example.com:443");
        assert_eq!(consumed, req.len());

        let msg = HysteriaUdpMessage {
            session_id: 42,
            packet_id: 7,
            frag_id: 0,
            frag_count: 1,
            address: "1.1.1.1:53".to_string(),
            payload: b"dns-query".to_vec(),
        };
        let encoded = msg.encode().unwrap();
        let decoded = HysteriaUdpMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }
}

//! Pure-Rust traffic sniffer for TLS SNI, HTTP/1.x Host, QUIC Initial (RFC 9000 v1/v2),
//! BitTorrent, and FakeDNS reverse lookup (matches Xray `app/dispatcher/sniffer.go`).

use std::time::Duration;

use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes128Gcm;
use bytes::BytesMut;
use cipher::BlockEncrypt;
use hkdf::Hkdf;
use mp_common::net::PrefixedStream;
use mp_common::{BoxedStream, Destination, Result, SniffingMeta};
use sha2::Sha256;
use tokio::io::AsyncReadExt;

use crate::dns::FakeDnsEngine;

const BITTORRENT_HEADER: &[u8] = b"\x13BitTorrent protocol";
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
    b"TRACE ",
];

const QUIC_DRAFT29_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Result of traffic protocol / domain sniffing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SniffResult {
    /// Detected protocol (`"tls"`, `"http"`, `"quic"`, `"bittorrent"`, `"fakedns"`, or `""`).
    pub protocol: String,
    /// Extracted target domain name (empty for BitTorrent or unmatched traffic).
    pub domain: String,
    /// True if result came purely from metadata (e.g. FakeDNS) without reading payload bytes.
    pub metadata_only: bool,
}

impl SniffResult {
    pub fn is_matched(&self) -> bool {
        !self.protocol.is_empty()
    }
}

/// Pure-Rust traffic sniffer supporting TLS, HTTP, QUIC v1/v2, BitTorrent, and FakeDNS.
#[derive(Debug, Clone)]
pub struct Sniffer {
    read_timeout: Duration,
    max_peek_bytes: usize,
}

impl Default for Sniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Sniffer {
    pub fn new() -> Self {
        Self {
            read_timeout: Duration::from_millis(200),
            max_peek_bytes: 4096,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Sniff protocol and domain from `stream`, preserving all read bytes in a `PrefixedStream`.
    pub async fn sniff(
        &self,
        stream: BoxedStream,
        cfg: &SniffingMeta,
        fakedns: Option<&FakeDnsEngine>,
    ) -> Result<(SniffResult, BoxedStream)> {
        self.sniff_with_target(stream, None, cfg, fakedns).await
    }

    /// Sniff protocol and domain with optional target `Destination` for FakeDNS reverse lookup.
    pub async fn sniff_with_target(
        &self,
        mut stream: BoxedStream,
        target: Option<&Destination>,
        cfg: &SniffingMeta,
        fakedns: Option<&FakeDnsEngine>,
    ) -> Result<(SniffResult, BoxedStream)> {
        if !cfg.enabled {
            return Ok((SniffResult::default(), stream));
        }

        let want_fakedns = cfg.dest_override.is_empty()
            || cfg.dest_override.iter().any(|p| {
                p.eq_ignore_ascii_case("fakedns") || p.eq_ignore_ascii_case("fakedns+others")
            });

        let fakedns_only = !cfg.dest_override.is_empty()
            && cfg
                .dest_override
                .iter()
                .all(|p| p.eq_ignore_ascii_case("fakedns"));

        // 1. Metadata-only FakeDNS reverse lookup
        let mut fake_result: Option<SniffResult> = None;
        if want_fakedns {
            if let (Some(engine), Some(ip)) = (fakedns, target.and_then(|d| d.address.as_ip())) {
                if let Some(domain) = engine.reverse_lookup(ip) {
                    fake_result = Some(SniffResult {
                        protocol: "fakedns".to_string(),
                        domain,
                        metadata_only: true,
                    });
                }
            }
        }

        if cfg.metadata_only || fakedns_only {
            return Ok((fake_result.unwrap_or_default(), stream));
        }

        // 2. Peek initial payload bytes without consuming them from the returned stream
        let mut peek_buf = vec![0u8; self.max_peek_bytes];
        let n = match tokio::time::timeout(self.read_timeout, stream.read(&mut peek_buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) | Err(_) => 0,
        };
        peek_buf.truncate(n);

        let content_result = if n > 0 {
            sniff_bytes(&peek_buf, &cfg.dest_override)
        } else {
            None
        };

        let prefixed: BoxedStream = if n > 0 {
            Box::new(PrefixedStream::new(BytesMut::from(&peek_buf[..]), stream))
        } else {
            stream
        };

        // Prefer content sniff if it succeeded (for `fakedns+others`), otherwise FakeDNS result
        let final_res = content_result.or(fake_result).unwrap_or_default();
        Ok((final_res, prefixed))
    }
}

/// Sniff a raw byte slice against enabled protocol detectors (`tls`, `http`, `quic`, `bittorrent`).
pub fn sniff_bytes(data: &[u8], allowed: &[String]) -> Option<SniffResult> {
    let allow_all = allowed.is_empty()
        || allowed
            .iter()
            .any(|p| p.eq_ignore_ascii_case("fakedns+others"));

    let is_allowed = |proto: &str| -> bool {
        allow_all || allowed.iter().any(|p| p.eq_ignore_ascii_case(proto))
    };

    if is_allowed("tls") {
        if let Some(res) = sniff_tls(data) {
            return Some(res);
        }
    }
    if is_allowed("http") {
        if let Some(res) = sniff_http(data) {
            return Some(res);
        }
    }
    if is_allowed("bittorrent") {
        if let Some(res) = sniff_bittorrent(data) {
            return Some(res);
        }
    }
    if is_allowed("quic") {
        if let Some(res) = sniff_quic(data) {
            return Some(res);
        }
    }
    None
}

/// Parse TLS Record Layer + Handshake ClientHello and extract SNI (`0x0000`).
pub fn sniff_tls(data: &[u8]) -> Option<SniffResult> {
    if data.len() < 5 {
        return None;
    }
    // TLS Handshake record type = 0x16, version 0x0300..=0x0304
    if data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload_end = (5 + record_len).min(data.len());
    let domain = parse_tls_client_hello_handshake(&data[5..payload_end])?;
    Some(SniffResult {
        protocol: "tls".to_string(),
        domain,
        metadata_only: false,
    })
}

/// Parse a TLS Handshake message (`0x01` ClientHello) without the 5-byte TLS record header.
/// Shared by both `sniff_tls` and `sniff_quic` (QUIC CRYPTO frames carry raw handshake messages).
pub fn parse_tls_client_hello_handshake(hs: &[u8]) -> Option<String> {
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body = &hs[4..hs.len().min(4 + hs_len)];

    // client_version (2) + random (32) + session_id_len (1)
    let mut pos = 34usize;
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;

    // cipher_suites
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // compression_methods
    if pos >= body.len() {
        return None;
    }
    let cm_len = body[pos] as usize;
    pos += 1 + cm_len;

    // extensions
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            let sni_data = &body[pos..pos + ext_len];
            if sni_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni_data[0], sni_data[1]]) as usize;
            let mut spos = 2usize;
            let send = (2 + list_len).min(sni_data.len());
            while spos + 3 <= send {
                let name_type = sni_data[spos];
                let name_len =
                    u16::from_be_bytes([sni_data[spos + 1], sni_data[spos + 2]]) as usize;
                spos += 3;
                if spos + name_len > send {
                    break;
                }
                if name_type == 0x00 {
                    let host = std::str::from_utf8(&sni_data[spos..spos + name_len]).ok()?;
                    return Some(host.to_ascii_lowercase());
                }
                spos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

/// Parse an HTTP/1.x request line and extract the `Host:` header.
pub fn sniff_http(data: &[u8]) -> Option<SniffResult> {
    if !HTTP_METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    let mut lines = text.split("\r\n");
    let first_line = lines.next()?;
    if !first_line.contains("HTTP/") {
        return None;
    }

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let host = strip_host_port(val.trim());
                if !host.is_empty() {
                    return Some(SniffResult {
                        protocol: "http".to_string(),
                        domain: host.to_ascii_lowercase(),
                        metadata_only: false,
                    });
                }
            }
        }
    }
    None
}

fn strip_host_port(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip;
        }
    }
    if let Some((host, port)) = raw.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            return host;
        }
    }
    raw
}

/// Detect BitTorrent handshake (`\x13BitTorrent protocol`).
pub fn sniff_bittorrent(data: &[u8]) -> Option<SniffResult> {
    if data.starts_with(BITTORRENT_HEADER) {
        Some(SniffResult {
            protocol: "bittorrent".to_string(),
            domain: String::new(),
            metadata_only: false,
        })
    } else {
        None
    }
}

// ============================================================================
// QUIC Initial Packet Sniffer (RFC 9000 v1, RFC 9369 v2, Draft-29)
// ============================================================================

struct QuicVersionSpec {
    type_initial: u8,
    salt: &'static [u8; 20],
    label_prefix: &'static str,
}

fn quic_version_spec(version: u32) -> Option<QuicVersionSpec> {
    match version {
        0x0000_0001 => Some(QuicVersionSpec {
            type_initial: 0b00,
            salt: &QUIC_V1_SALT,
            label_prefix: "quic",
        }),
        0x6b33_43cf => Some(QuicVersionSpec {
            type_initial: 0b01,
            salt: &QUIC_V2_SALT,
            label_prefix: "quicv2",
        }),
        0xff00_001d => Some(QuicVersionSpec {
            type_initial: 0b00,
            salt: &QUIC_DRAFT29_SALT,
            label_prefix: "quic",
        }),
        _ => None,
    }
}

fn read_quic_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    if *pos >= data.len() {
        return None;
    }
    let first = data[*pos];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *pos + len > data.len() {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for i in 1..len {
        val = (val << 8) | u64::from(data[*pos + i]);
    }
    *pos += len;
    Some(val)
}

fn hkdf_expand_label(prk: &[u8], label: &str, out_len: usize) -> Option<Vec<u8>> {
    let hk = Hkdf::<Sha256>::from_prk(prk).ok()?;
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // empty context
    let mut okm = vec![0u8; out_len];
    hk.expand(&info, &mut okm).ok()?;
    Some(okm)
}

/// Sniff a QUIC Initial packet (v1, v2, or draft-29), decrypting header protection and
/// AES-128-GCM payload, reassembling CRYPTO frames, and extracting the inner TLS ClientHello SNI.
pub fn sniff_quic(data: &[u8]) -> Option<SniffResult> {
    let mut crypto_buf = Vec::<u8>::new();
    let mut rest = data;

    while !rest.is_empty() {
        let mut pos = 0usize;
        let first = rest[pos];
        pos += 1;

        // Long Header (0x80) + Fixed Bit (0x40)
        if (first & 0x80) == 0 || (first & 0x40) == 0 {
            return None;
        }
        if pos + 4 > rest.len() {
            return None;
        }
        let version = u32::from_be_bytes([rest[pos], rest[pos + 1], rest[pos + 2], rest[pos + 3]]);
        pos += 4;
        let spec = quic_version_spec(version)?;

        // DCID
        if pos >= rest.len() {
            return None;
        }
        let dcid_len = rest[pos] as usize;
        pos += 1;
        if pos + dcid_len > rest.len() {
            return None;
        }
        let dcid = &rest[pos..pos + dcid_len];
        pos += dcid_len;

        // SCID
        if pos >= rest.len() {
            return None;
        }
        let scid_len = rest[pos] as usize;
        pos += 1 + scid_len;
        if pos > rest.len() {
            return None;
        }

        let packet_type = (first & 0x30) >> 4;
        let is_initial = packet_type == spec.type_initial;

        if is_initial {
            let token_len = read_quic_varint(rest, &mut pos)? as usize;
            if pos + token_len > rest.len() {
                return None;
            }
            pos += token_len;
        }

        let packet_len = read_quic_varint(rest, &mut pos)? as usize;
        if packet_len < 4 {
            return None;
        }
        let hdr_len = pos;
        if hdr_len + packet_len > rest.len() {
            return None;
        }

        let next_start = hdr_len + packet_len;
        let mut next_rest = &rest[next_start..];
        while !next_rest.is_empty() && next_rest[0] == 0 {
            next_rest = &next_rest[1..];
        }

        if !is_initial {
            rest = next_rest;
            continue;
        }

        // Derive client initial keys via RFC 9001 HKDF-SHA256
        let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(spec.salt), dcid);
        let client_secret = hkdf_expand_label(&initial_secret, "client in", 32)?;
        let hp_key = hkdf_expand_label(&client_secret, &format!("{} hp", spec.label_prefix), 16)?;
        let key = hkdf_expand_label(&client_secret, &format!("{} key", spec.label_prefix), 16)?;
        let iv = hkdf_expand_label(&client_secret, &format!("{} iv", spec.label_prefix), 12)?;

        // Sample for header protection starts at hdr_len + 4 (16 bytes)
        if hdr_len + 4 + 16 > rest.len() {
            return None;
        }
        let mut mask = aes::Block::from_slice(&rest[hdr_len + 4..hdr_len + 20]).to_owned();
        let aes_ecb = Aes128::new_from_slice(&hp_key).ok()?;
        aes_ecb.encrypt_block(&mut mask);

        let mut header = rest[..hdr_len + 4].to_vec();
        header[0] ^= mask[0] & 0x0f;
        let pn_len = ((header[0] & 0x03) + 1) as usize;
        for i in 0..pn_len {
            header[hdr_len + i] ^= mask[i + 1];
        }
        header.truncate(hdr_len + pn_len);

        // Construct 12-byte AES-GCM nonce: IV XOR padded packet number
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        for i in 0..pn_len {
            nonce[12 - pn_len + i] ^= header[hdr_len + i];
        }

        let ciphertext = &rest[hdr_len + pn_len..hdr_len + packet_len];
        let aead = Aes128Gcm::new_from_slice(&key).ok()?;
        let plaintext = aead
            .decrypt(
                (&nonce).into(),
                aes_gcm::aead::Payload {
                    msg: ciphertext,
                    aad: &header,
                },
            )
            .ok()?;

        // Parse QUIC frames inside decrypted Initial packet
        let mut fpos = 0usize;
        while fpos < plaintext.len() {
            let ftype = plaintext[fpos];
            fpos += 1;
            match ftype {
                0x00 | 0x01 => {} // PADDING / PING
                0x02 | 0x03 => {
                    // ACK
                    read_quic_varint(&plaintext, &mut fpos)?; // Largest Acknowledged
                    read_quic_varint(&plaintext, &mut fpos)?; // ACK Delay
                    let range_count = read_quic_varint(&plaintext, &mut fpos)?;
                    read_quic_varint(&plaintext, &mut fpos)?; // First ACK Range
                    for _ in 0..range_count {
                        read_quic_varint(&plaintext, &mut fpos)?; // Gap
                        read_quic_varint(&plaintext, &mut fpos)?; // ACK Range Length
                    }
                    if ftype == 0x03 {
                        read_quic_varint(&plaintext, &mut fpos)?;
                        read_quic_varint(&plaintext, &mut fpos)?;
                        read_quic_varint(&plaintext, &mut fpos)?;
                    }
                }
                0x06 => {
                    // CRYPTO frame
                    let offset = read_quic_varint(&plaintext, &mut fpos)? as usize;
                    let len = read_quic_varint(&plaintext, &mut fpos)? as usize;
                    if fpos + len > plaintext.len() || offset + len > 65536 {
                        return None;
                    }
                    if crypto_buf.len() < offset + len {
                        crypto_buf.resize(offset + len, 0);
                    }
                    crypto_buf[offset..offset + len].copy_from_slice(&plaintext[fpos..fpos + len]);
                    fpos += len;
                }
                0x1c => {
                    // CONNECTION_CLOSE
                    read_quic_varint(&plaintext, &mut fpos)?;
                    read_quic_varint(&plaintext, &mut fpos)?;
                    let reason_len = read_quic_varint(&plaintext, &mut fpos)? as usize;
                    if fpos + reason_len > plaintext.len() {
                        return None;
                    }
                    fpos += reason_len;
                }
                _ => return None,
            }
        }

        if let Some(domain) = parse_tls_client_hello_handshake(&crypto_buf) {
            return Some(SniffResult {
                protocol: "quic".to_string(),
                domain,
                metadata_only: false,
            });
        }

        rest = next_rest;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use mp_common::Address;
    use tokio::io::AsyncWriteExt;

    /// Build a minimal valid TLS ClientHello Handshake (without 5-byte record header).
    fn build_client_hello_handshake(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // ServerNameList entry: type(1) + len(2) + host
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00); // host_name
        sni_ext_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0); // Session ID len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // Cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // Compression methods len
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xFF) as u8);
        hs.push(((len >> 8) & 0xFF) as u8);
        hs.push((len & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn build_tls_record(sni: &str) -> Vec<u8> {
        let hs = build_client_hello_handshake(sni);
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn write_quic_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            let enc = (v as u16) | 0x4000;
            out.extend_from_slice(&enc.to_be_bytes());
        } else {
            let enc = (v as u32) | 0x8000_0000;
            out.extend_from_slice(&enc.to_be_bytes());
        }
    }

    /// Construct an authentic RFC 9000 QUIC v1 Initial packet with encrypted ClientHello.
    fn build_quic_v1_initial(sni: &str) -> Vec<u8> {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let hs = build_client_hello_handshake(sni);

        // CRYPTO frame (type 0x06, offset 0, len, data) + padding to ensure sample >= 16 bytes
        let mut frames = Vec::new();
        frames.push(0x06);
        write_quic_varint(&mut frames, 0);
        write_quic_varint(&mut frames, hs.len() as u64);
        frames.extend_from_slice(&hs);
        while frames.len() < 32 {
            frames.push(0x00);
        }

        // Unprotected header with 2-byte packet number (pn = 0x0002)
        let pn = [0x00u8, 0x02u8];
        let payload_len = pn.len() + frames.len() + 16; // pn + plaintext + 16-byte GCM tag

        let mut header = Vec::new();
        header.push(0xC0 | 0x01); // Long header, fixed bit, Initial (0b00), 2-byte PN (0b01)
        header.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
        header.push(dcid.len() as u8);
        header.extend_from_slice(&dcid);
        header.push(0); // SCID len = 0
        write_quic_varint(&mut header, 0); // Token len = 0
        write_quic_varint(&mut header, payload_len as u64);
        let hdr_len = header.len();
        header.extend_from_slice(&pn);

        // Derive RFC 9001 keys
        let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_SALT), &dcid);
        let client_secret = hkdf_expand_label(&initial_secret, "client in", 32).unwrap();
        let hp_key = hkdf_expand_label(&client_secret, "quic hp", 16).unwrap();
        let key = hkdf_expand_label(&client_secret, "quic key", 16).unwrap();
        let iv = hkdf_expand_label(&client_secret, "quic iv", 12).unwrap();

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        nonce[10] ^= pn[0];
        nonce[11] ^= pn[1];

        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let ciphertext = aead
            .encrypt(
                (&nonce).into(),
                aes_gcm::aead::Payload {
                    msg: &frames,
                    aad: &header,
                },
            )
            .unwrap();

        let mut packet = Vec::with_capacity(header.len() + ciphertext.len());
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&ciphertext);

        // Apply header protection
        let mut mask = aes::Block::from_slice(&packet[hdr_len + 4..hdr_len + 20]).to_owned();
        let aes_ecb = Aes128::new_from_slice(&hp_key).unwrap();
        aes_ecb.encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        packet[hdr_len] ^= mask[1];
        packet[hdr_len + 1] ^= mask[2];

        packet
    }

    #[test]
    fn test_sniff_tls_http_bittorrent_and_quic() {
        let tls_pkt = build_tls_record("api.melodypass.dev");
        let tls_res = sniff_tls(&tls_pkt).expect("TLS SNI");
        assert_eq!(tls_res.protocol, "tls");
        assert_eq!(tls_res.domain, "api.melodypass.dev");

        let http_req =
            b"GET /index.html HTTP/1.1\r\nHost: www.example.com:8080\r\nUser-Agent: test\r\n\r\n";
        let http_res = sniff_http(http_req).expect("HTTP Host");
        assert_eq!(http_res.protocol, "http");
        assert_eq!(http_res.domain, "www.example.com");

        let bt_pkt = b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00";
        let bt_res = sniff_bittorrent(bt_pkt).expect("BitTorrent");
        assert_eq!(bt_res.protocol, "bittorrent");

        let quic_pkt = build_quic_v1_initial("quic.cloudflare.com");
        let quic_res = sniff_quic(&quic_pkt).expect("QUIC v1 SNI");
        assert_eq!(quic_res.protocol, "quic");
        assert_eq!(quic_res.domain, "quic.cloudflare.com");
    }

    #[tokio::test]
    async fn test_sniffer_stream_preserves_bytes_and_fakedns_override() {
        let sniffer = Sniffer::new();
        let tls_pkt = build_tls_record("stream.example.org");

        let (mut writer, reader) = tokio::io::duplex(4096);
        writer.write_all(&tls_pkt).await.unwrap();
        drop(writer);

        let meta = SniffingMeta {
            enabled: true,
            dest_override: vec!["tls".into(), "http".into()],
            ..Default::default()
        };

        let (res, mut returned_stream) =
            sniffer.sniff(Box::new(reader), &meta, None).await.unwrap();
        assert_eq!(res.protocol, "tls");
        assert_eq!(res.domain, "stream.example.org");

        // Verify all peeked bytes are intact in the returned PrefixedStream
        let mut recovered = Vec::new();
        returned_stream.read_to_end(&mut recovered).await.unwrap();
        assert_eq!(recovered, tls_pkt);

        // Verify FakeDNS metadata-only override
        let fakedns = FakeDnsEngine::new_default();
        let fake_ip = fakedns.alloc_ipv4("fake.internal.test").unwrap();
        let (_, reader2) = tokio::io::duplex(64);
        let meta2 = SniffingMeta {
            enabled: true,
            dest_override: vec!["fakedns".into()],
            metadata_only: true,
            ..Default::default()
        };
        let dst = Destination::tcp(Address::Ipv4(fake_ip), 443);
        let (res2, _) = sniffer
            .sniff_with_target(Box::new(reader2), Some(&dst), &meta2, Some(&fakedns))
            .await
            .unwrap();
        assert_eq!(res2.protocol, "fakedns");
        assert_eq!(res2.domain, "fake.internal.test");
        assert!(res2.metadata_only);
    }
}

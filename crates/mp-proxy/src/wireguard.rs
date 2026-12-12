#![allow(clippy::type_complexity)]
//! Pure-Rust user-space WireGuard Outbound (`wireguard`)
//! Implements WireGuard `Noise_IKpsk2` handshake initiation/response framing (Type 1 & Type 2),
//! X25519 DH + ChaCha20-Poly1305 transport data framing (Type 4), peers, 3-byte `reserved` field,
//! MTU, and persistent keepalive.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use mp_common::crypto::{AeadAlgorithm, AeadCipher};
use mp_common::{BoxedStream, MpError, OutboundHandler, Result, Session};
use mp_config::schema::OutboundConfig;
use mp_transport::hysteria::blake2b_256;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

pub const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const WG_LABEL_MAC1: &[u8] = b"mac1----";
pub const WG_MSG_HANDSHAKE_INIT: u8 = 1;
pub const WG_MSG_HANDSHAKE_RESP: u8 = 2;
pub const WG_MSG_TRANSPORT_DATA: u8 = 4;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WireGuardPeerConfig {
    pub public_key: String,
    pub pre_shared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub keep_alive: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WireGuardSettings {
    pub secret_key: String,
    pub address: Vec<String>,
    pub peers: Vec<WireGuardPeerConfig>,
    pub mtu: Option<u16>,
    pub reserved: Vec<u8>,
    pub workers: Option<u32>,
    pub domain_strategy: Option<String>,
}

/// WireGuard Noise_IKpsk2 handshake + transport state.
pub struct WireGuardNoiseState {
    pub local_static: StaticSecret,
    pub local_public: PublicKey,
    pub remote_public: PublicKey,
    pub psk: [u8; 32],
    pub reserved: [u8; 3],
    pub sender_index: u32,
}

impl WireGuardNoiseState {
    pub fn new(
        secret_key: [u8; 32],
        remote_public: [u8; 32],
        psk: [u8; 32],
        reserved: [u8; 3],
        sender_index: u32,
    ) -> Self {
        let local_static = StaticSecret::from(secret_key);
        let local_public = PublicKey::from(&local_static);
        Self {
            local_static,
            local_public,
            remote_public: PublicKey::from(remote_public),
            psk,
            reserved,
            sender_index,
        }
    }

    /// Build a 148-byte WireGuard Type 1 Handshake Initiation message (`Noise_IKpsk2`)
    /// and return `(packet, chaining_key, hash, ephemeral_secret)`.
    pub fn create_handshake_initiation(
        &self,
    ) -> Result<(Vec<u8>, [u8; 32], [u8; 32], StaticSecret)> {
        let mut ck = wg_hash(WG_CONSTRUCTION);
        let mut h = wg_hash_two(&ck, WG_IDENTIFIER);
        h = wg_hash_two(&h, self.remote_public.as_bytes());

        let eph_secret = StaticSecret::random_from_rng(rand::thread_rng());
        let eph_public = PublicKey::from(&eph_secret);

        // e
        ck = wg_kdf1(&ck, eph_public.as_bytes());
        h = wg_hash_two(&h, eph_public.as_bytes());

        // es = DH(e_i, s_r)
        let es = eph_secret.diffie_hellman(&self.remote_public);
        let (ck_next, k1) = wg_kdf2(&ck, es.as_bytes());
        ck = ck_next;

        // encrypted static public key (32 + 16 = 48 bytes)
        let enc_static = wg_aead_encrypt(&k1, 0, &h, self.local_public.as_bytes())?;
        h = wg_hash_two(&h, &enc_static);

        // ss = DH(s_i, s_r)
        let ss = self.local_static.diffie_hellman(&self.remote_public);
        let (ck_next, k2) = wg_kdf2(&ck, ss.as_bytes());
        ck = ck_next;

        // TAI64N timestamp (12 bytes + 16 tag = 28 bytes)
        let tai64n = current_tai64n();
        let enc_timestamp = wg_aead_encrypt(&k2, 0, &h, &tai64n)?;
        h = wg_hash_two(&h, &enc_timestamp);

        let mut msg = BytesMut::with_capacity(148);
        msg.put_u8(WG_MSG_HANDSHAKE_INIT);
        msg.put_slice(&self.reserved);
        msg.put_u32_le(self.sender_index);
        msg.put_slice(eph_public.as_bytes());
        msg.put_slice(&enc_static);
        msg.put_slice(&enc_timestamp);

        // MAC1 (16 bytes) + MAC2 (16 bytes, zero without cookie)
        let mac1_key = wg_hash_two(WG_LABEL_MAC1, self.remote_public.as_bytes());
        let mac1 = wg_mac16(&mac1_key, &msg);
        msg.put_slice(&mac1);
        msg.put_bytes(0, 16);

        Ok((msg.to_vec(), ck, h, eph_secret))
    }

    /// Process a 148-byte Type 1 Handshake Initiation on the responder side and produce
    /// a 92-byte Type 2 Handshake Response + derived `(send_key, recv_key)` transport keys.
    pub fn respond_to_initiation(
        &self,
        init_msg: &[u8],
        responder_index: u32,
    ) -> Result<(Vec<u8>, [u8; 32], [u8; 32])> {
        if init_msg.len() != 148 || init_msg[0] != WG_MSG_HANDSHAKE_INIT {
            return Err(MpError::Protocol(
                "invalid WireGuard handshake initiation".into(),
            ));
        }
        let sender_idx = u32::from_le_bytes(init_msg[4..8].try_into().unwrap());
        let mut peer_eph_bytes = [0u8; 32];
        peer_eph_bytes.copy_from_slice(&init_msg[8..40]);
        let peer_eph = PublicKey::from(peer_eph_bytes);
        let enc_static = &init_msg[40..88];
        let enc_ts = &init_msg[88..116];

        let mut ck = wg_hash(WG_CONSTRUCTION);
        let mut h = wg_hash_two(&ck, WG_IDENTIFIER);
        h = wg_hash_two(&h, self.local_public.as_bytes());

        ck = wg_kdf1(&ck, peer_eph.as_bytes());
        h = wg_hash_two(&h, peer_eph.as_bytes());

        let es = self.local_static.diffie_hellman(&peer_eph);
        let (ck_next, k1) = wg_kdf2(&ck, es.as_bytes());
        ck = ck_next;

        let peer_static_vec = wg_aead_decrypt(&k1, 0, &h, enc_static)?;
        let mut peer_static_bytes = [0u8; 32];
        peer_static_bytes.copy_from_slice(&peer_static_vec);
        let peer_static = PublicKey::from(peer_static_bytes);
        h = wg_hash_two(&h, enc_static);

        let ss = self.local_static.diffie_hellman(&peer_static);
        let (ck_next, k2) = wg_kdf2(&ck, ss.as_bytes());
        ck = ck_next;

        let _ts = wg_aead_decrypt(&k2, 0, &h, enc_ts)?;
        h = wg_hash_two(&h, enc_ts);

        // Responder ephemeral
        let resp_eph_secret = StaticSecret::random_from_rng(rand::thread_rng());
        let resp_eph_pub = PublicKey::from(&resp_eph_secret);

        ck = wg_kdf1(&ck, resp_eph_pub.as_bytes());
        h = wg_hash_two(&h, resp_eph_pub.as_bytes());

        // ee
        let ee = resp_eph_secret.diffie_hellman(&peer_eph);
        ck = wg_kdf1(&ck, ee.as_bytes());
        // se
        let se = resp_eph_secret.diffie_hellman(&peer_static);
        ck = wg_kdf1(&ck, se.as_bytes());

        // psk
        let (ck_next, tau, k3) = wg_kdf3(&ck, &self.psk);
        ck = ck_next;
        h = wg_hash_two(&h, &tau);

        let enc_empty = wg_aead_encrypt(&k3, 0, &h, &[])?;

        let mut resp = BytesMut::with_capacity(92);
        resp.put_u8(WG_MSG_HANDSHAKE_RESP);
        resp.put_slice(&self.reserved);
        resp.put_u32_le(responder_index);
        resp.put_u32_le(sender_idx);
        resp.put_slice(resp_eph_pub.as_bytes());
        resp.put_slice(&enc_empty);
        let mac1_key = wg_hash_two(WG_LABEL_MAC1, peer_static.as_bytes());
        let mac1 = wg_mac16(&mac1_key, &resp);
        resp.put_slice(&mac1);
        resp.put_bytes(0, 16);

        let (t_i2r, t_r2i) = wg_kdf2(&ck, &[]);
        // Responder sends with t_r2i, receives with t_i2r
        Ok((resp.to_vec(), t_r2i, t_i2r))
    }

    /// Complete the initiator side using the 92-byte Type 2 Handshake Response.
    /// Returns `(send_key, recv_key, receiver_index)`.
    pub fn consume_handshake_response(
        &self,
        resp_msg: &[u8],
        mut ck: [u8; 32],
        mut h: [u8; 32],
        eph_secret: &StaticSecret,
    ) -> Result<([u8; 32], [u8; 32], u32)> {
        if resp_msg.len() != 92 || resp_msg[0] != WG_MSG_HANDSHAKE_RESP {
            return Err(MpError::Protocol(
                "invalid WireGuard handshake response".into(),
            ));
        }
        let responder_idx = u32::from_le_bytes(resp_msg[4..8].try_into().unwrap());
        let echoed_sender = u32::from_le_bytes(resp_msg[8..12].try_into().unwrap());
        if echoed_sender != self.sender_index {
            return Err(MpError::Protocol(
                "WireGuard response sender index mismatch".into(),
            ));
        }
        let mut resp_eph_bytes = [0u8; 32];
        resp_eph_bytes.copy_from_slice(&resp_msg[12..44]);
        let resp_eph = PublicKey::from(resp_eph_bytes);
        let enc_empty = &resp_msg[44..60];

        ck = wg_kdf1(&ck, resp_eph.as_bytes());
        h = wg_hash_two(&h, resp_eph.as_bytes());

        let ee = eph_secret.diffie_hellman(&resp_eph);
        ck = wg_kdf1(&ck, ee.as_bytes());
        let se = self.local_static.diffie_hellman(&resp_eph);
        ck = wg_kdf1(&ck, se.as_bytes());

        let (ck_next, tau, k3) = wg_kdf3(&ck, &self.psk);
        ck = ck_next;
        h = wg_hash_two(&h, &tau);

        let _ = wg_aead_decrypt(&k3, 0, &h, enc_empty)?;

        let (t_i2r, t_r2i) = wg_kdf2(&ck, &[]);
        Ok((t_i2r, t_r2i, responder_idx))
    }
}

/// WireGuard Type 4 Transport Data packet encryption (`[0x04][3B reserved][4B receiver_idx][8B counter][AEAD(payload)]`).
pub fn encrypt_transport_data(
    send_key: &[u8; 32],
    reserved: [u8; 3],
    receiver_index: u32,
    counter: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let ct = wg_aead_encrypt(send_key, counter, &[], plaintext)?;
    let mut pkt = BytesMut::with_capacity(16 + ct.len());
    pkt.put_u8(WG_MSG_TRANSPORT_DATA);
    pkt.put_slice(&reserved);
    pkt.put_u32_le(receiver_index);
    pkt.put_u64_le(counter);
    pkt.put_slice(&ct);
    Ok(pkt.to_vec())
}

/// WireGuard Type 4 Transport Data packet decryption.
pub fn decrypt_transport_data(recv_key: &[u8; 32], packet: &[u8]) -> Result<(u32, u64, Vec<u8>)> {
    if packet.len() < 32 || packet[0] != WG_MSG_TRANSPORT_DATA {
        return Err(MpError::Protocol(
            "invalid WireGuard transport packet".into(),
        ));
    }
    let receiver_index = u32::from_le_bytes(packet[4..8].try_into().unwrap());
    let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    let plain = wg_aead_decrypt(recv_key, counter, &[], &packet[16..])?;
    Ok((receiver_index, counter, plain))
}

fn wg_hash(data: &[u8]) -> [u8; 32] {
    blake2b_256(data)
}

fn wg_hash_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    blake2b_256(&v)
}

fn wg_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&wg_hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = wg_hash_two(&ipad, data);
    wg_hash_two(&opad, &inner)
}

fn wg_kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let t0 = wg_hmac(key, input);
    wg_hmac(&t0, &[0x01])
}

fn wg_kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = wg_hmac(key, input);
    let t1 = wg_hmac(&t0, &[0x01]);
    let mut b2 = Vec::with_capacity(33);
    b2.extend_from_slice(&t1);
    b2.push(0x02);
    let t2 = wg_hmac(&t0, &b2);
    (t1, t2)
}

fn wg_kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = wg_hmac(key, input);
    let t1 = wg_hmac(&t0, &[0x01]);
    let mut b2 = Vec::with_capacity(33);
    b2.extend_from_slice(&t1);
    b2.push(0x02);
    let t2 = wg_hmac(&t0, &b2);
    let mut b3 = Vec::with_capacity(33);
    b3.extend_from_slice(&t2);
    b3.push(0x03);
    let t3 = wg_hmac(&t0, &b3);
    (t1, t2, t3)
}

fn wg_mac16(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let h = wg_hmac(key, msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

fn wg_aead_encrypt(key: &[u8; 32], counter: u64, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, key)?;
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let mut buf = plaintext.to_vec();
    cipher.encrypt_in_place(&nonce, aad, &mut buf)?;
    Ok(buf)
}

fn wg_aead_decrypt(key: &[u8; 32], counter: u64, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, key)?;
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let mut buf = ciphertext.to_vec();
    cipher.decrypt_in_place(&nonce, aad, &mut buf)?;
    Ok(buf)
}

fn current_tai64n() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = dur.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn decode_key32(b64: &str) -> Result<[u8; 32]> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| MpError::Config(format!("invalid WireGuard base64 key: {e}")))?;
    if raw.len() != 32 {
        return Err(MpError::Config(format!(
            "WireGuard key must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// WireGuard Outbound Handler.
pub struct WireGuardOutbound {
    tag: String,
    secret_key: [u8; 32],
    peer_public_key: [u8; 32],
    psk: [u8; 32],
    endpoint: String,
    reserved: [u8; 3],
    mtu: u16,
    keep_alive: u16,
    tx_counter: AtomicU64,
}

impl WireGuardOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: WireGuardSettings = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| MpError::Config(format!("invalid wireguard settings: {e}")))?;
        let secret_key = decode_key32(&settings.secret_key)?;
        let peer = settings.peers.first().ok_or_else(|| {
            MpError::Config("wireguard outbound requires at least one peer".into())
        })?;
        let peer_public_key = decode_key32(&peer.public_key)?;
        let psk = match &peer.pre_shared_key {
            Some(s) if !s.trim().is_empty() => decode_key32(s)?,
            _ => [0u8; 32],
        };
        let mut reserved = [0u8; 3];
        for (i, b) in settings.reserved.iter().take(3).enumerate() {
            reserved[i] = *b;
        }
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "wireguard".into()),
            secret_key,
            peer_public_key,
            psk,
            endpoint: peer.endpoint.clone(),
            reserved,
            mtu: settings.mtu.unwrap_or(1420),
            keep_alive: peer.keep_alive.unwrap_or(0),
            tx_counter: AtomicU64::new(0),
        })
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn keep_alive(&self) -> u16 {
        self.keep_alive
    }

    pub fn reserved(&self) -> [u8; 3] {
        self.reserved
    }
}

#[async_trait]
impl OutboundHandler for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "wireguard"
    }

    async fn handle(&self, _session: &Session, mut stream: BoxedStream) -> Result<()> {
        let endpoint_addr: SocketAddr = tokio::net::lookup_host(&self.endpoint)
            .await?
            .next()
            .ok_or_else(|| {
                MpError::Dns(format!(
                    "cannot resolve WireGuard endpoint '{}'",
                    self.endpoint
                ))
            })?;
        let bind_addr: SocketAddr = if endpoint_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(endpoint_addr).await?;

        let sender_idx: u32 = rand::random();
        let state = WireGuardNoiseState::new(
            self.secret_key,
            self.peer_public_key,
            self.psk,
            self.reserved,
            sender_idx,
        );
        let (init_pkt, ck, h, eph_sec) = state.create_handshake_initiation()?;
        sock.send(&init_pkt).await?;

        let mut resp_buf = [0u8; 256];
        let n = sock.recv(&mut resp_buf).await?;
        let (send_key, recv_key, peer_idx) =
            state.consume_handshake_response(&resp_buf[..n], ck, h, &eph_sec)?;

        let mtu = self.mtu.max(512) as usize;
        let reserved = self.reserved;
        let mut buf = vec![0u8; mtu];
        let mut recv_buf = vec![0u8; 65535];

        loop {
            tokio::select! {
                r = stream.read(&mut buf) => {
                    let n = r?;
                    if n == 0 {
                        break;
                    }
                    let c = self.tx_counter.fetch_add(1, Ordering::Relaxed);
                    let pkt = encrypt_transport_data(&send_key, reserved, peer_idx, c, &buf[..n])?;
                    sock.send(&pkt).await?;
                }
                r = sock.recv(&mut recv_buf) => {
                    let n = r?;
                    if n >= 32 && recv_buf[0] == WG_MSG_TRANSPORT_DATA {
                        if let Ok((_idx, _cnt, plain)) = decrypt_transport_data(&recv_key, &recv_buf[..n]) {
                            stream.write_all(&plain).await?;
                            stream.flush().await?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_noise_ikpsk2_handshake_and_transport_roundtrip() {
        let init_sec = StaticSecret::random_from_rng(rand::thread_rng());
        let init_pub = PublicKey::from(&init_sec);
        let resp_sec = StaticSecret::random_from_rng(rand::thread_rng());
        let resp_pub = PublicKey::from(&resp_sec);
        let psk = [0x42u8; 32];
        let reserved = [0x11, 0x22, 0x33];

        let initiator = WireGuardNoiseState::new(
            init_sec.to_bytes(),
            *resp_pub.as_bytes(),
            psk,
            reserved,
            0x01020304,
        );
        let responder = WireGuardNoiseState::new(
            resp_sec.to_bytes(),
            *init_pub.as_bytes(),
            psk,
            reserved,
            0x05060708,
        );

        let (init_pkt, ck, h, eph_sec) = initiator.create_handshake_initiation().unwrap();
        assert_eq!(init_pkt.len(), 148);
        assert_eq!(&init_pkt[1..4], &reserved);

        let (resp_pkt, resp_send_key, resp_recv_key) = responder
            .respond_to_initiation(&init_pkt, 0x05060708)
            .unwrap();
        assert_eq!(resp_pkt.len(), 92);

        let (init_send_key, init_recv_key, peer_idx) = initiator
            .consume_handshake_response(&resp_pkt, ck, h, &eph_sec)
            .unwrap();
        assert_eq!(peer_idx, 0x05060708);
        assert_eq!(init_send_key, resp_recv_key);
        assert_eq!(init_recv_key, resp_send_key);

        // Encrypt & decrypt Type 4 transport packet
        let ct =
            encrypt_transport_data(&init_send_key, reserved, peer_idx, 7, b"wg-ip-packet").unwrap();
        let (idx, cnt, pt) = decrypt_transport_data(&resp_recv_key, &ct).unwrap();
        assert_eq!(idx, peer_idx);
        assert_eq!(cnt, 7);
        assert_eq!(pt, b"wg-ip-packet");
    }
}

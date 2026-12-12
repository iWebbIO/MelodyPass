//! Pure-Rust mKCP reliable UDP transport + Xray packet header obfuscators & seed scrambling.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::{KcpConfig, SockOptConfig};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

use crate::sockopt::bind_udp_socket;

/// Xray mKCP UDP packet header obfuscator types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KcpHeaderType {
    None,
    Srtp,
    Utp,
    WechatVideo,
    Dtls,
    Wireguard,
    Dns,
}

impl KcpHeaderType {
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "srtp" => Self::Srtp,
            "utp" => Self::Utp,
            "wechat-video" | "wechat" => Self::WechatVideo,
            "dtls" => Self::Dtls,
            "wireguard" => Self::Wireguard,
            "dns" => Self::Dns,
            _ => Self::None,
        }
    }

    pub fn from_config(cfg: &KcpConfig) -> Self {
        let name = cfg
            .header
            .as_ref()
            .and_then(|v| v.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        Self::from_name(name)
    }

    pub fn overhead(self) -> usize {
        match self {
            Self::None => 0,
            Self::Srtp => 4,
            Self::Utp => 4,
            Self::WechatVideo => 13,
            Self::Dtls => 13,
            Self::Wireguard => 4,
            Self::Dns => 12,
        }
    }
}

/// Stateful packet header obfuscator supporting all 7 Xray mKCP header modes.
pub struct KcpHeaderObfuscator {
    kind: KcpHeaderType,
    seq: AtomicU16,
    epoch_seq: AtomicU32,
}

impl KcpHeaderObfuscator {
    pub fn new(kind: KcpHeaderType) -> Self {
        Self {
            kind,
            seq: AtomicU16::new(rand::random()),
            epoch_seq: AtomicU32::new(1),
        }
    }

    pub fn kind(&self) -> KcpHeaderType {
        self.kind
    }

    /// Wrap `payload` with the configured fake protocol header.
    pub fn wrap(&self, payload: &[u8]) -> Vec<u8> {
        match self.kind {
            KcpHeaderType::None => payload.to_vec(),
            KcpHeaderType::Srtp => {
                let s = self.seq.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::with_capacity(4 + payload.len());
                out.push(0x80);
                out.push(0x60);
                out.extend_from_slice(&s.to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            KcpHeaderType::Utp => {
                let ext = self.seq.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::with_capacity(4 + payload.len());
                out.push(0x01);
                out.push(0x00);
                out.extend_from_slice(&ext.to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            KcpHeaderType::WechatVideo => {
                let s = self.epoch_seq.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::with_capacity(13 + payload.len());
                out.push(0xa1);
                out.push(0x08);
                out.extend_from_slice(&s.to_be_bytes());
                out.push(0x00);
                out.push(0x10);
                out.push(0x11);
                out.push(0x18);
                out.push(0x30);
                out.push(0x22);
                out.push(0x30);
                out.extend_from_slice(payload);
                out
            }
            KcpHeaderType::Dtls => {
                let s = self.epoch_seq.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::with_capacity(13 + payload.len());
                out.push(0x17); // Application Data
                out.push(0xfe); // DTLS 1.2 major
                out.push(0xfd); // DTLS 1.2 minor
                out.extend_from_slice(&1u16.to_be_bytes()); // epoch
                out.extend_from_slice(&0u16.to_be_bytes()); // seq high
                out.extend_from_slice(&s.to_be_bytes()); // seq low
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            KcpHeaderType::Wireguard => {
                let mut out = Vec::with_capacity(4 + payload.len());
                out.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]);
                out.extend_from_slice(payload);
                out
            }
            KcpHeaderType::Dns => {
                let txid = self.seq.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::with_capacity(12 + payload.len());
                out.extend_from_slice(&txid.to_be_bytes());
                out.extend_from_slice(&[0x01, 0x00]); // standard query flags
                out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
                out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                out.extend_from_slice(payload);
                out
            }
        }
    }

    /// Strip the fake protocol header from `packet`, returning the inner payload slice.
    pub fn unwrap<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let ovh = self.kind.overhead();
        if packet.len() < ovh {
            return None;
        }
        Some(&packet[ovh..])
    }
}

/// FNV1a-32 hash used by default mKCP packet verification when no AEAD seed is set.
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

/// mKCP packet-level authentication/encryption (FNV1a-32 checksum or AES-128-GCM seed AEAD).
#[allow(clippy::large_enum_variant)]
pub enum KcpPacketCrypto {
    Fnv1a,
    AeadSeed(Aes128Gcm),
}

impl KcpPacketCrypto {
    pub fn from_seed(seed: Option<&str>) -> Self {
        match seed.filter(|s| !s.is_empty()) {
            None => Self::Fnv1a,
            Some(s) => {
                let hash = Sha256::digest(s.as_bytes());
                let cipher = Aes128Gcm::new_from_slice(&hash[..16]).expect("16-byte AES-128 key");
                Self::AeadSeed(cipher)
            }
        }
    }

    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        match self {
            Self::Fnv1a => {
                let sum = fnv1a_32(plaintext);
                let mut out = Vec::with_capacity(4 + plaintext.len());
                out.extend_from_slice(&sum.to_be_bytes());
                out.extend_from_slice(plaintext);
                out
            }
            Self::AeadSeed(cipher) => {
                let mut nonce_bytes = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut nonce_bytes);
                let nonce = Nonce::from_slice(&nonce_bytes);
                let ct = cipher
                    .encrypt(nonce, plaintext)
                    .expect("AES-128-GCM seal should not fail");
                let mut out = Vec::with_capacity(12 + ct.len());
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(&ct);
                out
            }
        }
    }

    pub fn open(&self, packet: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Fnv1a => {
                if packet.len() < 4 {
                    return None;
                }
                let expected = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
                let body = &packet[4..];
                if fnv1a_32(body) != expected {
                    return None;
                }
                Some(body.to_vec())
            }
            Self::AeadSeed(cipher) => {
                if packet.len() < 12 + 16 {
                    return None;
                }
                let nonce = Nonce::from_slice(&packet[..12]);
                cipher.decrypt(nonce, &packet[12..]).ok()
            }
        }
    }
}

const CMD_DATA: u8 = 1;
const CMD_ACK: u8 = 2;
const CMD_FIN: u8 = 4;
const SEG_HDR_LEN: usize = 20;

#[derive(Debug, Clone)]
struct KcpSegment {
    conv: u32,
    cmd: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    data: Vec<u8>,
}

impl KcpSegment {
    fn encode(&self) -> Vec<u8> {
        let mut buf = BytesMut::with_capacity(SEG_HDR_LEN + self.data.len());
        buf.put_u32(self.conv);
        buf.put_u8(self.cmd);
        buf.put_u8(0); // flags
        buf.put_u16(self.wnd);
        buf.put_u32(self.ts);
        buf.put_u32(self.sn);
        buf.put_u32(self.una);
        buf.put_slice(&self.data);
        buf.to_vec()
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SEG_HDR_LEN {
            return None;
        }
        let conv = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let cmd = raw[4];
        let wnd = u16::from_be_bytes([raw[6], raw[7]]);
        let ts = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let sn = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let una = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let data = raw[SEG_HDR_LEN..].to_vec();
        Some(Self {
            conv,
            cmd,
            wnd,
            ts,
            sn,
            una,
            data,
        })
    }
}

struct SentEntry {
    seg: KcpSegment,
    last_sent: Instant,
    retransmits: u32,
}

fn spawn_kcp_session(
    conv: u32,
    peer: SocketAddr,
    socket: Arc<UdpSocket>,
    mut incoming_rx: mpsc::Receiver<KcpSegment>,
    header: Arc<KcpHeaderObfuscator>,
    crypto: Arc<KcpPacketCrypto>,
    cfg: KcpConfig,
) -> BoxedStream {
    let (app_side, mut bridge_side) = tokio::io::duplex(128 * 1024);

    let mtu = cfg.mtu.unwrap_or(1350).clamp(576, 1460) as usize;
    let max_payload = mtu
        .saturating_sub(header.kind().overhead() + 32 + SEG_HDR_LEN)
        .max(256);
    let tti = Duration::from_millis(cfg.tti.unwrap_or(20).clamp(10, 100) as u64);
    let congestion = cfg.congestion;

    tokio::spawn(async move {
        let (mut br_read, mut br_write) = tokio::io::split(&mut bridge_side);
        let mut snd_nxt: u32 = 0;
        let mut rcv_nxt: u32 = 0;
        let mut unacked: BTreeMap<u32, SentEntry> = BTreeMap::new();
        let mut recv_reorder: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut cwnd: usize = if congestion { 16 } else { 128 };
        let start = Instant::now();
        let mut ticker = tokio::time::interval(tti);
        let mut read_buf = vec![0u8; max_payload];
        let mut local_closed = false;
        let mut remote_closed = false;

        let send_raw = |seg: &KcpSegment,
                        sock: &Arc<UdpSocket>,
                        hdr: &Arc<KcpHeaderObfuscator>,
                        cry: &Arc<KcpPacketCrypto>| {
            let wire = hdr.wrap(&cry.seal(&seg.encode()));
            let sock = sock.clone();
            async move {
                let _ = sock.send_to(&wire, peer).await;
            }
        };

        loop {
            if local_closed && remote_closed && unacked.is_empty() {
                break;
            }
            tokio::select! {
                res = br_read.read(&mut read_buf), if !local_closed && unacked.len() < cwnd => {
                    match res {
                        Ok(0) => {
                            local_closed = true;
                            let fin = KcpSegment {
                                conv,
                                cmd: CMD_FIN,
                                wnd: 128,
                                ts: start.elapsed().as_millis() as u32,
                                sn: snd_nxt,
                                una: rcv_nxt,
                                data: Vec::new(),
                            };
                            snd_nxt = snd_nxt.wrapping_add(1);
                            send_raw(&fin, &socket, &header, &crypto).await;
                            unacked.insert(fin.sn, SentEntry { seg: fin, last_sent: Instant::now(), retransmits: 0 });
                        }
                        Ok(n) => {
                            let seg = KcpSegment {
                                conv,
                                cmd: CMD_DATA,
                                wnd: 128,
                                ts: start.elapsed().as_millis() as u32,
                                sn: snd_nxt,
                                una: rcv_nxt,
                                data: read_buf[..n].to_vec(),
                            };
                            snd_nxt = snd_nxt.wrapping_add(1);
                            send_raw(&seg, &socket, &header, &crypto).await;
                            unacked.insert(seg.sn, SentEntry { seg, last_sent: Instant::now(), retransmits: 0 });
                        }
                        Err(_) => {
                            local_closed = true;
                        }
                    }
                }
                maybe_seg = incoming_rx.recv() => {
                    let Some(seg) = maybe_seg else {
                        break;
                    };
                    // Prune cumulatively ACKed segments
                    unacked.retain(|&sn, _| sn.wrapping_sub(seg.una) < 0x8000_0000);

                    match seg.cmd {
                        CMD_ACK => {
                            if unacked.remove(&seg.sn).is_some() && congestion && cwnd < 256 {
                                cwnd += 1;
                            }
                        }
                        CMD_DATA => {
                            let ack = KcpSegment {
                                conv,
                                cmd: CMD_ACK,
                                wnd: 128,
                                ts: seg.ts,
                                sn: seg.sn,
                                una: rcv_nxt,
                                data: Vec::new(),
                            };
                            send_raw(&ack, &socket, &header, &crypto).await;

                            if seg.sn >= rcv_nxt {
                                recv_reorder.entry(seg.sn).or_insert(seg.data);
                                while let Some(payload) = recv_reorder.remove(&rcv_nxt) {
                                    rcv_nxt = rcv_nxt.wrapping_add(1);
                                    if !payload.is_empty() && br_write.write_all(&payload).await.is_err() {
                                        remote_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        CMD_FIN => {
                            let ack = KcpSegment {
                                conv,
                                cmd: CMD_ACK,
                                wnd: 128,
                                ts: seg.ts,
                                sn: seg.sn,
                                una: rcv_nxt.max(seg.sn.wrapping_add(1)),
                                data: Vec::new(),
                            };
                            send_raw(&ack, &socket, &header, &crypto).await;
                            remote_closed = true;
                            let _ = br_write.shutdown().await;
                        }
                        _ => {}
                    }
                }
                _ = ticker.tick() => {
                    let now = Instant::now();
                    let rto = Duration::from_millis(80);
                    let mut timed_out = false;
                    for entry in unacked.values_mut() {
                        if now.duration_since(entry.last_sent) >= rto {
                            if entry.retransmits >= 20 {
                                timed_out = true;
                                break;
                            }
                            entry.retransmits += 1;
                            entry.last_sent = now;
                            if congestion && cwnd > 4 {
                                cwnd = (cwnd / 2).max(4);
                            }
                            send_raw(&entry.seg, &socket, &header, &crypto).await;
                        }
                    }
                    if timed_out {
                        break;
                    }
                }
            }
        }
        let _ = br_write.shutdown().await;
    });

    Box::new(app_side)
}

/// Dial an mKCP server at `dest` over UDP.
pub async fn connect_kcp(
    dest: SocketAddr,
    cfg: &KcpConfig,
    sockopt: Option<&SockOptConfig>,
) -> Result<BoxedStream> {
    let bind_addr: SocketAddr = match dest {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let socket = Arc::new(bind_udp_socket(bind_addr, sockopt)?);
    let header = Arc::new(KcpHeaderObfuscator::new(KcpHeaderType::from_config(cfg)));
    let crypto = Arc::new(KcpPacketCrypto::from_seed(cfg.seed.as_deref()));
    let conv: u32 = rand::random();

    let (tx, rx) = mpsc::channel::<KcpSegment>(256);
    let sock_rx = socket.clone();
    let hdr_rx = header.clone();
    let cry_rx = crypto.clone();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = sock_rx.recv_from(&mut buf).await {
            if from != dest {
                continue;
            }
            let Some(unwrapped) = hdr_rx.unwrap(&buf[..n]) else {
                continue;
            };
            let Some(plain) = cry_rx.open(unwrapped) else {
                continue;
            };
            let Some(seg) = KcpSegment::decode(&plain) else {
                continue;
            };
            if seg.conv != conv {
                continue;
            }
            if tx.send(seg).await.is_err() {
                break;
            }
        }
    });

    Ok(spawn_kcp_session(
        conv,
        dest,
        socket,
        rx,
        header,
        crypto,
        cfg.clone(),
    ))
}

/// mKCP UDP server listener accepting reliable streams multiplexed by `(SocketAddr, conv)`.
pub struct KcpListener {
    local_addr: SocketAddr,
    accept_rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
}

impl KcpListener {
    pub async fn bind(
        addr: SocketAddr,
        cfg: KcpConfig,
        sockopt: Option<&SockOptConfig>,
    ) -> Result<Self> {
        let socket = Arc::new(bind_udp_socket(addr, sockopt)?);
        let local_addr = socket.local_addr()?;
        let header = Arc::new(KcpHeaderObfuscator::new(KcpHeaderType::from_config(&cfg)));
        let crypto = Arc::new(KcpPacketCrypto::from_seed(cfg.seed.as_deref()));

        let (accept_tx, accept_rx) = mpsc::channel::<(BoxedStream, SocketAddr)>(128);
        let sessions: Arc<DashMap<(SocketAddr, u32), mpsc::Sender<KcpSegment>>> =
            Arc::new(DashMap::new());

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let Some(unwrapped) = header.unwrap(&buf[..n]) else {
                    continue;
                };
                let Some(plain) = crypto.open(unwrapped) else {
                    continue;
                };
                let Some(seg) = KcpSegment::decode(&plain) else {
                    continue;
                };
                let key = (peer, seg.conv);
                let tx = if let Some(existing) = sessions.get(&key) {
                    existing.clone()
                } else {
                    let (stx, srx) = mpsc::channel::<KcpSegment>(256);
                    sessions.insert(key, stx.clone());
                    let stream = spawn_kcp_session(
                        seg.conv,
                        peer,
                        socket.clone(),
                        srx,
                        header.clone(),
                        crypto.clone(),
                        cfg.clone(),
                    );
                    if accept_tx.send((stream, peer)).await.is_err() {
                        break;
                    }
                    stx
                };
                if tx.send(seg).await.is_err() {
                    sessions.remove(&key);
                }
            }
        });

        Ok(Self {
            local_addr,
            accept_rx: Mutex::new(accept_rx),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    pub async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(MpError::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kcp_all_header_obfuscators_roundtrip() {
        let kinds = [
            KcpHeaderType::None,
            KcpHeaderType::Srtp,
            KcpHeaderType::Utp,
            KcpHeaderType::WechatVideo,
            KcpHeaderType::Dtls,
            KcpHeaderType::Wireguard,
            KcpHeaderType::Dns,
        ];
        let payload = b"melodypass-mkcp-test-packet";
        for kind in kinds {
            let obfs = KcpHeaderObfuscator::new(kind);
            let wrapped = obfs.wrap(payload);
            assert_eq!(wrapped.len(), payload.len() + kind.overhead());
            let unwrapped = obfs.unwrap(&wrapped).unwrap();
            assert_eq!(unwrapped, payload);
        }
    }

    #[test]
    fn kcp_crypto_fnv1a_and_aead_seed_roundtrip() {
        let data = b"kcp segment bytes";
        let fnv = KcpPacketCrypto::from_seed(None);
        let sealed = fnv.seal(data);
        assert_eq!(fnv.open(&sealed).unwrap(), data);

        let aead = KcpPacketCrypto::from_seed(Some("my-secret-seed"));
        let sealed2 = aead.seal(data);
        assert_eq!(aead.open(&sealed2).unwrap(), data);
        assert!(KcpPacketCrypto::from_seed(Some("wrong-seed"))
            .open(&sealed2)
            .is_none());
    }

    #[tokio::test]
    async fn kcp_loopback_with_dtls_header_and_seed() {
        let cfg = KcpConfig {
            mtu: Some(1350),
            tti: Some(15),
            congestion: true,
            header: Some(serde_json::json!({ "type": "dtls" })),
            seed: Some("kcp-loopback-seed".to_string()),
            ..Default::default()
        };

        let listener = KcpListener::bind("127.0.0.1:0".parse().unwrap(), cfg.clone(), None)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _peer) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello mkcp over udp");
            s.write_all(b"mkcp-server-reply").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = connect_kcp(addr, &cfg, None).await.unwrap();
        c.write_all(b"hello mkcp over udp").await.unwrap();
        c.flush().await.unwrap();

        let mut resp = [0u8; 64];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"mkcp-server-reply");
        c.shutdown().await.unwrap();
        srv.await.unwrap();
    }
}

//! Pure-Rust Finalmask packet & stream noise/obfuscation pipeline.
//!
//! Supports `tcp` stream masks (`fragment`, `noise`, `xor`) and `udp` packet masks
//! (`salamander`, `header-*`, `xor`, `noise`) configured via `streamSettings.finalmask`.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use mp_common::{BoxedStream, MpError, Result};
use rand::Rng;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::hysteria::SalamanderObfuscator;
use crate::kcp::{KcpHeaderObfuscator, KcpHeaderType};

/// Parsed stream-level finalmask stage.
#[derive(Debug, Clone)]
pub enum StreamMaskStage {
    Fragment {
        min_len: usize,
        max_len: usize,
        min_interval_ms: u64,
        max_interval_ms: u64,
    },
    Xor {
        key: Vec<u8>,
    },
}

/// Parsed UDP packet-level finalmask stage.
pub enum PacketMaskStage {
    Salamander(SalamanderObfuscator),
    Header(KcpHeaderObfuscator),
    Xor(Vec<u8>),
}

/// Parsed Finalmask pipeline configuration from `streamSettings.finalmask`.
#[derive(Default)]
pub struct FinalmaskPipeline {
    pub tcp_stages: Vec<StreamMaskStage>,
    pub udp_stages: Vec<PacketMaskStage>,
}

fn parse_range_usize(val: Option<&Value>, default: (usize, usize)) -> (usize, usize) {
    match val {
        Some(Value::Number(n)) => {
            let v = n.as_u64().unwrap_or(default.0 as u64) as usize;
            (v.max(1), v.max(1))
        }
        Some(Value::String(s)) => {
            if let Some((a, b)) = s.split_once('-') {
                let lo = a.trim().parse::<usize>().unwrap_or(default.0).max(1);
                let hi = b.trim().parse::<usize>().unwrap_or(default.1).max(1);
                (lo.min(hi), lo.max(hi))
            } else {
                let v = s.trim().parse::<usize>().unwrap_or(default.0).max(1);
                (v, v)
            }
        }
        _ => default,
    }
}

fn parse_range_u64(val: Option<&Value>, default: (u64, u64)) -> (u64, u64) {
    match val {
        Some(Value::Number(n)) => {
            let v = n.as_u64().unwrap_or(default.0);
            (v, v)
        }
        Some(Value::String(s)) => {
            if let Some((a, b)) = s.split_once('-') {
                let lo = a.trim().parse::<u64>().unwrap_or(default.0);
                let hi = b.trim().parse::<u64>().unwrap_or(default.1);
                (lo.min(hi), lo.max(hi))
            } else {
                let v = s.trim().parse::<u64>().unwrap_or(default.0);
                (v, v)
            }
        }
        _ => default,
    }
}

impl FinalmaskPipeline {
    /// Parse `StreamSettings.finalmask` JSON into stream and packet mask stages.
    pub fn from_json(val: Option<&Value>) -> Result<Self> {
        let mut pipeline = Self::default();
        let Some(obj) = val.and_then(|v| v.as_object()) else {
            return Ok(pipeline);
        };

        if let Some(tcp_arr) = obj.get("tcp").and_then(|v| v.as_array()) {
            for item in tcp_arr {
                let kind = item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let settings = item.get("settings");
                match kind.as_str() {
                    "fragment" => {
                        let (min_len, max_len) =
                            parse_range_usize(settings.and_then(|s| s.get("length")), (10, 50));
                        let (min_interval_ms, max_interval_ms) =
                            parse_range_u64(settings.and_then(|s| s.get("interval")), (0, 5));
                        pipeline.tcp_stages.push(StreamMaskStage::Fragment {
                            min_len,
                            max_len,
                            min_interval_ms,
                            max_interval_ms,
                        });
                    }
                    "xor" | "sudoku" => {
                        let key = settings
                            .and_then(|s| s.get("key").or_else(|| s.get("password")))
                            .and_then(|v| v.as_str())
                            .unwrap_or("melodypass")
                            .as_bytes()
                            .to_vec();
                        if !key.is_empty() {
                            pipeline.tcp_stages.push(StreamMaskStage::Xor { key });
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(udp_arr) = obj.get("udp").and_then(|v| v.as_array()) {
            for item in udp_arr {
                let kind = item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let settings = item.get("settings");
                match kind.as_str() {
                    "salamander" => {
                        let psk = settings
                            .and_then(|s| s.get("password"))
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                MpError::Config("finalmask salamander missing password".into())
                            })?;
                        pipeline.udp_stages.push(PacketMaskStage::Salamander(
                            SalamanderObfuscator::new(psk.as_bytes())?,
                        ));
                    }
                    "xor" => {
                        let key = settings
                            .and_then(|s| s.get("key").or_else(|| s.get("password")))
                            .and_then(|v| v.as_str())
                            .unwrap_or("melodypass")
                            .as_bytes()
                            .to_vec();
                        if !key.is_empty() {
                            pipeline.udp_stages.push(PacketMaskStage::Xor(key));
                        }
                    }
                    other if other.starts_with("header-") => {
                        let hdr_name = other.trim_start_matches("header-");
                        pipeline.udp_stages.push(PacketMaskStage::Header(
                            KcpHeaderObfuscator::new(KcpHeaderType::from_name(hdr_name)),
                        ));
                    }
                    _ => {}
                }
            }
        }

        Ok(pipeline)
    }

    /// Apply all UDP packet masks in forward order.
    pub fn obfuscate_packet(&self, payload: &[u8]) -> Vec<u8> {
        let mut cur = payload.to_vec();
        for stage in &self.udp_stages {
            cur = match stage {
                PacketMaskStage::Salamander(s) => s.obfuscate(&cur),
                PacketMaskStage::Header(h) => h.wrap(&cur),
                PacketMaskStage::Xor(key) => cur
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ key[i % key.len()])
                    .collect(),
            };
        }
        cur
    }

    /// Reverse all UDP packet masks in reverse order.
    pub fn deobfuscate_packet(&self, packet: &[u8]) -> Result<Vec<u8>> {
        let mut cur = packet.to_vec();
        for stage in self.udp_stages.iter().rev() {
            cur = match stage {
                PacketMaskStage::Salamander(s) => s.deobfuscate(&cur)?,
                PacketMaskStage::Header(h) => h
                    .unwrap(&cur)
                    .ok_or_else(|| MpError::Protocol("finalmask header unwrap failed".into()))?
                    .to_vec(),
                PacketMaskStage::Xor(key) => cur
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ key[i % key.len()])
                    .collect(),
            };
        }
        Ok(cur)
    }

    /// Wrap a `BoxedStream` with configured TCP stream masks.
    pub fn wrap_stream(&self, mut stream: BoxedStream) -> BoxedStream {
        for stage in &self.tcp_stages {
            match stage {
                StreamMaskStage::Xor { key } => {
                    stream = Box::new(XorStream::new(stream, key.clone()));
                }
                StreamMaskStage::Fragment {
                    min_len,
                    max_len,
                    min_interval_ms,
                    max_interval_ms,
                } => {
                    stream = wrap_fragment_stream(
                        stream,
                        *min_len,
                        *max_len,
                        *min_interval_ms,
                        *max_interval_ms,
                    );
                }
            }
        }
        stream
    }
}

/// Symmetric streaming XOR obfuscator over `BoxedStream`.
pub struct XorStream {
    inner: BoxedStream,
    key: Vec<u8>,
    read_offset: usize,
    write_offset: usize,
}

impl XorStream {
    pub fn new(inner: BoxedStream, key: Vec<u8>) -> Self {
        Self {
            inner,
            key,
            read_offset: 0,
            write_offset: 0,
        }
    }
}

impl AsyncRead for XorStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let filled = buf.filled_mut();
                let key_len = self.key.len();
                for b in &mut filled[before..] {
                    *b ^= self.key[self.read_offset % key_len];
                    self.read_offset = self.read_offset.wrapping_add(1);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for XorStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let key_len = self.key.len();
        let mut masked = Vec::with_capacity(buf.len());
        for (i, &b) in buf.iter().enumerate() {
            masked.push(b ^ self.key[(self.write_offset + i) % key_len]);
        }
        match Pin::new(&mut self.inner).poll_write(cx, &masked) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(n)) => {
                self.write_offset = self.write_offset.wrapping_add(n);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wrap a stream to fragment outgoing writes into `[min_len..=max_len]` chunks with optional delay.
fn wrap_fragment_stream(
    inner: BoxedStream,
    min_len: usize,
    max_len: usize,
    min_interval_ms: u64,
    max_interval_ms: u64,
) -> BoxedStream {
    let (app_side, mut bridge_side) = tokio::io::duplex(64 * 1024);

    tokio::spawn(async move {
        let (mut in_r, mut in_w) = tokio::io::split(inner);
        let (mut br_r, mut br_w) = tokio::io::split(&mut bridge_side);

        let rx = async {
            let _ = tokio::io::copy(&mut in_r, &mut br_w).await;
            let _ = br_w.shutdown().await;
        };

        let tx = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match br_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = in_w.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let mut pos = 0;
                        while pos < n {
                            let chunk_len = {
                                let mut rng = rand::thread_rng();
                                if min_len >= max_len {
                                    min_len
                                } else {
                                    rng.gen_range(min_len..=max_len)
                                }
                            };
                            let end = (pos + chunk_len).min(n);
                            if in_w.write_all(&buf[pos..end]).await.is_err() {
                                return;
                            }
                            let _ = in_w.flush().await;
                            pos = end;
                            if pos < n && max_interval_ms > 0 {
                                let wait_ms = {
                                    let mut rng = rand::thread_rng();
                                    if min_interval_ms >= max_interval_ms {
                                        min_interval_ms
                                    } else {
                                        rng.gen_range(min_interval_ms..=max_interval_ms)
                                    }
                                };
                                if wait_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                                }
                            }
                        }
                    }
                }
            }
        };

        tokio::join!(rx, tx);
    });

    Box::new(app_side)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalmask_udp_pipeline_roundtrip() {
        let cfg = serde_json::json!({
            "udp": [
                { "type": "xor", "settings": { "key": "mask-key" } },
                { "type": "salamander", "settings": { "password": "salamander-pass" } },
                { "type": "header-dtls" }
            ]
        });
        let pipe = FinalmaskPipeline::from_json(Some(&cfg)).unwrap();
        let data = b"hello finalmask udp pipeline";
        let masked = pipe.obfuscate_packet(data);
        let recovered = pipe.deobfuscate_packet(&masked).unwrap();
        assert_eq!(recovered, data);
    }

    #[tokio::test]
    async fn finalmask_tcp_xor_and_fragment_loopback() {
        let cfg = serde_json::json!({
            "tcp": [
                { "type": "xor", "settings": { "key": "secret-xor" } },
                { "type": "fragment", "settings": { "length": "4-8", "interval": "0" } }
            ]
        });
        let pipe = FinalmaskPipeline::from_json(Some(&cfg)).unwrap();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let mut c = pipe.wrap_stream(Box::new(c_io));
        let mut s = pipe.wrap_stream(Box::new(s_io));

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            s.read_exact(&mut buf[..19]).await.unwrap();
            assert_eq!(&buf[..19], b"fragmented-xor-data");
            s.write_all(b"reply-ok").await.unwrap();
            s.shutdown().await.unwrap();
        });

        c.write_all(b"fragmented-xor-data").await.unwrap();
        c.flush().await.unwrap();
        let mut resp = [0u8; 8];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"reply-ok");
        srv.await.unwrap();
    }
}

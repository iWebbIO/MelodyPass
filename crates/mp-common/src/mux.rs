use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{MpError, Result};
use crate::net::{Address, Destination, Network};

/// Mux.cool frame session status (exact Xray `common/mux/frame.go` constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionStatus {
    New = 0x01,
    Keep = 0x02,
    End = 0x03,
    KeepAlive = 0x04,
}

impl SessionStatus {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::New),
            0x02 => Ok(Self::Keep),
            0x03 => Ok(Self::End),
            0x04 => Ok(Self::KeepAlive),
            other => Err(MpError::Protocol(format!(
                "invalid mux session status: {other:#x}"
            ))),
        }
    }
}

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

/// Target network byte in mux.cool frames.
pub const TARGET_NETWORK_TCP: u8 = 0x01;
pub const TARGET_NETWORK_UDP: u8 = 0x02;

/// Special destination host used by Xray to signal a Mux.cool stream.
pub const MUX_COOL_ADDRESS: &str = "v1.mux.cool";
pub const MUX_COOL_PORT: u16 = 666;

/// Mux.cool / XUDP frame metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMetadata {
    pub session_id: u16,
    pub status: SessionStatus,
    pub option: u8,
    pub target: Option<Destination>,
    /// Optional 8-byte XUDP GlobalID (present on `New` UDP frames when XUDP is active).
    pub global_id: Option<[u8; 8]>,
}

/// Complete mux.cool frame with optional payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub meta: FrameMetadata,
    pub payload: Option<Bytes>,
}

impl MuxFrame {
    /// Encode a Mux.cool / XUDP frame into wire format:
    /// `[2B meta_len][2B session_id][1B status][1B option][optional: 1B net + 2B port + VLESS addr + optional 8B global_id]`
    /// followed by `[2B data_len][data]` if `OPTION_DATA` is set.
    pub fn encode(&self, out: &mut BytesMut) -> Result<()> {
        let mut meta_buf = BytesMut::with_capacity(32);
        meta_buf.put_u16(self.meta.session_id);
        meta_buf.put_u8(self.meta.status as u8);
        let mut opt = self.meta.option;
        if self.payload.is_some() {
            opt |= OPTION_DATA;
        }
        meta_buf.put_u8(opt);

        if matches!(self.meta.status, SessionStatus::New | SessionStatus::Keep) {
            if let Some(ref target) = self.meta.target {
                let net_byte = match target.network {
                    Network::Udp => TARGET_NETWORK_UDP,
                    _ => TARGET_NETWORK_TCP,
                };
                meta_buf.put_u8(net_byte);
                target.write_port_then_vless_addr(&mut meta_buf)?;
                if self.meta.status == SessionStatus::New {
                    if let Some(gid) = self.meta.global_id {
                        meta_buf.put_slice(&gid);
                    }
                }
            }
        }

        if meta_buf.len() > u16::MAX as usize {
            return Err(MpError::Protocol("mux metadata too large".into()));
        }
        out.put_u16(meta_buf.len() as u16);
        out.put_slice(&meta_buf);

        if let Some(ref payload) = self.payload {
            if payload.len() > u16::MAX as usize {
                return Err(MpError::Protocol("mux payload too large".into()));
            }
            out.put_u16(payload.len() as u16);
            out.put_slice(payload);
        }
        Ok(())
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<()> {
        let mut buf = BytesMut::new();
        self.encode(&mut buf)?;
        w.write_all(&buf).await?;
        Ok(())
    }

    /// Decode a Mux.cool / XUDP frame from an async reader.
    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let meta_len = r.read_u16().await? as usize;
        if meta_len < 4 {
            return Err(MpError::Protocol(format!(
                "mux metadata length too short: {meta_len}"
            )));
        }
        let mut meta_bytes = vec![0u8; meta_len];
        r.read_exact(&mut meta_bytes).await?;

        let session_id = u16::from_be_bytes([meta_bytes[0], meta_bytes[1]]);
        let status = SessionStatus::from_u8(meta_bytes[2])?;
        let option = meta_bytes[3];

        let mut target = None;
        let mut global_id = None;

        if meta_len > 4 && matches!(status, SessionStatus::New | SessionStatus::Keep) {
            let mut cursor = std::io::Cursor::new(&meta_bytes[4..]);
            let net_byte = cursor.read_u8().await?;
            let network = match net_byte {
                TARGET_NETWORK_TCP => Network::Tcp,
                TARGET_NETWORK_UDP => Network::Udp,
                other => {
                    return Err(MpError::Protocol(format!(
                        "unknown mux target network: {other:#x}"
                    )))
                }
            };
            let dest = Destination::read_port_then_vless_addr(&mut cursor, network).await?;
            target = Some(dest);

            let remaining = meta_bytes.len() - 4 - cursor.position() as usize;
            if status == SessionStatus::New && remaining == 8 {
                let pos = 4 + cursor.position() as usize;
                let mut gid = [0u8; 8];
                gid.copy_from_slice(&meta_bytes[pos..pos + 8]);
                global_id = Some(gid);
            }
        }

        let payload = if (option & OPTION_DATA) != 0 {
            let data_len = r.read_u16().await? as usize;
            let mut data = vec![0u8; data_len];
            r.read_exact(&mut data).await?;
            Some(Bytes::from(data))
        } else {
            None
        };

        Ok(Self {
            meta: FrameMetadata {
                session_id,
                status,
                option,
                target,
                global_id,
            },
            payload,
        })
    }
}

/// Compute an 8-byte XUDP GlobalID from a source address using BLAKE3 (Xray-compatible).
pub fn compute_xudp_global_id(base_key: &[u8], source: &Destination) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(base_key);
    hasher.update(source.to_string().as_bytes());
    let out = hasher.finalize();
    let mut gid = [0u8; 8];
    gid.copy_from_slice(&out.as_bytes()[..8]);
    gid
}

/// Returns true if the destination is the special Xray `v1.mux.cool:666` endpoint.
pub fn is_mux_destination(dest: &Destination) -> bool {
    matches!(&dest.address, Address::Domain(d) if d.eq_ignore_ascii_case(MUX_COOL_ADDRESS))
        && dest.port == MUX_COOL_PORT
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_mux_frame_roundtrip() {
        let frame = MuxFrame {
            meta: FrameMetadata {
                session_id: 42,
                status: SessionStatus::New,
                option: OPTION_DATA,
                target: Some(Destination::udp(Address::Domain("dns.google".into()), 53)),
                global_id: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            },
            payload: Some(Bytes::from_static(b"query")),
        };

        let mut buf = BytesMut::new();
        frame.encode(&mut buf).unwrap();

        let mut cursor = Cursor::new(buf.to_vec());
        let decoded = MuxFrame::read_from(&mut cursor).await.unwrap();
        assert_eq!(frame, decoded);
    }
}

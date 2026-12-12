//! HTTP/2 gRPC transport over `h2` implementing exact Xray wire format:
//! - Paths: `/<serviceName>/Tun` (default `GunService`) and `/<serviceName>/TunMulti`
//! - 5-byte gRPC frame header (`[compressed=0, len_u32_be]`)
//! - Protobuf `Hunk { bytes data = 1; }` -> `0x0a <varint> <bytes>`
//! - Protobuf `MultiHunk { repeated bytes data = 1; }` -> repeated `0x0a <varint> <bytes>`

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::GrpcConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_SERVICE_NAME: &str = "GunService";
const DEFAULT_USER_AGENT: &str = "grpc-go/1.60.0";

/// Encode an unsigned integer as a Protobuf base-128 varint.
pub fn encode_varint(mut val: u64, out: &mut BytesMut) {
    while val >= 0x80 {
        out.put_u8(((val as u8) & 0x7f) | 0x80);
        val >>= 7;
    }
    out.put_u8(val as u8);
}

/// Decode a Protobuf base-128 varint from `buf`, returning `(value, bytes_consumed)`.
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

/// Encode raw payload bytes into a gRPC `Hunk` frame:
/// `[0x00, msg_len_be_4] + [0x0a, varint(data.len()), data]`.
pub fn encode_grpc_hunk(data: &[u8]) -> Bytes {
    let mut proto = BytesMut::with_capacity(1 + 5 + data.len());
    proto.put_u8(0x0a); // field 1, wire type 2 (length-delimited)
    encode_varint(data.len() as u64, &mut proto);
    proto.put_slice(data);

    let mut frame = BytesMut::with_capacity(5 + proto.len());
    frame.put_u8(0x00); // uncompressed
    frame.put_u32(proto.len() as u32);
    frame.put_slice(&proto);
    frame.freeze()
}

/// Decode one complete gRPC `Hunk` or `MultiHunk` frame from `buf`, advancing `buf` and returning
/// the concatenated payload bytes. Returns `Ok(None)` if more bytes are needed.
pub fn decode_grpc_frame(buf: &mut BytesMut) -> Result<Option<Vec<u8>>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let _compressed = buf[0];
    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if msg_len > 16 * 1024 * 1024 {
        return Err(MpError::Protocol(format!(
            "gRPC frame too large: {msg_len}"
        )));
    }
    if buf.len() < 5 + msg_len {
        return Ok(None);
    }
    buf.advance(5);
    let msg = buf.split_to(msg_len);

    // Parse all field 1 (0x0a) length-delimited chunks (works for both Hunk and MultiHunk)
    let mut pos = 0;
    let mut out = Vec::with_capacity(msg_len);
    while pos < msg.len() {
        let tag = msg[pos];
        pos += 1;
        if tag == 0x0a {
            let (len, consumed) = decode_varint(&msg[pos..])
                .ok_or_else(|| MpError::Protocol("invalid protobuf varint in gRPC Hunk".into()))?;
            pos += consumed;
            let len = len as usize;
            if pos + len > msg.len() {
                return Err(MpError::Protocol("truncated gRPC Hunk payload".into()));
            }
            out.extend_from_slice(&msg[pos..pos + len]);
            pos += len;
        } else {
            // Skip unknown wire fields gracefully if any
            let wire_type = tag & 0x07;
            match wire_type {
                0 => {
                    let (_, consumed) = decode_varint(&msg[pos..])
                        .ok_or_else(|| MpError::Protocol("invalid varint".into()))?;
                    pos += consumed;
                }
                2 => {
                    let (len, consumed) = decode_varint(&msg[pos..])
                        .ok_or_else(|| MpError::Protocol("invalid length-delimited".into()))?;
                    pos += consumed + len as usize;
                }
                _ => {
                    return Err(MpError::Protocol(format!(
                        "unsupported protobuf wire type in gRPC Hunk: {wire_type}"
                    )));
                }
            }
        }
    }
    Ok(Some(out))
}

/// Compute the Xray gRPC request path: `/<serviceName>/Tun` or `/<serviceName>/TunMulti`.
pub fn grpc_path(cfg: &GrpcConfig) -> String {
    let svc = cfg
        .service_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SERVICE_NAME);
    let method = if cfg.multi_mode { "TunMulti" } else { "Tun" };
    if svc.starts_with('/') {
        format!("{svc}/{method}")
    } else {
        format!("/{svc}/{method}")
    }
}

/// Bridge an `h2::SendStream` + `h2::RecvStream` into a `BoxedStream`.
fn bridge_h2_grpc(
    mut send_stream: h2::SendStream<Bytes>,
    mut recv_stream: h2::RecvStream,
) -> BoxedStream {
    let (client_side, mut bridge_side) = tokio::io::duplex(64 * 1024);

    tokio::spawn(async move {
        let (mut br_read, mut br_write) = tokio::io::split(&mut bridge_side);

        let recv_to_bridge = async {
            let mut frame_buf = BytesMut::new();
            while let Some(chunk) = recv_stream.data().await {
                match chunk {
                    Ok(data) => {
                        let _ = recv_stream.flow_control().release_capacity(data.len());
                        frame_buf.extend_from_slice(&data);
                        loop {
                            match decode_grpc_frame(&mut frame_buf) {
                                Ok(Some(payload)) => {
                                    if !payload.is_empty()
                                        && br_write.write_all(&payload).await.is_err()
                                    {
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => return,
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = br_write.shutdown().await;
        };

        let bridge_to_send = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match br_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = send_stream.send_data(Bytes::new(), true);
                        break;
                    }
                    Ok(n) => {
                        let encoded = encode_grpc_hunk(&buf[..n]);
                        send_stream.reserve_capacity(encoded.len());
                        let mut remaining = encoded;
                        while !remaining.is_empty() {
                            match futures::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await
                            {
                                Some(Ok(cap)) => {
                                    let take = cap.min(remaining.len());
                                    let part = remaining.split_to(take);
                                    if send_stream.send_data(part, false).is_err() {
                                        return;
                                    }
                                }
                                _ => return,
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        };

        tokio::join!(recv_to_bridge, bridge_to_send);
    });

    Box::new(client_side)
}

/// Perform a gRPC client handshake over an already-connected `BoxedStream` (typically TLS with ALPN `h2`).
pub async fn connect_grpc(
    stream: BoxedStream,
    cfg: &GrpcConfig,
    fallback_authority: &str,
) -> Result<BoxedStream> {
    let mut builder = h2::client::Builder::new();
    if let Some(win) = cfg.initial_windows_size {
        if win > 0 {
            builder.initial_window_size(win as u32);
            builder.initial_connection_window_size(win as u32);
        }
    }

    let (mut h2_client, h2_conn) = builder
        .handshake(stream)
        .await
        .map_err(|e| MpError::Transport(format!("gRPC HTTP/2 client handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let authority = cfg
        .authority
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_authority);
    let path = grpc_path(cfg);
    let ua = cfg
        .user_agent
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_USER_AGENT);

    let uri = format!("https://{authority}{path}");
    let request = Request::builder()
        .method("POST")
        .uri(&uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", ua)
        .body(())
        .map_err(|e| MpError::Transport(format!("failed to build gRPC request: {e}")))?;

    let (response_fut, send_stream) = h2_client
        .send_request(request, false)
        .map_err(|e| MpError::Transport(format!("gRPC send_request failed: {e}")))?;

    let response = response_fut
        .await
        .map_err(|e| MpError::Transport(format!("gRPC response header failed: {e}")))?;
    if response.status() != StatusCode::OK {
        return Err(MpError::Transport(format!(
            "gRPC server rejected request with status {}",
            response.status()
        )));
    }
    let recv_stream = response.into_body();
    Ok(bridge_h2_grpc(send_stream, recv_stream))
}

/// Accept a single gRPC HTTP/2 stream on the server side over `stream`.
pub async fn accept_grpc(stream: BoxedStream, cfg: &GrpcConfig) -> Result<BoxedStream> {
    let mut builder = h2::server::Builder::new();
    if let Some(win) = cfg.initial_windows_size {
        if win > 0 {
            builder.initial_window_size(win as u32);
            builder.initial_connection_window_size(win as u32);
        }
    }

    let mut h2_conn = builder
        .handshake(stream)
        .await
        .map_err(|e| MpError::Transport(format!("gRPC HTTP/2 server handshake failed: {e}")))?;

    let expected_path = grpc_path(cfg);

    let Some(req_result) = h2_conn.accept().await else {
        return Err(MpError::Closed);
    };
    let (request, mut respond) = req_result
        .map_err(|e| MpError::Transport(format!("gRPC server accept stream failed: {e}")))?;

    let req_path = request.uri().path();
    let matches_tun =
        req_path == expected_path || req_path.ends_with("/Tun") || req_path.ends_with("/TunMulti");
    if !matches_tun {
        let resp = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(())
            .unwrap();
        let _ = respond.send_response(resp, true);
        return Err(MpError::Protocol(format!(
            "unexpected gRPC path '{req_path}', expected '{expected_path}'"
        )));
    }

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let send_stream = respond
        .send_response(resp, false)
        .map_err(|e| MpError::Transport(format!("gRPC send_response failed: {e}")))?;
    let recv_stream = request.into_body();

    // Keep driving the H2 connection in the background until stream closes
    tokio::spawn(async move { while let Some(_next) = h2_conn.accept().await {} });

    Ok(bridge_h2_grpc(send_stream, recv_stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_hunk_wire_format_exact() {
        let encoded = encode_grpc_hunk(b"abc");
        // [0x00, 0x00, 0x00, 0x00, 0x05] + [0x0a, 0x03, 'a', 'b', 'c']
        assert_eq!(
            &encoded[..],
            &[0x00, 0x00, 0x00, 0x00, 0x05, 0x0a, 0x03, b'a', b'b', b'c']
        );
        let mut buf = BytesMut::from(&encoded[..]);
        let decoded = decode_grpc_frame(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, b"abc");
    }

    #[tokio::test]
    async fn grpc_tun_loopback() {
        let cfg = GrpcConfig {
            service_name: Some("MyGunService".to_string()),
            authority: Some("grpc.example.com".to_string()),
            multi_mode: false,
            ..Default::default()
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv_cfg = cfg.clone();

        let srv = tokio::spawn(async move {
            let mut s = accept_grpc(Box::new(server_io), &srv_cfg).await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello over grpc tun");
            s.write_all(b"grpc server reply").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = connect_grpc(Box::new(client_io), &cfg, "grpc.example.com")
            .await
            .unwrap();
        c.write_all(b"hello over grpc tun").await.unwrap();
        c.flush().await.unwrap();

        let mut resp = [0u8; 64];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"grpc server reply");
        srv.await.unwrap();
    }
}

//! WebSocket client & server transport built on `tokio-tungstenite`.
//!
//! Supports `path`, `host`, custom `headers`, `?ed=<max>` early data in
//! `Sec-WebSocket-Protocol` (or custom `early_data_header_name`), and heartbeat pings.

use std::time::Duration;

use base64::Engine as _;
use bytes::BytesMut;
use futures::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, Request};
use mp_common::net::PrefixedStream;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::WsConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as WsReq, Response as WsResp,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// Parse `?ed=<max>` from a WebSocket path, returning `(clean_path, Option<ed>)`.
pub fn parse_ws_path_ed(raw_path: &str) -> (String, Option<u32>) {
    let path = if raw_path.is_empty() { "/" } else { raw_path };
    if let Some((base, query)) = path.split_once('?') {
        let mut ed = None;
        let mut kept = Vec::new();
        for pair in query.split('&') {
            if let Some(val) = pair.strip_prefix("ed=") {
                if let Ok(n) = val.parse::<u32>() {
                    ed = Some(n);
                    continue;
                }
            }
            if !pair.is_empty() {
                kept.push(pair);
            }
        }
        let clean = if kept.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", kept.join("&"))
        };
        (
            if clean.is_empty() {
                "/".to_string()
            } else {
                clean
            },
            ed,
        )
    } else {
        (path.to_string(), None)
    }
}

/// Bridge a `WebSocketStream<BoxedStream>` into a `BoxedStream` (`DuplexStream`)
/// with optional periodic heartbeat pings.
fn bridge_ws_stream(ws: WebSocketStream<BoxedStream>, heartbeat_secs: Option<u32>) -> BoxedStream {
    let (client_side, mut bridge_side) = tokio::io::duplex(64 * 1024);

    tokio::spawn(async move {
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (mut br_read, mut br_write) = tokio::io::split(&mut bridge_side);

        let hb_interval = heartbeat_secs
            .filter(|&s| s > 0)
            .map(|s| Duration::from_secs(s as u64));

        let read_ws_to_bridge = async {
            while let Some(msg) = ws_rx.next().await {
                match msg {
                    Ok(Message::Binary(data)) => {
                        if br_write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Text(text)) => {
                        if br_write.write_all(text.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => {}
                    Err(_) => break,
                }
            }
            let _ = br_write.shutdown().await;
        };

        let write_bridge_to_ws = async {
            let mut buf = vec![0u8; 32 * 1024];
            let mut ticker = hb_interval.map(tokio::time::interval);
            loop {
                tokio::select! {
                    res = br_read.read(&mut buf) => {
                        match res {
                            Ok(0) => {
                                let _ = ws_tx.send(Message::Close(None)).await;
                                break;
                            }
                            Ok(n) => {
                                if ws_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    _ = async {
                        if let Some(ref mut t) = ticker {
                            t.tick().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        if ws_tx.send(Message::Ping(Vec::new())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        };

        tokio::join!(read_ws_to_bridge, write_bridge_to_ws);
    });

    Box::new(client_side)
}

/// Perform a WebSocket client handshake over `stream`, optionally attaching early data.
pub async fn connect_ws(
    stream: BoxedStream,
    cfg: &WsConfig,
    fallback_host: &str,
) -> Result<BoxedStream> {
    connect_ws_with_early_data(stream, cfg, fallback_host, None).await
}

/// Perform a WebSocket client handshake over `stream` with optional early data bytes
/// encoded in `early_data_header_name` (default `Sec-WebSocket-Protocol`).
pub async fn connect_ws_with_early_data(
    stream: BoxedStream,
    cfg: &WsConfig,
    fallback_host: &str,
    early_data: Option<&[u8]>,
) -> Result<BoxedStream> {
    let raw_path = cfg.path.as_deref().unwrap_or("/");
    let (clean_path, path_ed) = parse_ws_path_ed(raw_path);
    let max_ed = cfg.max_early_data.or(path_ed).unwrap_or(0) as usize;

    let host = cfg
        .host
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.headers.get("Host").map(|s| s.as_str()))
        .or_else(|| cfg.headers.get("host").map(|s| s.as_str()))
        .unwrap_or(fallback_host);

    let uri = format!("ws://{host}{clean_path}");
    let mut req_builder = Request::builder()
        .method("GET")
        .uri(&uri)
        .header("Host", host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        );

    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            req_builder = req_builder.header(name, val);
        }
    }

    let mut leftover_early_data: &[u8] = &[];
    if let Some(ed_bytes) = early_data {
        if max_ed > 0 && !ed_bytes.is_empty() {
            let take = ed_bytes.len().min(max_ed);
            let encoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ed_bytes[..take]);
            let hdr_name = cfg
                .early_data_header_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("Sec-WebSocket-Protocol");
            req_builder = req_builder.header(hdr_name, encoded);
            leftover_early_data = &ed_bytes[take..];
        } else {
            leftover_early_data = ed_bytes;
        }
    }

    let request = req_builder
        .body(())
        .map_err(|e| MpError::Transport(format!("failed to build WebSocket request: {e}")))?;

    let (ws_stream, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|e| MpError::Transport(format!("WebSocket client handshake failed: {e}")))?;

    let mut boxed = bridge_ws_stream(ws_stream, cfg.heartbeat_period);
    if !leftover_early_data.is_empty() {
        boxed.write_all(leftover_early_data).await?;
    }
    Ok(boxed)
}

/// Accept a WebSocket server connection over `stream`, decoding any early data from
/// `Sec-WebSocket-Protocol` (or `early_data_header_name`).
pub async fn accept_ws(stream: BoxedStream, cfg: &WsConfig) -> Result<BoxedStream> {
    let expected_path = cfg.path.as_deref().map(|p| parse_ws_path_ed(p).0);
    let ed_header_name = cfg
        .early_data_header_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Sec-WebSocket-Protocol")
        .to_string();

    let mut early_data_buf = BytesMut::new();

    let callback = |req: &WsReq, mut resp: WsResp| -> std::result::Result<WsResp, ErrorResponse> {
        if let Some(ref exp) = expected_path {
            let req_path = req.uri().path();
            if exp != "/" && req_path != exp {
                let err_resp = http::Response::builder()
                    .status(404)
                    .body(Some("Not Found".to_string()))
                    .unwrap();
                return Err(err_resp);
            }
        }

        if let Some(val) = req.headers().get(&ed_header_name) {
            if let Ok(s) = val.to_str() {
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(s.trim())
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s.trim()))
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s.trim()))
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s.trim()));
                if let Ok(bytes) = decoded {
                    early_data_buf.extend_from_slice(&bytes);
                }
                if ed_header_name.eq_ignore_ascii_case("Sec-WebSocket-Protocol") {
                    if let Ok(hv) = HeaderValue::from_str(s) {
                        resp.headers_mut().insert("Sec-WebSocket-Protocol", hv);
                    }
                }
            }
        }

        Ok(resp)
    };

    let ws_stream = tokio_tungstenite::accept_hdr_async(stream, callback)
        .await
        .map_err(|e| MpError::Transport(format!("WebSocket server handshake failed: {e}")))?;

    let bridged = bridge_ws_stream(ws_stream, cfg.heartbeat_period);
    if early_data_buf.is_empty() {
        Ok(bridged)
    } else {
        Ok(Box::new(PrefixedStream::new(early_data_buf, bridged)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ws_loopback_with_early_data() {
        let cfg = WsConfig {
            path: Some("/chat?ed=2048".to_string()),
            host: Some("ws.example.com".to_string()),
            heartbeat_period: Some(30),
            ..Default::default()
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv_cfg = cfg.clone();

        let srv = tokio::spawn(async move {
            let mut s = accept_ws(Box::new(server_io), &srv_cfg).await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"early-data-hello");
            let n2 = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n2], b"second-frame");
            s.write_all(b"ws-pong").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = connect_ws_with_early_data(
            Box::new(client_io),
            &cfg,
            "ws.example.com",
            Some(b"early-data-hello"),
        )
        .await
        .unwrap();
        c.write_all(b"second-frame").await.unwrap();
        c.flush().await.unwrap();

        let mut resp = [0u8; 32];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ws-pong");
        srv.await.unwrap();
    }
}

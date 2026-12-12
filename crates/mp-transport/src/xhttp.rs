//! XHTTP / SplitHTTP client & server transport.
//!
//! Supports `stream-one` (single bidirectional POST stream over HTTP/2 or HTTP/1.1),
//! `stream-up` (GET downlink + streaming POST uplink keyed by session UUID), and
//! `packet-up` (GET downlink + numbered POST packets `/<path>/<uuid>/<seq>`),
//! plus custom `path`, `host`, `headers`, and `xPaddingBytes`.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use mp_common::net::PrefixedStream;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::XhttpConfig;
use rand::Rng;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// XHTTP transport operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpMode {
    StreamOne,
    StreamUp,
    PacketUp,
}

impl XhttpMode {
    pub fn from_config(cfg: &XhttpConfig) -> Self {
        match cfg
            .mode
            .as_deref()
            .unwrap_or("stream-one")
            .to_ascii_lowercase()
            .as_str()
        {
            "stream-up" => Self::StreamUp,
            "packet-up" => Self::PacketUp,
            _ => Self::StreamOne,
        }
    }
}

/// Generate a random alphanumeric `X-Padding` string according to `xPaddingBytes`
/// (supports integer `N`, range string `"100-1000"`, or default `100-1000`).
pub fn generate_x_padding(spec: Option<&Value>) -> String {
    let (min_len, max_len) = match spec {
        Some(Value::Number(n)) => {
            let v = n.as_u64().unwrap_or(100).min(4096) as usize;
            (v, v)
        }
        Some(Value::String(s)) => {
            if let Some((a, b)) = s.split_once('-') {
                let lo = a.trim().parse::<usize>().unwrap_or(100).min(4096);
                let hi = b.trim().parse::<usize>().unwrap_or(1000).min(4096);
                (lo.min(hi), lo.max(hi))
            } else {
                let v = s.trim().parse::<usize>().unwrap_or(100).min(4096);
                (v, v)
            }
        }
        _ => (100, 300),
    };

    let mut rng = rand::thread_rng();
    let len = if min_len >= max_len {
        min_len
    } else {
        rng.gen_range(min_len..=max_len)
    };
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    (0..len)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect()
}

fn normalized_path(cfg: &XhttpConfig) -> String {
    let raw = cfg.path.as_deref().filter(|s| !s.is_empty()).unwrap_or("/");
    if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    }
}

fn bridge_h2_raw(
    mut send_stream: h2::SendStream<Bytes>,
    mut recv_stream: h2::RecvStream,
) -> BoxedStream {
    let (client_side, mut bridge_side) = tokio::io::duplex(64 * 1024);

    tokio::spawn(async move {
        let (mut br_read, mut br_write) = tokio::io::split(&mut bridge_side);

        let recv_task = async {
            while let Some(chunk) = recv_stream.data().await {
                match chunk {
                    Ok(data) => {
                        let _ = recv_stream.flow_control().release_capacity(data.len());
                        if !data.is_empty() && br_write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = br_write.shutdown().await;
        };

        let send_task = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match br_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = send_stream.send_data(Bytes::new(), true);
                        break;
                    }
                    Ok(n) => {
                        let mut remaining = Bytes::copy_from_slice(&buf[..n]);
                        send_stream.reserve_capacity(remaining.len());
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

        tokio::join!(recv_task, send_task);
    });

    Box::new(client_side)
}

/// Connect an XHTTP client stream over HTTP/2 (`stream-one`, `stream-up`, or `packet-up`).
pub async fn connect_xhttp(
    stream: BoxedStream,
    cfg: &XhttpConfig,
    fallback_host: &str,
) -> Result<BoxedStream> {
    let mode = XhttpMode::from_config(cfg);
    let host = cfg
        .host
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.headers.get("Host").map(|s| s.as_str()))
        .unwrap_or(fallback_host);
    let base_path = normalized_path(cfg);
    let padding = generate_x_padding(cfg.x_padding_bytes.as_ref());

    let (mut h2_client, h2_conn) = h2::client::Builder::new()
        .handshake(stream)
        .await
        .map_err(|e| MpError::Transport(format!("XHTTP HTTP/2 client handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    match mode {
        XhttpMode::StreamOne => {
            let uri = format!("https://{host}{base_path}");
            let mut req_builder = Request::builder()
                .method("POST")
                .uri(&uri)
                .header("x-padding", &padding);
            if !cfg.no_grpc_header {
                req_builder = req_builder.header("content-type", "application/grpc");
            }
            for (k, v) in &cfg.headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    req_builder = req_builder.header(name, val);
                }
            }
            let req = req_builder
                .body(())
                .map_err(|e| MpError::Transport(format!("XHTTP build request failed: {e}")))?;

            let (resp_fut, send_stream) = h2_client
                .send_request(req, false)
                .map_err(|e| MpError::Transport(format!("XHTTP send_request failed: {e}")))?;
            let resp = resp_fut
                .await
                .map_err(|e| MpError::Transport(format!("XHTTP response failed: {e}")))?;
            if resp.status() != StatusCode::OK {
                return Err(MpError::Transport(format!(
                    "XHTTP server returned status {}",
                    resp.status()
                )));
            }
            Ok(bridge_h2_raw(send_stream, resp.into_body()))
        }
        XhttpMode::StreamUp => {
            let session_id = format!(
                "{:016x}{:016x}",
                rand::random::<u64>(),
                rand::random::<u64>()
            );
            let sep = if base_path.ends_with('/') { "" } else { "/" };
            let session_path = format!("{base_path}{sep}{session_id}");
            let uri = format!("https://{host}{session_path}");

            // 1. Open GET downlink stream
            let get_req = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("x-padding", &padding)
                .body(())
                .map_err(|e| MpError::Transport(format!("XHTTP GET build failed: {e}")))?;
            let (get_resp_fut, _) = h2_client
                .send_request(get_req, true)
                .map_err(|e| MpError::Transport(format!("XHTTP GET send failed: {e}")))?;

            // 2. Open streaming POST uplink
            let post_req = Request::builder()
                .method("POST")
                .uri(&uri)
                .header("x-padding", &padding)
                .body(())
                .map_err(|e| MpError::Transport(format!("XHTTP POST build failed: {e}")))?;
            let (post_resp_fut, send_stream) = h2_client
                .send_request(post_req, false)
                .map_err(|e| MpError::Transport(format!("XHTTP POST send failed: {e}")))?;

            tokio::spawn(async move {
                let _ = post_resp_fut.await;
            });

            let get_resp = get_resp_fut
                .await
                .map_err(|e| MpError::Transport(format!("XHTTP GET response failed: {e}")))?;
            if get_resp.status() != StatusCode::OK {
                return Err(MpError::Transport(format!(
                    "XHTTP stream-up GET status {}",
                    get_resp.status()
                )));
            }
            Ok(bridge_h2_raw(send_stream, get_resp.into_body()))
        }
        XhttpMode::PacketUp => {
            let session_id = format!(
                "{:016x}{:016x}",
                rand::random::<u64>(),
                rand::random::<u64>()
            );
            let sep = if base_path.ends_with('/') { "" } else { "/" };
            let get_uri = format!("https://{host}{base_path}{sep}{session_id}");

            let get_req = Request::builder()
                .method("GET")
                .uri(&get_uri)
                .header("x-padding", &padding)
                .body(())
                .map_err(|e| {
                    MpError::Transport(format!("XHTTP packet-up GET build failed: {e}"))
                })?;
            let (get_resp_fut, _) = h2_client
                .send_request(get_req, true)
                .map_err(|e| MpError::Transport(format!("XHTTP packet-up GET send failed: {e}")))?;

            let get_resp = get_resp_fut
                .await
                .map_err(|e| MpError::Transport(format!("XHTTP packet-up GET resp failed: {e}")))?;
            if get_resp.status() != StatusCode::OK {
                return Err(MpError::Transport(format!(
                    "XHTTP packet-up GET status {}",
                    get_resp.status()
                )));
            }
            let mut recv_stream = get_resp.into_body();
            let (client_side, mut bridge_side) = tokio::io::duplex(64 * 1024);
            let host_owned = host.to_string();
            let base_owned = format!("{base_path}{sep}{session_id}");

            tokio::spawn(async move {
                let (mut br_read, mut br_write) = tokio::io::split(&mut bridge_side);

                let recv_task = async {
                    while let Some(chunk) = recv_stream.data().await {
                        match chunk {
                            Ok(data) => {
                                let _ = recv_stream.flow_control().release_capacity(data.len());
                                if !data.is_empty() && br_write.write_all(&data).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = br_write.shutdown().await;
                };

                let send_task = async {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut seq: u64 = 0;
                    loop {
                        match br_read.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                let pkt_uri = format!("https://{host_owned}{base_owned}/{seq}");
                                seq += 1;
                                let req = match Request::builder()
                                    .method("POST")
                                    .uri(&pkt_uri)
                                    .header("x-padding", &padding)
                                    .body(())
                                {
                                    Ok(r) => r,
                                    Err(_) => break,
                                };
                                let Ok((resp_fut, mut send)) = h2_client.send_request(req, false)
                                else {
                                    break;
                                };
                                let payload = Bytes::copy_from_slice(&buf[..n]);
                                if send.send_data(payload, true).is_err() {
                                    break;
                                }
                                let _ = resp_fut.await;
                            }
                            Err(_) => break,
                        }
                    }
                };

                tokio::join!(recv_task, send_task);
            });

            Ok(Box::new(client_side))
        }
    }
}

/// Shared session state for XHTTP server handling `stream-up` and `packet-up` modes.
#[derive(Default)]
struct SplitSession {
    uplink_tx: Option<mpsc::Sender<(Option<u64>, Bytes)>>,
}

/// Accept an XHTTP server connection over `stream` (automatically supports HTTP/2 `stream-one`,
/// `stream-up`, `packet-up`, and HTTP/1.1 `stream-one` fallback).
pub async fn accept_xhttp(mut stream: BoxedStream, cfg: &XhttpConfig) -> Result<BoxedStream> {
    // Peek up to 24 bytes to detect HTTP/2 preface vs HTTP/1.1
    let mut peek = vec![0u8; H2_PREFACE.len()];
    let mut got = 0;
    while got < H2_PREFACE.len() {
        let n = stream.read(&mut peek[got..]).await?;
        if n == 0 {
            return Err(MpError::Closed);
        }
        got += n;
        if !H2_PREFACE.starts_with(&peek[..got]) {
            break;
        }
    }
    let prefixed: BoxedStream = Box::new(PrefixedStream::new(BytesMut::from(&peek[..got]), stream));

    if got == H2_PREFACE.len() && peek == H2_PREFACE {
        accept_xhttp_h2(prefixed, cfg).await
    } else {
        accept_xhttp_h1(prefixed, cfg).await
    }
}

async fn accept_xhttp_h2(stream: BoxedStream, cfg: &XhttpConfig) -> Result<BoxedStream> {
    let mut h2_conn = h2::server::Builder::new()
        .handshake(stream)
        .await
        .map_err(|e| MpError::Transport(format!("XHTTP HTTP/2 server handshake failed: {e}")))?;

    let base_path = normalized_path(cfg);
    let sessions: Arc<DashMap<String, SplitSession>> = Arc::new(DashMap::new());

    let Some(first_req) = h2_conn.accept().await else {
        return Err(MpError::Closed);
    };
    let (request, mut respond) =
        first_req.map_err(|e| MpError::Transport(format!("XHTTP H2 accept failed: {e}")))?;

    let req_path = request.uri().path().to_string();
    let method = request.method().clone();

    if method == http::Method::POST && (req_path == base_path || base_path == "/") {
        // stream-one mode
        let mut resp_builder = Response::builder().status(StatusCode::OK);
        if !cfg.no_sse_header {
            resp_builder = resp_builder.header("content-type", "text/event-stream");
        }
        let resp = resp_builder.body(()).unwrap();
        let send_stream = respond
            .send_response(resp, false)
            .map_err(|e| MpError::Transport(format!("XHTTP send_response failed: {e}")))?;
        let recv_stream = request.into_body();

        tokio::spawn(async move { while let Some(_next) = h2_conn.accept().await {} });

        return Ok(bridge_h2_raw(send_stream, recv_stream));
    }

    if method == http::Method::GET {
        // stream-up or packet-up downlink
        let session_id = extract_session_id(&req_path, &base_path);
        let mut resp_builder = Response::builder().status(StatusCode::OK);
        if !cfg.no_sse_header {
            resp_builder = resp_builder.header("content-type", "text/event-stream");
        }
        let send_stream = respond
            .send_response(resp_builder.body(()).unwrap(), false)
            .map_err(|e| MpError::Transport(format!("XHTTP GET send_response failed: {e}")))?;

        let (uplink_tx, mut uplink_rx) = mpsc::channel::<(Option<u64>, Bytes)>(128);
        sessions.insert(
            session_id.clone(),
            SplitSession {
                uplink_tx: Some(uplink_tx),
            },
        );

        let (client_side, mut bridge_side) = tokio::io::duplex(64 * 1024);
        let sessions_bg = sessions.clone();
        let base_bg = base_path.clone();

        // Spawn H2 request loop to feed POST requests into the session
        tokio::spawn(async move {
            while let Some(Ok((req, mut resp))) = h2_conn.accept().await {
                if req.method() == http::Method::POST {
                    let path = req.uri().path().to_string();
                    let (sid, seq) = extract_session_and_seq(&path, &base_bg);
                    let tx_opt = sessions_bg.get(&sid).and_then(|s| s.uplink_tx.clone());
                    let mut body = req.into_body();
                    tokio::spawn(async move {
                        if let Some(tx) = tx_opt {
                            let mut combined = BytesMut::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if seq.is_some() {
                                    combined.extend_from_slice(&chunk);
                                } else if !chunk.is_empty() && tx.send((None, chunk)).await.is_err()
                                {
                                    break;
                                }
                            }
                            if let Some(seq_num) = seq {
                                let _ = tx.send((Some(seq_num), combined.freeze())).await;
                            }
                        }
                        let ok = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let _ = resp.send_response(ok, true);
                    });
                } else {
                    let ok = Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(())
                        .unwrap();
                    let _ = resp.send_response(ok, true);
                }
            }
        });

        // Bridge uplink_rx (with sequence reordering for packet-up) and send_stream downlink
        tokio::spawn(async move {
            let (mut br_read, mut br_write) = tokio::io::split(&mut bridge_side);
            let mut send_stream = send_stream;

            let uplink_task = async {
                let mut next_seq: u64 = 0;
                let mut pending: BTreeMap<u64, Bytes> = BTreeMap::new();
                while let Some((seq_opt, data)) = uplink_rx.recv().await {
                    match seq_opt {
                        None => {
                            if !data.is_empty() && br_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Some(seq) => {
                            pending.insert(seq, data);
                            while let Some(chunk) = pending.remove(&next_seq) {
                                next_seq += 1;
                                if !chunk.is_empty() && br_write.write_all(&chunk).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                let _ = br_write.shutdown().await;
            };

            let downlink_task = async {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match br_read.read(&mut buf).await {
                        Ok(0) => {
                            let _ = send_stream.send_data(Bytes::new(), true);
                            break;
                        }
                        Ok(n) => {
                            let mut remaining = Bytes::copy_from_slice(&buf[..n]);
                            send_stream.reserve_capacity(remaining.len());
                            while !remaining.is_empty() {
                                match futures::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                                    .await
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

            tokio::join!(uplink_task, downlink_task);
        });

        return Ok(Box::new(client_side));
    }

    Err(MpError::Protocol(format!(
        "unexpected XHTTP initial request: {} {}",
        method, req_path
    )))
}

async fn accept_xhttp_h1(mut stream: BoxedStream, _cfg: &XhttpConfig) -> Result<BoxedStream> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(MpError::Protocol("XHTTP HTTP/1.1 header too large".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(MpError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let _head = buf.split_to(head_end);
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: keep-alive\r\n\r\n")
        .await?;
    stream.flush().await?;
    if buf.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(buf, stream)))
    }
}

fn extract_session_id(req_path: &str, base_path: &str) -> String {
    let trimmed = req_path
        .strip_prefix(base_path)
        .unwrap_or(req_path)
        .trim_start_matches('/');
    trimmed.split('/').next().unwrap_or(trimmed).to_string()
}

fn extract_session_and_seq(req_path: &str, base_path: &str) -> (String, Option<u64>) {
    let trimmed = req_path
        .strip_prefix(base_path)
        .unwrap_or(req_path)
        .trim_start_matches('/');
    let mut parts = trimmed.split('/');
    let sid = parts.next().unwrap_or("").to_string();
    let seq = parts.next().and_then(|s| s.parse::<u64>().ok());
    (sid, seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn xhttp_stream_one_loopback() {
        let cfg = XhttpConfig {
            host: Some("xhttp.example.com".to_string()),
            path: Some("/xhttp".to_string()),
            mode: Some("stream-one".to_string()),
            x_padding_bytes: Some(serde_json::json!("100-200")),
            ..Default::default()
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv_cfg = cfg.clone();

        let srv = tokio::spawn(async move {
            let mut s = accept_xhttp(Box::new(server_io), &srv_cfg).await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello xhttp stream-one");
            s.write_all(b"xhttp-ok").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = connect_xhttp(Box::new(client_io), &cfg, "xhttp.example.com")
            .await
            .unwrap();
        c.write_all(b"hello xhttp stream-one").await.unwrap();
        c.flush().await.unwrap();

        let mut resp = [0u8; 32];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"xhttp-ok");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn xhttp_packet_up_loopback() {
        let cfg = XhttpConfig {
            host: Some("xhttp.example.com".to_string()),
            path: Some("/split".to_string()),
            mode: Some("packet-up".to_string()),
            ..Default::default()
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv_cfg = cfg.clone();

        let srv = tokio::spawn(async move {
            let mut s = accept_xhttp(Box::new(server_io), &srv_cfg).await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"packet-up-payload");
            s.write_all(b"packet-up-reply").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = connect_xhttp(Box::new(client_io), &cfg, "xhttp.example.com")
            .await
            .unwrap();
        c.write_all(b"packet-up-payload").await.unwrap();
        c.flush().await.unwrap();

        let mut resp = [0u8; 32];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"packet-up-reply");
        srv.await.unwrap();
    }
}

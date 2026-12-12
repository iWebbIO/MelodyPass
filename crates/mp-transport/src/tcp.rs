//! Raw TCP transport + optional HTTP/1.1 header obfuscation.

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use mp_common::net::PrefixedStream;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::TcpConfig;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Parsed HTTP header obfuscation settings from `tcpSettings.header` / `rawSettings.header`.
#[derive(Debug, Clone)]
pub struct HttpHeaderObfs {
    pub request_bytes: Vec<u8>,
    pub response_bytes: Vec<u8>,
}

impl HttpHeaderObfs {
    /// Parse `TcpConfig.header`. Returns `Ok(None)` if header is absent or `type == "none"`.
    pub fn from_config(cfg: Option<&TcpConfig>) -> Result<Option<Self>> {
        let Some(header_val) = cfg.and_then(|c| c.header.as_ref()) else {
            return Ok(None);
        };
        let header_type = header_val
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        if header_type.eq_ignore_ascii_case("none") || header_type.is_empty() {
            return Ok(None);
        }
        if !header_type.eq_ignore_ascii_case("http") {
            return Err(MpError::Unsupported(format!(
                "unsupported TCP header obfuscation type: '{header_type}'"
            )));
        }

        let request_bytes = build_request_header(header_val.get("request"));
        let response_bytes = build_response_header(header_val.get("response"));
        Ok(Some(Self {
            request_bytes,
            response_bytes,
        }))
    }
}

fn first_str(val: Option<&Value>, default: &str) -> String {
    match val {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Array(arr)) => arr
            .first()
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_string(),
        _ => default.to_string(),
    }
}

fn extract_headers(val: Option<&Value>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(Value::Object(map)) = val else {
        return out;
    };
    for (k, v) in map {
        match v {
            Value::String(s) => out.push((k.clone(), s.clone())),
            Value::Array(arr) => {
                if let Some(s) = arr.first().and_then(|x| x.as_str()) {
                    out.push((k.clone(), s.to_string()));
                }
            }
            _ => {}
        }
    }
    out
}

fn build_request_header(req: Option<&Value>) -> Vec<u8> {
    let version = first_str(req.and_then(|r| r.get("version")), "1.1");
    let method = first_str(req.and_then(|r| r.get("method")), "GET");
    let path = first_str(req.and_then(|r| r.get("path")), "/");
    let mut headers: HashMap<String, String> = HashMap::new();
    for (k, v) in extract_headers(req.and_then(|r| r.get("headers"))) {
        headers.insert(k, v);
    }
    headers
        .entry("Host".to_string())
        .or_insert_with(|| "www.baidu.com".to_string());
    headers
        .entry("User-Agent".to_string())
        .or_insert_with(|| "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36".to_string());
    headers
        .entry("Accept-Encoding".to_string())
        .or_insert_with(|| "gzip, deflate".to_string());
    headers
        .entry("Connection".to_string())
        .or_insert_with(|| "keep-alive".to_string());
    headers
        .entry("Pragma".to_string())
        .or_insert_with(|| "no-cache".to_string());

    let mut raw = format!("{method} {path} HTTP/{version}\r\n");
    for (k, v) in &headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    raw.into_bytes()
}

fn build_response_header(resp: Option<&Value>) -> Vec<u8> {
    let version = first_str(resp.and_then(|r| r.get("version")), "1.1");
    let status = first_str(resp.and_then(|r| r.get("status")), "200");
    let reason = first_str(resp.and_then(|r| r.get("reason")), "OK");
    let mut headers: HashMap<String, String> = HashMap::new();
    for (k, v) in extract_headers(resp.and_then(|r| r.get("headers"))) {
        headers.insert(k, v);
    }
    headers
        .entry("Content-Type".to_string())
        .or_insert_with(|| "application/octet-stream".to_string());
    headers
        .entry("Transfer-Encoding".to_string())
        .or_insert_with(|| "chunked".to_string());
    headers
        .entry("Connection".to_string())
        .or_insert_with(|| "keep-alive".to_string());
    headers
        .entry("Pragma".to_string())
        .or_insert_with(|| "no-cache".to_string());

    let mut raw = format!("HTTP/{version} {status} {reason}\r\n");
    for (k, v) in &headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    raw.into_bytes()
}

/// Read from `stream` until `\r\n\r\n` is encountered, returning any trailing payload bytes
/// that arrived in the same read after the header terminator.
async fn read_and_strip_http_header(stream: &mut BoxedStream) -> Result<BytesMut> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 512];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let _ = buf.split_to(pos);
            return Ok(buf);
        }
        if buf.len() > 16 * 1024 {
            return Err(MpError::Protocol(
                "HTTP obfuscation header exceeded 16KB limit".into(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(MpError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Stream wrapper that lazily strips the peer's HTTP header on the first read while
/// prepending our own HTTP header on the first write.
pub struct HttpObfsStream {
    inner: BoxedStream,
    write_prefix: Vec<u8>,
    write_prefix_pos: usize,
    read_header_stripped: bool,
    read_buf: BytesMut,
}

impl HttpObfsStream {
    pub fn new(inner: BoxedStream, write_prefix: Vec<u8>) -> Self {
        Self {
            inner,
            write_prefix,
            write_prefix_pos: 0,
            read_header_stripped: false,
            read_buf: BytesMut::new(),
        }
    }
}

impl AsyncRead for HttpObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.read_header_stripped {
                if !this.read_buf.is_empty() {
                    let to_copy = this.read_buf.len().min(buf.remaining());
                    let chunk = this.read_buf.split_to(to_copy);
                    buf.put_slice(&chunk);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            if let Some(end_pos) = find_header_end(&this.read_buf) {
                let _ = this.read_buf.split_to(end_pos);
                this.read_header_stripped = true;
                continue;
            }

            if this.read_buf.len() > 16 * 1024 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP obfuscation header exceeded 16KB limit",
                )));
            }

            let mut tmp = [0u8; 512];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for HttpObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        while this.write_prefix_pos < this.write_prefix.len() {
            let slice = &this.write_prefix[this.write_prefix_pos..];
            match Pin::new(&mut this.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write HTTP obfuscation header",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.write_prefix_pos += n;
                }
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wrap a client TCP stream with optional HTTP header obfuscation.
pub async fn wrap_tcp_client(stream: BoxedStream, cfg: Option<&TcpConfig>) -> Result<BoxedStream> {
    match HttpHeaderObfs::from_config(cfg)? {
        None => Ok(stream),
        Some(obfs) => Ok(Box::new(HttpObfsStream::new(stream, obfs.request_bytes))),
    }
}

/// Wrap a server TCP stream with optional HTTP header obfuscation.
/// Eagerly reads the client's fake HTTP request header and responds with the fake HTTP 200 OK header.
pub async fn wrap_tcp_server(
    mut stream: BoxedStream,
    cfg: Option<&TcpConfig>,
) -> Result<BoxedStream> {
    match HttpHeaderObfs::from_config(cfg)? {
        None => Ok(stream),
        Some(obfs) => {
            let leftover = read_and_strip_http_header(&mut stream).await?;
            stream.write_all(&obfs.response_bytes).await?;
            stream.flush().await?;
            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream::new(leftover, stream)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_http_header_obfuscation_loopback() {
        let cfg = TcpConfig {
            accept_proxy_protocol: false,
            header: Some(serde_json::json!({
                "type": "http",
                "request": {
                    "method": "GET",
                    "path": ["/video"],
                    "headers": {
                        "Host": ["cdn.example.com"]
                    }
                },
                "response": {
                    "status": "200",
                    "reason": "OK"
                }
            })),
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let cfg_srv = cfg.clone();

        let srv = tokio::spawn(async move {
            let mut s = wrap_tcp_server(Box::new(server_io), Some(&cfg_srv))
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"secret payload over http obfs");
            s.write_all(b"ack from server").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = wrap_tcp_client(Box::new(client_io), Some(&cfg))
            .await
            .unwrap();
        c.write_all(b"secret payload over http obfs").await.unwrap();
        c.flush().await.unwrap();

        let mut resp = [0u8; 64];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ack from server");
        srv.await.unwrap();
    }
}

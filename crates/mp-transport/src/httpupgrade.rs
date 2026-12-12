//! HTTP/1.1 Upgrade (`httpupgrade`) client & server transport with early data support.

use bytes::BytesMut;
use mp_common::net::PrefixedStream;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::HttpUpgradeConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn read_http_head(stream: &mut BoxedStream) -> Result<(Vec<u8>, BytesMut)> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 512];
    loop {
        if let Some(end_pos) = find_header_end(&buf) {
            let head = buf.split_to(end_pos).to_vec();
            return Ok((head, buf));
        }
        if buf.len() > 16 * 1024 {
            return Err(MpError::Protocol(
                "HTTPUpgrade header exceeded 16KB limit".into(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(MpError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Perform an HTTPUpgrade client handshake over `stream`.
pub async fn connect_httpupgrade(
    stream: BoxedStream,
    cfg: &HttpUpgradeConfig,
    fallback_host: &str,
) -> Result<BoxedStream> {
    connect_httpupgrade_with_early_data(stream, cfg, fallback_host, None).await
}

/// Perform an HTTPUpgrade client handshake over `stream`, optionally appending early data bytes
/// immediately after the HTTP upgrade request header.
pub async fn connect_httpupgrade_with_early_data(
    mut stream: BoxedStream,
    cfg: &HttpUpgradeConfig,
    fallback_host: &str,
    early_data: Option<&[u8]>,
) -> Result<BoxedStream> {
    let path = cfg.path.as_deref().filter(|s| !s.is_empty()).unwrap_or("/");
    let host = cfg
        .host
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.headers.get("Host").map(|s| s.as_str()))
        .unwrap_or(fallback_host);

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("upgrade")
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let mut wire = req.into_bytes();
    if let Some(ed) = early_data {
        wire.extend_from_slice(ed);
    }

    stream.write_all(&wire).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_head(&mut stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    resp.parse(&head)
        .map_err(|e| MpError::Protocol(format!("invalid HTTPUpgrade response: {e}")))?;

    if resp.code != Some(101) {
        return Err(MpError::Transport(format!(
            "HTTPUpgrade expected 101 Switching Protocols, got {:?}",
            resp.code
        )));
    }

    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(leftover, stream)))
    }
}

/// Accept an HTTPUpgrade server connection over `stream`.
/// Preserves any early data received right after `\r\n\r\n` via `PrefixedStream`.
pub async fn accept_httpupgrade(
    mut stream: BoxedStream,
    cfg: &HttpUpgradeConfig,
) -> Result<BoxedStream> {
    let (head, leftover) = read_http_head(&mut stream).await?;

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(&head)
        .map_err(|e| MpError::Protocol(format!("invalid HTTPUpgrade request: {e}")))?;

    if let Some(ref exp_path) = cfg.path {
        if !exp_path.is_empty() && exp_path != "/" && req.path != Some(exp_path.as_str()) {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(MpError::Protocol(format!(
                "HTTPUpgrade path mismatch: expected '{exp_path}', got {:?}",
                req.path
            )));
        }
    }

    let has_upgrade = req.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("upgrade")
            && std::str::from_utf8(h.value)
                .map(|v| v.eq_ignore_ascii_case("websocket"))
                .unwrap_or(false)
    });
    if !has_upgrade {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(MpError::Protocol(
            "HTTPUpgrade request missing 'Upgrade: websocket'".into(),
        ));
    }

    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    stream.flush().await?;

    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(leftover, stream)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn httpupgrade_loopback_with_early_data() {
        let cfg = HttpUpgradeConfig {
            path: Some("/upgrade".to_string()),
            host: Some("hu.example.com".to_string()),
            ..Default::default()
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv_cfg = cfg.clone();

        let srv = tokio::spawn(async move {
            let mut s = accept_httpupgrade(Box::new(server_io), &srv_cfg)
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"early-httpupgrade-data");
            s.write_all(b"upgraded-ok").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = connect_httpupgrade_with_early_data(
            Box::new(client_io),
            &cfg,
            "hu.example.com",
            Some(b"early-httpupgrade-data"),
        )
        .await
        .unwrap();
        let mut resp = [0u8; 32];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"upgraded-ok");
        srv.await.unwrap();
    }
}

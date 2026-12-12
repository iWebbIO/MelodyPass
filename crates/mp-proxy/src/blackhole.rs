//! Blackhole Outbound (`blackhole`) — drops traffic silently (`none`) or returns HTTP 403 Forbidden (`http`).

use async_trait::async_trait;
use mp_common::{BoxedStream, OutboundHandler, Result, Session};
use mp_config::schema::OutboundConfig;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

const HTTP_403_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nCache-Control: max-age=3600, private\r\nContent-Length: 0\r\n\r\n";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlackholeResponse {
    #[serde(rename = "type")]
    pub response_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlackholeSettings {
    pub response: Option<BlackholeResponse>,
}

/// Blackhole outbound handler.
pub struct BlackholeOutbound {
    tag: String,
    http_response: bool,
}

impl BlackholeOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let settings: BlackholeSettings = if cfg.settings.is_null() {
            BlackholeSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone()).unwrap_or_default()
        };
        let http_response = settings
            .response
            .as_ref()
            .map(|r| r.response_type.eq_ignore_ascii_case("http"))
            .unwrap_or(false);
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "blackhole".into()),
            http_response,
        })
    }

    pub fn new(tag: impl Into<String>, http_response: bool) -> Self {
        Self {
            tag: tag.into(),
            http_response,
        }
    }
}

#[async_trait]
impl OutboundHandler for BlackholeOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "blackhole"
    }

    async fn handle(&self, _session: &Session, mut stream: BoxedStream) -> Result<()> {
        if self.http_response {
            let _ = stream.write_all(HTTP_403_RESPONSE).await;
            let _ = stream.flush().await;
        }
        let _ = stream.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_common::{Address, Destination};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn blackhole_none_closes_silently() {
        let ob = BlackholeOutbound::new("block", false);
        let (mut client, server) = tokio::io::duplex(256);
        let session = Session::new("in", Destination::tcp(Address::parse("example.com"), 80));
        ob.handle(&session, Box::new(server)).await.unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn blackhole_http_returns_403() {
        let ob = BlackholeOutbound::new("block-http", true);
        let (mut client, server) = tokio::io::duplex(256);
        let session = Session::new("in", Destination::tcp(Address::parse("example.com"), 80));
        ob.handle(&session, Box::new(server)).await.unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 403 Forbidden"));
    }
}

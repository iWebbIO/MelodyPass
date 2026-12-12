//! Loopback Outbound (`loopback`) — re-injects traffic back into the `Dispatcher`
//! with a configured `inboundTag` for multi-hop / chained routing.

use std::sync::Arc;

use async_trait::async_trait;
use mp_common::{BoxedStream, Dispatcher, MpError, OutboundHandler, Result, Session};
use mp_config::schema::OutboundConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LoopbackSettings {
    pub inbound_tag: String,
}

/// Loopback outbound handler.
pub struct LoopbackOutbound {
    tag: String,
    inbound_tag: String,
    dispatcher: Option<Arc<dyn Dispatcher>>,
}

impl LoopbackOutbound {
    pub fn from_config(
        cfg: &OutboundConfig,
        dispatcher: Option<Arc<dyn Dispatcher>>,
    ) -> Result<Self> {
        let settings: LoopbackSettings = if cfg.settings.is_null() {
            LoopbackSettings::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| MpError::Config(format!("invalid loopback settings: {e}")))?
        };
        Ok(Self {
            tag: cfg.tag.clone().unwrap_or_else(|| "loopback".into()),
            inbound_tag: settings.inbound_tag,
            dispatcher,
        })
    }

    pub fn new(
        tag: impl Into<String>,
        inbound_tag: impl Into<String>,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Self {
        Self {
            tag: tag.into(),
            inbound_tag: inbound_tag.into(),
            dispatcher: Some(dispatcher),
        }
    }
}

#[async_trait]
impl OutboundHandler for LoopbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &str {
        "loopback"
    }

    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()> {
        let dispatcher = self.dispatcher.as_ref().ok_or_else(|| {
            MpError::Config("loopback outbound requires a Dispatcher reference".into())
        })?;
        let mut next_session = session.clone();
        next_session.inbound.tag = self.inbound_tag.clone();
        dispatcher.dispatch(next_session, stream).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_common::{Address, Destination};
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct CaptureDispatcher {
        seen_tags: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Dispatcher for CaptureDispatcher {
        async fn dispatch(&self, session: Session, mut stream: BoxedStream) -> Result<()> {
            self.seen_tags.lock().push(session.inbound.tag.clone());
            let mut buf = [0u8; 32];
            let n = stream.read(&mut buf).await?;
            stream.write_all(&buf[..n]).await?;
            stream.shutdown().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn loopback_reinjects_with_configured_inbound_tag() {
        let disp = Arc::new(CaptureDispatcher {
            seen_tags: Mutex::new(Vec::new()),
        });
        let lb = LoopbackOutbound::new("lb-out", "reinjected-in", disp.clone());
        let (mut client, server) = tokio::io::duplex(256);
        let session = Session::new(
            "orig-in",
            Destination::tcp(Address::parse("example.com"), 443),
        );

        let handle_task = tokio::spawn(async move { lb.handle(&session, Box::new(server)).await });
        client.write_all(b"loopback-ping").await.unwrap();
        client.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        handle_task.await.unwrap().unwrap();

        assert_eq!(resp, b"loopback-ping");
        assert_eq!(*disp.seen_tags.lock(), vec!["reinjected-in".to_string()]);
    }
}

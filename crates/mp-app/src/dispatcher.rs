//! Default connection dispatcher (`DefaultDispatcher`), `OutboundRegistry`, and `CountingStream`
//! (matches Xray `app/dispatcher`).

use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use dashmap::DashMap;
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, MpError, OutboundHandler, Result, Session,
    StatsRegistry,
};
use parking_lot::RwLock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::dns::FakeDnsEngine;
use crate::policy::PolicyManager;
use crate::router::{DomainMatcher, Router};
use crate::sniffer::Sniffer;

/// Registry of active outbound handlers with a default fallback tag.
pub struct OutboundRegistry {
    handlers: Arc<DashMap<String, Arc<dyn OutboundHandler>>>,
    default_tag: RwLock<Option<String>>,
}

impl Default for OutboundRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundRegistry {
    pub fn new() -> Self {
        Self {
            handlers: Arc::new(DashMap::new()),
            default_tag: RwLock::new(None),
        }
    }

    /// Register an outbound handler. The first registered handler automatically becomes the default.
    pub fn register(&self, handler: Arc<dyn OutboundHandler>) {
        let tag = handler.tag().to_string();
        self.handlers.insert(tag.clone(), handler);
        let mut def = self.default_tag.write();
        if def.is_none() {
            *def = Some(tag);
        }
    }

    /// Remove an outbound handler by tag.
    pub fn remove(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        let removed = self.handlers.remove(tag).map(|(_, v)| v);
        let mut def = self.default_tag.write();
        if def.as_deref() == Some(tag) {
            *def = self.handlers.iter().next().map(|e| e.key().clone());
        }
        removed
    }

    pub fn get(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
        self.handlers.get(tag).map(|e| e.value().clone())
    }

    pub fn set_default_tag(&self, tag: impl Into<String>) {
        *self.default_tag.write() = Some(tag.into());
    }

    pub fn default_tag(&self) -> Option<String> {
        self.default_tag.read().clone()
    }

    pub fn default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
        let tag = self.default_tag.read().clone()?;
        self.get(&tag)
    }

    pub fn tags(&self) -> Vec<String> {
        self.handlers.iter().map(|e| e.key().clone()).collect()
    }

    pub fn list(&self) -> Vec<(String, String)> {
        self.handlers
            .iter()
            .map(|e| (e.key().clone(), e.value().protocol().to_string()))
            .collect()
    }

    /// Expose the underlying `DashMap` for `Observatory` / `BurstObservatory` probe loops.
    pub fn inner_map(&self) -> Arc<DashMap<String, Arc<dyn OutboundHandler>>> {
        self.handlers.clone()
    }
}

/// Async stream wrapper that atomically tracks uplink (bytes read from client)
/// and downlink (bytes written to client) across one or more `StatsRegistry` counters.
pub struct CountingStream<S> {
    inner: S,
    uplink: Vec<Arc<AtomicI64>>,
    downlink: Vec<Arc<AtomicI64>>,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, uplink: Vec<Arc<AtomicI64>>, downlink: Vec<Arc<AtomicI64>>) -> Self {
        Self {
            inner,
            uplink,
            downlink,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = (buf.filled().len() - before) as i64;
            if delta > 0 {
                for c in &self.uplink {
                    c.fetch_add(delta, Ordering::Relaxed);
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                for c in &self.downlink {
                    c.fetch_add(*n as i64, Ordering::Relaxed);
                }
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Default Xray-compatible connection dispatcher integrating `Sniffer`, `FakeDnsEngine`,
/// `Router`, `PolicyManager`, `StatsRegistry`, and `OutboundRegistry`.
pub struct DefaultDispatcher {
    sniffer: Arc<Sniffer>,
    fakedns: Option<Arc<FakeDnsEngine>>,
    router: Arc<Router>,
    policy: Arc<PolicyManager>,
    stats: Arc<StatsRegistry>,
    outbounds: Arc<OutboundRegistry>,
}

impl DefaultDispatcher {
    pub fn new(
        sniffer: Arc<Sniffer>,
        fakedns: Option<Arc<FakeDnsEngine>>,
        router: Arc<Router>,
        policy: Arc<PolicyManager>,
        stats: Arc<StatsRegistry>,
        outbounds: Arc<OutboundRegistry>,
    ) -> Self {
        Self {
            sniffer,
            fakedns,
            router,
            policy,
            stats,
            outbounds,
        }
    }

    pub fn stats(&self) -> &Arc<StatsRegistry> {
        &self.stats
    }

    pub fn router(&self) -> &Arc<Router> {
        &self.router
    }

    pub fn outbounds(&self) -> &Arc<OutboundRegistry> {
        &self.outbounds
    }

    fn collect_counters(
        &self,
        session: &Session,
        outbound_tag: &str,
    ) -> (Vec<Arc<AtomicI64>>, Vec<Arc<AtomicI64>>) {
        let mut uplink = Vec::new();
        let mut downlink = Vec::new();

        let sys = self.policy.system();
        if !session.inbound.tag.is_empty() {
            if sys.stats_inbound_uplink {
                uplink.push(self.stats.get_or_create(&format!(
                    "inbound>>>{}>>>traffic>>>uplink",
                    session.inbound.tag
                )));
            }
            if sys.stats_inbound_downlink {
                downlink.push(self.stats.get_or_create(&format!(
                    "inbound>>>{}>>>traffic>>>downlink",
                    session.inbound.tag
                )));
            }
        }

        if !outbound_tag.is_empty() {
            if sys.stats_outbound_uplink {
                uplink.push(
                    self.stats
                        .get_or_create(&format!("outbound>>>{outbound_tag}>>>traffic>>>uplink")),
                );
            }
            if sys.stats_outbound_downlink {
                downlink.push(
                    self.stats
                        .get_or_create(&format!("outbound>>>{outbound_tag}>>>traffic>>>downlink")),
                );
            }
        }

        if let Some(ref user) = session.inbound.user {
            if !user.email.is_empty() {
                let lp = self.policy.for_level(user.level);
                if lp.stats_user_uplink {
                    uplink.push(
                        self.stats
                            .get_or_create(&format!("user>>>{}>>>traffic>>>uplink", user.email)),
                    );
                }
                if lp.stats_user_downlink {
                    downlink.push(
                        self.stats
                            .get_or_create(&format!("user>>>{}>>>traffic>>>downlink", user.email)),
                    );
                }
            }
        }

        (uplink, downlink)
    }
}

fn should_override_dest(dest_override: &[String], protocol: &str) -> bool {
    if dest_override.is_empty() {
        return true;
    }
    dest_override
        .iter()
        .any(|p| p.eq_ignore_ascii_case(protocol) || p.eq_ignore_ascii_case("fakedns+others"))
}

fn is_domain_excluded(excluded: &[String], domain: &str) -> bool {
    if excluded.is_empty() || domain.is_empty() {
        return false;
    }
    DomainMatcher::compile(excluded, None)
        .map(|m| m.matches(domain))
        .unwrap_or(false)
}

#[async_trait]
impl Dispatcher for DefaultDispatcher {
    async fn dispatch(&self, mut session: Session, mut stream: BoxedStream) -> Result<()> {
        // 1. Traffic sniffing & destination override
        if session.sniffing.enabled {
            let current_target = session.effective_target().cloned();
            let (sniffed, returned_stream) = self
                .sniffer
                .sniff_with_target(
                    stream,
                    current_target.as_ref(),
                    &session.sniffing,
                    self.fakedns.as_deref(),
                )
                .await?;
            stream = returned_stream;

            if sniffed.is_matched() {
                session.content.protocol = Some(sniffed.protocol.clone());
                if !sniffed.domain.is_empty() {
                    session.content.sniffed_domain = Some(sniffed.domain.clone());
                    let allowed =
                        should_override_dest(&session.sniffing.dest_override, &sniffed.protocol);
                    let excluded =
                        is_domain_excluded(&session.sniffing.domains_excluded, &sniffed.domain);

                    if allowed && !excluded {
                        if let Some(orig) = session.effective_target().cloned() {
                            let new_dst = Destination {
                                network: orig.network,
                                address: Address::Domain(sniffed.domain.clone()),
                                port: orig.port,
                            };
                            if session.sniffing.route_only {
                                session.outbound.route_target = Some(new_dst);
                            } else {
                                session.outbound.target = Some(new_dst);
                            }
                        }
                    }
                }
            }
        }

        // 2. Route to outbound tag
        let available = self.outbounds.tags();
        let selected_tag = self
            .router
            .route(&session, &available)
            .await?
            .or_else(|| self.outbounds.default_tag())
            .ok_or_else(|| MpError::Routing("no outbound handler available".into()))?;

        let handler = self.outbounds.get(&selected_tag).ok_or_else(|| {
            MpError::Routing(format!("outbound handler '{selected_tag}' not found"))
        })?;
        session.outbound.tag = selected_tag.clone();

        // 3. Wrap stream with policy-controlled traffic counters
        let (uplink, downlink) = self.collect_counters(&session, &selected_tag);
        let final_stream: BoxedStream = if !uplink.is_empty() || !downlink.is_empty() {
            Box::new(CountingStream::new(stream, uplink, downlink))
        } else {
            stream
        };

        // 4. Hand off to selected outbound handler
        handler.handle(&session, final_stream).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_common::{SniffingMeta, User};
    use mp_config::{LevelPolicy, PolicyConfig, RoutingConfig, RoutingRule, SystemPolicy};
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct EchoOutbound {
        tag: String,
    }

    #[async_trait]
    impl OutboundHandler for EchoOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn protocol(&self) -> &str {
            "mock-echo"
        }

        async fn handle(&self, session: &Session, mut stream: BoxedStream) -> Result<()> {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await?;
            let reply = format!(
                "{}:{}",
                self.tag,
                session
                    .effective_target()
                    .map(|d| d.address.to_string())
                    .unwrap_or_default()
            );
            stream.write_all(reply.as_bytes()).await?;
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_dispatcher_end_to_end_sniff_route_and_stats() {
        let routing_cfg = RoutingConfig {
            rules: vec![RoutingRule {
                rule_tag: Some("http-example".into()),
                domain: vec!["domain:example.com".into()],
                outbound_tag: Some("proxy".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let router = Arc::new(Router::from_config(&routing_cfg, None).unwrap());

        let mut levels = HashMap::new();
        levels.insert(
            0,
            LevelPolicy {
                stats_user_uplink: true,
                stats_user_downlink: true,
                ..Default::default()
            },
        );
        let policy = Arc::new(PolicyManager::from_config(Some(&PolicyConfig {
            levels,
            system: Some(SystemPolicy {
                stats_inbound_uplink: true,
                stats_inbound_downlink: true,
                stats_outbound_uplink: true,
                stats_outbound_downlink: true,
            }),
        })));

        let stats = Arc::new(StatsRegistry::new());
        let outbounds = Arc::new(OutboundRegistry::new());
        outbounds.register(Arc::new(EchoOutbound {
            tag: "direct".into(),
        }));
        outbounds.register(Arc::new(EchoOutbound {
            tag: "proxy".into(),
        }));

        let dispatcher = DefaultDispatcher::new(
            Arc::new(Sniffer::new()),
            None,
            router,
            policy,
            stats.clone(),
            outbounds,
        );

        let (mut client, server) = tokio::io::duplex(4096);
        let http_req = b"GET / HTTP/1.1\r\nHost: sub.example.com\r\n\r\n";

        let mut session = Session::new("socks-in", Destination::tcp(Address::parse("1.2.3.4"), 80));
        session.inbound.user = Some(User {
            email: "bob@example.com".into(),
            level: 0,
        });
        session.sniffing = SniffingMeta {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into()],
            ..Default::default()
        };

        let dispatch_task =
            tokio::spawn(async move { dispatcher.dispatch(session, Box::new(server)).await });

        client.write_all(http_req).await.unwrap();
        let mut resp = vec![0u8; 4096];
        let n = client.read(&mut resp).await.unwrap();
        drop(client);
        dispatch_task.await.unwrap().unwrap();

        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(resp_str.starts_with("proxy:sub.example.com"));
        assert!(resp_str.ends_with("GET / HTTP/1.1\r\nHost: sub.example.com\r\n\r\n"));

        // Verify stats counters recorded both uplink and downlink
        assert_eq!(
            stats.get("inbound>>>socks-in>>>traffic>>>uplink"),
            Some(http_req.len() as i64)
        );
        assert_eq!(
            stats.get("outbound>>>proxy>>>traffic>>>uplink"),
            Some(http_req.len() as i64)
        );
        assert_eq!(
            stats.get("user>>>bob@example.com>>>traffic>>>uplink"),
            Some(http_req.len() as i64)
        );
        assert_eq!(
            stats.get("outbound>>>proxy>>>traffic>>>downlink"),
            Some(n as i64)
        );
    }
}

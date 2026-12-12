use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::net::{BoxedStream, Destination};

/// Authenticated proxy user metadata (matches Xray `protocol.MemoryUser`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct User {
    pub email: String,
    pub level: u32,
}

/// Metadata populated by the inbound handler.
#[derive(Debug, Clone, Default)]
pub struct InboundMeta {
    pub tag: String,
    pub source: Option<Destination>,
    pub gateway: Option<Destination>,
    pub user: Option<User>,
    pub conn_id: u64,
}

/// Metadata populated by routing / outbound selection.
#[derive(Debug, Clone, Default)]
pub struct OutboundMeta {
    pub tag: String,
    pub target: Option<Destination>,
    pub original_target: Option<Destination>,
    pub route_target: Option<Destination>,
}

/// Sniffed protocol & domain metadata.
#[derive(Debug, Clone, Default)]
pub struct SniffingMeta {
    pub enabled: bool,
    pub dest_override: Vec<String>,
    pub metadata_only: bool,
    pub route_only: bool,
    pub domains_excluded: Vec<String>,
}

/// Content metadata derived from sniffing / inspection.
#[derive(Debug, Clone, Default)]
pub struct ContentMeta {
    pub protocol: Option<String>,
    pub sniffed_domain: Option<String>,
    pub attributes: HashMap<String, String>,
    pub skip_dns_resolve: bool,
}

/// Per-connection session context carried from inbound -> dispatcher -> router -> outbound.
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub inbound: InboundMeta,
    pub outbound: OutboundMeta,
    pub content: ContentMeta,
    pub sniffing: SniffingMeta,
}

impl Session {
    pub fn new(inbound_tag: impl Into<String>, target: Destination) -> Self {
        Self {
            inbound: InboundMeta {
                tag: inbound_tag.into(),
                ..Default::default()
            },
            outbound: OutboundMeta {
                target: Some(target.clone()),
                original_target: Some(target),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub fn effective_target(&self) -> Option<&Destination> {
        self.outbound
            .target
            .as_ref()
            .or(self.outbound.original_target.as_ref())
    }
}

/// Thread-safe traffic counter registry (matches Xray `app/stats`).
#[derive(Debug, Default)]
pub struct StatsRegistry {
    counters: DashMap<String, Arc<AtomicI64>>,
}

impl StatsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_create(&self, name: &str) -> Arc<AtomicI64> {
        self.counters
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .clone()
    }

    pub fn add(&self, name: &str, delta: i64) -> i64 {
        let counter = self.get_or_create(name);
        counter.fetch_add(delta, Ordering::Relaxed) + delta
    }

    pub fn get(&self, name: &str) -> Option<i64> {
        self.counters.get(name).map(|c| c.load(Ordering::Relaxed))
    }

    pub fn get_and_reset(&self, name: &str) -> Option<i64> {
        self.counters
            .get(name)
            .map(|c| c.swap(0, Ordering::Relaxed))
    }

    pub fn snapshot(&self) -> Vec<(String, i64)> {
        self.counters
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().load(Ordering::Relaxed)))
            .collect()
    }
}

/// DNS resolution interface used by outbounds, router, and transports.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn lookup_ip(&self, domain: &str) -> Result<Vec<IpAddr>>;
    async fn lookup_ipv4(&self, domain: &str) -> Result<Vec<IpAddr>>;
    async fn lookup_ipv6(&self, domain: &str) -> Result<Vec<IpAddr>>;
    fn reverse_fake_ip(&self, ip: IpAddr) -> Option<String> {
        let _ = ip;
        None
    }
}

/// Dispatcher interface invoked by inbound handlers to route and proxy a stream.
#[async_trait]
pub trait Dispatcher: Send + Sync {
    async fn dispatch(&self, session: Session, stream: BoxedStream) -> Result<()>;
}

/// Outbound handler trait implemented by all outbound protocols.
#[async_trait]
pub trait OutboundHandler: Send + Sync {
    fn tag(&self) -> &str;
    fn protocol(&self) -> &str;
    async fn handle(&self, session: &Session, stream: BoxedStream) -> Result<()>;
}

/// Inbound handler trait implemented by all inbound protocols.
#[async_trait]
pub trait InboundHandler: Send + Sync {
    fn tag(&self) -> &str;
    fn protocol(&self) -> &str;
    async fn start(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()>;
    async fn stop(&self) -> Result<()>;
}

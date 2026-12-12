//! Xray reverse proxy manager (`Bridge` and `Portal`, matching Xray `app/reverse`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::{ReverseBridgeConfig, ReverseConfig, ReversePortalConfig};
use tokio::sync::{mpsc, Mutex};

const DEFAULT_PORTAL_QUEUE: usize = 64;

/// Reverse proxy bridge (runs behind NAT and establishes outbound worker tunnels to a Portal).
#[derive(Debug)]
pub struct Bridge {
    pub tag: String,
    pub domain: String,
    active_workers: AtomicUsize,
}

impl Bridge {
    pub fn new(tag: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            domain: domain.into(),
            active_workers: AtomicUsize::new(0),
        }
    }

    pub fn active_workers(&self) -> usize {
        self.active_workers.load(Ordering::Relaxed)
    }

    pub fn inc_workers(&self) -> usize {
        self.active_workers.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn dec_workers(&self) -> usize {
        self.active_workers
            .fetch_sub(1, Ordering::Relaxed)
            .saturating_sub(1)
    }
}

/// Reverse proxy portal (accepts worker tunnels from a Bridge and pairs them with incoming traffic).
pub struct Portal {
    pub tag: String,
    pub domain: String,
    tx: mpsc::Sender<BoxedStream>,
    rx: Mutex<mpsc::Receiver<BoxedStream>>,
}

impl std::fmt::Debug for Portal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Portal")
            .field("tag", &self.tag)
            .field("domain", &self.domain)
            .finish()
    }
}

impl Portal {
    pub fn new(tag: impl Into<String>, domain: impl Into<String>) -> Self {
        let (tx, rx) = mpsc::channel(DEFAULT_PORTAL_QUEUE);
        Self {
            tag: tag.into(),
            domain: domain.into(),
            tx,
            rx: Mutex::new(rx),
        }
    }

    /// Register an idle worker stream from a remote `Bridge`.
    pub async fn register_worker(&self, stream: BoxedStream) -> Result<()> {
        self.tx.send(stream).await.map_err(|_| MpError::Closed)
    }

    /// Acquire an available worker stream to forward an incoming request to the `Bridge`.
    pub async fn acquire_worker(&self) -> Result<BoxedStream> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(MpError::Closed)
    }
}

/// Manages all configured reverse proxy bridges and portals.
#[derive(Debug, Default)]
pub struct ReverseManager {
    bridges: DashMap<String, Arc<Bridge>>,
    portals: DashMap<String, Arc<Portal>>,
    domain_to_portal: DashMap<String, String>,
}

impl ReverseManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_config(cfg: Option<&ReverseConfig>) -> Self {
        let mgr = Self::new();
        if let Some(cfg) = cfg {
            for b in &cfg.bridges {
                mgr.add_bridge(b);
            }
            for p in &cfg.portals {
                mgr.add_portal(p);
            }
        }
        mgr
    }

    pub fn add_bridge(&self, cfg: &ReverseBridgeConfig) -> Arc<Bridge> {
        let bridge = Arc::new(Bridge::new(cfg.tag.clone(), cfg.domain.clone()));
        self.bridges.insert(cfg.tag.clone(), bridge.clone());
        bridge
    }

    pub fn add_portal(&self, cfg: &ReversePortalConfig) -> Arc<Portal> {
        let portal = Arc::new(Portal::new(cfg.tag.clone(), cfg.domain.clone()));
        self.portals.insert(cfg.tag.clone(), portal.clone());
        self.domain_to_portal
            .insert(cfg.domain.to_ascii_lowercase(), cfg.tag.clone());
        portal
    }

    pub fn get_bridge(&self, tag: &str) -> Option<Arc<Bridge>> {
        self.bridges.get(tag).map(|b| b.value().clone())
    }

    pub fn get_portal(&self, tag: &str) -> Option<Arc<Portal>> {
        self.portals.get(tag).map(|p| p.value().clone())
    }

    pub fn get_portal_by_domain(&self, domain: &str) -> Option<Arc<Portal>> {
        let tag = self.domain_to_portal.get(&domain.to_ascii_lowercase())?;
        self.get_portal(tag.value())
    }

    pub fn list_bridges(&self) -> Vec<(String, String)> {
        self.bridges
            .iter()
            .map(|e| (e.key().clone(), e.value().domain.clone()))
            .collect()
    }

    pub fn list_portals(&self) -> Vec<(String, String)> {
        self.portals
            .iter()
            .map(|e| (e.key().clone(), e.value().domain.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_reverse_portal_worker_handoff() {
        let cfg = ReverseConfig {
            bridges: vec![ReverseBridgeConfig {
                tag: "bridge-1".into(),
                domain: "internal.example.com".into(),
            }],
            portals: vec![ReversePortalConfig {
                tag: "portal-1".into(),
                domain: "internal.example.com".into(),
            }],
        };

        let mgr = ReverseManager::from_config(Some(&cfg));
        let bridge = mgr.get_bridge("bridge-1").unwrap();
        assert_eq!(bridge.inc_workers(), 1);
        assert_eq!(bridge.active_workers(), 1);
        assert_eq!(bridge.dec_workers(), 0);

        let portal = mgr.get_portal_by_domain("INTERNAL.EXAMPLE.COM").unwrap();
        let (mut a, b) = tokio::io::duplex(1024);
        portal.register_worker(Box::new(b)).await.unwrap();

        let mut acquired = portal.acquire_worker().await.unwrap();
        a.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        acquired.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }
}

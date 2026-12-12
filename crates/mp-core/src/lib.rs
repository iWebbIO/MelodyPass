//! `mp-core` — Complete Xray-core runtime orchestrator (`Instance`) for MelodyPass.
//!
//! Coordinates logging, statistics, policy management, FakeDNS, DNS, GeoData,
//! traffic routing & load balancing, background health observatories, reverse proxy,
//! outbound registry, connection dispatching (with per-inbound sniffing injection),
//! metrics HTTP server, commander management API, and all inbound/outbound handlers.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use mp_app::{
    init_logging, BurstObservatory, CommanderApi, DefaultDispatcher, DnsClient, FakeDnsEngine,
    MetricsServer, Observatory, OutboundRegistry, PolicyManager, ReverseManager, Router, Sniffer,
};
use mp_common::{
    BoxedStream, Dispatcher, DnsResolver, InboundHandler, MpError, Result, Session, SniffingMeta,
    StatsRegistry,
};
use mp_config::{validate_config, GeoDataLoader, SniffingConfig, XrayConfig};
use mp_proxy::factory::{build_inbound, build_outbound};
use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Per-inbound dispatcher wrapper that attaches configured `SniffingMeta` to incoming
/// sessions before delegating to `DefaultDispatcher`.
struct InboundDispatcher {
    inner: Arc<dyn Dispatcher>,
    sniffing: Option<SniffingMeta>,
}

#[async_trait]
impl Dispatcher for InboundDispatcher {
    async fn dispatch(&self, mut session: Session, stream: BoxedStream) -> Result<()> {
        if let Some(ref cfg) = self.sniffing {
            if !session.sniffing.enabled {
                session.sniffing = cfg.clone();
            }
        }
        self.inner.dispatch(session, stream).await
    }
}

fn sniffing_meta_from_config(cfg: &SniffingConfig) -> SniffingMeta {
    SniffingMeta {
        enabled: cfg.enabled,
        dest_override: cfg.dest_override.clone(),
        metadata_only: cfg.metadata_only,
        route_only: cfg.route_only,
        domains_excluded: cfg.domains_excluded.clone(),
    }
}

struct ManagedInbound {
    handler: Arc<dyn InboundHandler>,
    sniffing: Option<SniffingMeta>,
}

/// Complete Xray-core compatible runtime instance for MelodyPass.
pub struct Instance {
    config: XrayConfig,
    stats: Arc<StatsRegistry>,
    policy: Arc<PolicyManager>,
    fakedns: Option<Arc<FakeDnsEngine>>,
    dns: Arc<DnsClient>,
    router: Arc<Router>,
    observatory: Option<Arc<Observatory>>,
    burst_observatory: Option<Arc<BurstObservatory>>,
    reverse: Arc<ReverseManager>,
    outbounds: Arc<OutboundRegistry>,
    dispatcher: Arc<DefaultDispatcher>,
    inbounds: Vec<ManagedInbound>,
    metrics: Option<Arc<MetricsServer>>,
    api: Option<Arc<CommanderApi>>,
    running: AtomicBool,
    bg_tasks: Mutex<Vec<JoinHandle<()>>>,
    metrics_addr: Mutex<Option<SocketAddr>>,
    api_addr: Mutex<Option<SocketAddr>>,
}

impl Instance {
    /// Construct and validate a complete MelodyPass runtime `Instance` from an `XrayConfig`.
    ///
    /// Does **not** bind any network listeners or spawn background probe tasks yet;
    /// call [`Instance::start`] to begin serving traffic.
    pub fn new(config: XrayConfig) -> Result<Self> {
        validate_config(&config)?;

        // 1. Logging
        let log_cfg = config.log.clone().unwrap_or_default();
        init_logging(&log_cfg);

        // 2. Stats & Policy
        let stats = Arc::new(StatsRegistry::new());
        let policy = Arc::new(PolicyManager::from_config(config.policy.as_ref()));

        // 3. FakeDNS & DNS
        let fakedns = match config.fakedns.as_ref() {
            Some(cfg) => Some(Arc::new(FakeDnsEngine::from_config(cfg)?)),
            None => None,
        };

        let dns_geodata = GeoDataLoader::default();
        let dns = Arc::new(DnsClient::from_config(
            config.dns.as_ref(),
            fakedns.clone(),
            Some(dns_geodata),
        )?);
        let dns_resolver: Arc<dyn DnsResolver> = dns.clone();

        // 4. Observatory & BurstObservatory
        let observatory = config
            .observatory
            .as_ref()
            .map(|cfg| Arc::new(Observatory::from_config(cfg)));
        let burst_observatory = config
            .burst_observatory
            .as_ref()
            .map(|cfg| Arc::new(BurstObservatory::from_config(cfg)));

        // 5. Router
        let router_geodata = GeoDataLoader::default();
        let router = match config.routing.as_ref() {
            Some(routing_cfg) => Arc::new(Router::from_config(routing_cfg, Some(router_geodata))?),
            None => Arc::new(Router::new()),
        };
        router.set_dns(dns_resolver.clone());
        if let Some(ref obs) = observatory {
            router.set_observatory(obs.clone());
        }
        if let Some(ref burst) = burst_observatory {
            router.set_burst_observatory(burst.clone());
        }

        // 6. Reverse proxy manager
        let reverse = Arc::new(ReverseManager::from_config(config.reverse.as_ref()));

        // 7. Outbound registry & DefaultDispatcher
        let outbounds = Arc::new(OutboundRegistry::new());
        let sniffer = Arc::new(Sniffer::new());
        let dispatcher = Arc::new(DefaultDispatcher::new(
            sniffer,
            fakedns.clone(),
            router.clone(),
            policy.clone(),
            stats.clone(),
            outbounds.clone(),
        ));
        let dispatcher_dyn: Arc<dyn Dispatcher> = dispatcher.clone();

        // 8. Build and register all configured OutboundHandlers
        for out_cfg in &config.outbounds {
            let handler = build_outbound(
                out_cfg,
                Some(dns_resolver.clone()),
                Some(dispatcher_dyn.clone()),
            )?;
            debug!(
                tag = %handler.tag(),
                protocol = %handler.protocol(),
                "registered outbound handler"
            );
            outbounds.register(handler);
        }

        // 9. Build all configured InboundHandlers
        let mut inbounds = Vec::with_capacity(config.inbounds.len());
        for in_cfg in &config.inbounds {
            let handler = build_inbound(in_cfg, Some(dns_resolver.clone()))?;
            let sniffing = in_cfg.sniffing.as_ref().map(sniffing_meta_from_config);
            debug!(
                tag = %handler.tag(),
                protocol = %handler.protocol(),
                "initialized inbound handler"
            );
            inbounds.push(ManagedInbound { handler, sniffing });
        }

        // 10. Optional MetricsServer & CommanderApi
        let metrics = config
            .metrics
            .as_ref()
            .map(|cfg| Arc::new(MetricsServer::new(cfg, stats.clone(), observatory.clone())));

        let api = config.api.as_ref().map(|cfg| {
            Arc::new(CommanderApi::new(
                cfg,
                stats.clone(),
                router.clone(),
                outbounds.clone(),
            ))
        });

        Ok(Self {
            config,
            stats,
            policy,
            fakedns,
            dns,
            router,
            observatory,
            burst_observatory,
            reverse,
            outbounds,
            dispatcher,
            inbounds,
            metrics,
            api,
            running: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
            metrics_addr: Mutex::new(None),
            api_addr: Mutex::new(None),
        })
    }

    /// Start MetricsServer, CommanderApi, Observatory background probe loops,
    /// and all configured InboundHandlers.
    pub async fn start(&self) -> Result<()> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err(MpError::Other("instance is already running".to_string()));
        }

        // Start MetricsServer
        if let Some(ref metrics) = self.metrics {
            match metrics.clone().start().await {
                Ok(addr) => {
                    *self.metrics_addr.lock() = Some(addr);
                    info!(%addr, "metrics server started");
                }
                Err(e) => {
                    self.running.store(false, Ordering::SeqCst);
                    return Err(e);
                }
            }
        }

        // Start CommanderApi
        if let Some(ref api) = self.api {
            match api.clone().start().await {
                Ok(addr) => {
                    *self.api_addr.lock() = Some(addr);
                    info!(%addr, "commander API server started");
                }
                Err(e) => {
                    let _ = self.stop().await;
                    return Err(e);
                }
            }
        }

        // Start Observatory & BurstObservatory probe loops
        {
            let mut tasks = self.bg_tasks.lock();
            if let Some(ref obs) = self.observatory {
                let handle = obs.clone().start_probe_loop(self.outbounds.inner_map());
                tasks.push(handle);
                info!("observatory probe loop started");
            }
            if let Some(ref burst) = self.burst_observatory {
                let handle = burst.clone().start_probe_loop(self.outbounds.inner_map());
                tasks.push(handle);
                info!("burst observatory probe loop started");
            }
        }

        // Start all configured InboundHandlers
        for item in &self.inbounds {
            let disp: Arc<dyn Dispatcher> =
                if item.sniffing.as_ref().map(|s| s.enabled).unwrap_or(false) {
                    Arc::new(InboundDispatcher {
                        inner: self.dispatcher.clone(),
                        sniffing: item.sniffing.clone(),
                    })
                } else {
                    self.dispatcher.clone()
                };

            if let Err(e) = item.handler.start(disp).await {
                warn!(
                    tag = %item.handler.tag(),
                    protocol = %item.handler.protocol(),
                    error = %e,
                    "failed to start inbound handler, rolling back instance"
                );
                let _ = self.stop().await;
                return Err(e);
            }
            info!(
                tag = %item.handler.tag(),
                protocol = %item.handler.protocol(),
                "inbound handler started"
            );
        }

        Ok(())
    }

    /// Gracefully stop all InboundHandlers, MetricsServer, CommanderApi,
    /// and Observatory background tasks.
    pub async fn stop(&self) -> Result<()> {
        self.running.store(false, Ordering::SeqCst);

        // Stop all inbounds
        let mut first_err: Option<MpError> = None;
        for item in &self.inbounds {
            if let Err(e) = item.handler.stop().await {
                warn!(
                    tag = %item.handler.tag(),
                    error = %e,
                    "error stopping inbound handler"
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }

        // Stop metrics & commander API
        if let Some(ref metrics) = self.metrics {
            metrics.shutdown();
        }
        *self.metrics_addr.lock() = None;

        if let Some(ref api) = self.api {
            api.shutdown();
        }
        *self.api_addr.lock() = None;

        // Stop observatory background loops
        if let Some(ref obs) = self.observatory {
            obs.stop();
        }
        if let Some(ref burst) = self.burst_observatory {
            burst.stop();
        }

        let tasks: Vec<JoinHandle<()>> = {
            let mut guard = self.bg_tasks.lock();
            std::mem::take(&mut *guard)
        };
        for handle in tasks {
            handle.abort();
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Return the shared `StatsRegistry`.
    pub fn stats(&self) -> Arc<StatsRegistry> {
        self.stats.clone()
    }

    /// Return the shared `Router`.
    pub fn router(&self) -> Arc<Router> {
        self.router.clone()
    }

    /// Return the shared `DnsClient`.
    pub fn dns(&self) -> Arc<DnsClient> {
        self.dns.clone()
    }

    /// Return the shared `PolicyManager`.
    pub fn policy(&self) -> Arc<PolicyManager> {
        self.policy.clone()
    }

    /// Return the optional `FakeDnsEngine`.
    pub fn fakedns(&self) -> Option<Arc<FakeDnsEngine>> {
        self.fakedns.clone()
    }

    /// Return the optional `Observatory`.
    pub fn observatory(&self) -> Option<Arc<Observatory>> {
        self.observatory.clone()
    }

    /// Return the optional `BurstObservatory`.
    pub fn burst_observatory(&self) -> Option<Arc<BurstObservatory>> {
        self.burst_observatory.clone()
    }

    /// Return the shared `ReverseManager`.
    pub fn reverse(&self) -> Arc<ReverseManager> {
        self.reverse.clone()
    }

    /// Return the shared `OutboundRegistry`.
    pub fn outbounds(&self) -> Arc<OutboundRegistry> {
        self.outbounds.clone()
    }

    /// Return the shared `DefaultDispatcher`.
    pub fn dispatcher(&self) -> Arc<DefaultDispatcher> {
        self.dispatcher.clone()
    }

    /// Return the underlying `XrayConfig`.
    pub fn config(&self) -> &XrayConfig {
        &self.config
    }

    /// Return the bound `SocketAddr` of the MetricsServer if running.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        *self.metrics_addr.lock()
    }

    /// Return the bound `SocketAddr` of the CommanderApi if running.
    pub fn api_addr(&self) -> Option<SocketAddr> {
        *self.api_addr.lock()
    }

    /// Return whether the instance is currently running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

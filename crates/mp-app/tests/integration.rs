use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use mp_app::{
    BurstObservatory, DefaultDispatcher, FakeDnsEngine, OutboundRegistry, PolicyManager, Router,
    Sniffer,
};
use mp_common::{
    Address, BoxedStream, Destination, Dispatcher, DnsResolver, OutboundHandler, Result, Session,
    SniffingMeta, StatsRegistry,
};
use mp_config::{
    BalancerConfig, BalancerStrategyConfig, DomainStrategy, RoutingConfig, RoutingRule,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct CaptureOutbound {
    tag: String,
}

#[async_trait]
impl OutboundHandler for CaptureOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn protocol(&self) -> &str {
        "capture"
    }
    async fn handle(&self, session: &Session, mut stream: BoxedStream) -> Result<()> {
        let mut buf = vec![0u8; 1024];
        let _ = stream.read(&mut buf).await?;
        let target = session
            .outbound
            .target
            .as_ref()
            .map(|d| d.address.to_string())
            .unwrap_or_default();
        let route_target = session
            .outbound
            .route_target
            .as_ref()
            .map(|d| d.address.to_string())
            .unwrap_or_default();
        let msg = format!("tag={}|target={}|route={}", self.tag, target, route_target);
        stream.write_all(msg.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    }
}

struct StaticDns(HashMap<String, Vec<IpAddr>>);

#[async_trait]
impl DnsResolver for StaticDns {
    async fn lookup_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        Ok(self.0.get(domain).cloned().unwrap_or_default())
    }
    async fn lookup_ipv4(&self, domain: &str) -> Result<Vec<IpAddr>> {
        Ok(self
            .0
            .get(domain)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|ip| ip.is_ipv4())
            .collect())
    }
    async fn lookup_ipv6(&self, domain: &str) -> Result<Vec<IpAddr>> {
        Ok(self
            .0
            .get(domain)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|ip| ip.is_ipv6())
            .collect())
    }
}

#[tokio::test]
async fn test_dispatcher_route_only_and_domains_excluded() {
    let routing_cfg = RoutingConfig {
        rules: vec![RoutingRule {
            domain: vec!["domain:routed.example".into()],
            outbound_tag: Some("proxy".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let router = Arc::new(Router::from_config(&routing_cfg, None).unwrap());
    let outbounds = Arc::new(OutboundRegistry::new());
    outbounds.register(Arc::new(CaptureOutbound {
        tag: "direct".into(),
    }));
    outbounds.register(Arc::new(CaptureOutbound {
        tag: "proxy".into(),
    }));

    let dispatcher = DefaultDispatcher::new(
        Arc::new(Sniffer::new()),
        Some(Arc::new(FakeDnsEngine::new_default())),
        router,
        Arc::new(PolicyManager::default()),
        Arc::new(StatsRegistry::new()),
        outbounds,
    );

    // 1. route_only = true: routes using sniffed domain, but preserves original IP in outbound.target
    let (mut c1, s1) = tokio::io::duplex(2048);
    let mut sess1 = Session::new("in", Destination::tcp(Address::parse("93.184.216.34"), 80));
    sess1.sniffing = SniffingMeta {
        enabled: true,
        dest_override: vec!["http".into()],
        route_only: true,
        ..Default::default()
    };
    let d1 = tokio::spawn({
        let disp = &dispatcher;
        let _ = disp;
        async move { (sess1, s1) }
    })
    .await
    .unwrap();
    let (sess1, s1) = d1;

    let write_task = tokio::spawn(async move {
        c1.write_all(b"GET / HTTP/1.1\r\nHost: app.routed.example\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        c1.read_to_string(&mut out).await.unwrap();
        out
    });
    dispatcher.dispatch(sess1, Box::new(s1)).await.unwrap();
    let reply1 = write_task.await.unwrap();
    assert_eq!(
        reply1,
        "tag=proxy|target=93.184.216.34|route=app.routed.example"
    );

    // 2. domains_excluded prevents overriding target (so target remains 93.184.216.34)
    let (mut c2, s2) = tokio::io::duplex(2048);
    let mut sess2 = Session::new("in", Destination::tcp(Address::parse("93.184.216.34"), 80));
    sess2.sniffing = SniffingMeta {
        enabled: true,
        dest_override: vec!["http".into()],
        domains_excluded: vec!["domain:excluded.example".into()],
        ..Default::default()
    };
    let write_task2 = tokio::spawn(async move {
        c2.write_all(b"GET / HTTP/1.1\r\nHost: sub.excluded.example\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        c2.read_to_string(&mut out).await.unwrap();
        out
    });
    dispatcher.dispatch(sess2, Box::new(s2)).await.unwrap();
    let reply2 = write_task2.await.unwrap();
    assert_eq!(reply2, "tag=direct|target=93.184.216.34|route=");
}

#[tokio::test]
async fn test_router_ip_on_demand_round_robin_least_load_and_fallback() {
    let cfg = RoutingConfig {
        domain_strategy: DomainStrategy::IPOnDemand,
        rules: vec![
            RoutingRule {
                ip: vec!["10.20.0.0/16".into()],
                outbound_tag: Some("corp-direct".into()),
                ..Default::default()
            },
            RoutingRule {
                domain: vec!["domain:rr.test".into()],
                balancer_tag: Some("rr-bal".into()),
                ..Default::default()
            },
            RoutingRule {
                domain: vec!["domain:load.test".into()],
                balancer_tag: Some("load-bal".into()),
                ..Default::default()
            },
            RoutingRule {
                domain: vec!["domain:fallback.test".into()],
                balancer_tag: Some("empty-bal".into()),
                ..Default::default()
            },
        ],
        balancers: vec![
            BalancerConfig {
                tag: "rr-bal".into(),
                selector: vec!["node-".into()],
                fallback_tag: None,
                strategy: Some(BalancerStrategyConfig {
                    strategy_type: "roundRobin".into(),
                    settings: None,
                }),
            },
            BalancerConfig {
                tag: "load-bal".into(),
                selector: vec!["node-".into()],
                fallback_tag: Some("backup".into()),
                strategy: Some(BalancerStrategyConfig {
                    strategy_type: "leastLoad".into(),
                    settings: None,
                }),
            },
            BalancerConfig {
                tag: "empty-bal".into(),
                selector: vec!["nonexistent-".into()],
                fallback_tag: Some("backup".into()),
                strategy: None,
            },
        ],
        ..Default::default()
    };

    let router = Router::from_config(&cfg, None).unwrap();
    let mut dns_map = HashMap::new();
    dns_map.insert("corp.internal".into(), vec!["10.20.1.5".parse().unwrap()]);
    router.set_dns(Arc::new(StaticDns(dns_map)));

    let burst = Arc::new(BurstObservatory::new());
    // node-1: high jitter (10, 90, 50 -> mean 50, std ~32.6, score ~82.6)
    burst.record_sample("node-1", true, 10, None);
    burst.record_sample("node-1", true, 90, None);
    burst.record_sample("node-1", true, 50, None);
    // node-2: steady low latency (30, 30, 30 -> score 30.0)
    burst.record_sample("node-2", true, 30, None);
    burst.record_sample("node-2", true, 30, None);
    burst.record_sample("node-2", true, 30, None);
    router.set_burst_observatory(burst);

    let avail = vec!["node-1".into(), "node-2".into(), "backup".into()];

    // IPOnDemand resolves corp.internal immediately on the first IP rule
    let s_ip = Session::new("in", Destination::tcp(Address::parse("corp.internal"), 443));
    assert_eq!(
        router.route(&s_ip, &avail).await.unwrap().as_deref(),
        Some("corp-direct")
    );

    // RoundRobin alternates node-1, node-2, node-1
    let s_rr = Session::new("in", Destination::tcp(Address::parse("a.rr.test"), 443));
    assert_eq!(
        router.route(&s_rr, &avail).await.unwrap().as_deref(),
        Some("node-1")
    );
    assert_eq!(
        router.route(&s_rr, &avail).await.unwrap().as_deref(),
        Some("node-2")
    );
    assert_eq!(
        router.route(&s_rr, &avail).await.unwrap().as_deref(),
        Some("node-1")
    );

    // LeastLoad picks node-2 (lower mean+stddev)
    let s_load = Session::new("in", Destination::tcp(Address::parse("a.load.test"), 443));
    assert_eq!(
        router.route(&s_load, &avail).await.unwrap().as_deref(),
        Some("node-2")
    );

    // FallbackTag when selector matches nothing
    let s_fb = Session::new(
        "in",
        Destination::tcp(Address::parse("a.fallback.test"), 443),
    );
    assert_eq!(
        router.route(&s_fb, &avail).await.unwrap().as_deref(),
        Some("backup")
    );
}

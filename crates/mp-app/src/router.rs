//! Xray-core compatible traffic router, domain/IP matchers, and load balancers
//! (matches Xray `app/router`).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ipnet::IpNet;
use mp_common::{DnsResolver, MpError, Network, PortList, Result, Session};
use mp_config::{
    BalancerConfig, Domain, DomainStrategy, DomainType, GeoDataLoader, RoutingConfig, RoutingRule,
};
use parking_lot::RwLock;
use rand::Rng;
use regex::Regex;
use serde_json::Value;

use crate::observatory::{BurstObservatory, Observatory};

/// Compiled domain matcher supporting `geosite:tag`, `geosite:tag@attr`, `ext:file:tag`,
/// `domain:`, `full:`, `regexp:`, `keyword:`, and plain substring patterns.
#[derive(Debug, Clone, Default)]
pub struct DomainMatcher {
    full: HashSet<String>,
    root_domains: Vec<String>,
    substrings: Vec<String>,
    regexes: Vec<Regex>,
}

impl DomainMatcher {
    /// Compile a list of Xray domain rule strings into a `DomainMatcher`.
    pub fn compile(patterns: &[String], geodata: Option<&mut GeoDataLoader>) -> Result<Self> {
        let mut matcher = Self::default();
        let mut loader_opt = geodata;

        for raw in patterns {
            let p = raw.trim();
            if p.is_empty() {
                continue;
            }
            if p.starts_with("geosite:") || p.starts_with("ext:") {
                if let Some(loader) = loader_opt.as_deref_mut() {
                    match loader.load_geosite(p) {
                        Ok(domains) => {
                            for d in domains {
                                matcher.push_geodata_domain(&d)?;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(spec = %p, error = %e, "skipping unresolved geosite entry");
                        }
                    }
                } else {
                    tracing::warn!(spec = %p, "geosite spec configured without GeoDataLoader");
                }
            } else if let Some(val) = p.strip_prefix("full:") {
                matcher
                    .full
                    .insert(val.trim().trim_end_matches('.').to_ascii_lowercase());
            } else if let Some(val) = p.strip_prefix("domain:") {
                matcher
                    .root_domains
                    .push(val.trim().trim_end_matches('.').to_ascii_lowercase());
            } else if let Some(val) = p.strip_prefix("regexp:") {
                let re = Regex::new(val.trim())
                    .map_err(|e| MpError::Config(format!("invalid domain regexp '{val}': {e}")))?;
                matcher.regexes.push(re);
            } else if let Some(val) = p.strip_prefix("keyword:") {
                matcher.substrings.push(val.trim().to_ascii_lowercase());
            } else {
                // Plain substring in Xray routing syntax
                matcher.substrings.push(p.to_ascii_lowercase());
            }
        }
        Ok(matcher)
    }

    fn push_geodata_domain(&mut self, d: &Domain) -> Result<()> {
        match d.domain_type() {
            DomainType::Full => {
                self.full
                    .insert(d.value.trim().trim_end_matches('.').to_ascii_lowercase());
            }
            DomainType::RootDomain => {
                self.root_domains
                    .push(d.value.trim().trim_end_matches('.').to_ascii_lowercase());
            }
            DomainType::Plain => {
                self.substrings.push(d.value.to_ascii_lowercase());
            }
            DomainType::Regex => {
                if let Ok(re) = Regex::new(&d.value) {
                    self.regexes.push(re);
                }
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.root_domains.is_empty()
            && self.substrings.is_empty()
            && self.regexes.is_empty()
    }

    /// Check whether `host` matches any pattern in this matcher.
    pub fn matches(&self, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.');
        if clean.is_empty() {
            return false;
        }
        let lower = clean.to_ascii_lowercase();

        if self.full.contains(&lower) {
            return true;
        }

        for root in &self.root_domains {
            if lower == *root {
                return true;
            }
            if lower.len() > root.len()
                && lower.ends_with(root.as_str())
                && lower.as_bytes()[lower.len() - root.len() - 1] == b'.'
            {
                return true;
            }
        }

        for sub in &self.substrings {
            if !sub.is_empty() && lower.contains(sub.as_str()) {
                return true;
            }
        }

        for re in &self.regexes {
            if re.is_match(clean) {
                return true;
            }
        }

        false
    }
}

/// Compiled IP matcher supporting `geoip:tag`, `geoip:private`, `ext:file:tag`,
/// CIDR blocks, and single IP addresses.
#[derive(Debug, Clone, Default)]
pub struct IpMatcher {
    nets: Vec<IpNet>,
}

impl IpMatcher {
    /// Compile a list of Xray IP rule strings into an `IpMatcher`.
    pub fn compile(patterns: &[String], geodata: Option<&mut GeoDataLoader>) -> Result<Self> {
        let mut nets = Vec::new();
        let mut loader_opt = geodata;

        for raw in patterns {
            let p = raw.trim();
            if p.is_empty() {
                continue;
            }
            if p.starts_with("geoip:") || p.starts_with("ext:") {
                if let Some(loader) = loader_opt.as_deref_mut() {
                    match loader.load_geoip(p) {
                        Ok(loaded) => nets.extend(loaded),
                        Err(e) => {
                            tracing::warn!(spec = %p, error = %e, "skipping unresolved geoip entry");
                        }
                    }
                } else if p.eq_ignore_ascii_case("geoip:private") {
                    nets.extend(mp_config::private_ip_cidrs());
                } else {
                    tracing::warn!(spec = %p, "geoip spec configured without GeoDataLoader");
                }
            } else if let Ok(net) = p.parse::<IpNet>() {
                nets.push(net.trunc());
            } else if let Ok(ip) = p.parse::<IpAddr>() {
                nets.push(IpNet::from(ip));
            } else {
                return Err(MpError::Config(format!("invalid IP or CIDR pattern: {p}")));
            }
        }

        Ok(Self { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|net| net.contains(&ip))
    }
}

/// Load balancer selection strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalancerStrategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad,
}

impl BalancerStrategy {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "roundrobin" | "round_robin" => Self::RoundRobin,
            "leastping" | "least_ping" => Self::LeastPing,
            "leastload" | "least_load" => Self::LeastLoad,
            _ => Self::Random,
        }
    }
}

/// Outbound load balancer supporting `random`, `roundRobin`, `leastPing`, `leastLoad`, and `fallbackTag`.
#[derive(Debug)]
pub struct Balancer {
    pub tag: String,
    pub selectors: Vec<String>,
    pub fallback_tag: Option<String>,
    pub strategy: BalancerStrategy,
    rr_cursor: AtomicUsize,
}

impl Balancer {
    pub fn from_config(cfg: &BalancerConfig) -> Self {
        let strategy = cfg
            .strategy
            .as_ref()
            .map(|s| BalancerStrategy::parse(&s.strategy_type))
            .unwrap_or(BalancerStrategy::Random);
        Self {
            tag: cfg.tag.clone(),
            selectors: cfg.selector.clone(),
            fallback_tag: cfg.fallback_tag.clone().filter(|s| !s.is_empty()),
            strategy,
            rr_cursor: AtomicUsize::new(0),
        }
    }

    /// Filter available outbound tags matching any prefix in `self.selectors`.
    pub fn matching_candidates(&self, available: &[String]) -> Vec<String> {
        let mut out: Vec<String> = available
            .iter()
            .filter(|tag| self.selectors.iter().any(|sel| tag.starts_with(sel)))
            .cloned()
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Pick an outbound tag from `available` using the configured strategy and optional observatories.
    pub fn pick_outbound(
        &self,
        available: &[String],
        observatory: Option<&Observatory>,
        burst: Option<&BurstObservatory>,
    ) -> Option<String> {
        let candidates = self.matching_candidates(available);
        if candidates.is_empty() {
            return self.fallback_tag.clone();
        }

        match self.strategy {
            BalancerStrategy::Random => {
                let idx = rand::thread_rng().gen_range(0..candidates.len());
                Some(candidates[idx].clone())
            }
            BalancerStrategy::RoundRobin => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                Some(candidates[idx].clone())
            }
            BalancerStrategy::LeastPing => {
                let mut best: Option<(String, i64)> = None;
                for tag in &candidates {
                    let status = burst
                        .and_then(|b| b.get_status(tag))
                        .or_else(|| observatory.and_then(|o| o.get_status(tag)));
                    if let Some(st) = status {
                        if st.alive {
                            let replace = match &best {
                                None => true,
                                Some((_, best_ms)) => st.delay_ms < *best_ms,
                            };
                            if replace {
                                best = Some((tag.clone(), st.delay_ms));
                            }
                        }
                    }
                }
                if let Some((tag, _)) = best {
                    Some(tag)
                } else {
                    self.fallback_tag
                        .clone()
                        .or_else(|| candidates.first().cloned())
                }
            }
            BalancerStrategy::LeastLoad => {
                let mut best: Option<(String, f64)> = None;
                for tag in &candidates {
                    let score = burst.and_then(|b| b.load_score(tag)).or_else(|| {
                        observatory
                            .and_then(|o| o.get_status(tag))
                            .filter(|s| s.alive)
                            .map(|s| s.delay_ms as f64)
                    });
                    if let Some(sc) = score {
                        let replace = match &best {
                            None => true,
                            Some((_, best_sc)) => sc < *best_sc,
                        };
                        if replace {
                            best = Some((tag.clone(), sc));
                        }
                    }
                }
                if let Some((tag, _)) = best {
                    Some(tag)
                } else {
                    self.fallback_tag
                        .clone()
                        .or_else(|| candidates.first().cloned())
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    raw: RoutingRule,
    domain: Option<DomainMatcher>,
    ip: Option<IpMatcher>,
    port: Option<PortList>,
    source_port: Option<PortList>,
    networks: Vec<Network>,
    source_ip: Option<IpMatcher>,
    users: Vec<String>,
    inbound_tags: Vec<String>,
    protocols: Vec<String>,
    attrs: HashMap<String, String>,
}

impl CompiledRule {
    fn compile(rule: RoutingRule, mut geodata: Option<&mut GeoDataLoader>) -> Result<Self> {
        let domain = if rule.domain.is_empty() {
            None
        } else {
            Some(DomainMatcher::compile(
                &rule.domain,
                geodata.as_deref_mut(),
            )?)
        };

        let ip = if rule.ip.is_empty() {
            None
        } else {
            Some(IpMatcher::compile(&rule.ip, geodata.as_deref_mut())?)
        };

        let port = match &rule.port {
            Some(spec) => Some(spec.resolve()?),
            None => None,
        };

        let source_port = match &rule.source_port {
            Some(spec) => Some(spec.resolve()?),
            None => None,
        };

        let mut networks = Vec::new();
        if let Some(ref net_str) = rule.network {
            for part in net_str.split(',') {
                match part.trim().to_ascii_lowercase().as_str() {
                    "tcp" => networks.push(Network::Tcp),
                    "udp" => networks.push(Network::Udp),
                    "unix" => networks.push(Network::Unix),
                    "" => {}
                    other => {
                        return Err(MpError::Config(format!(
                            "unknown network in routing rule: {other}"
                        )));
                    }
                }
            }
        }

        let source_ip = if rule.source.is_empty() {
            None
        } else {
            Some(IpMatcher::compile(&rule.source, geodata)?)
        };

        let attrs = parse_rule_attrs(rule.attrs.as_ref());

        Ok(Self {
            users: rule.user.clone(),
            inbound_tags: rule.inbound_tag.clone(),
            protocols: rule
                .protocol
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
            domain,
            ip,
            port,
            source_port,
            networks,
            source_ip,
            attrs,
            raw: rule,
        })
    }

    fn has_ip_condition(&self) -> bool {
        self.ip.is_some()
    }

    fn matches_non_ip_conditions(&self, session: &Session, effective_domain: Option<&str>) -> bool {
        // inboundTag
        if !self.inbound_tags.is_empty()
            && !self.inbound_tags.iter().any(|t| t == &session.inbound.tag)
        {
            return false;
        }

        // user
        if !self.users.is_empty() {
            let email = session
                .inbound
                .user
                .as_ref()
                .map(|u| u.email.as_str())
                .unwrap_or("");
            if !self.users.iter().any(|u| u == email) {
                return false;
            }
        }

        // protocol
        if !self.protocols.is_empty() {
            let proto = session
                .content
                .protocol
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !self.protocols.iter().any(|p| p == &proto) {
                return false;
            }
        }

        // network & port
        let target = session
            .outbound
            .route_target
            .as_ref()
            .or_else(|| session.effective_target());

        if !self.networks.is_empty() {
            let Some(dst) = target else { return false };
            if !self.networks.contains(&dst.network) {
                return false;
            }
        }

        if let Some(ref port_list) = self.port {
            let Some(dst) = target else { return false };
            if !port_list.contains(dst.port) {
                return false;
            }
        }

        // sourcePort
        if let Some(ref sp_list) = self.source_port {
            let Some(ref src) = session.inbound.source else {
                return false;
            };
            if !sp_list.contains(src.port) {
                return false;
            }
        }

        // source IP
        if let Some(ref src_matcher) = self.source_ip {
            let Some(src_ip) = session
                .inbound
                .source
                .as_ref()
                .and_then(|s| s.address.as_ip())
            else {
                return false;
            };
            if !src_matcher.matches(src_ip) {
                return false;
            }
        }

        // domain
        if let Some(ref dom_matcher) = self.domain {
            let Some(dom) = effective_domain else {
                return false;
            };
            if !dom_matcher.matches(dom) {
                return false;
            }
        }

        // attrs
        if !self.attrs.is_empty() {
            for (k, expected) in &self.attrs {
                match session.content.attributes.get(k) {
                    Some(actual) if actual == expected => {}
                    _ => return false,
                }
            }
        }

        true
    }

    fn matches_ip(&self, ips: &[IpAddr]) -> bool {
        let Some(ref ip_matcher) = self.ip else {
            return true;
        };
        ips.iter().any(|ip| ip_matcher.matches(*ip))
    }
}

fn parse_rule_attrs(val: Option<&Value>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(val) = val else {
        return map;
    };
    match val {
        Value::Object(obj) => {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    map.insert(k.clone(), s.to_string());
                } else {
                    map.insert(k.clone(), v.to_string());
                }
            }
        }
        Value::String(expr) => {
            // Simple parser for Xray-style `attrs['key'] == 'value'` expressions
            for clause in expr.split("&&") {
                if let Some((lhs, rhs)) = clause.split_once("==") {
                    let lhs = lhs.trim();
                    let rhs = rhs.trim().trim_matches('\'').trim_matches('"');
                    if let Some(start) = lhs.find('[') {
                        if let Some(end) = lhs[start + 1..].find(']') {
                            let key = lhs[start + 1..start + 1 + end]
                                .trim()
                                .trim_matches('\'')
                                .trim_matches('"');
                            if !key.is_empty() {
                                map.insert(key.to_string(), rhs.to_string());
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    map
}

/// Full Xray-compatible routing engine with dynamic rule updates, DNS-backed domain
/// strategies, and load balancing.
pub struct Router {
    domain_strategy: RwLock<DomainStrategy>,
    rules: RwLock<Vec<CompiledRule>>,
    balancers: RwLock<HashMap<String, Arc<Balancer>>>,
    dns: RwLock<Option<Arc<dyn DnsResolver>>>,
    observatory: RwLock<Option<Arc<Observatory>>>,
    burst_observatory: RwLock<Option<Arc<BurstObservatory>>>,
    geodata: RwLock<GeoDataLoader>,
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    pub fn new() -> Self {
        Self {
            domain_strategy: RwLock::new(DomainStrategy::AsIs),
            rules: RwLock::new(Vec::new()),
            balancers: RwLock::new(HashMap::new()),
            dns: RwLock::new(None),
            observatory: RwLock::new(None),
            burst_observatory: RwLock::new(None),
            geodata: RwLock::new(GeoDataLoader::default()),
        }
    }

    /// Build a `Router` from a `RoutingConfig` and optional `GeoDataLoader`.
    pub fn from_config(cfg: &RoutingConfig, geodata: Option<GeoDataLoader>) -> Result<Self> {
        let mut loader = geodata.unwrap_or_default();
        let mut compiled_rules = Vec::with_capacity(cfg.rules.len());
        for rule in &cfg.rules {
            compiled_rules.push(CompiledRule::compile(rule.clone(), Some(&mut loader))?);
        }

        let mut balancers = HashMap::with_capacity(cfg.balancers.len());
        for b in &cfg.balancers {
            balancers.insert(b.tag.clone(), Arc::new(Balancer::from_config(b)));
        }

        Ok(Self {
            domain_strategy: RwLock::new(cfg.domain_strategy),
            rules: RwLock::new(compiled_rules),
            balancers: RwLock::new(balancers),
            dns: RwLock::new(None),
            observatory: RwLock::new(None),
            burst_observatory: RwLock::new(None),
            geodata: RwLock::new(loader),
        })
    }

    pub fn set_dns(&self, dns: Arc<dyn DnsResolver>) {
        *self.dns.write() = Some(dns);
    }

    pub fn set_observatory(&self, observatory: Arc<Observatory>) {
        *self.observatory.write() = Some(observatory);
    }

    pub fn set_burst_observatory(&self, burst: Arc<BurstObservatory>) {
        *self.burst_observatory.write() = Some(burst);
    }

    pub fn set_domain_strategy(&self, strategy: DomainStrategy) {
        *self.domain_strategy.write() = strategy;
    }

    pub fn domain_strategy(&self) -> DomainStrategy {
        *self.domain_strategy.read()
    }

    /// Dynamically add a routing rule (used by Commander API).
    /// When `append` is `true`, appends to the end; otherwise prepends at highest priority.
    pub fn add_rule(&self, rule: RoutingRule, append: bool) -> Result<()> {
        let compiled = {
            let mut loader = self.geodata.write();
            CompiledRule::compile(rule, Some(&mut loader))?
        };
        let mut rules = self.rules.write();
        if append {
            rules.push(compiled);
        } else {
            rules.insert(0, compiled);
        }
        Ok(())
    }

    /// Dynamically remove all routing rules matching `rule_tag`. Returns `true` if any were removed.
    pub fn remove_rule(&self, rule_tag: &str) -> bool {
        let mut rules = self.rules.write();
        let before = rules.len();
        rules.retain(|r| r.raw.rule_tag.as_deref() != Some(rule_tag));
        rules.len() < before
    }

    /// List all currently active routing rules.
    pub fn list_rules(&self) -> Vec<RoutingRule> {
        self.rules.read().iter().map(|r| r.raw.clone()).collect()
    }

    /// Add or replace a balancer configuration.
    pub fn add_balancer(&self, cfg: BalancerConfig) {
        self.balancers
            .write()
            .insert(cfg.tag.clone(), Arc::new(Balancer::from_config(&cfg)));
    }

    fn resolve_rule_target(
        &self,
        rule: &CompiledRule,
        available_outbounds: &[String],
    ) -> Option<String> {
        if let Some(ref btag) = rule.raw.balancer_tag {
            let balancer = self.balancers.read().get(btag).cloned();
            if let Some(bal) = balancer {
                let obs = self.observatory.read().clone();
                let burst = self.burst_observatory.read().clone();
                return bal.pick_outbound(available_outbounds, obs.as_deref(), burst.as_deref());
            }
        }
        rule.raw.outbound_tag.clone()
    }

    /// Route a session to an outbound tag. Returns `Ok(None)` if no rule matched
    /// (caller should fall back to the default outbound).
    pub async fn route(
        &self,
        session: &Session,
        available_outbounds: &[String],
    ) -> Result<Option<String>> {
        let strategy = *self.domain_strategy.read();
        let rules: Vec<CompiledRule> = self.rules.read().clone();

        let target = session
            .outbound
            .route_target
            .as_ref()
            .or_else(|| session.effective_target());

        let effective_domain: Option<&str> = target
            .and_then(|d| d.address.as_domain())
            .or(session.content.sniffed_domain.as_deref());

        let direct_ips: Vec<IpAddr> = target.and_then(|d| d.address.as_ip()).into_iter().collect();

        let mut resolved_ips: Option<Vec<IpAddr>> = None;

        match strategy {
            DomainStrategy::AsIs => {
                for rule in &rules {
                    if !rule.matches_non_ip_conditions(session, effective_domain) {
                        continue;
                    }
                    if rule.has_ip_condition() && !rule.matches_ip(&direct_ips) {
                        continue;
                    }
                    if let Some(tag) = self.resolve_rule_target(rule, available_outbounds) {
                        return Ok(Some(tag));
                    }
                }
            }
            DomainStrategy::IPOnDemand => {
                for rule in &rules {
                    if !rule.matches_non_ip_conditions(session, effective_domain) {
                        continue;
                    }
                    if rule.has_ip_condition() {
                        let ips = if !direct_ips.is_empty() {
                            direct_ips.as_slice()
                        } else {
                            if resolved_ips.is_none() {
                                resolved_ips =
                                    Some(self.resolve_domain_ips(session, effective_domain).await);
                            }
                            resolved_ips.as_deref().unwrap_or(&[])
                        };
                        if !rule.matches_ip(ips) {
                            continue;
                        }
                    }
                    if let Some(tag) = self.resolve_rule_target(rule, available_outbounds) {
                        return Ok(Some(tag));
                    }
                }
            }
            DomainStrategy::IPIfNonMatch => {
                // Pass 1: evaluate without DNS resolution
                for rule in &rules {
                    if !rule.matches_non_ip_conditions(session, effective_domain) {
                        continue;
                    }
                    if rule.has_ip_condition() && !rule.matches_ip(&direct_ips) {
                        continue;
                    }
                    if let Some(tag) = self.resolve_rule_target(rule, available_outbounds) {
                        return Ok(Some(tag));
                    }
                }

                // Pass 2: resolve domain if target wasn't already an IP
                if direct_ips.is_empty() && effective_domain.is_some() {
                    let ips = self.resolve_domain_ips(session, effective_domain).await;
                    if !ips.is_empty() {
                        for rule in &rules {
                            if !rule.has_ip_condition() {
                                continue;
                            }
                            if !rule.matches_non_ip_conditions(session, effective_domain) {
                                continue;
                            }
                            if !rule.matches_ip(&ips) {
                                continue;
                            }
                            if let Some(tag) = self.resolve_rule_target(rule, available_outbounds) {
                                return Ok(Some(tag));
                            }
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    async fn resolve_domain_ips(&self, session: &Session, domain: Option<&str>) -> Vec<IpAddr> {
        if session.content.skip_dns_resolve {
            return Vec::new();
        }
        let Some(dom) = domain else {
            return Vec::new();
        };
        let dns = self.dns.read().clone();
        let Some(dns) = dns else {
            return Vec::new();
        };
        dns.lookup_ip(dom).await.unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use mp_common::{Address, Destination, User};
    use mp_config::{
        AttributeValue, BalancerStrategyConfig, Cidr, DomainAttribute, GeoIp, GeoIpList, GeoSite,
        GeoSiteList, PortSpec,
    };

    struct MockDns {
        records: HashMap<String, Vec<IpAddr>>,
    }

    #[async_trait]
    impl DnsResolver for MockDns {
        async fn lookup_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
            Ok(self.records.get(domain).cloned().unwrap_or_default())
        }
        async fn lookup_ipv4(&self, domain: &str) -> Result<Vec<IpAddr>> {
            Ok(self
                .records
                .get(domain)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|ip| ip.is_ipv4())
                .collect())
        }
        async fn lookup_ipv6(&self, domain: &str) -> Result<Vec<IpAddr>> {
            Ok(self
                .records
                .get(domain)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|ip| ip.is_ipv6())
                .collect())
        }
    }

    #[test]
    fn test_domain_and_ip_matchers() {
        let mut geodata = GeoDataLoader::default();
        geodata.insert_geosite_list(
            "geosite.dat",
            GeoSiteList {
                entry: vec![GeoSite {
                    country_code: "GOOGLE".into(),
                    domain: vec![
                        Domain {
                            r#type: DomainType::RootDomain as i32,
                            value: "google.com".into(),
                            attribute: vec![],
                        },
                        Domain {
                            r#type: DomainType::Full as i32,
                            value: "dl.google.com".into(),
                            attribute: vec![DomainAttribute {
                                key: "cn".into(),
                                typed_value: Some(AttributeValue::BoolValue(true)),
                            }],
                        },
                    ],
                }],
            },
        );
        geodata.insert_geoip_list(
            "geoip.dat",
            GeoIpList {
                entry: vec![GeoIp {
                    country_code: "CN".into(),
                    cidr: vec![Cidr::from_ip_net("114.114.114.0/24".parse().unwrap())],
                    reverse_match: false,
                }],
            },
        );

        let dm = DomainMatcher::compile(
            &[
                "geosite:google@cn".into(),
                "domain:example.org".into(),
                "full:exact.test".into(),
                "regexp:^api-\\d+\\.svc$".into(),
                "keyword:tracker".into(),
                "ads-plain".into(),
            ],
            Some(&mut geodata),
        )
        .unwrap();

        assert!(dm.matches("dl.google.com"));
        assert!(!dm.matches("mail.google.com"));
        assert!(dm.matches("example.org"));
        assert!(dm.matches("sub.example.org"));
        assert!(!dm.matches("notexample.org"));
        assert!(dm.matches("exact.test"));
        assert!(!dm.matches("a.exact.test"));
        assert!(dm.matches("api-42.svc"));
        assert!(dm.matches("foo.tracker.net"));
        assert!(dm.matches("my-ads-plain.io"));

        let im = IpMatcher::compile(
            &["geoip:cn".into(), "geoip:private".into(), "8.8.8.8".into()],
            Some(&mut geodata),
        )
        .unwrap();
        assert!(im.matches("114.114.114.114".parse().unwrap()));
        assert!(im.matches("192.168.1.10".parse().unwrap()));
        assert!(im.matches("8.8.8.8".parse().unwrap()));
        assert!(!im.matches("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn test_router_rules_strategy_and_balancers() {
        let cfg = RoutingConfig {
            domain_strategy: DomainStrategy::IPIfNonMatch,
            domain_matcher: None,
            rules: vec![
                RoutingRule {
                    rule_tag: Some("block-bt".into()),
                    protocol: vec!["bittorrent".into()],
                    outbound_tag: Some("block".into()),
                    ..Default::default()
                },
                RoutingRule {
                    rule_tag: Some("direct-private".into()),
                    ip: vec!["geoip:private".into()],
                    outbound_tag: Some("direct".into()),
                    ..Default::default()
                },
                RoutingRule {
                    rule_tag: Some("https-pool".into()),
                    inbound_tag: vec!["socks-in".into()],
                    port: Some(PortSpec::Single(443)),
                    network: Some("tcp".into()),
                    balancer_tag: Some("pool".into()),
                    ..Default::default()
                },
            ],
            balancers: vec![BalancerConfig {
                tag: "pool".into(),
                selector: vec!["proxy-".into()],
                fallback_tag: Some("direct".into()),
                strategy: Some(BalancerStrategyConfig {
                    strategy_type: "leastPing".into(),
                    settings: None,
                }),
            }],
        };

        let router = Router::from_config(&cfg, None).unwrap();

        let mut records = HashMap::new();
        records.insert(
            "intranet.corp".to_string(),
            vec!["10.0.0.5".parse().unwrap()],
        );
        router.set_dns(Arc::new(MockDns { records }));

        let obs = Arc::new(Observatory::new());
        obs.record_status("proxy-a", true, 120, None);
        obs.record_status("proxy-b", true, 35, None);
        router.set_observatory(obs);

        let avail = vec![
            "proxy-a".into(),
            "proxy-b".into(),
            "direct".into(),
            "block".into(),
        ];

        // 1. BitTorrent protocol rule
        let mut s1 = Session::new(
            "socks-in",
            Destination::tcp(Address::parse("1.2.3.4"), 6881),
        );
        s1.content.protocol = Some("bittorrent".into());
        assert_eq!(
            router.route(&s1, &avail).await.unwrap().as_deref(),
            Some("block")
        );

        // 2. HTTPS port + inboundTag -> leastPing balancer picks proxy-b (35ms < 120ms)
        let s2 = Session::new(
            "socks-in",
            Destination::tcp(Address::parse("example.com"), 443),
        );
        assert_eq!(
            router.route(&s2, &avail).await.unwrap().as_deref(),
            Some("proxy-b")
        );

        // 3. IPIfNonMatch resolves intranet.corp -> 10.0.0.5 -> geoip:private -> direct
        let s3 = Session::new(
            "http-in",
            Destination::tcp(Address::parse("intranet.corp"), 80),
        );
        assert_eq!(
            router.route(&s3, &avail).await.unwrap().as_deref(),
            Some("direct")
        );

        // 4. Dynamic rule add / remove
        router
            .add_rule(
                RoutingRule {
                    rule_tag: Some("vip-user".into()),
                    user: vec!["alice@example.com".into()],
                    outbound_tag: Some("proxy-a".into()),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let mut s4 = Session::new(
            "socks-in",
            Destination::tcp(Address::parse("example.com"), 443),
        );
        s4.inbound.user = Some(User {
            email: "alice@example.com".into(),
            level: 0,
        });
        assert_eq!(
            router.route(&s4, &avail).await.unwrap().as_deref(),
            Some("proxy-a")
        );

        assert!(router.remove_rule("vip-user"));
        assert_eq!(
            router.route(&s4, &avail).await.unwrap().as_deref(),
            Some("proxy-b")
        );
    }
}

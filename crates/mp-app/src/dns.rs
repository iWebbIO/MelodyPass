//! Pure-Rust RFC 1035 DNS client (`DnsClient`) and `FakeDnsEngine`
//! (matches Xray `app/dns` and `app/dns/fakedns`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use mp_common::{DnsResolver, MpError, Result};
use mp_config::{DnsConfig, DnsServerEntry, FakeDnsConfig, FakeDnsPool, GeoDataLoader};
use parking_lot::Mutex;
use rand::Rng;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::router::{DomainMatcher, IpMatcher};

/// Standard DNS QTYPE constants.
pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

/// Parsed RFC 1035 DNS response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub rcode: u8,
    pub ips: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub min_ttl: u32,
}

/// Build an RFC 1035 DNS wire query packet for `domain` and `qtype` (`QTYPE_A` or `QTYPE_AAAA`).
pub fn encode_dns_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err(MpError::Dns(format!("invalid domain name: '{domain}'")));
    }

    let mut buf = BytesMut::with_capacity(64);
    // Header (12 bytes)
    buf.put_u16(id);
    buf.put_u16(0x0100); // Standard query, Recursion Desired (RD=1)
    buf.put_u16(1); // QDCOUNT = 1
    buf.put_u16(0); // ANCOUNT
    buf.put_u16(0); // NSCOUNT
    buf.put_u16(0); // ARCOUNT

    // QNAME
    for label in clean.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err(MpError::Dns(format!("invalid DNS label in '{domain}'")));
        }
        buf.put_u8(lb.len() as u8);
        buf.put_slice(lb);
    }
    buf.put_u8(0); // root terminator

    // QTYPE & QCLASS
    buf.put_u16(qtype);
    buf.put_u16(QCLASS_IN);

    Ok(buf.to_vec())
}

/// Read an RFC 1035 domain name with pointer compression (`0xC0`) support.
/// Returns `(decoded_name, next_offset_after_name_field)`.
fn read_dns_name(packet: &[u8], mut offset: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next_offset = 0usize;
    let mut jumps = 0u8;

    loop {
        if offset >= packet.len() {
            return Err(MpError::Dns("truncated DNS name".into()));
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(MpError::Dns("truncated DNS compression pointer".into()));
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(packet[offset + 1]);
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 16 {
                return Err(MpError::Dns("DNS compression pointer loop".into()));
            }
            offset = ptr;
        } else if (len & 0xC0) != 0 {
            return Err(MpError::Dns(format!("invalid DNS label prefix: {len:#x}")));
        } else {
            let l = usize::from(len);
            offset += 1;
            if offset + l > packet.len() {
                return Err(MpError::Dns("truncated DNS label".into()));
            }
            let label = std::str::from_utf8(&packet[offset..offset + l])
                .map_err(|_| MpError::Dns("non-UTF8 DNS label".into()))?;
            labels.push(label.to_string());
            offset += l;
        }
    }

    Ok((labels.join("."), next_offset))
}

/// Parse an RFC 1035 DNS wire response packet (A, AAAA, CNAME with pointer compression).
pub fn decode_dns_response(packet: &[u8]) -> Result<DnsResponse> {
    if packet.len() < 12 {
        return Err(MpError::Dns(
            "DNS response shorter than 12-byte header".into(),
        ));
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut offset = 12usize;

    // Skip questions
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, offset)?;
        offset = next + 4; // QTYPE (2) + QCLASS (2)
        if offset > packet.len() {
            return Err(MpError::Dns("truncated DNS question section".into()));
        }
    }

    let mut ips = Vec::new();
    let mut cnames = Vec::new();
    let mut min_ttl = u32::MAX;

    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, offset)?;
        offset = next;
        if offset + 10 > packet.len() {
            return Err(MpError::Dns("truncated DNS answer header".into()));
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let _rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > packet.len() {
            return Err(MpError::Dns("truncated DNS answer rdata".into()));
        }
        let rdata = &packet[offset..offset + rdlength];

        match rtype {
            QTYPE_A if rdlength == 4 => {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
                min_ttl = min_ttl.min(ttl);
            }
            QTYPE_AAAA if rdlength == 16 => {
                let octets: [u8; 16] = rdata.try_into().unwrap();
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                min_ttl = min_ttl.min(ttl);
            }
            QTYPE_CNAME => {
                if let Ok((cname, _)) = read_dns_name(packet, offset) {
                    cnames.push(cname);
                    min_ttl = min_ttl.min(ttl);
                }
            }
            _ => {}
        }

        offset += rdlength;
    }

    if min_ttl == u32::MAX {
        min_ttl = 60;
    }

    Ok(DnsResponse {
        id,
        rcode,
        ips,
        cnames,
        min_ttl,
    })
}

// ============================================================================
// FakeDNS Engine
// ============================================================================

#[derive(Debug)]
struct FakeDnsPoolState {
    net: IpNet,
    pool_size: usize,
    next_offset: u128,
    domain_to_ip: HashMap<String, IpAddr>,
    ip_to_domain: HashMap<IpAddr, String>,
    lru_order: VecDeque<(String, IpAddr)>,
}

impl FakeDnsPoolState {
    fn new(pool: &FakeDnsPool) -> Result<Self> {
        let net: IpNet = pool
            .ip_pool
            .parse()
            .map_err(|_| MpError::Config(format!("invalid FakeDNS CIDR: {}", pool.ip_pool)))?;
        let pool_size = (pool.pool_size.max(1) as usize).min(1_048_576);
        Ok(Self {
            net: net.trunc(),
            pool_size,
            next_offset: 1, // skip network address (.0)
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            lru_order: VecDeque::new(),
        })
    }

    fn is_ipv4(&self) -> bool {
        matches!(self.net, IpNet::V4(_))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.net.contains(&ip)
    }

    fn ip_at_offset(&self, offset: u128) -> IpAddr {
        match self.net {
            IpNet::V4(v4) => {
                let base = u32::from(v4.network());
                let host_bits = 32 - u32::from(v4.prefix_len());
                let cap = if host_bits >= 32 {
                    u32::MAX as u128
                } else {
                    (1u128 << host_bits).saturating_sub(2).max(1)
                };
                let idx = ((offset - 1) % cap) as u32 + 1;
                IpAddr::V4(Ipv4Addr::from(base.wrapping_add(idx)))
            }
            IpNet::V6(v6) => {
                let base = u128::from(v6.network());
                let host_bits = 128 - u32::from(v6.prefix_len());
                let cap = if host_bits >= 64 {
                    1u128 << 63
                } else {
                    (1u128 << host_bits).saturating_sub(2).max(1)
                };
                let idx = ((offset - 1) % cap) + 1;
                IpAddr::V6(Ipv6Addr::from(base.wrapping_add(idx)))
            }
        }
    }

    fn alloc(&mut self, domain: &str) -> IpAddr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing) = self.domain_to_ip.get(&key) {
            return existing;
        }

        let ip = if self.lru_order.len() >= self.pool_size {
            // Evict oldest entry and reuse its IP
            if let Some((old_dom, old_ip)) = self.lru_order.pop_front() {
                self.domain_to_ip.remove(&old_dom);
                self.ip_to_domain.remove(&old_ip);
                old_ip
            } else {
                let ip = self.ip_at_offset(self.next_offset);
                self.next_offset = self.next_offset.wrapping_add(1);
                ip
            }
        } else {
            let ip = self.ip_at_offset(self.next_offset);
            self.next_offset = self.next_offset.wrapping_add(1);
            ip
        };

        self.domain_to_ip.insert(key.clone(), ip);
        self.ip_to_domain.insert(ip, key.clone());
        self.lru_order.push_back((key, ip));
        ip
    }

    fn reverse(&self, ip: IpAddr) -> Option<String> {
        self.ip_to_domain.get(&ip).cloned()
    }
}

/// Manages one or more FakeDNS IP pools (default `198.18.0.0/15` and `fc00::/18`).
#[derive(Debug)]
pub struct FakeDnsEngine {
    pools: Mutex<Vec<FakeDnsPoolState>>,
}

impl Default for FakeDnsEngine {
    fn default() -> Self {
        Self::new_default()
    }
}

impl FakeDnsEngine {
    /// Create a `FakeDnsEngine` with Xray default IPv4 (`198.18.0.0/15`) and IPv6 (`fc00::/18`) pools.
    pub fn new_default() -> Self {
        let pools = vec![
            FakeDnsPoolState::new(&FakeDnsPool {
                ip_pool: "198.18.0.0/15".into(),
                pool_size: 65535,
            })
            .expect("valid default ipv4 fakedns pool"),
            FakeDnsPoolState::new(&FakeDnsPool {
                ip_pool: "fc00::/18".into(),
                pool_size: 65535,
            })
            .expect("valid default ipv6 fakedns pool"),
        ];
        Self {
            pools: Mutex::new(pools),
        }
    }

    /// Construct a `FakeDnsEngine` from an Xray `FakeDnsConfig`.
    pub fn from_config(cfg: &FakeDnsConfig) -> Result<Self> {
        let mut pools = Vec::new();
        for p in cfg.pools() {
            pools.push(FakeDnsPoolState::new(p)?);
        }
        if pools.is_empty() {
            return Ok(Self::new_default());
        }
        Ok(Self {
            pools: Mutex::new(pools),
        })
    }

    /// Allocate fake IP(s) for `domain` across all configured pools.
    pub fn alloc_ips(&self, domain: &str) -> Vec<IpAddr> {
        let mut pools = self.pools.lock();
        pools.iter_mut().map(|p| p.alloc(domain)).collect()
    }

    /// Allocate a fake IPv4 address for `domain` if an IPv4 pool is configured.
    pub fn alloc_ipv4(&self, domain: &str) -> Option<Ipv4Addr> {
        let mut pools = self.pools.lock();
        for p in pools.iter_mut() {
            if p.is_ipv4() {
                if let IpAddr::V4(v4) = p.alloc(domain) {
                    return Some(v4);
                }
            }
        }
        None
    }

    /// Allocate a fake IPv6 address for `domain` if an IPv6 pool is configured.
    pub fn alloc_ipv6(&self, domain: &str) -> Option<Ipv6Addr> {
        let mut pools = self.pools.lock();
        for p in pools.iter_mut() {
            if !p.is_ipv4() {
                if let IpAddr::V6(v6) = p.alloc(domain) {
                    return Some(v6);
                }
            }
        }
        None
    }

    /// Reverse-lookup a fake IP back to its original domain name.
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        let pools = self.pools.lock();
        for p in pools.iter() {
            if p.contains(ip) {
                if let Some(dom) = p.reverse(ip) {
                    return Some(dom);
                }
            }
        }
        None
    }

    /// Return `true` if `ip` belongs to any configured FakeDNS pool CIDR.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        let pools = self.pools.lock();
        pools.iter().any(|p| p.contains(ip))
    }
}

// ============================================================================
// DnsClient
// ============================================================================

#[derive(Debug, Clone)]
enum StaticHostEntry {
    Ips(Vec<IpAddr>),
    Domain(String),
}

#[derive(Debug, Clone)]
enum UpstreamTransport {
    Localhost,
    FakeDns,
    Udp(SocketAddr),
    Tcp(SocketAddr),
    DoT {
        addr: SocketAddr,
        server_name: String,
    },
    DoH {
        host: String,
        port: u16,
        path_and_query: String,
    },
}

#[derive(Debug, Clone)]
struct UpstreamServer {
    transport: UpstreamTransport,
    domains: DomainMatcher,
    expect_ips: IpMatcher,
    unexpected_ips: IpMatcher,
    skip_fallback: bool,
    timeout: Duration,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct DnsCache {
    map: HashMap<(String, u16), CacheEntry>,
    order: VecDeque<(String, u16)>,
    max_entries: usize,
}

impl DnsCache {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(64),
        }
    }

    fn get(&mut self, domain: &str, qtype: u16) -> Option<Vec<IpAddr>> {
        let key = (domain.to_ascii_lowercase(), qtype);
        let now = Instant::now();
        if let Some(entry) = self.map.get(&key) {
            if entry.expires_at > now {
                return Some(entry.ips.clone());
            }
            self.map.remove(&key);
        }
        None
    }

    fn insert(&mut self, domain: &str, qtype: u16, ips: Vec<IpAddr>, ttl_secs: u32) {
        if ips.is_empty() || ttl_secs == 0 {
            return;
        }
        let key = (domain.to_ascii_lowercase(), qtype);
        let ttl = Duration::from_secs(u64::from(ttl_secs.clamp(5, 86_400)));
        if !self.map.contains_key(&key) {
            while self.order.len() >= self.max_entries {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(
            key,
            CacheEntry {
                ips,
                expires_at: Instant::now() + ttl,
            },
        );
    }
}

/// Pure-Rust Xray-compatible DNS client supporting static hosts, UDP, TCP, DoT, DoH,
/// `localhost`, `fakedns`, per-server domain matching, `expectIPs`, and TTL LRU caching.
pub struct DnsClient {
    hosts: HashMap<String, StaticHostEntry>,
    servers: Vec<UpstreamServer>,
    fakedns: Option<Arc<FakeDnsEngine>>,
    cache: Mutex<DnsCache>,
    disable_cache: bool,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    query_strategy: String,
    tls_config: Arc<rustls::ClientConfig>,
}

impl DnsClient {
    /// Build a `DnsClient` from an optional `DnsConfig`, `FakeDnsEngine`, and `GeoDataLoader`.
    pub fn from_config(
        cfg: Option<&DnsConfig>,
        fakedns: Option<Arc<FakeDnsEngine>>,
        mut geodata: Option<GeoDataLoader>,
    ) -> Result<Self> {
        let tls_config = build_tls_client_config();

        let mut hosts = HashMap::new();
        let mut servers = Vec::new();
        let mut disable_cache = false;
        let mut disable_fallback = false;
        let mut disable_fallback_if_match = false;
        let mut query_strategy = "UseIP".to_string();

        if let Some(cfg) = cfg {
            disable_cache = cfg.disable_cache;
            disable_fallback = cfg.disable_fallback;
            disable_fallback_if_match = cfg.disable_fallback_if_match;
            if let Some(ref qs) = cfg.query_strategy {
                query_strategy = qs.clone();
            }

            // Parse static hosts
            for (raw_host, val) in &cfg.hosts {
                let key = raw_host
                    .trim()
                    .trim_start_matches("full:")
                    .trim_start_matches("domain:")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let items = val.as_vec();
                let mut ips = Vec::new();
                let mut redirect: Option<String> = None;
                for item in items {
                    let s = item.trim();
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        ips.push(ip);
                    } else if !s.is_empty() && redirect.is_none() {
                        redirect = Some(s.to_string());
                    }
                }
                if !ips.is_empty() {
                    hosts.insert(key, StaticHostEntry::Ips(ips));
                } else if let Some(dom) = redirect {
                    hosts.insert(key, StaticHostEntry::Domain(dom));
                }
            }

            // Parse upstream servers
            for entry in &cfg.servers {
                let (addr, port_override, dom_pats, exp_pats, unexp_pats, skip_fb, timeout_ms) =
                    match entry {
                        DnsServerEntry::Simple(s) => (
                            s.as_str(),
                            None,
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            false,
                            4000u64,
                        ),
                        DnsServerEntry::Detailed(d) => (
                            d.address.as_str(),
                            d.port,
                            d.domains.clone(),
                            d.expect_ips.clone(),
                            d.unexpected_ips.clone(),
                            d.skip_fallback,
                            d.timeout_ms.unwrap_or(4000),
                        ),
                    };

                let transport = parse_upstream_transport(addr, port_override)?;
                let domains = DomainMatcher::compile(&dom_pats, geodata.as_mut())?;
                let expect_ips = IpMatcher::compile(&exp_pats, geodata.as_mut())?;
                let unexpected_ips = IpMatcher::compile(&unexp_pats, geodata.as_mut())?;
                servers.push(UpstreamServer {
                    transport,
                    domains,
                    expect_ips,
                    unexpected_ips,
                    skip_fallback: skip_fb,
                    timeout: Duration::from_millis(timeout_ms.max(200)),
                });
            }
        }

        if servers.is_empty() {
            servers.push(UpstreamServer {
                transport: UpstreamTransport::Localhost,
                domains: DomainMatcher::default(),
                expect_ips: IpMatcher::default(),
                unexpected_ips: IpMatcher::default(),
                skip_fallback: false,
                timeout: Duration::from_secs(4),
            });
        }

        Ok(Self {
            hosts,
            servers,
            fakedns,
            cache: Mutex::new(DnsCache::new(4096)),
            disable_cache,
            disable_fallback,
            disable_fallback_if_match,
            query_strategy,
            tls_config,
        })
    }

    /// Resolve static `hosts` entry (handling CNAME redirects up to depth 8).
    fn lookup_static_hosts(&self, domain: &str, depth: u8) -> Option<Vec<IpAddr>> {
        if depth > 8 {
            return None;
        }
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        match self.hosts.get(&key)? {
            StaticHostEntry::Ips(ips) => Some(ips.clone()),
            StaticHostEntry::Domain(target) => self.lookup_static_hosts(target, depth + 1),
        }
    }

    async fn resolve_with_qtypes(&self, domain: &str, qtypes: &[u16]) -> Result<Vec<IpAddr>> {
        let clean = domain.trim().trim_end_matches('.');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        // 1. Static hosts check
        if let Some(ips) = self.lookup_static_hosts(clean, 0) {
            let filtered = filter_ips_by_qtypes(ips, qtypes);
            if !filtered.is_empty() {
                return Ok(filtered);
            }
        }

        // 2. Cache check
        if !self.disable_cache {
            let mut cached = Vec::new();
            let mut all_hit = true;
            {
                let mut cache = self.cache.lock();
                for &qt in qtypes {
                    if let Some(ips) = cache.get(clean, qt) {
                        cached.extend(ips);
                    } else {
                        all_hit = false;
                        break;
                    }
                }
            }
            if all_hit && !cached.is_empty() {
                return Ok(cached);
            }
        }

        // 3. Prioritize servers whose domain matcher matches `clean`
        let mut matched_servers = Vec::new();
        let mut fallback_servers = Vec::new();
        for srv in &self.servers {
            if !srv.domains.is_empty() && srv.domains.matches(clean) {
                matched_servers.push(srv);
            } else if !srv.skip_fallback {
                fallback_servers.push(srv);
            }
        }

        let candidates: Vec<&UpstreamServer> = if !matched_servers.is_empty() {
            if self.disable_fallback || self.disable_fallback_if_match {
                matched_servers
            } else {
                matched_servers
                    .into_iter()
                    .chain(fallback_servers)
                    .collect()
            }
        } else if self.disable_fallback {
            fallback_servers.into_iter().take(1).collect()
        } else {
            fallback_servers
        };

        let mut last_err: Option<MpError> = None;
        for srv in candidates {
            match self.query_server(srv, clean, qtypes).await {
                Ok((ips, min_ttl)) if !ips.is_empty() => {
                    let filtered = filter_server_ips(srv, ips);
                    if !filtered.is_empty() {
                        if !self.disable_cache {
                            let mut cache = self.cache.lock();
                            for &qt in qtypes {
                                let qt_ips: Vec<IpAddr> = filtered
                                    .iter()
                                    .copied()
                                    .filter(|ip| match qt {
                                        QTYPE_A => ip.is_ipv4(),
                                        QTYPE_AAAA => ip.is_ipv6(),
                                        _ => true,
                                    })
                                    .collect();
                                cache.insert(clean, qt, qt_ips, min_ttl);
                            }
                        }
                        return Ok(filtered);
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| MpError::Dns(format!("no DNS records found for '{clean}'"))))
    }

    async fn query_server(
        &self,
        srv: &UpstreamServer,
        domain: &str,
        qtypes: &[u16],
    ) -> Result<(Vec<IpAddr>, u32)> {
        match &srv.transport {
            UpstreamTransport::FakeDns => {
                let engine = self.fakedns.as_ref().ok_or_else(|| {
                    MpError::Dns("FakeDNS server configured without FakeDnsEngine".into())
                })?;
                let mut ips = Vec::new();
                for &qt in qtypes {
                    match qt {
                        QTYPE_A => {
                            if let Some(v4) = engine.alloc_ipv4(domain) {
                                ips.push(IpAddr::V4(v4));
                            }
                        }
                        QTYPE_AAAA => {
                            if let Some(v6) = engine.alloc_ipv6(domain) {
                                ips.push(IpAddr::V6(v6));
                            }
                        }
                        _ => {}
                    }
                }
                Ok((ips, 1))
            }
            UpstreamTransport::Localhost => {
                let addrs = tokio::time::timeout(srv.timeout, tokio::net::lookup_host((domain, 0)))
                    .await
                    .map_err(|_| {
                        MpError::Timeout(format!("localhost DNS timeout for {domain}"))
                    })??;
                let ips = filter_ips_by_qtypes(addrs.map(|sa| sa.ip()).collect(), qtypes);
                Ok((ips, 60))
            }
            UpstreamTransport::Udp(addr) => {
                let mut all_ips = Vec::new();
                let mut min_ttl = u32::MAX;
                for &qt in qtypes {
                    let resp = query_udp(*addr, domain, qt, srv.timeout).await?;
                    all_ips.extend(resp.ips);
                    min_ttl = min_ttl.min(resp.min_ttl);
                }
                Ok((all_ips, if min_ttl == u32::MAX { 60 } else { min_ttl }))
            }
            UpstreamTransport::Tcp(addr) => {
                let mut all_ips = Vec::new();
                let mut min_ttl = u32::MAX;
                for &qt in qtypes {
                    let resp = query_tcp(*addr, domain, qt, srv.timeout).await?;
                    all_ips.extend(resp.ips);
                    min_ttl = min_ttl.min(resp.min_ttl);
                }
                Ok((all_ips, if min_ttl == u32::MAX { 60 } else { min_ttl }))
            }
            UpstreamTransport::DoT { addr, server_name } => {
                let mut all_ips = Vec::new();
                let mut min_ttl = u32::MAX;
                for &qt in qtypes {
                    let resp = query_dot(
                        *addr,
                        server_name,
                        self.tls_config.clone(),
                        domain,
                        qt,
                        srv.timeout,
                    )
                    .await?;
                    all_ips.extend(resp.ips);
                    min_ttl = min_ttl.min(resp.min_ttl);
                }
                Ok((all_ips, if min_ttl == u32::MAX { 60 } else { min_ttl }))
            }
            UpstreamTransport::DoH {
                host,
                port,
                path_and_query,
            } => {
                let mut all_ips = Vec::new();
                let mut min_ttl = u32::MAX;
                for &qt in qtypes {
                    let resp = query_doh(
                        host,
                        *port,
                        path_and_query,
                        self.tls_config.clone(),
                        domain,
                        qt,
                        srv.timeout,
                    )
                    .await?;
                    all_ips.extend(resp.ips);
                    min_ttl = min_ttl.min(resp.min_ttl);
                }
                Ok((all_ips, if min_ttl == u32::MAX { 60 } else { min_ttl }))
            }
        }
    }
}

#[async_trait]
impl DnsResolver for DnsClient {
    async fn lookup_ip(&self, domain: &str) -> Result<Vec<IpAddr>> {
        let qtypes: &[u16] = match self.query_strategy.to_ascii_lowercase().as_str() {
            "useipv4" => &[QTYPE_A],
            "useipv6" => &[QTYPE_AAAA],
            _ => &[QTYPE_A, QTYPE_AAAA],
        };
        self.resolve_with_qtypes(domain, qtypes).await
    }

    async fn lookup_ipv4(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.resolve_with_qtypes(domain, &[QTYPE_A]).await
    }

    async fn lookup_ipv6(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.resolve_with_qtypes(domain, &[QTYPE_AAAA]).await
    }

    fn reverse_fake_ip(&self, ip: IpAddr) -> Option<String> {
        self.fakedns.as_ref().and_then(|f| f.reverse_lookup(ip))
    }
}

fn filter_ips_by_qtypes(ips: Vec<IpAddr>, qtypes: &[u16]) -> Vec<IpAddr> {
    let want_v4 = qtypes.contains(&QTYPE_A);
    let want_v6 = qtypes.contains(&QTYPE_AAAA);
    ips.into_iter()
        .filter(|ip| (want_v4 && ip.is_ipv4()) || (want_v6 && ip.is_ipv6()))
        .collect()
}

fn filter_server_ips(srv: &UpstreamServer, ips: Vec<IpAddr>) -> Vec<IpAddr> {
    ips.into_iter()
        .filter(|ip| {
            if !srv.expect_ips.is_empty() && !srv.expect_ips.matches(*ip) {
                return false;
            }
            if !srv.unexpected_ips.is_empty() && srv.unexpected_ips.matches(*ip) {
                return false;
            }
            true
        })
        .collect()
}

#[allow(deprecated)]
fn build_tls_client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Arc::new(cfg)
}

fn parse_upstream_transport(raw: &str, port_override: Option<u16>) -> Result<UpstreamTransport> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("localhost") {
        return Ok(UpstreamTransport::Localhost);
    }
    if s.eq_ignore_ascii_case("fakedns") {
        return Ok(UpstreamTransport::FakeDns);
    }
    if s.starts_with("https://") || s.starts_with("https+local://") {
        let normalized = s.replacen("https+local://", "https://", 1);
        let url = Url::parse(&normalized)
            .map_err(|e| MpError::Config(format!("invalid DoH URL '{s}': {e}")))?;
        let host = url
            .host_str()
            .ok_or_else(|| MpError::Config(format!("missing host in DoH URL '{s}'")))?
            .to_string();
        let port = port_override.or_else(|| url.port()).unwrap_or(443);
        let path_and_query = if let Some(q) = url.query() {
            format!("{}?{}", url.path(), q)
        } else {
            url.path().to_string()
        };
        return Ok(UpstreamTransport::DoH {
            host,
            port,
            path_and_query,
        });
    }
    if let Some(rest) = s
        .strip_prefix("tls://")
        .or_else(|| s.strip_prefix("tls+local://"))
    {
        let (host, port) = split_host_port(rest, port_override.unwrap_or(853))?;
        let ip: IpAddr = host
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        return Ok(UpstreamTransport::DoT {
            addr: SocketAddr::new(ip, port),
            server_name: host,
        });
    }
    if let Some(rest) = s
        .strip_prefix("tcp://")
        .or_else(|| s.strip_prefix("tcp+local://"))
    {
        let (host, port) = split_host_port(rest, port_override.unwrap_or(53))?;
        let ip: IpAddr = host
            .parse()
            .map_err(|_| MpError::Config(format!("invalid TCP DNS IP: '{host}'")))?;
        return Ok(UpstreamTransport::Tcp(SocketAddr::new(ip, port)));
    }

    let stripped = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("udp+local://"))
        .unwrap_or(s);
    let (host, port) = split_host_port(stripped, port_override.unwrap_or(53))?;
    let ip: IpAddr = host
        .parse()
        .map_err(|_| MpError::Config(format!("invalid UDP DNS IP: '{host}'")))?;
    Ok(UpstreamTransport::Udp(SocketAddr::new(ip, port)))
}

fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = if let Some(p_str) = after.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| MpError::Config(format!("invalid port in '{s}'")))?
            } else {
                default_port
            };
            return Ok((host.to_string(), port));
        }
    }
    // Check if it's a bare IPv6 address
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return Ok((trimmed.to_string(), default_port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    Ok((trimmed.to_string(), default_port))
}

async fn query_udp(
    server: SocketAddr,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<DnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let packet = encode_dns_query(id, domain, qtype)?;
    let bind_addr: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(server).await?;
    sock.send(&packet).await?;

    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| MpError::Timeout(format!("UDP DNS query timeout to {server}")))??;
    decode_dns_response(&buf[..n])
}

async fn query_tcp(
    server: SocketAddr,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<DnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let packet = encode_dns_query(id, domain, qtype)?;
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(server).await?;
        let len = (packet.len() as u16).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(&packet).await?;
        stream.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        decode_dns_response(&resp)
    })
    .await
    .map_err(|_| MpError::Timeout(format!("TCP DNS query timeout to {server}")))?
}

async fn query_dot(
    server: SocketAddr,
    server_name: &str,
    tls_config: Arc<rustls::ClientConfig>,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<DnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let packet = encode_dns_query(id, domain, qtype)?;
    let sni = ServerName::try_from(server_name.to_string())
        .map_err(|_| MpError::Dns(format!("invalid DoT SNI: {server_name}")))?;

    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(server).await?;
        let connector = TlsConnector::from(tls_config);
        let mut tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| MpError::Dns(format!("DoT handshake failed: {e}")))?;

        let len = (packet.len() as u16).to_be_bytes();
        tls.write_all(&len).await?;
        tls.write_all(&packet).await?;
        tls.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        tls.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        tls.read_exact(&mut resp).await?;
        decode_dns_response(&resp)
    })
    .await
    .map_err(|_| MpError::Timeout(format!("DoT DNS query timeout to {server}")))?
}

async fn query_doh(
    host: &str,
    port: u16,
    path_and_query: &str,
    tls_config: Arc<rustls::ClientConfig>,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<DnsResponse> {
    let id: u16 = rand::thread_rng().gen();
    let packet = encode_dns_query(id, domain, qtype)?;
    let sni = ServerName::try_from(host.to_string())
        .map_err(|_| MpError::Dns(format!("invalid DoH SNI: {host}")))?;

    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect((host, port)).await?;
        let connector = TlsConnector::from(tls_config);
        let tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| MpError::Dns(format!("DoH TLS handshake failed: {e}")))?;

        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| MpError::Dns(format!("DoH HTTP/1 handshake failed: {e}")))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("POST")
            .uri(path_and_query)
            .header("Host", host)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(Full::new(Bytes::from(packet)))
            .map_err(|e| MpError::Dns(format!("DoH request build failed: {e}")))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| MpError::Dns(format!("DoH request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(MpError::Dns(format!(
                "DoH server returned HTTP {}",
                resp.status()
            )));
        }

        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| MpError::Dns(format!("DoH response body failed: {e}")))?
            .to_bytes();

        decode_dns_response(&body)
    })
    .await
    .map_err(|_| MpError::Timeout(format!("DoH query timeout to {host}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_config::StringOrVec;

    #[test]
    fn test_dns_wire_encode_decode_with_pointer_compression() {
        let query = encode_dns_query(0x1234, "www.example.com", QTYPE_A).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(query[4..6], [0, 1]); // QDCOUNT = 1

        // Build a synthetic DNS response echoing the question + CNAME + A + AAAA with pointer compression
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6..8].copy_from_slice(&3u16.to_be_bytes()); // ANCOUNT = 3

        // Answer 1: CNAME pointing to question name at offset 12 (0xC00C) -> "cdn.example.com"
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        // RDATA: 3 "cdn" + pointer to "example.com" at offset 12 + 4 = 16 (0xC010)
        resp.extend_from_slice(&6u16.to_be_bytes());
        resp.extend_from_slice(&[3, b'c', b'd', b'n', 0xC0, 0x10]);

        // Answer 2: A record 93.184.216.34 (TTL 300)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&300u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 3: AAAA record 2606:2800:220:1:248:1893:25c8:1946 (TTL 60)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        let v6: Ipv6Addr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        resp.extend_from_slice(&v6.octets());

        let parsed = decode_dns_response(&resp).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.cnames, vec!["cdn.example.com"]);
        assert_eq!(
            parsed.ips,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpAddr::V6(v6),]
        );
        assert_eq!(parsed.min_ttl, 60);
    }

    #[test]
    fn test_fakedns_alloc_reverse_and_lru_eviction() {
        let cfg = FakeDnsConfig::Multi(vec![
            FakeDnsPool {
                ip_pool: "198.18.0.0/15".into(),
                pool_size: 2,
            },
            FakeDnsPool {
                ip_pool: "fc00::/18".into(),
                pool_size: 2,
            },
        ]);
        let engine = FakeDnsEngine::from_config(&cfg).unwrap();

        let ip1 = engine.alloc_ipv4("alpha.example").unwrap();
        let ip1_again = engine.alloc_ipv4("ALPHA.EXAMPLE.").unwrap();
        assert_eq!(ip1, ip1_again);
        assert_eq!(
            engine.reverse_lookup(IpAddr::V4(ip1)).as_deref(),
            Some("alpha.example")
        );
        assert!(engine.is_fake_ip(IpAddr::V4(ip1)));

        let ip2 = engine.alloc_ipv4("beta.example").unwrap();
        assert_ne!(ip1, ip2);

        // Third domain triggers LRU eviction of alpha.example and reuses ip1
        let ip3 = engine.alloc_ipv4("gamma.example").unwrap();
        assert_eq!(ip3, ip1);
        assert_eq!(
            engine.reverse_lookup(IpAddr::V4(ip3)).as_deref(),
            Some("gamma.example")
        );

        let v6 = engine.alloc_ipv6("ipv6.example").unwrap();
        assert_eq!(
            engine.reverse_lookup(IpAddr::V6(v6)).as_deref(),
            Some("ipv6.example")
        );
    }

    #[tokio::test]
    async fn test_dns_client_static_hosts_and_fakedns() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "single.local".into(),
            StringOrVec::Single("10.1.2.3".into()),
        );
        hosts.insert(
            "multi.local".into(),
            StringOrVec::List(vec!["10.1.2.4".into(), "fd00::4".into()]),
        );
        hosts.insert(
            "alias.local".into(),
            StringOrVec::Single("single.local".into()),
        );

        let cfg = DnsConfig {
            hosts,
            servers: vec![DnsServerEntry::Simple("fakedns".into())],
            ..Default::default()
        };

        let fakedns = Arc::new(FakeDnsEngine::new_default());
        let client = DnsClient::from_config(Some(&cfg), Some(fakedns.clone()), None).unwrap();

        assert_eq!(
            client.lookup_ipv4("single.local").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]
        );
        assert_eq!(
            client.lookup_ipv4("alias.local").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]
        );
        assert_eq!(
            client.lookup_ipv6("multi.local").await.unwrap(),
            vec![IpAddr::V6("fd00::4".parse().unwrap())]
        );

        // FakeDNS fallback + reverse lookup
        let fake_ips = client.lookup_ipv4("dynamic.example.com").await.unwrap();
        assert_eq!(fake_ips.len(), 1);
        assert_eq!(
            client.reverse_fake_ip(fake_ips[0]).as_deref(),
            Some("dynamic.example.com")
        );
    }
}

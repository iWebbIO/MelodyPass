//! Complete Xray-core JSON/TOML/YAML configuration schema.

use std::collections::HashMap;

use mp_common::{MpError, PortList, PortRange, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Helper for fields that accept either a single string or a list of strings in Xray JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrVec {
    Single(String),
    List(Vec<String>),
}

impl StringOrVec {
    pub fn as_vec(&self) -> Vec<String> {
        match self {
            StringOrVec::Single(s) => vec![s.clone()],
            StringOrVec::List(v) => v.clone(),
        }
    }
}

/// Helper for fields that accept either a string or a `u16` port (e.g. REALITY `dest`/`target`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrU16 {
    Port(u16),
    Str(String),
}

impl StringOrU16 {
    pub fn as_string(&self) -> String {
        match self {
            StringOrU16::Port(p) => p.to_string(),
            StringOrU16::Str(s) => s.clone(),
        }
    }
}

/// Port specification supporting a single integer (`443`), range string (`"80-90"`, `"80,443"`),
/// or environment variable reference (`"env:PORT"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    Single(u16),
    Range(String),
}

impl PortSpec {
    /// Resolve this port specification into a `mp_common::PortList`.
    pub fn resolve(&self) -> Result<PortList> {
        match self {
            PortSpec::Single(p) => Ok(PortList {
                ranges: vec![PortRange::single(*p)],
            }),
            PortSpec::Range(raw) => {
                let s = raw.trim();
                let resolved = if let Some(var) = s.strip_prefix("env:") {
                    std::env::var(var.trim()).map_err(|_| {
                        MpError::Config(format!("environment variable '{var}' not set for port"))
                    })?
                } else {
                    s.to_string()
                };
                PortList::parse_str(&resolved)
            }
        }
    }

    /// Return the first port in the specification if resolvable.
    pub fn first_port(&self) -> Result<u16> {
        let list = self.resolve()?;
        list.ranges
            .first()
            .map(|r| r.from)
            .ok_or_else(|| MpError::Config("empty port specification".to_string()))
    }
}

/// Top-level Xray-core configuration object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct XrayConfig {
    pub log: Option<LogConfig>,
    pub api: Option<ApiConfig>,
    pub dns: Option<DnsConfig>,
    pub routing: Option<RoutingConfig>,
    pub policy: Option<PolicyConfig>,
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub transport: Option<Value>,
    pub stats: Option<Value>,
    pub reverse: Option<ReverseConfig>,
    #[serde(alias = "fakeDns", alias = "fakedns")]
    pub fakedns: Option<FakeDnsConfig>,
    pub metrics: Option<MetricsConfig>,
    pub observatory: Option<ObservatoryConfig>,
    pub burst_observatory: Option<BurstObservatoryConfig>,
    pub version: Option<VersionConfig>,
    pub env: Option<HashMap<String, String>>,
}

/// Minimum/maximum version constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VersionConfig {
    pub min: Option<String>,
    pub max: Option<String>,
}

fn default_loglevel() -> String {
    "warning".to_string()
}

/// Logging configuration (`log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogConfig {
    pub access: Option<String>,
    pub error: Option<String>,
    #[serde(default = "default_loglevel", alias = "logLevel")]
    pub loglevel: String,
    pub dns_log: bool,
    pub mask_address: Option<String>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            access: None,
            error: None,
            loglevel: default_loglevel(),
            dns_log: false,
            mask_address: None,
        }
    }
}

/// gRPC management API configuration (`api`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApiConfig {
    pub tag: String,
    pub listen: Option<String>,
    pub services: Vec<String>,
}

/// Prometheus/HTTP metrics configuration (`metrics`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MetricsConfig {
    pub tag: String,
    pub listen: Option<String>,
}

/// DNS configuration (`dns`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsConfig {
    pub hosts: HashMap<String, StringOrVec>,
    pub servers: Vec<DnsServerEntry>,
    pub client_ip: Option<String>,
    pub query_strategy: Option<String>,
    pub disable_cache: bool,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub tag: Option<String>,
}

/// A single entry in `dns.servers`: either a shorthand string (e.g. `"https://1.1.1.1/dns-query"`)
/// or a full `DnsServerConfig` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DnsServerEntry {
    Simple(String),
    Detailed(DnsServerConfig),
}

impl DnsServerEntry {
    pub fn address(&self) -> &str {
        match self {
            DnsServerEntry::Simple(s) => s.as_str(),
            DnsServerEntry::Detailed(cfg) => cfg.address.as_str(),
        }
    }
}

/// Detailed DNS server configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DnsServerConfig {
    pub address: String,
    pub port: Option<u16>,
    pub domains: Vec<String>,
    #[serde(default, alias = "expectedIPs", alias = "expectIPs")]
    pub expect_ips: Vec<String>,
    #[serde(default, alias = "unexpectedIPs")]
    pub unexpected_ips: Vec<String>,
    pub skip_fallback: bool,
    pub client_ip: Option<String>,
    pub query_strategy: Option<String>,
    pub tag: Option<String>,
    pub timeout_ms: Option<u64>,
    pub disable_cache: Option<bool>,
    pub final_query: bool,
}

fn default_fakedns_pool_size() -> i64 {
    65535
}

/// Single FakeDNS IP pool entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FakeDnsPool {
    pub ip_pool: String,
    #[serde(default = "default_fakedns_pool_size")]
    pub pool_size: i64,
}

impl Default for FakeDnsPool {
    fn default() -> Self {
        Self {
            ip_pool: "198.18.0.0/15".to_string(),
            pool_size: default_fakedns_pool_size(),
        }
    }
}

/// FakeDNS configuration supporting either a single pool object or an array of pools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FakeDnsConfig {
    Single(FakeDnsPool),
    Multi(Vec<FakeDnsPool>),
}

impl FakeDnsConfig {
    pub fn pools(&self) -> Vec<&FakeDnsPool> {
        match self {
            FakeDnsConfig::Single(p) => vec![p],
            FakeDnsConfig::Multi(v) => v.iter().collect(),
        }
    }
}

/// Routing domain resolution strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainStrategy {
    #[default]
    #[serde(alias = "asIs", alias = "asis")]
    AsIs,
    #[serde(alias = "IpIfNonMatch", alias = "ipIfNonMatch")]
    IPIfNonMatch,
    #[serde(alias = "IpOnDemand", alias = "ipOnDemand")]
    IPOnDemand,
}

/// Routing configuration (`routing`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingConfig {
    pub domain_strategy: DomainStrategy,
    pub domain_matcher: Option<String>,
    pub rules: Vec<RoutingRule>,
    pub balancers: Vec<BalancerConfig>,
}

/// Single routing rule inside `routing.rules`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingRule {
    #[serde(rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default, alias = "domains")]
    pub domain: Vec<String>,
    pub ip: Vec<String>,
    pub port: Option<PortSpec>,
    pub source_port: Option<PortSpec>,
    pub network: Option<String>,
    #[serde(default, alias = "sourceIP")]
    pub source: Vec<String>,
    pub user: Vec<String>,
    pub inbound_tag: Vec<String>,
    pub protocol: Vec<String>,
    pub attrs: Option<Value>,
    pub outbound_tag: Option<String>,
    pub balancer_tag: Option<String>,
    pub rule_tag: Option<String>,
}

/// Balancer strategy configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BalancerStrategyConfig {
    #[serde(rename = "type")]
    pub strategy_type: String,
    pub settings: Option<Value>,
}

/// Load balancer configuration (`routing.balancers`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BalancerConfig {
    pub tag: String,
    pub selector: Vec<String>,
    pub fallback_tag: Option<String>,
    pub strategy: Option<BalancerStrategyConfig>,
}

/// Connection and stats policy configuration (`policy`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyConfig {
    pub levels: HashMap<u32, LevelPolicy>,
    pub system: Option<SystemPolicy>,
}

/// Per-user-level timeout, buffer, and stats policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LevelPolicy {
    pub handshake: Option<u32>,
    pub conn_idle: Option<u32>,
    pub uplink_only: Option<u32>,
    pub downlink_only: Option<u32>,
    pub stats_user_uplink: bool,
    pub stats_user_downlink: bool,
    pub stats_user_online: bool,
    pub buffer_size: Option<i32>,
}

/// System-wide stats policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SystemPolicy {
    pub stats_inbound_uplink: bool,
    pub stats_inbound_downlink: bool,
    pub stats_outbound_uplink: bool,
    pub stats_outbound_downlink: bool,
}

/// Inbound port allocation configuration (`inbounds[].allocate`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AllocateConfig {
    pub strategy: Option<String>,
    pub refresh: Option<u32>,
    pub concurrency: Option<u32>,
}

/// Traffic sniffing configuration (`inbounds[].sniffing`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SniffingConfig {
    pub enabled: bool,
    pub dest_override: Vec<String>,
    pub metadata_only: bool,
    pub domains_excluded: Vec<String>,
    pub ips_excluded: Vec<String>,
    pub route_only: bool,
}

/// Inbound handler configuration (`inbounds[]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InboundConfig {
    pub listen: Option<String>,
    pub port: Option<PortSpec>,
    pub protocol: String,
    pub settings: Value,
    pub stream_settings: Option<StreamSettings>,
    pub tag: Option<String>,
    pub sniffing: Option<SniffingConfig>,
    pub allocate: Option<AllocateConfig>,
}

/// Legacy outbound proxy chaining (`outbounds[].proxySettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxySettingsConfig {
    pub tag: Option<String>,
    pub transport_layer: bool,
}

/// Outbound Mux.Cool configuration (`outbounds[].mux`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MuxConfig {
    pub enabled: bool,
    pub concurrency: Option<i16>,
    pub xudp_concurrency: Option<i16>,
    #[serde(alias = "xudpProxyUDP443")]
    pub xudp_proxy_udp443: Option<String>,
}

/// Outbound handler configuration (`outbounds[]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OutboundConfig {
    pub send_through: Option<String>,
    pub protocol: String,
    pub settings: Value,
    pub tag: Option<String>,
    pub stream_settings: Option<StreamSettings>,
    pub proxy_settings: Option<ProxySettingsConfig>,
    pub mux: Option<MuxConfig>,
    pub target_strategy: Option<String>,
}

fn default_network() -> String {
    "raw".to_string()
}

fn default_security() -> String {
    "none".to_string()
}

/// Transport & security settings (`streamSettings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StreamSettings {
    #[serde(default = "default_network", alias = "method")]
    pub network: String,
    #[serde(default = "default_security")]
    pub security: String,
    pub tls_settings: Option<TlsConfig>,
    pub reality_settings: Option<RealityConfig>,
    pub raw_settings: Option<TcpConfig>,
    pub tcp_settings: Option<TcpConfig>,
    pub ws_settings: Option<WsConfig>,
    pub grpc_settings: Option<GrpcConfig>,
    pub httpupgrade_settings: Option<HttpUpgradeConfig>,
    pub xhttp_settings: Option<XhttpConfig>,
    pub splithttp_settings: Option<XhttpConfig>,
    pub kcp_settings: Option<KcpConfig>,
    pub hysteria_settings: Option<HysteriaTransportConfig>,
    pub finalmask: Option<Value>,
    pub sockopt: Option<SockOptConfig>,
}

impl Default for StreamSettings {
    fn default() -> Self {
        Self {
            network: default_network(),
            security: default_security(),
            tls_settings: None,
            reality_settings: None,
            raw_settings: None,
            tcp_settings: None,
            ws_settings: None,
            grpc_settings: None,
            httpupgrade_settings: None,
            xhttp_settings: None,
            splithttp_settings: None,
            kcp_settings: None,
            hysteria_settings: None,
            finalmask: None,
            sockopt: None,
        }
    }
}

impl StreamSettings {
    /// Normalize network aliases (`raw`/`tcp` -> `"tcp"`, `ws`/`websocket` -> `"ws"`,
    /// `xhttp`/`splithttp` -> `"xhttp"`, `kcp`/`mkcp` -> `"kcp"`).
    pub fn canonical_network(&self) -> &str {
        match self.network.to_ascii_lowercase().as_str() {
            "" | "raw" | "tcp" => "tcp",
            "ws" | "websocket" => "ws",
            "grpc" => "grpc",
            "httpupgrade" => "httpupgrade",
            "xhttp" | "splithttp" => "xhttp",
            "kcp" | "mkcp" => "kcp",
            "hysteria" => "hysteria",
            _ => self.network.as_str(),
        }
    }

    /// Return `raw_settings` if present, falling back to `tcp_settings`.
    pub fn effective_tcp_settings(&self) -> Option<&TcpConfig> {
        self.raw_settings.as_ref().or(self.tcp_settings.as_ref())
    }

    /// Return `xhttp_settings` if present, falling back to `splithttp_settings`.
    pub fn effective_xhttp_settings(&self) -> Option<&XhttpConfig> {
        self.xhttp_settings
            .as_ref()
            .or(self.splithttp_settings.as_ref())
    }
}

/// TLS certificate entry inside `tlsSettings.certificates`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TlsCertificateConfig {
    pub certificate_file: Option<String>,
    pub certificate: Vec<String>,
    pub key_file: Option<String>,
    pub key: Vec<String>,
    pub usage: Option<String>,
    pub ocsp_stapling: Option<u64>,
    pub one_time_loading: bool,
    pub build_chain: bool,
}

/// TLS configuration (`streamSettings.tlsSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TlsConfig {
    pub server_name: Option<String>,
    pub allow_insecure: bool,
    pub alpn: Vec<String>,
    pub certificates: Vec<TlsCertificateConfig>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub cipher_suites: Option<String>,
    pub fingerprint: Option<String>,
    pub reject_unknown_sni: bool,
    pub disable_system_root: bool,
    pub enable_session_resumption: bool,
    pub pinned_peer_certificate_chain_sha256: Vec<String>,
    pub ech_config_list: Option<String>,
    pub ech_server_keys: Option<String>,
    pub master_key_log: Option<String>,
}

/// Fallback rate limiting configuration for REALITY.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LimitFallbackConfig {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

/// XTLS REALITY configuration (`streamSettings.realitySettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RealityConfig {
    pub show: bool,
    pub dest: Option<StringOrU16>,
    pub target: Option<StringOrU16>,
    pub xver: u64,
    pub server_names: Vec<String>,
    pub private_key: Option<String>,
    pub min_client_ver: Option<String>,
    pub max_client_ver: Option<String>,
    pub max_time_diff: u64,
    pub short_ids: Vec<String>,
    pub mldsa65_seed: Option<String>,
    pub limit_fallback_upload: Option<LimitFallbackConfig>,
    pub limit_fallback_download: Option<LimitFallbackConfig>,
    pub fingerprint: Option<String>,
    pub server_name: Option<String>,
    pub public_key: Option<String>,
    pub password: Option<String>,
    pub short_id: Option<String>,
    pub mldsa65_verify: Option<String>,
    pub spider_x: Option<String>,
    pub master_key_log: Option<String>,
}

impl RealityConfig {
    /// Effective target/dest address string (`target` takes precedence over legacy `dest`).
    pub fn effective_target(&self) -> Option<String> {
        self.target
            .as_ref()
            .or(self.dest.as_ref())
            .map(StringOrU16::as_string)
    }

    /// Effective client public key (`password` alias or `public_key`).
    pub fn effective_public_key(&self) -> Option<&str> {
        self.public_key.as_deref().or(self.password.as_deref())
    }
}

/// TCP / RAW transport configuration (`rawSettings` / `tcpSettings`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TcpConfig {
    pub accept_proxy_protocol: bool,
    pub header: Option<Value>,
}

/// WebSocket transport configuration (`wsSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WsConfig {
    pub accept_proxy_protocol: bool,
    pub path: Option<String>,
    pub host: Option<String>,
    pub headers: HashMap<String, String>,
    pub heartbeat_period: Option<u32>,
    pub max_early_data: Option<u32>,
    pub early_data_header_name: Option<String>,
}

/// gRPC transport configuration (`grpcSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GrpcConfig {
    pub service_name: Option<String>,
    pub authority: Option<String>,
    pub multi_mode: bool,
    #[serde(alias = "idle_timeout")]
    pub idle_timeout: Option<i32>,
    #[serde(alias = "health_check_timeout")]
    pub health_check_timeout: Option<i32>,
    #[serde(alias = "permit_without_stream")]
    pub permit_without_stream: bool,
    #[serde(alias = "initial_windows_size")]
    pub initial_windows_size: Option<i32>,
    #[serde(alias = "user_agent")]
    pub user_agent: Option<String>,
}

/// HTTPUpgrade transport configuration (`httpupgradeSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpUpgradeConfig {
    pub accept_proxy_protocol: bool,
    pub path: Option<String>,
    pub host: Option<String>,
    pub headers: HashMap<String, String>,
}

/// XHTTP / SplitHTTP transport configuration (`xhttpSettings` / `splithttpSettings`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct XhttpConfig {
    pub host: Option<String>,
    pub path: Option<String>,
    pub mode: Option<String>,
    pub headers: HashMap<String, String>,
    pub x_padding_bytes: Option<Value>,
    #[serde(alias = "noGRPCHeader")]
    pub no_grpc_header: bool,
    #[serde(alias = "noSSEHeader")]
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: Option<Value>,
    pub sc_min_posts_interval_ms: Option<Value>,
    pub sc_max_buffered_posts: Option<i64>,
    pub sc_stream_up_server_secs: Option<Value>,
    pub xmux: Option<Value>,
    pub download_settings: Option<Box<StreamSettings>>,
    pub extra: Option<Value>,
}

/// mKCP transport configuration (`kcpSettings`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KcpConfig {
    pub mtu: Option<u32>,
    pub tti: Option<u32>,
    pub uplink_capacity: Option<u32>,
    pub downlink_capacity: Option<u32>,
    pub congestion: bool,
    pub read_buffer_size: Option<u32>,
    pub write_buffer_size: Option<u32>,
    pub header: Option<Value>,
    pub seed: Option<String>,
}

/// Hysteria2 transport configuration (`hysteriaSettings`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HysteriaTransportConfig {
    pub version: Option<i32>,
    pub auth: Option<String>,
    pub udp_idle_timeout: Option<i64>,
    pub masquerade: Option<Value>,
}

/// Happy Eyeballs dialing configuration inside `sockopt`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HappyEyeballsConfig {
    pub prioritize_ipv6: bool,
    pub try_delay_ms: Option<u64>,
    pub interleave: Option<u32>,
    pub max_concurrent_try: Option<u32>,
}

/// Socket options (`streamSettings.sockopt`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SockOptConfig {
    pub mark: Option<i32>,
    pub tcp_fast_open: Option<Value>,
    pub tproxy: Option<String>,
    pub accept_proxy_protocol: bool,
    pub domain_strategy: Option<String>,
    pub dialer_proxy: Option<String>,
    pub tcp_keep_alive_interval: Option<i32>,
    pub tcp_keep_alive_idle: Option<i32>,
    pub tcp_congestion: Option<String>,
    pub tcp_window_clamp: Option<i32>,
    pub tcp_max_seg: Option<i32>,
    pub penetrate: bool,
    pub tcp_user_timeout: Option<i32>,
    pub v6only: bool,
    pub interface: Option<String>,
    pub tcp_mptcp: bool,
    pub address_port_strategy: Option<String>,
    pub happy_eyeballs: Option<HappyEyeballsConfig>,
    pub trusted_x_forwarded_for: Vec<String>,
}

/// Reverse proxy bridge entry (`reverse.bridges[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReverseBridgeConfig {
    pub tag: String,
    pub domain: String,
}

/// Reverse proxy portal entry (`reverse.portals[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReversePortalConfig {
    pub tag: String,
    pub domain: String,
}

/// Reverse proxy configuration (`reverse`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReverseConfig {
    pub bridges: Vec<ReverseBridgeConfig>,
    pub portals: Vec<ReversePortalConfig>,
}

/// Background connection observatory (`observatory`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ObservatoryConfig {
    pub subject_selector: Vec<String>,
    #[serde(alias = "probeURL")]
    pub probe_url: Option<String>,
    pub probe_interval: Option<String>,
    pub enable_concurrency: bool,
}

/// Ping settings for `burstObservatory`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BurstPingConfig {
    pub destination: Option<String>,
    pub connectivity: Option<String>,
    pub interval: Option<String>,
    pub sampling: Option<i32>,
    pub timeout: Option<String>,
}

/// Burst observatory configuration (`burstObservatory`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BurstObservatoryConfig {
    pub subject_selector: Vec<String>,
    pub ping_config: Option<BurstPingConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spec_supports_single_range_and_env() {
        let single: PortSpec = serde_json::from_str("443").unwrap();
        assert_eq!(single.first_port().unwrap(), 443);

        let range: PortSpec = serde_json::from_str("\"80,443,1000-1005\"").unwrap();
        let list = range.resolve().unwrap();
        assert!(list.contains(80));
        assert!(list.contains(443));
        assert!(list.contains(1003));
        assert!(!list.contains(1006));

        std::env::set_var("MP_CONFIG_TEST_PORT", "2000-2002");
        let env_spec: PortSpec = serde_json::from_str("\"env:MP_CONFIG_TEST_PORT\"").unwrap();
        let env_list = env_spec.resolve().unwrap();
        assert!(env_list.contains(2001));
        assert!(!env_list.contains(2003));
        std::env::remove_var("MP_CONFIG_TEST_PORT");
    }

    #[test]
    fn fakedns_single_and_multi_variants() {
        let single: FakeDnsConfig =
            serde_json::from_str(r#"{"ipPool":"198.18.0.0/15","poolSize":32768}"#).unwrap();
        assert_eq!(single.pools().len(), 1);
        assert_eq!(single.pools()[0].pool_size, 32768);

        let multi: FakeDnsConfig =
            serde_json::from_str(r#"[{"ipPool":"198.18.0.0/15"},{"ipPool":"fc00::/18"}]"#).unwrap();
        assert_eq!(multi.pools().len(), 2);
        assert_eq!(multi.pools()[0].pool_size, 65535);
    }

    #[test]
    fn stream_settings_transports_and_aux_configs() {
        let ss: StreamSettings = serde_json::from_str(
            r#"{
                "network": "splithttp",
                "security": "none",
                "splithttpSettings": {
                    "host": "cdn.example.com",
                    "path": "/xhttp",
                    "mode": "auto",
                    "noGRPCHeader": true
                },
                "httpupgradeSettings": { "path": "/up" },
                "kcpSettings": { "mtu": 1350, "tti": 20, "seed": "secret" },
                "hysteriaSettings": { "version": 2, "auth": "pass", "udpIdleTimeout": 60 },
                "finalmask": { "udp": [] }
            }"#,
        )
        .unwrap();
        assert_eq!(ss.canonical_network(), "xhttp");
        assert_eq!(
            ss.effective_xhttp_settings().unwrap().path.as_deref(),
            Some("/xhttp")
        );
        assert!(ss.effective_xhttp_settings().unwrap().no_grpc_header);
        assert_eq!(ss.kcp_settings.as_ref().unwrap().mtu, Some(1350));
        assert_eq!(ss.hysteria_settings.as_ref().unwrap().version, Some(2));
        assert!(ss.finalmask.is_some());

        let rev: ReverseConfig = serde_json::from_str(
            r#"{
                "bridges": [{"tag": "bridge", "domain": "private.cloud.com"}],
                "portals": [{"tag": "portal", "domain": "private.cloud.com"}]
            }"#,
        )
        .unwrap();
        assert_eq!(rev.bridges.len(), 1);
        assert_eq!(rev.portals.len(), 1);

        let burst: BurstObservatoryConfig = serde_json::from_str(
            r#"{
                "subjectSelector": ["proxy"],
                "pingConfig": {
                    "destination": "https://www.google.com/generate_204",
                    "interval": "1m",
                    "sampling": 3
                }
            }"#,
        )
        .unwrap();
        assert_eq!(burst.ping_config.as_ref().unwrap().sampling, Some(3));
    }
}

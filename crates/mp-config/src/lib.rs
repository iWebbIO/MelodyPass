//! `mp-config`: Xray-core compatible configuration schema, JSONC parser,
//! multi-file loader/merger, and protobuf GeoIP/GeoSite decoder for MelodyPass.

pub mod geodata;
pub mod jsonc;
pub mod loader;
pub mod schema;

pub use geodata::{
    decode_geoip_list, decode_geosite_list, match_domains, match_ip_cidrs, private_ip_cidrs,
    AttributeValue, Cidr, Domain, DomainAttribute, DomainType, GeoDataLoader, GeoIp, GeoIpList,
    GeoSite, GeoSiteList,
};
pub use jsonc::{parse_jsonc, strip_comments, strip_jsonc, strip_trailing_commas};
pub use loader::{
    load_config_dir, load_config_file, load_config_str, load_configs, merge_configs,
    validate_config, ConfigFormat,
};
pub use schema::{
    AllocateConfig, ApiConfig, BalancerConfig, BalancerStrategyConfig, BurstObservatoryConfig,
    BurstPingConfig, DnsConfig, DnsServerConfig, DnsServerEntry, DomainStrategy, FakeDnsConfig,
    FakeDnsPool, GrpcConfig, HappyEyeballsConfig, HttpUpgradeConfig, HysteriaTransportConfig,
    InboundConfig, KcpConfig, LevelPolicy, LimitFallbackConfig, LogConfig, MetricsConfig,
    MuxConfig, ObservatoryConfig, OutboundConfig, PolicyConfig, PortSpec, ProxySettingsConfig,
    RealityConfig, ReverseBridgeConfig, ReverseConfig, ReversePortalConfig, RoutingConfig,
    RoutingRule, SniffingConfig, SockOptConfig, StreamSettings, StringOrU16, StringOrVec,
    SystemPolicy, TcpConfig, TlsCertificateConfig, TlsConfig, VersionConfig, WsConfig, XhttpConfig,
    XrayConfig,
};

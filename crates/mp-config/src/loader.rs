//! Configuration file/directory loader, multi-file merger, and validator.
//!
//! Supports JSON/JSONC, TOML, and YAML configuration files as well as `-confdir`
//! directory merging matching Xray-core's `Config::Override` semantics.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use mp_common::{MpError, Result};

use crate::jsonc::strip_jsonc;
use crate::schema::{DomainStrategy, XrayConfig};

/// Supported configuration serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Toml,
    Yaml,
}

impl ConfigFormat {
    /// Detect configuration format from file extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "json" | "jsonc" => Some(ConfigFormat::Json),
            "toml" => Some(ConfigFormat::Toml),
            "yaml" | "yml" => Some(ConfigFormat::Yaml),
            _ => None,
        }
    }
}

/// Parse an `XrayConfig` from a string using the specified format.
pub fn load_config_str(content: &str, format: ConfigFormat) -> Result<XrayConfig> {
    match format {
        ConfigFormat::Json => {
            let clean = strip_jsonc(content);
            serde_json::from_str(&clean)
                .map_err(|e| MpError::Config(format!("failed to parse JSON/JSONC config: {e}")))
        }
        ConfigFormat::Toml => toml::from_str(content)
            .map_err(|e| MpError::Config(format!("failed to parse TOML config: {e}"))),
        ConfigFormat::Yaml => serde_yaml::from_str(content)
            .map_err(|e| MpError::Config(format!("failed to parse YAML config: {e}"))),
    }
}

/// Load a single configuration file from disk, detecting format by extension (defaulting to JSONC).
pub fn load_config_file(path: impl AsRef<Path>) -> Result<XrayConfig> {
    let path = path.as_ref();
    let content = std::fs::read_to_string(path).map_err(|e| {
        MpError::Config(format!(
            "failed to read config file '{}': {e}",
            path.display()
        ))
    })?;
    let format = ConfigFormat::from_path(path).unwrap_or(ConfigFormat::Json);
    load_config_str(&content, format)
        .map_err(|e| MpError::Config(format!("in config file '{}': {e}", path.display())))
}

/// Load and merge all recognized config files (`.json`, `.jsonc`, `.toml`, `.yaml`, `.yml`)
/// in a directory in sorted lexicographical filename order (`-confdir`).
pub fn load_config_dir(dir: impl AsRef<Path>) -> Result<XrayConfig> {
    let dir = dir.as_ref();
    let entries = std::fs::read_dir(dir).map_err(|e| {
        MpError::Config(format!(
            "failed to read config directory '{}': {e}",
            dir.display()
        ))
    })?;

    let mut files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            MpError::Config(format!(
                "failed to read directory entry in '{}': {e}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if path.is_file() && ConfigFormat::from_path(&path).is_some() {
            files.push(path);
        }
    }
    files.sort();

    if files.is_empty() {
        return Err(MpError::Config(format!(
            "no config files found in directory '{}'",
            dir.display()
        )));
    }

    let mut merged = XrayConfig::default();
    for file in files {
        let cfg = load_config_file(&file)?;
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        merge_configs(&mut merged, cfg, name);
    }

    Ok(merged)
}

/// Load and merge multiple `-c` config files and `-confdir` directories, then validate.
pub fn load_configs(files: &[PathBuf], dirs: &[PathBuf]) -> Result<XrayConfig> {
    if files.is_empty() && dirs.is_empty() {
        return Err(MpError::Config(
            "at least one config file or directory must be provided".to_string(),
        ));
    }

    let mut merged = XrayConfig::default();

    for file in files {
        let cfg = load_config_file(file)?;
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        merge_configs(&mut merged, cfg, name);
    }

    for dir in dirs {
        let cfg = load_config_dir(dir)?;
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        merge_configs(&mut merged, cfg, name);
    }

    validate_config(&merged)?;
    Ok(merged)
}

/// Merge `overlay` into `base`, matching Xray-core's multi-file merge semantics:
/// - Scalar/singleton sections (`log`, `api`, `metrics`, `policy`, `fakedns`, etc.) override when present.
/// - `dns` merges `hosts` and appends `servers`.
/// - `routing` appends `rules` and updates/appends `balancers` by tag.
/// - `inbounds` updates existing entries with matching non-empty `tag`, otherwise appends.
/// - `outbounds` updates existing entries with matching non-empty `tag`; new outbounds append
///   if `source_name` contains `"tail"` (case-insensitive) or when `base` has no outbounds yet,
///   otherwise prepend (preserving Xray-core's primary-outbound override convention).
pub fn merge_configs(base: &mut XrayConfig, overlay: XrayConfig, source_name: &str) {
    if overlay.log.is_some() {
        base.log = overlay.log;
    }
    if overlay.api.is_some() {
        base.api = overlay.api;
    }
    if overlay.metrics.is_some() {
        base.metrics = overlay.metrics;
    }
    if overlay.policy.is_some() {
        base.policy = overlay.policy;
    }
    if overlay.transport.is_some() {
        base.transport = overlay.transport;
    }
    if overlay.stats.is_some() {
        base.stats = overlay.stats;
    }
    if overlay.reverse.is_some() {
        base.reverse = overlay.reverse;
    }
    if overlay.fakedns.is_some() {
        base.fakedns = overlay.fakedns;
    }
    if overlay.observatory.is_some() {
        base.observatory = overlay.observatory;
    }
    if overlay.burst_observatory.is_some() {
        base.burst_observatory = overlay.burst_observatory;
    }
    if overlay.version.is_some() {
        base.version = overlay.version;
    }

    // Merge env map
    if let Some(overlay_env) = overlay.env {
        let env_map = base.env.get_or_insert_with(Default::default);
        for (k, v) in overlay_env {
            env_map.insert(k, v);
        }
    }

    // Merge DNS config (hosts + servers + scalar overrides)
    if let Some(overlay_dns) = overlay.dns {
        match &mut base.dns {
            Some(base_dns) => {
                for (host, val) in overlay_dns.hosts {
                    base_dns.hosts.insert(host, val);
                }
                base_dns.servers.extend(overlay_dns.servers);
                if overlay_dns.client_ip.is_some() {
                    base_dns.client_ip = overlay_dns.client_ip;
                }
                if overlay_dns.query_strategy.is_some() {
                    base_dns.query_strategy = overlay_dns.query_strategy;
                }
                if overlay_dns.tag.is_some() {
                    base_dns.tag = overlay_dns.tag;
                }
                if overlay_dns.disable_cache {
                    base_dns.disable_cache = true;
                }
                if overlay_dns.disable_fallback {
                    base_dns.disable_fallback = true;
                }
                if overlay_dns.disable_fallback_if_match {
                    base_dns.disable_fallback_if_match = true;
                }
            }
            None => base.dns = Some(overlay_dns),
        }
    }

    // Merge Routing config (rules + balancers + strategy)
    if let Some(overlay_routing) = overlay.routing {
        match &mut base.routing {
            Some(base_routing) => {
                if overlay_routing.domain_strategy != DomainStrategy::AsIs {
                    base_routing.domain_strategy = overlay_routing.domain_strategy;
                }
                if overlay_routing.domain_matcher.is_some() {
                    base_routing.domain_matcher = overlay_routing.domain_matcher;
                }
                base_routing.rules.extend(overlay_routing.rules);
                for balancer in overlay_routing.balancers {
                    if let Some(existing) = base_routing
                        .balancers
                        .iter_mut()
                        .find(|b| !b.tag.is_empty() && b.tag == balancer.tag)
                    {
                        *existing = balancer;
                    } else {
                        base_routing.balancers.push(balancer);
                    }
                }
            }
            None => base.routing = Some(overlay_routing),
        }
    }

    // Merge inbounds by tag
    for inbound in overlay.inbounds {
        let tag = inbound.tag.as_deref().unwrap_or("");
        if !tag.is_empty() {
            if let Some(existing) = base
                .inbounds
                .iter_mut()
                .find(|ib| ib.tag.as_deref() == Some(tag))
            {
                *existing = inbound;
                continue;
            }
        }
        base.inbounds.push(inbound);
    }

    // Merge outbounds by tag (respecting Xray's `tail` filename convention)
    if !overlay.outbounds.is_empty() {
        let is_tail = source_name.to_ascii_lowercase().contains("tail");
        let base_was_empty = base.outbounds.is_empty();
        let mut prepends = Vec::new();

        for outbound in overlay.outbounds {
            let tag = outbound.tag.as_deref().unwrap_or("");
            if !tag.is_empty() {
                if let Some(existing) = base
                    .outbounds
                    .iter_mut()
                    .find(|ob| ob.tag.as_deref() == Some(tag))
                {
                    *existing = outbound;
                    continue;
                }
            }
            if is_tail || base_was_empty {
                base.outbounds.push(outbound);
            } else {
                prepends.push(outbound);
            }
        }

        if !prepends.is_empty() {
            prepends.append(&mut base.outbounds);
            base.outbounds = prepends;
        }
    }
}

/// Validate a parsed `XrayConfig` for structural consistency.
pub fn validate_config(cfg: &XrayConfig) -> Result<()> {
    let mut inbound_tags = HashSet::new();
    for (idx, inbound) in cfg.inbounds.iter().enumerate() {
        if inbound.protocol.trim().is_empty() {
            return Err(MpError::Config(format!(
                "inbound[{idx}] has an empty protocol"
            )));
        }
        if let Some(tag) = inbound.tag.as_deref().filter(|t| !t.is_empty()) {
            if !inbound_tags.insert(tag) {
                return Err(MpError::Config(format!("duplicate inbound tag: '{tag}'")));
            }
        }
        let is_unix = inbound
            .listen
            .as_deref()
            .map(|l| l.starts_with('/') || l.starts_with('@'))
            .unwrap_or(false);
        let is_tun = inbound.protocol.eq_ignore_ascii_case("tun");
        if !is_tun && !is_unix {
            if let Some(port) = &inbound.port {
                let list = port.resolve()?;
                if list.ranges.is_empty() {
                    return Err(MpError::Config(format!(
                        "inbound[{idx}] resolved to an empty port list"
                    )));
                }
            }
        }
    }

    let mut outbound_tags = HashSet::new();
    for (idx, outbound) in cfg.outbounds.iter().enumerate() {
        if outbound.protocol.trim().is_empty() {
            return Err(MpError::Config(format!(
                "outbound[{idx}] has an empty protocol"
            )));
        }
        if let Some(tag) = outbound.tag.as_deref().filter(|t| !t.is_empty()) {
            if !outbound_tags.insert(tag) {
                return Err(MpError::Config(format!("duplicate outbound tag: '{tag}'")));
            }
        }
    }

    if let Some(routing) = &cfg.routing {
        for (idx, rule) in routing.rules.iter().enumerate() {
            let has_out = rule
                .outbound_tag
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            let has_bal = rule
                .balancer_tag
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if !has_out && !has_bal {
                return Err(MpError::Config(format!(
                    "routing.rules[{idx}] must specify either outboundTag or balancerTag"
                )));
            }
            if has_out && has_bal {
                return Err(MpError::Config(format!(
                    "routing.rules[{idx}] cannot specify both outboundTag and balancerTag"
                )));
            }
        }
        for (idx, balancer) in routing.balancers.iter().enumerate() {
            if balancer.tag.trim().is_empty() {
                return Err(MpError::Config(format!(
                    "routing.balancers[{idx}] has an empty tag"
                )));
            }
            if balancer.selector.is_empty() {
                return Err(MpError::Config(format!(
                    "routing.balancers[{idx}] ('{}') has an empty selector",
                    balancer.tag
                )));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{DnsServerEntry, FakeDnsConfig};

    #[test]
    fn parse_full_xray_jsonc_vless_reality_vmess_ws_trojan_grpc_ss2022() {
        let jsonc = r#"
        {
            // Full multi-protocol Xray-core configuration
            "log": {
                "loglevel": "info",
                "dnsLog": true,
                "maskAddress": "quarter",
            },
            "api": {
                "tag": "api",
                "listen": "127.0.0.1:10085",
                "services": ["HandlerService", "StatsService", "RoutingService"]
            },
            "metrics": {
                "tag": "metrics_out",
                "listen": "127.0.0.1:11111"
            },
            "stats": {},
            "policy": {
                "levels": {
                    "0": {
                        "handshake": 4,
                        "connIdle": 300,
                        "uplinkOnly": 2,
                        "downlinkOnly": 5,
                        "statsUserUplink": true,
                        "statsUserDownlink": true,
                        "bufferSize": 512
                    }
                },
                "system": {
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }
            },
            "dns": {
                "hosts": {
                    "dns.google": ["8.8.8.8", "8.8.4.4"],
                    "localhost": "127.0.0.1"
                },
                "servers": [
                    "https://1.1.1.1/dns-query",
                    {
                        "address": "223.5.5.5",
                        "port": 53,
                        "domains": ["geosite:cn"],
                        "expectIPs": ["geoip:cn"],
                        "skipFallback": true,
                        "queryStrategy": "UseIPv4",
                        "tag": "dns-cn"
                    }
                ],
                "queryStrategy": "UseIP",
                "disableCache": false,
                "tag": "dns-in"
            },
            "fakedns": [
                { "ipPool": "198.18.0.0/15", "poolSize": 65535 },
                { "ipPool": "fc00::/18", "poolSize": 65535 }
            ],
            "inbounds": [
                {
                    "tag": "vless-reality-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "settings": {
                        "clients": [
                            { "id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision" }
                        ],
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "show": false,
                            "dest": "www.microsoft.com:443",
                            "xver": 0,
                            "serverNames": ["www.microsoft.com"],
                            "privateKey": "privkey_base64url",
                            "shortIds": ["", "0123456789abcdef"]
                        },
                        "sockopt": {
                            "tcpFastOpen": true,
                            "tcpCongestion": "bbr"
                        }
                    },
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic", "fakedns"]
                    }
                },
                {
                    "tag": "vmess-ws-in",
                    "listen": "127.0.0.1",
                    "port": "10000-10010",
                    "protocol": "vmess",
                    "settings": {
                        "clients": [{ "id": "22222222-2222-2222-2222-222222222222" }]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "none",
                        "wsSettings": {
                            "path": "/vmess",
                            "headers": { "Host": "example.com" }
                        }
                    }
                },
                {
                    "tag": "trojan-grpc-in",
                    "port": 8443,
                    "protocol": "trojan",
                    "settings": {
                        "clients": [{ "password": "secret-password" }]
                    },
                    "streamSettings": {
                        "network": "grpc",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "example.com",
                            "alpn": ["h2"]
                        },
                        "grpcSettings": {
                            "serviceName": "trojan-svc",
                            "multiMode": true,
                            "idle_timeout": 60
                        }
                    }
                },
                {
                    "tag": "ss2022-in",
                    "port": 8388,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "base64password==",
                        "network": "tcp,udp"
                    }
                }
            ],
            "outbounds": [
                {
                    "tag": "proxy-vless",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "server.example.com",
                            "port": 443,
                            "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none", "flow": "xtls-rprx-vision" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "fingerprint": "chrome",
                            "serverName": "www.microsoft.com",
                            "publicKey": "pubkey_base64url",
                            "shortId": "0123456789abcdef",
                            "spiderX": "/"
                        }
                    },
                    "mux": {
                        "enabled": false,
                        "concurrency": 8
                    },
                    "targetStrategy": "UseIPv4"
                },
                {
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {}
                },
                {
                    "tag": "block",
                    "protocol": "blackhole",
                    "settings": {}
                }
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "domainMatcher": "hybrid",
                "rules": [
                    {
                        "type": "field",
                        "domain": ["geosite:category-ads-all"],
                        "outboundTag": "block",
                        "ruleTag": "block-ads"
                    },
                    {
                        "type": "field",
                        "ip": ["geoip:private", "geoip:cn"],
                        "outboundTag": "direct"
                    },
                    {
                        "type": "field",
                        "inboundTag": ["vmess-ws-in"],
                        "port": "80,443",
                        "network": "tcp",
                        "balancerTag": "main-bal"
                    }
                ],
                "balancers": [
                    {
                        "tag": "main-bal",
                        "selector": ["proxy-"],
                        "fallbackTag": "direct",
                        "strategy": { "type": "leastPing" }
                    }
                ]
            },
            "observatory": {
                "subjectSelector": ["proxy-"],
                "probeURL": "https://www.google.com/generate_204",
                "probeInterval": "1m",
                "enableConcurrency": true
            }
        }
        "#;

        let cfg = load_config_str(jsonc, ConfigFormat::Json).expect("parse full xray config");
        validate_config(&cfg).expect("validate full xray config");

        assert_eq!(cfg.log.as_ref().unwrap().loglevel, "info");
        assert!(cfg.log.as_ref().unwrap().dns_log);
        assert_eq!(cfg.api.as_ref().unwrap().services.len(), 3);
        assert_eq!(cfg.metrics.as_ref().unwrap().tag, "metrics_out");

        let dns = cfg.dns.as_ref().unwrap();
        assert_eq!(dns.hosts.len(), 2);
        assert_eq!(dns.servers.len(), 2);
        assert!(
            matches!(&dns.servers[0], DnsServerEntry::Simple(s) if s == "https://1.1.1.1/dns-query")
        );
        assert!(
            matches!(&dns.servers[1], DnsServerEntry::Detailed(d) if d.address == "223.5.5.5" && d.skip_fallback)
        );

        let fakedns = cfg.fakedns.as_ref().unwrap();
        assert!(matches!(fakedns, FakeDnsConfig::Multi(v) if v.len() == 2));

        assert_eq!(cfg.inbounds.len(), 4);
        assert_eq!(
            cfg.inbounds[0].port.as_ref().unwrap().first_port().unwrap(),
            443
        );
        let range = cfg.inbounds[1].port.as_ref().unwrap().resolve().unwrap();
        assert!(range.contains(10005));
        assert!(!range.contains(10011));

        let grpc = cfg.inbounds[2]
            .stream_settings
            .as_ref()
            .unwrap()
            .grpc_settings
            .as_ref()
            .unwrap();
        assert_eq!(grpc.service_name.as_deref(), Some("trojan-svc"));
        assert_eq!(grpc.idle_timeout, Some(60));

        let policy = cfg.policy.as_ref().unwrap();
        assert_eq!(policy.levels.get(&0).unwrap().conn_idle, Some(300));
        assert!(policy.system.as_ref().unwrap().stats_inbound_uplink);

        let routing = cfg.routing.as_ref().unwrap();
        assert_eq!(routing.domain_strategy, DomainStrategy::IPIfNonMatch);
        assert_eq!(routing.rules.len(), 3);
        assert_eq!(routing.balancers.len(), 1);
    }

    #[test]
    fn parse_toml_and_yaml_configs() {
        let toml_src = r#"
[log]
loglevel = "debug"

[[inbounds]]
tag = "socks-in"
listen = "127.0.0.1"
port = 1080
protocol = "socks"

[[outbounds]]
tag = "direct"
protocol = "freedom"
"#;
        let toml_cfg = load_config_str(toml_src, ConfigFormat::Toml).expect("parse toml");
        validate_config(&toml_cfg).unwrap();
        assert_eq!(toml_cfg.inbounds[0].tag.as_deref(), Some("socks-in"));

        let yaml_src = r#"
log:
  loglevel: error
inbounds:
  - tag: http-in
    listen: 127.0.0.1
    port: 8080
    protocol: http
outbounds:
  - tag: direct
    protocol: freedom
"#;
        let yaml_cfg = load_config_str(yaml_src, ConfigFormat::Yaml).expect("parse yaml");
        validate_config(&yaml_cfg).unwrap();
        assert_eq!(yaml_cfg.inbounds[0].tag.as_deref(), Some("http-in"));
    }

    #[test]
    fn multi_file_directory_merge() {
        let dir = std::env::temp_dir().join("mp_config_merge_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(
            dir.join("00_base.json"),
            r#"{
                "log": { "loglevel": "warning" },
                "dns": {
                    "hosts": { "a.test": "1.1.1.1" },
                    "servers": ["8.8.8.8"]
                },
                "inbounds": [
                    { "tag": "in-1", "port": 1080, "protocol": "socks" }
                ],
                "outbounds": [
                    { "tag": "direct", "protocol": "freedom" }
                ],
                "routing": {
                    "domainStrategy": "AsIs",
                    "rules": [
                        { "ip": ["geoip:private"], "outboundTag": "direct" }
                    ]
                }
            }"#,
        )
        .unwrap();

        std::fs::write(
            dir.join("01_override.jsonc"),
            r#"{
                // override loglevel & add proxy outbound (prepended)
                "log": { "loglevel": "debug" },
                "dns": {
                    "hosts": { "b.test": "2.2.2.2" },
                    "servers": ["1.1.1.1"]
                },
                "inbounds": [
                    { "tag": "in-1", "port": 1081, "protocol": "socks" },
                    { "tag": "in-2", "port": 8080, "protocol": "http" }
                ],
                "outbounds": [
                    { "tag": "proxy", "protocol": "vless" }
                ],
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        { "domain": ["geosite:cn"], "outboundTag": "direct" }
                    ]
                }
            }"#,
        )
        .unwrap();

        std::fs::write(
            dir.join("99_tail.json"),
            r#"{
                "outbounds": [
                    { "tag": "block", "protocol": "blackhole" }
                ]
            }"#,
        )
        .unwrap();

        let merged = load_config_dir(&dir).expect("load_config_dir");
        validate_config(&merged).expect("validate merged");

        assert_eq!(merged.log.as_ref().unwrap().loglevel, "debug");
        assert_eq!(merged.dns.as_ref().unwrap().hosts.len(), 2);
        assert_eq!(merged.dns.as_ref().unwrap().servers.len(), 2);
        assert_eq!(merged.inbounds.len(), 2);
        assert_eq!(
            merged.inbounds[0]
                .port
                .as_ref()
                .unwrap()
                .first_port()
                .unwrap(),
            1081
        );

        // Outbound order: proxy (prepended), direct (base), block (tail appended)
        let ob_tags: Vec<&str> = merged
            .outbounds
            .iter()
            .filter_map(|o| o.tag.as_deref())
            .collect();
        assert_eq!(ob_tags, vec!["proxy", "direct", "block"]);

        let routing = merged.routing.as_ref().unwrap();
        assert_eq!(routing.domain_strategy, DomainStrategy::IPIfNonMatch);
        assert_eq!(routing.rules.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_catches_invalid_configs() {
        let dup_tags = r#"{
            "inbounds": [
                { "tag": "same", "port": 1080, "protocol": "socks" },
                { "tag": "same", "port": 1081, "protocol": "http" }
            ]
        }"#;
        let cfg = load_config_str(dup_tags, ConfigFormat::Json).unwrap();
        assert!(validate_config(&cfg).is_err());

        let bad_rule = r#"{
            "routing": {
                "rules": [{ "domain": ["example.com"] }]
            }
        }"#;
        let cfg2 = load_config_str(bad_rule, ConfigFormat::Json).unwrap();
        assert!(validate_config(&cfg2).is_err());
    }
}

//! Pure-Rust protobuf decoder and matcher for Xray/V2Ray `geoip.dat` and `geosite.dat`.
//!
//! Wire format matches `xray-core/common/geodata/geodat.proto` and V2Ray `routercommon/common.proto`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mp_common::{MpError, Result};
use prost::Message;
use regex::Regex;

/// Protobuf `CIDR` entry inside a `GeoIP` record.
#[derive(Clone, PartialEq, Message)]
pub struct Cidr {
    /// IP address bytes: 4 bytes for IPv4, 16 bytes for IPv6.
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    /// Number of leading ones in the network mask.
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}

impl Cidr {
    /// Convert this protobuf CIDR into an `ipnet::IpNet`.
    pub fn to_ip_net(&self) -> Option<IpNet> {
        match self.ip.len() {
            4 => {
                let octets: [u8; 4] = self.ip.as_slice().try_into().ok()?;
                let addr = Ipv4Addr::from(octets);
                let net = Ipv4Net::new(addr, self.prefix as u8).ok()?;
                Some(IpNet::V4(net.trunc()))
            }
            16 => {
                let octets: [u8; 16] = self.ip.as_slice().try_into().ok()?;
                let addr = Ipv6Addr::from(octets);
                let net = Ipv6Net::new(addr, self.prefix as u8).ok()?;
                Some(IpNet::V6(net.trunc()))
            }
            _ => None,
        }
    }

    /// Construct a protobuf `Cidr` from an `IpNet`.
    pub fn from_ip_net(net: IpNet) -> Self {
        match net {
            IpNet::V4(v4) => Self {
                ip: v4.addr().octets().to_vec(),
                prefix: u32::from(v4.prefix_len()),
            },
            IpNet::V6(v6) => Self {
                ip: v6.addr().octets().to_vec(),
                prefix: u32::from(v6.prefix_len()),
            },
        }
    }
}

/// Protobuf `GeoIP` entry for a single country/category code.
#[derive(Clone, PartialEq, Message)]
pub struct GeoIp {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub cidr: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    pub reverse_match: bool,
}

/// Protobuf `GeoIPList` top-level container stored in `geoip.dat`.
#[derive(Clone, PartialEq, Message)]
pub struct GeoIpList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoIp>,
}

/// Domain matching type in `geosite.dat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum DomainType {
    /// Substring match (`Substr` in newer Xray proto).
    Plain = 0,
    /// Regular expression match.
    Regex = 1,
    /// Root domain match (matches exact domain or any subdomain).
    RootDomain = 2,
    /// Full exact domain match.
    Full = 3,
}

/// Typed value for a `DomainAttribute`.
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum AttributeValue {
    #[prost(bool, tag = "2")]
    BoolValue(bool),
    #[prost(int64, tag = "3")]
    IntValue(i64),
}

/// Attribute attached to a `Domain` entry (used for `@cn`, `@ads`, etc.).
#[derive(Clone, PartialEq, Message)]
pub struct DomainAttribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(oneof = "AttributeValue", tags = "2, 3")]
    pub typed_value: Option<AttributeValue>,
}

/// Protobuf `Domain` rule inside a `GeoSite` entry.
#[derive(Clone, PartialEq, Message)]
pub struct Domain {
    #[prost(enumeration = "DomainType", tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<DomainAttribute>,
}

impl Domain {
    /// Return the strongly-typed `DomainType` (defaulting to `Plain` for unknown values).
    pub fn domain_type(&self) -> DomainType {
        DomainType::try_from(self.r#type).unwrap_or(DomainType::Plain)
    }

    /// Check whether this domain entry matches the given hostname.
    pub fn matches(&self, host: &str) -> bool {
        let host_clean = host.trim().trim_end_matches('.');
        match self.domain_type() {
            DomainType::Plain => host_clean
                .to_ascii_lowercase()
                .contains(&self.value.to_ascii_lowercase()),
            DomainType::Regex => Regex::new(&self.value)
                .map(|re| re.is_match(host_clean))
                .unwrap_or(false),
            DomainType::RootDomain => {
                let h = host_clean.to_ascii_lowercase();
                let v = self.value.trim_end_matches('.').to_ascii_lowercase();
                if h == v {
                    true
                } else if h.len() > v.len() && h.ends_with(&v) {
                    h.as_bytes()[h.len() - v.len() - 1] == b'.'
                } else {
                    false
                }
            }
            DomainType::Full => host_clean.eq_ignore_ascii_case(self.value.trim_end_matches('.')),
        }
    }

    /// Check whether this domain entry satisfies an attribute filter (e.g. `"cn"` or `"!cn"`).
    pub fn matches_attribute(&self, attr: &str) -> bool {
        let (negated, key) = if let Some(stripped) = attr.strip_prefix('!') {
            (true, stripped)
        } else {
            (false, attr)
        };
        let has_attr = self.attribute.iter().any(|a| {
            a.key.eq_ignore_ascii_case(key)
                && !matches!(a.typed_value, Some(AttributeValue::BoolValue(false)))
        });
        if negated {
            !has_attr
        } else {
            has_attr
        }
    }
}

/// Protobuf `GeoSite` entry for a single site category code.
#[derive(Clone, PartialEq, Message)]
pub struct GeoSite {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<Domain>,
}

/// Protobuf `GeoSiteList` top-level container stored in `geosite.dat`.
#[derive(Clone, PartialEq, Message)]
pub struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoSite>,
}

/// Decode a `geoip.dat` byte buffer into a `GeoIpList`.
pub fn decode_geoip_list(data: &[u8]) -> Result<GeoIpList> {
    GeoIpList::decode(data).map_err(|e| MpError::Config(format!("failed to decode geoip.dat: {e}")))
}

/// Decode a `geosite.dat` byte buffer into a `GeoSiteList`.
pub fn decode_geosite_list(data: &[u8]) -> Result<GeoSiteList> {
    GeoSiteList::decode(data)
        .map_err(|e| MpError::Config(format!("failed to decode geosite.dat: {e}")))
}

/// Built-in `geoip:private` CIDR ranges (RFC 1918, loopback, link-local, CGNAT, ULA, etc.).
pub fn private_ip_cidrs() -> Vec<IpNet> {
    const PRIVATE_STRS: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    PRIVATE_STRS
        .iter()
        .filter_map(|s| s.parse::<IpNet>().ok())
        .collect()
}

/// Check whether `ip` matches any CIDR in `nets`.
pub fn match_ip_cidrs(ip: IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|net| net.contains(&ip))
}

/// Check whether `host` matches any `Domain` rule in `rules`.
pub fn match_domains(host: &str, rules: &[Domain]) -> bool {
    rules.iter().any(|d| d.matches(host))
}

/// Loader and cache for Xray `geoip.dat` / `geosite.dat` files and `ext:` external dat files.
#[derive(Debug, Default)]
pub struct GeoDataLoader {
    search_dirs: Vec<PathBuf>,
    geoip_cache: HashMap<PathBuf, GeoIpList>,
    geosite_cache: HashMap<PathBuf, GeoSiteList>,
}

impl GeoDataLoader {
    /// Create a new loader searching the provided directories (plus `XRAY_LOCATION_ASSET` if set).
    pub fn new<I, P>(dirs: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        let mut search_dirs: Vec<PathBuf> = dirs.into_iter().map(Into::into).collect();
        if let Ok(env_dir) = std::env::var("XRAY_LOCATION_ASSET") {
            if !env_dir.is_empty() {
                search_dirs.push(PathBuf::from(env_dir));
            }
        }
        Self {
            search_dirs,
            geoip_cache: HashMap::new(),
            geosite_cache: HashMap::new(),
        }
    }

    /// Add a search directory for `.dat` asset files.
    pub fn add_search_dir(&mut self, dir: impl Into<PathBuf>) {
        self.search_dirs.push(dir.into());
    }

    /// Register an in-memory `GeoIpList` under a virtual filename (e.g. `"geoip.dat"`).
    pub fn insert_geoip_list(&mut self, file: impl Into<PathBuf>, list: GeoIpList) {
        self.geoip_cache.insert(file.into(), list);
    }

    /// Register an in-memory `GeoSiteList` under a virtual filename (e.g. `"geosite.dat"`).
    pub fn insert_geosite_list(&mut self, file: impl Into<PathBuf>, list: GeoSiteList) {
        self.geosite_cache.insert(file.into(), list);
    }

    fn resolve_asset_path(&self, filename: &str) -> PathBuf {
        let p = PathBuf::from(filename);
        if p.is_absolute() || p.exists() {
            return p;
        }
        for dir in &self.search_dirs {
            let candidate = dir.join(filename);
            if candidate.exists() {
                return candidate;
            }
        }
        p
    }

    fn get_or_load_geoip_file(&mut self, filename: &str) -> Result<&GeoIpList> {
        let direct_key = PathBuf::from(filename);
        if self.geoip_cache.contains_key(&direct_key) {
            return Ok(&self.geoip_cache[&direct_key]);
        }

        let resolved = self.resolve_asset_path(filename);
        if !self.geoip_cache.contains_key(&resolved) {
            let bytes = std::fs::read(&resolved).map_err(|e| {
                MpError::Config(format!(
                    "failed to read geoip file '{}': {e}",
                    resolved.display()
                ))
            })?;
            let parsed = decode_geoip_list(&bytes)?;
            self.geoip_cache.insert(resolved.clone(), parsed);
        }
        Ok(&self.geoip_cache[&resolved])
    }

    fn get_or_load_geosite_file(&mut self, filename: &str) -> Result<&GeoSiteList> {
        let direct_key = PathBuf::from(filename);
        if self.geosite_cache.contains_key(&direct_key) {
            return Ok(&self.geosite_cache[&direct_key]);
        }

        let resolved = self.resolve_asset_path(filename);
        if !self.geosite_cache.contains_key(&resolved) {
            let bytes = std::fs::read(&resolved).map_err(|e| {
                MpError::Config(format!(
                    "failed to read geosite file '{}': {e}",
                    resolved.display()
                ))
            })?;
            let parsed = decode_geosite_list(&bytes)?;
            self.geosite_cache.insert(resolved.clone(), parsed);
        }
        Ok(&self.geosite_cache[&resolved])
    }

    /// Load CIDRs for a GeoIP rule specification:
    /// - `"geoip:private"` (uses built-in private ranges if `geoip.dat` does not define `private`)
    /// - `"geoip:<tag>"`
    /// - `"ext:<file.dat>:<tag>"`
    pub fn load_geoip(&mut self, spec: &str) -> Result<Vec<IpNet>> {
        let (file, tag) = if let Some(rest) = spec.strip_prefix("geoip:") {
            ("geoip.dat", rest)
        } else if let Some(rest) = spec.strip_prefix("ext:") {
            let mut parts = rest.splitn(2, ':');
            let f = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| MpError::Config(format!("invalid ext geoip spec: {spec}")))?;
            let t = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| MpError::Config(format!("invalid ext geoip spec: {spec}")))?;
            (f, t)
        } else {
            return Err(MpError::Config(format!(
                "unsupported geoip specification: {spec}"
            )));
        };

        // Try loading from file/cache first; fall back to built-in `geoip:private`.
        match self.get_or_load_geoip_file(file) {
            Ok(list) => {
                if let Some(entry) = list
                    .entry
                    .iter()
                    .find(|e| e.country_code.eq_ignore_ascii_case(tag))
                {
                    let nets = entry
                        .cidr
                        .iter()
                        .filter_map(Cidr::to_ip_net)
                        .collect::<Vec<_>>();
                    return Ok(nets);
                }
                if file == "geoip.dat" && tag.eq_ignore_ascii_case("private") {
                    return Ok(private_ip_cidrs());
                }
                Err(MpError::Config(format!(
                    "geoip tag '{tag}' not found in '{file}'"
                )))
            }
            Err(err) => {
                if file == "geoip.dat" && tag.eq_ignore_ascii_case("private") {
                    return Ok(private_ip_cidrs());
                }
                Err(err)
            }
        }
    }

    /// Load `Domain` entries for a GeoSite rule specification:
    /// - `"geosite:<tag>"`
    /// - `"geosite:<tag>@<attr>"` (supports multiple `@attr` and `@!attr` filters)
    /// - `"ext:<file.dat>:<tag>"` and `"ext:<file.dat>:<tag>@<attr>"`
    pub fn load_geosite(&mut self, spec: &str) -> Result<Vec<Domain>> {
        let (file, tag_with_attrs) = if let Some(rest) = spec.strip_prefix("geosite:") {
            ("geosite.dat", rest)
        } else if let Some(rest) = spec.strip_prefix("ext:") {
            let mut parts = rest.splitn(2, ':');
            let f = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| MpError::Config(format!("invalid ext geosite spec: {spec}")))?;
            let t = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| MpError::Config(format!("invalid ext geosite spec: {spec}")))?;
            (f, t)
        } else {
            return Err(MpError::Config(format!(
                "unsupported geosite specification: {spec}"
            )));
        };

        let mut segments = tag_with_attrs.split('@');
        let tag = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MpError::Config(format!("empty geosite tag in spec: {spec}")))?;
        let attrs: Vec<&str> = segments.filter(|s| !s.is_empty()).collect();

        let list = self.get_or_load_geosite_file(file)?;
        let entry = list
            .entry
            .iter()
            .find(|e| e.country_code.eq_ignore_ascii_case(tag))
            .ok_or_else(|| MpError::Config(format!("geosite tag '{tag}' not found in '{file}'")))?;

        let filtered = entry
            .domain
            .iter()
            .filter(|d| attrs.iter().all(|attr| d.matches_attribute(attr)))
            .cloned()
            .collect();
        Ok(filtered)
    }

    /// Load a `geoip.dat` directly from disk path.
    pub fn load_geoip_file(path: impl AsRef<Path>) -> Result<GeoIpList> {
        let bytes = std::fs::read(path.as_ref()).map_err(|e| {
            MpError::Config(format!("failed to read '{}': {e}", path.as_ref().display()))
        })?;
        decode_geoip_list(&bytes)
    }

    /// Load a `geosite.dat` directly from disk path.
    pub fn load_geosite_file(path: impl AsRef<Path>) -> Result<GeoSiteList> {
        let bytes = std::fs::read(path.as_ref()).map_err(|e| {
            MpError::Config(format!("failed to read '{}': {e}", path.as_ref().display()))
        })?;
        decode_geosite_list(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_protobuf_roundtrip_and_match() {
        let list = GeoIpList {
            entry: vec![GeoIp {
                country_code: "CN".to_string(),
                cidr: vec![
                    Cidr::from_ip_net("114.114.114.0/24".parse().unwrap()),
                    Cidr::from_ip_net("2400:3200::/32".parse().unwrap()),
                ],
                reverse_match: false,
            }],
        };

        let encoded = list.encode_to_vec();
        let decoded = decode_geoip_list(&encoded).expect("decode geoip");
        assert_eq!(decoded, list);

        let mut loader = GeoDataLoader::default();
        loader.insert_geoip_list("geoip.dat", decoded);

        let cn_nets = loader.load_geoip("geoip:cn").expect("load geoip:cn");
        assert!(match_ip_cidrs("114.114.114.114".parse().unwrap(), &cn_nets));
        assert!(match_ip_cidrs("2400:3200::1".parse().unwrap(), &cn_nets));
        assert!(!match_ip_cidrs("8.8.8.8".parse().unwrap(), &cn_nets));

        // Built-in geoip:private
        let private_nets = loader.load_geoip("geoip:private").expect("geoip:private");
        assert!(match_ip_cidrs(
            "192.168.1.1".parse().unwrap(),
            &private_nets
        ));
        assert!(match_ip_cidrs("10.0.0.5".parse().unwrap(), &private_nets));
        assert!(match_ip_cidrs("127.0.0.1".parse().unwrap(), &private_nets));
        assert!(match_ip_cidrs("::1".parse().unwrap(), &private_nets));
        assert!(match_ip_cidrs("fc00::1".parse().unwrap(), &private_nets));
        assert!(!match_ip_cidrs("1.1.1.1".parse().unwrap(), &private_nets));
    }

    #[test]
    fn geosite_protobuf_roundtrip_and_attribute_filtering() {
        let list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "GOOGLE".to_string(),
                domain: vec![
                    Domain {
                        r#type: DomainType::RootDomain as i32,
                        value: "google.com".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::Full as i32,
                        value: "dl.google.com".to_string(),
                        attribute: vec![DomainAttribute {
                            key: "cn".to_string(),
                            typed_value: Some(AttributeValue::BoolValue(true)),
                        }],
                    },
                    Domain {
                        r#type: DomainType::Plain as i32,
                        value: "googleapis".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::Regex as i32,
                        value: r"^ytimg-\d+\.example\.net$".to_string(),
                        attribute: vec![DomainAttribute {
                            key: "ads".to_string(),
                            typed_value: Some(AttributeValue::BoolValue(true)),
                        }],
                    },
                ],
            }],
        };

        let encoded = list.encode_to_vec();
        let decoded = decode_geosite_list(&encoded).expect("decode geosite");
        assert_eq!(decoded, list);

        let mut loader = GeoDataLoader::default();
        loader.insert_geosite_list("geosite.dat", decoded);

        let all = loader.load_geosite("geosite:google").expect("all google");
        assert!(match_domains("www.google.com", &all));
        assert!(match_domains("google.com", &all));
        assert!(!match_domains("notgoogle.com", &all));
        assert!(match_domains("storage.googleapis.com", &all));
        assert!(match_domains("ytimg-42.example.net", &all));

        let cn_only = loader.load_geosite("geosite:google@cn").expect("google@cn");
        assert_eq!(cn_only.len(), 1);
        assert!(match_domains("dl.google.com", &cn_only));
        assert!(!match_domains("www.google.com", &cn_only));

        let non_ads = loader
            .load_geosite("geosite:google@!ads")
            .expect("google@!ads");
        assert_eq!(non_ads.len(), 3);
        assert!(!match_domains("ytimg-42.example.net", &non_ads));
    }

    #[test]
    fn ext_dat_file_loading_from_disk() {
        let dir = std::env::temp_dir().join("mp_config_geodata_test");
        let _ = std::fs::create_dir_all(&dir);
        let geoip_path = dir.join("custom_geoip.dat");
        let geosite_path = dir.join("custom_geosite.dat");

        let ip_list = GeoIpList {
            entry: vec![GeoIp {
                country_code: "IR".to_string(),
                cidr: vec![Cidr::from_ip_net("5.160.0.0/16".parse().unwrap())],
                reverse_match: false,
            }],
        };
        std::fs::write(&geoip_path, ip_list.encode_to_vec()).unwrap();

        let site_list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "IR".to_string(),
                domain: vec![Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "ir".to_string(),
                    attribute: vec![],
                }],
            }],
        };
        std::fs::write(&geosite_path, site_list.encode_to_vec()).unwrap();

        let mut loader = GeoDataLoader::new([&dir]);
        let ir_ips = loader.load_geoip("ext:custom_geoip.dat:ir").unwrap();
        assert!(match_ip_cidrs("5.160.1.2".parse().unwrap(), &ir_ips));

        let ir_sites = loader.load_geosite("ext:custom_geosite.dat:ir").unwrap();
        assert!(match_domains("example.ir", &ir_sites));
        assert!(!match_domains("example.com", &ir_sites));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

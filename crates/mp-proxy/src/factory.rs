//! Unified protocol handler factory:
//! - `build_inbound(cfg, dns) -> Result<Arc<dyn InboundHandler>>`
//! - `build_outbound(cfg, dns, dispatcher) -> Result<Arc<dyn OutboundHandler>>`

use std::sync::Arc;

use mp_common::{Dispatcher, DnsResolver, InboundHandler, MpError, OutboundHandler, Result};
use mp_config::schema::{InboundConfig, OutboundConfig};

use crate::blackhole::BlackholeOutbound;
use crate::dns::DnsOutbound;
use crate::dokodemo::DokodemoInbound;
use crate::freedom::FreedomOutbound;
use crate::http::{HttpInbound, HttpOutbound};
use crate::hysteria::{HysteriaInbound, HysteriaOutbound};
use crate::loopback::LoopbackOutbound;
use crate::masque::MasqueOutbound;
use crate::shadowsocks::{ShadowsocksInbound, ShadowsocksOutbound};
use crate::shadowsocks_2022::{Shadowsocks2022Inbound, Shadowsocks2022Outbound};
use crate::socks::{SocksInbound, SocksOutbound};
use crate::trojan::{TrojanInbound, TrojanOutbound};
use crate::tun::TunInbound;
use crate::vless::{VlessInbound, VlessOutbound};
use crate::vmess::{VmessInbound, VmessOutbound};
use crate::wireguard::WireGuardOutbound;

fn is_ss2022_method(settings: &serde_json::Value) -> bool {
    if let Some(m) = settings.get("method").and_then(|v| v.as_str()) {
        if m.to_ascii_lowercase().starts_with("2022-blake3-") {
            return true;
        }
    }
    if let Some(servers) = settings.get("servers").and_then(|v| v.as_array()) {
        if let Some(m) = servers
            .first()
            .and_then(|s| s.get("method"))
            .and_then(|v| v.as_str())
        {
            if m.to_ascii_lowercase().starts_with("2022-blake3-") {
                return true;
            }
        }
    }
    false
}

/// Construct an `InboundHandler` from an Xray-compatible `InboundConfig`.
pub fn build_inbound(
    cfg: &InboundConfig,
    _dns: Option<Arc<dyn DnsResolver>>,
) -> Result<Arc<dyn InboundHandler>> {
    match cfg.protocol.trim().to_ascii_lowercase().as_str() {
        "vless" => Ok(Arc::new(VlessInbound::from_config(cfg)?)),
        "vmess" => Ok(Arc::new(VmessInbound::from_config(cfg)?)),
        "trojan" => Ok(Arc::new(TrojanInbound::from_config(cfg)?)),
        "shadowsocks" => {
            if is_ss2022_method(&cfg.settings) {
                Ok(Arc::new(Shadowsocks2022Inbound::from_config(cfg)?))
            } else {
                Ok(Arc::new(ShadowsocksInbound::from_config(cfg)?))
            }
        }
        "shadowsocks-2022" | "shadowsocks_2022" => {
            Ok(Arc::new(Shadowsocks2022Inbound::from_config(cfg)?))
        }
        "socks" | "socks5" | "socks4" => Ok(Arc::new(SocksInbound::from_config(cfg)?)),
        "http" => Ok(Arc::new(HttpInbound::from_config(cfg)?)),
        "dokodemo-door" | "dokodemo" => Ok(Arc::new(DokodemoInbound::from_config(cfg)?)),
        "hysteria" | "hysteria2" => Ok(Arc::new(HysteriaInbound::from_config(cfg)?)),
        "tun" => Ok(Arc::new(TunInbound::from_config(cfg)?)),
        other => Err(MpError::Unsupported(format!(
            "unsupported inbound protocol: '{other}'"
        ))),
    }
}

/// Construct an `OutboundHandler` from an Xray-compatible `OutboundConfig`.
pub fn build_outbound(
    cfg: &OutboundConfig,
    dns: Option<Arc<dyn DnsResolver>>,
    dispatcher: Option<Arc<dyn Dispatcher>>,
) -> Result<Arc<dyn OutboundHandler>> {
    match cfg.protocol.trim().to_ascii_lowercase().as_str() {
        "vless" => Ok(Arc::new(VlessOutbound::from_config(cfg)?)),
        "vmess" => Ok(Arc::new(VmessOutbound::from_config(cfg)?)),
        "trojan" => Ok(Arc::new(TrojanOutbound::from_config(cfg)?)),
        "shadowsocks" => {
            if is_ss2022_method(&cfg.settings) {
                Ok(Arc::new(Shadowsocks2022Outbound::from_config(cfg)?))
            } else {
                Ok(Arc::new(ShadowsocksOutbound::from_config(cfg)?))
            }
        }
        "shadowsocks-2022" | "shadowsocks_2022" => {
            Ok(Arc::new(Shadowsocks2022Outbound::from_config(cfg)?))
        }
        "socks" | "socks5" => Ok(Arc::new(SocksOutbound::from_config(cfg)?)),
        "http" => Ok(Arc::new(HttpOutbound::from_config(cfg)?)),
        "freedom" => Ok(Arc::new(FreedomOutbound::from_config(cfg, dns)?)),
        "blackhole" => Ok(Arc::new(BlackholeOutbound::from_config(cfg)?)),
        "dns" => Ok(Arc::new(DnsOutbound::from_config(cfg, dns)?)),
        "loopback" => Ok(Arc::new(LoopbackOutbound::from_config(cfg, dispatcher)?)),
        "wireguard" => Ok(Arc::new(WireGuardOutbound::from_config(cfg)?)),
        "hysteria" | "hysteria2" => Ok(Arc::new(HysteriaOutbound::from_config(cfg)?)),
        "masque" => Ok(Arc::new(MasqueOutbound::from_config(cfg)?)),
        other => Err(MpError::Unsupported(format!(
            "unsupported outbound protocol: '{other}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use mp_config::schema::PortSpec;

    #[test]
    fn factory_builds_all_inbound_and_outbound_protocols() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let key16 = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
        let key32 = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);

        let inbounds = vec![
            InboundConfig {
                protocol: "vless".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"clients": [{"id": uuid}]}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "vmess".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"clients": [{"id": uuid}]}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "trojan".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"clients": [{"password": "p"}]}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "shadowsocks".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"method": "aes-256-gcm", "password": "p"}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "shadowsocks".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"method": "2022-blake3-aes-128-gcm", "password": key16}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "socks".into(),
                port: Some(PortSpec::Single(0)),
                ..Default::default()
            },
            InboundConfig {
                protocol: "http".into(),
                port: Some(PortSpec::Single(0)),
                ..Default::default()
            },
            InboundConfig {
                protocol: "dokodemo-door".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"address": "127.0.0.1", "port": 80}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "hysteria".into(),
                port: Some(PortSpec::Single(0)),
                settings: serde_json::json!({"auth": "secret"}),
                ..Default::default()
            },
            InboundConfig {
                protocol: "tun".into(),
                ..Default::default()
            },
        ];

        for cfg in &inbounds {
            let h = build_inbound(cfg, None).unwrap();
            assert!(!h.protocol().is_empty());
        }

        let outbounds = vec![
            OutboundConfig {
                protocol: "vless".into(),
                settings: serde_json::json!({"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": uuid}]}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "vmess".into(),
                settings: serde_json::json!({"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": uuid}]}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "trojan".into(),
                settings: serde_json::json!({"servers": [{"address": "127.0.0.1", "port": 443, "password": "p"}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "shadowsocks".into(),
                settings: serde_json::json!({"servers": [{"address": "127.0.0.1", "port": 443, "method": "aes-256-gcm", "password": "p"}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "shadowsocks".into(),
                settings: serde_json::json!({"servers": [{"address": "127.0.0.1", "port": 443, "method": "2022-blake3-aes-128-gcm", "password": key16}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "socks".into(),
                settings: serde_json::json!({"servers": [{"address": "127.0.0.1", "port": 1080}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "http".into(),
                settings: serde_json::json!({"servers": [{"address": "127.0.0.1", "port": 8080}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "freedom".into(),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "blackhole".into(),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "dns".into(),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "loopback".into(),
                settings: serde_json::json!({"inboundTag": "in"}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "wireguard".into(),
                settings: serde_json::json!({"secretKey": key32, "peers": [{"publicKey": key32, "endpoint": "127.0.0.1:51820"}]}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "hysteria".into(),
                settings: serde_json::json!({"address": "127.0.0.1", "port": 443, "auth": "secret"}),
                ..Default::default()
            },
            OutboundConfig {
                protocol: "masque".into(),
                settings: serde_json::json!({"endpoint": "127.0.0.1:443"}),
                ..Default::default()
            },
        ];

        for cfg in &outbounds {
            let h = build_outbound(cfg, None, None).unwrap();
            assert!(!h.protocol().is_empty());
        }
    }
}

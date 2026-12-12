//! `mp-proxy` — Complete Xray-core inbound & outbound proxy protocol suite for MelodyPass.
//!
//! Includes VLESS v0 (+ XTLS Vision & native encryption), VMess AEAD, Trojan,
//! Classic Shadowsocks AEAD, Shadowsocks 2022 (SIP022 + multi-user EIH),
//! SOCKS4/4a/5, HTTP CONNECT & plain HTTP, Dokodemo-door, Freedom (+ TLS fragment & UDP noises),
//! Blackhole, DNS, Loopback, WireGuard (`Noise_IKpsk2`), Hysteria2, TUN, and MASQUE.

pub mod blackhole;
pub mod dns;
pub mod dokodemo;
pub mod factory;
pub mod freedom;
pub mod http;
pub mod hysteria;
pub mod loopback;
pub mod masque;
pub mod shadowsocks;
pub mod shadowsocks_2022;
pub mod socks;
pub mod trojan;
pub mod tun;
pub mod util;
pub mod vless;
pub mod vmess;
pub mod wireguard;

pub use factory::{build_inbound, build_outbound};

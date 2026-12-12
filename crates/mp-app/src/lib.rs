//! `mp-app`: Core application services for MelodyPass (Xray-core rewrite in Rust).
//!
//! Includes traffic sniffing, routing, pure-Rust DNS & FakeDNS, connection dispatching,
//! policy management, health observatory, reverse proxy, metrics & commander API, and logging.

pub mod dispatcher;
pub mod dns;
pub mod log;
pub mod observatory;
pub mod policy;
pub mod reverse;
pub mod router;
pub mod sniffer;
pub mod stats_api;

pub use dispatcher::{CountingStream, DefaultDispatcher, OutboundRegistry};
pub use dns::{
    decode_dns_response, encode_dns_query, DnsClient, DnsResponse, FakeDnsEngine, QTYPE_A,
    QTYPE_AAAA, QTYPE_CNAME,
};
pub use log::{init_logging, parse_log_level};
pub use observatory::{BurstObservatory, Observatory, OutboundStatus};
pub use policy::{EffectiveLevelPolicy, PolicyManager};
pub use reverse::{Bridge, Portal, ReverseManager};
pub use router::{Balancer, BalancerStrategy, DomainMatcher, IpMatcher, Router};
pub use sniffer::{
    parse_tls_client_hello_handshake, sniff_bittorrent, sniff_bytes, sniff_http, sniff_quic,
    sniff_tls, SniffResult, Sniffer,
};
pub use stats_api::{CommanderApi, MetricsServer};

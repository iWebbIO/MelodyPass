pub mod crypto;
pub mod error;
pub mod mux;
pub mod net;
pub mod session;
pub mod uuid;

pub use error::{MpError, Result};
pub use net::{
    Address, BoxedStream, Destination, Network, PortList, PortRange, ProxyStream, UdpPacket,
};
pub use session::{
    ContentMeta, Dispatcher, DnsResolver, InboundHandler, InboundMeta, OutboundHandler,
    OutboundMeta, Session, SniffingMeta, StatsRegistry, User,
};
pub use uuid::XrayUuid;

/// MelodyPass / Xray-core compatible version metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const XRAY_COMPAT_VERSION: &str = "25.12.8";

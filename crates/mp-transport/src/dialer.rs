//! Unified `TransportDialer` orchestrating socket options, Finalmask, TLS/REALITY security,
//! and all Xray transport layers (`tcp`/`raw`, `ws`, `grpc`, `httpupgrade`, `xhttp`, `kcp`, `hysteria`).

use mp_common::{BoxedStream, Destination, MpError, Result};
use mp_config::schema::{StreamSettings, XhttpConfig};

use crate::finalmask::FinalmaskPipeline;
use crate::grpc::connect_grpc;
use crate::httpupgrade::connect_httpupgrade;
use crate::hysteria::connect_hysteria;
use crate::kcp::connect_kcp;
use crate::reality::connect_reality;
use crate::sockopt::{dial_tcp, resolve_destination};
use crate::tcp::wrap_tcp_client;
use crate::tls::connect_tls;
use crate::ws::connect_ws;
use crate::xhttp::connect_xhttp;

/// Unified outbound transport dialer.
pub struct TransportDialer;

impl TransportDialer {
    /// Dial `dest` applying the full `stream_settings` stack (sockopt, finalmask, security, transport).
    pub async fn dial(
        dest: &Destination,
        stream_settings: Option<&StreamSettings>,
        send_through: Option<&str>,
    ) -> Result<BoxedStream> {
        let default_settings = StreamSettings::default();
        let settings = stream_settings.unwrap_or(&default_settings);
        let network = settings.canonical_network();
        let sockopt = settings.sockopt.as_ref();

        // 1. UDP-based transports (mKCP, Hysteria2)
        match network {
            "kcp" => {
                let addrs = resolve_destination(dest).await?;
                let kcp_cfg = settings.kcp_settings.clone().unwrap_or_default();
                return connect_kcp(addrs[0], &kcp_cfg, sockopt).await;
            }
            "hysteria" => {
                let addrs = resolve_destination(dest).await?;
                let hy_cfg = settings.hysteria_settings.clone().unwrap_or_default();
                return connect_hysteria(addrs[0], &hy_cfg, sockopt).await;
            }
            _ => {}
        }

        // 2. TCP base connection with sockopt + Happy Eyeballs
        let tcp_stream = dial_tcp(dest, sockopt, send_through).await?;
        let mut stream: BoxedStream = Box::new(tcp_stream);

        // 3. Optional TCP Finalmask pipeline
        let finalmask = FinalmaskPipeline::from_json(settings.finalmask.as_ref())?;
        if !finalmask.tcp_stages.is_empty() {
            stream = finalmask.wrap_stream(stream);
        }

        // Determine default ALPN required by upper transport
        let default_alpn: &[&str] = match network {
            "grpc" | "xhttp" => &["h2"],
            "ws" | "httpupgrade" => &["http/1.1"],
            _ => &[],
        };
        let fallback_host = dest.address.to_string();

        // 4. Security layer (none / tls / reality)
        match settings.security.to_ascii_lowercase().as_str() {
            "" | "none" => {}
            "tls" => {
                let tls_cfg = settings.tls_settings.clone().unwrap_or_default();
                stream = connect_tls(stream, &tls_cfg, &fallback_host, default_alpn).await?;
            }
            "reality" => {
                let reality_cfg = settings.reality_settings.as_ref().ok_or_else(|| {
                    MpError::Config("security='reality' requires realitySettings".into())
                })?;
                stream = connect_reality(stream, reality_cfg, &fallback_host, default_alpn).await?;
            }
            other => {
                return Err(MpError::Unsupported(format!(
                    "unsupported stream security: '{other}'"
                )));
            }
        }

        // 5. Transport framing layer
        match network {
            "tcp" => wrap_tcp_client(stream, settings.effective_tcp_settings()).await,
            "ws" => {
                let ws_cfg = settings.ws_settings.clone().unwrap_or_default();
                connect_ws(stream, &ws_cfg, &fallback_host).await
            }
            "grpc" => {
                let grpc_cfg = settings.grpc_settings.clone().unwrap_or_default();
                connect_grpc(stream, &grpc_cfg, &fallback_host).await
            }
            "httpupgrade" => {
                let hu_cfg = settings.httpupgrade_settings.clone().unwrap_or_default();
                connect_httpupgrade(stream, &hu_cfg, &fallback_host).await
            }
            "xhttp" => {
                let xhttp_cfg = settings
                    .effective_xhttp_settings()
                    .cloned()
                    .unwrap_or_else(XhttpConfig::default);
                connect_xhttp(stream, &xhttp_cfg, &fallback_host).await
            }
            other => Err(MpError::Unsupported(format!(
                "unsupported transport network: '{other}'"
            ))),
        }
    }
}

/// Convenience free function delegating to `TransportDialer::dial`.
pub async fn dial_stream(
    dest: &Destination,
    stream_settings: Option<&StreamSettings>,
    send_through: Option<&str>,
) -> Result<BoxedStream> {
    TransportDialer::dial(dest, stream_settings, send_through).await
}

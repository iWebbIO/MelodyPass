//! Unified `TransportListener` accepting inbound connections across all Xray transports
//! (`tcp`/`raw`, `ws`, `grpc`, `httpupgrade`, `xhttp`, `kcp`, `hysteria`) and security layers
//! (`none`, `tls`, `reality` with automatic background fallback forwarding).

use std::net::SocketAddr;
use std::sync::Arc;

use mp_common::crypto::AntiReplayFilter;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::{StreamSettings, XhttpConfig};
use tokio::sync::{mpsc, Mutex};
use tracing::debug;

use crate::finalmask::FinalmaskPipeline;
use crate::grpc::accept_grpc;
use crate::httpupgrade::accept_httpupgrade;
use crate::hysteria::HysteriaListener;
use crate::kcp::KcpListener;
use crate::reality::{accept_reality, RealityAcceptOutcome};
use crate::sockopt::bind_tcp_listener;
use crate::tcp::wrap_tcp_server;
use crate::tls::{accept_tls_with_config, build_server_config};
use crate::ws::accept_ws;
use crate::xhttp::accept_xhttp;

/// Unified inbound transport listener.
pub struct TransportListener {
    local_addr: SocketAddr,
    accept_rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
    _task: tokio::task::JoinHandle<()>,
}

impl TransportListener {
    /// Bind a listener on `addr` using the configured `StreamSettings`.
    pub async fn bind(addr: SocketAddr, stream_settings: Option<StreamSettings>) -> Result<Self> {
        let settings = stream_settings.unwrap_or_default();
        let network = settings.canonical_network().to_string();
        let sockopt = settings.sockopt.as_ref();

        // 1. UDP-based listeners
        if network == "kcp" {
            let kcp_cfg = settings.kcp_settings.clone().unwrap_or_default();
            let kcp_listener = KcpListener::bind(addr, kcp_cfg, sockopt).await?;
            let local_addr = kcp_listener.local_addr()?;
            let (tx, rx) = mpsc::channel(128);
            let task = tokio::spawn(async move {
                while let Ok(item) = kcp_listener.accept().await {
                    if tx.send(item).await.is_err() {
                        break;
                    }
                }
            });
            return Ok(Self {
                local_addr,
                accept_rx: Mutex::new(rx),
                _task: task,
            });
        }

        if network == "hysteria" {
            let hy_cfg = settings.hysteria_settings.clone().unwrap_or_default();
            let hy_listener = HysteriaListener::bind(addr, hy_cfg, sockopt).await?;
            let local_addr = hy_listener.local_addr()?;
            let (tx, rx) = mpsc::channel(128);
            let task = tokio::spawn(async move {
                while let Ok(item) = hy_listener.accept().await {
                    if tx.send(item).await.is_err() {
                        break;
                    }
                }
            });
            return Ok(Self {
                local_addr,
                accept_rx: Mutex::new(rx),
                _task: task,
            });
        }

        // 2. TCP-based listeners
        let tcp_listener = bind_tcp_listener(addr, sockopt)?;
        let local_addr = tcp_listener.local_addr()?;

        let default_alpn: Vec<&'static str> = match network.as_str() {
            "grpc" | "xhttp" => vec!["h2"],
            "ws" | "httpupgrade" => vec!["http/1.1"],
            _ => vec![],
        };

        // Pre-build TLS ServerConfig once so ephemeral self-signed certs stay consistent across accepts
        let prebuilt_tls = if settings.security.eq_ignore_ascii_case("tls") {
            let tls_cfg = settings.tls_settings.clone().unwrap_or_default();
            Some(build_server_config(&tls_cfg, &default_alpn)?)
        } else {
            None
        };

        // Validate REALITY config early if selected
        if settings.security.eq_ignore_ascii_case("reality") && settings.reality_settings.is_none()
        {
            return Err(MpError::Config(
                "security='reality' requires realitySettings".into(),
            ));
        }

        // Validate finalmask config early
        let _ = FinalmaskPipeline::from_json(settings.finalmask.as_ref())?;

        let settings = Arc::new(settings);
        let anti_replay = Arc::new(AntiReplayFilter::new(8192));
        let (tx, rx) = mpsc::channel::<(BoxedStream, SocketAddr)>(128);

        let task = tokio::spawn(async move {
            loop {
                let (tcp_stream, peer) = match tcp_listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!("TCP accept error on {local_addr}: {e}");
                        continue;
                    }
                };
                let settings_c = settings.clone();
                let tls_c = prebuilt_tls.clone();
                let replay_c = anti_replay.clone();
                let tx_c = tx.clone();
                let alpn_c = default_alpn.clone();

                // Run per-connection handshake concurrently so slow/fallback clients never block accept()
                tokio::spawn(async move {
                    match upgrade_inbound_stream(
                        Box::new(tcp_stream),
                        &settings_c,
                        tls_c,
                        &alpn_c,
                        &replay_c,
                    )
                    .await
                    {
                        Ok(Some(stream)) => {
                            let _ = tx_c.send((stream, peer)).await;
                        }
                        Ok(None) => {
                            // Handled transparently (e.g. REALITY fallback forwarded to dest)
                        }
                        Err(e) => {
                            debug!("inbound transport handshake failed from {peer}: {e}");
                        }
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            accept_rx: Mutex::new(rx),
            _task: task,
        })
    }

    /// Return the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    /// Accept the next fully-handshaked inbound stream and its peer address.
    pub async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(MpError::Closed)
    }
}

async fn upgrade_inbound_stream(
    mut stream: BoxedStream,
    settings: &StreamSettings,
    prebuilt_tls: Option<Arc<rustls::ServerConfig>>,
    default_alpn: &[&str],
    anti_replay: &AntiReplayFilter,
) -> Result<Option<BoxedStream>> {
    // 1. Optional TCP Finalmask pipeline
    let finalmask = FinalmaskPipeline::from_json(settings.finalmask.as_ref())?;
    if !finalmask.tcp_stages.is_empty() {
        stream = finalmask.wrap_stream(stream);
    }

    // 2. Security layer
    match settings.security.to_ascii_lowercase().as_str() {
        "" | "none" => {}
        "tls" => {
            let cfg = prebuilt_tls
                .ok_or_else(|| MpError::Config("missing prebuilt TLS server config".into()))?;
            stream = accept_tls_with_config(stream, cfg).await?;
        }
        "reality" => {
            let reality_cfg = settings.reality_settings.as_ref().ok_or_else(|| {
                MpError::Config("security='reality' requires realitySettings".into())
            })?;
            match accept_reality(stream, reality_cfg, default_alpn, Some(anti_replay)).await? {
                RealityAcceptOutcome::Authenticated(s) => {
                    stream = s;
                }
                RealityAcceptOutcome::FallbackForwarded => {
                    return Ok(None);
                }
            }
        }
        other => {
            return Err(MpError::Unsupported(format!(
                "unsupported stream security: '{other}'"
            )));
        }
    }

    // 3. Transport framing layer
    let network = settings.canonical_network();
    let final_stream = match network {
        "tcp" => wrap_tcp_server(stream, settings.effective_tcp_settings()).await?,
        "ws" => {
            let ws_cfg = settings.ws_settings.clone().unwrap_or_default();
            accept_ws(stream, &ws_cfg).await?
        }
        "grpc" => {
            let grpc_cfg = settings.grpc_settings.clone().unwrap_or_default();
            accept_grpc(stream, &grpc_cfg).await?
        }
        "httpupgrade" => {
            let hu_cfg = settings.httpupgrade_settings.clone().unwrap_or_default();
            accept_httpupgrade(stream, &hu_cfg).await?
        }
        "xhttp" => {
            let xhttp_cfg = settings
                .effective_xhttp_settings()
                .cloned()
                .unwrap_or_else(XhttpConfig::default);
            accept_xhttp(stream, &xhttp_cfg).await?
        }
        other => {
            return Err(MpError::Unsupported(format!(
                "unsupported transport network: '{other}'"
            )));
        }
    };

    Ok(Some(final_stream))
}

/// Convenience free function delegating to `TransportListener::bind`.
pub async fn bind_listener(
    addr: SocketAddr,
    stream_settings: Option<StreamSettings>,
) -> Result<TransportListener> {
    TransportListener::bind(addr, stream_settings).await
}

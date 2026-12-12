//! `mp-transport` — Complete transport & security layer for MelodyPass.
//!
//! Provides unified dialing (`TransportDialer`, `dial_stream`) and listening
//! (`TransportListener`, `bind_listener`) across TCP/RAW (+ HTTP header obfuscation),
//! WebSocket, gRPC (HTTP/2 `Tun`/`TunMulti`), HTTPUpgrade, XHTTP/SplitHTTP, mKCP (+ all
//! Xray header obfuscators & seed AEAD), Hysteria2 (Salamander), Finalmask, TLS (`rustls`),
//! and pure-Rust XTLS REALITY.

pub mod dialer;
pub mod finalmask;
pub mod grpc;
pub mod httpupgrade;
pub mod hysteria;
pub mod kcp;
pub mod listener;
pub mod reality;
pub mod sockopt;
pub mod tcp;
pub mod tls;
pub mod ws;
pub mod xhttp;

pub use dialer::{dial_stream, TransportDialer};
pub use listener::{bind_listener, TransportListener};

#[cfg(test)]
mod integration_tests {
    use super::*;
    use mp_common::{Destination, Network};
    use mp_config::schema::{
        GrpcConfig, HttpUpgradeConfig, HysteriaTransportConfig, KcpConfig, RealityConfig,
        StreamSettings, StringOrU16, TcpConfig, TlsConfig, WsConfig, XhttpConfig,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn run_echo_roundtrip(server_settings: StreamSettings, client_settings: StreamSettings) {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), Some(server_settings))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _peer) = listener.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let dest = Destination::from_socket_addr(Network::Tcp, addr);
        let mut c = dial_stream(&dest, Some(&client_settings), None)
            .await
            .unwrap();
        let msg = b"melodypass-end-to-end-transport-echo";
        c.write_all(msg).await.unwrap();
        c.flush().await.unwrap();

        let mut resp = vec![0u8; msg.len()];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp.as_slice(), msg);
        let _ = c.shutdown().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn e2e_tls_tcp_loopback() {
        let server = StreamSettings {
            network: "tcp".to_string(),
            security: "tls".to_string(),
            tls_settings: Some(TlsConfig {
                server_name: Some("localhost".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let client = StreamSettings {
            network: "tcp".to_string(),
            security: "tls".to_string(),
            tls_settings: Some(TlsConfig {
                server_name: Some("localhost".to_string()),
                allow_insecure: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        run_echo_roundtrip(server, client).await;
    }

    #[tokio::test]
    async fn e2e_reality_auth_and_fallback_loopback() {
        // Fallback target server
        let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_listener.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            let (mut sock, _) = dest_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"INVALID_PROBE");
            sock.write_all(b"DEST_FALLBACK_REPLY").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (priv_key, pub_key) = reality::generate_keypair();
        let short_id = "1122334455667788".to_string();

        let server_settings = StreamSettings {
            network: "tcp".to_string(),
            security: "reality".to_string(),
            reality_settings: Some(RealityConfig {
                dest: Some(StringOrU16::Str(dest_addr.to_string())),
                server_names: vec!["www.example.com".to_string()],
                private_key: Some(priv_key),
                short_ids: vec![short_id.clone()],
                max_time_diff: 60_000,
                ..Default::default()
            }),
            ..Default::default()
        };
        let client_settings = StreamSettings {
            network: "tcp".to_string(),
            security: "reality".to_string(),
            reality_settings: Some(RealityConfig {
                server_name: Some("www.example.com".to_string()),
                public_key: Some(pub_key),
                short_id: Some(short_id),
                ..Default::default()
            }),
            ..Default::default()
        };

        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), Some(server_settings))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Invalid client gets seamlessly forwarded to dest server
        let mut bad_client = TcpStream::connect(addr).await.unwrap();
        bad_client.write_all(b"INVALID_PROBE").await.unwrap();
        bad_client.flush().await.unwrap();
        let mut fb_resp = Vec::new();
        bad_client.read_to_end(&mut fb_resp).await.unwrap();
        assert_eq!(fb_resp, b"DEST_FALLBACK_REPLY");
        dest_task.await.unwrap();

        // 2. Valid REALITY client authenticates and echoes normally
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let dest = Destination::from_socket_addr(Network::Tcp, addr);
        let mut good_client = dial_stream(&dest, Some(&client_settings), None)
            .await
            .unwrap();
        good_client.write_all(b"REALITY_VALID_MSG").await.unwrap();
        good_client.flush().await.unwrap();
        let mut resp = [0u8; 17];
        good_client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"REALITY_VALID_MSG");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn e2e_tcp_http_obfs_loopback() {
        let tcp_cfg = TcpConfig {
            accept_proxy_protocol: false,
            header: Some(serde_json::json!({ "type": "http" })),
        };
        let settings = StreamSettings {
            network: "tcp".to_string(),
            security: "none".to_string(),
            tcp_settings: Some(tcp_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }

    #[tokio::test]
    async fn e2e_ws_loopback() {
        let ws_cfg = WsConfig {
            path: Some("/vless-ws".to_string()),
            host: Some("ws.local".to_string()),
            ..Default::default()
        };
        let settings = StreamSettings {
            network: "ws".to_string(),
            security: "none".to_string(),
            ws_settings: Some(ws_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }

    #[tokio::test]
    async fn e2e_grpc_tun_loopback() {
        let grpc_cfg = GrpcConfig {
            service_name: Some("GunService".to_string()),
            authority: Some("grpc.local".to_string()),
            ..Default::default()
        };
        let settings = StreamSettings {
            network: "grpc".to_string(),
            security: "none".to_string(),
            grpc_settings: Some(grpc_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }

    #[tokio::test]
    async fn e2e_httpupgrade_loopback() {
        let hu_cfg = HttpUpgradeConfig {
            path: Some("/hu".to_string()),
            host: Some("hu.local".to_string()),
            ..Default::default()
        };
        let settings = StreamSettings {
            network: "httpupgrade".to_string(),
            security: "none".to_string(),
            httpupgrade_settings: Some(hu_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }

    #[tokio::test]
    async fn e2e_xhttp_loopback() {
        let xhttp_cfg = XhttpConfig {
            path: Some("/xhttp".to_string()),
            host: Some("xhttp.local".to_string()),
            mode: Some("stream-one".to_string()),
            ..Default::default()
        };
        let settings = StreamSettings {
            network: "xhttp".to_string(),
            security: "none".to_string(),
            xhttp_settings: Some(xhttp_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }

    #[tokio::test]
    async fn e2e_mkcp_loopback() {
        let kcp_cfg = KcpConfig {
            mtu: Some(1350),
            tti: Some(15),
            congestion: false,
            header: Some(serde_json::json!({ "type": "srtp" })),
            seed: Some("e2e-kcp-seed".to_string()),
            ..Default::default()
        };
        let settings = StreamSettings {
            network: "kcp".to_string(),
            security: "none".to_string(),
            kcp_settings: Some(kcp_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }

    #[tokio::test]
    async fn e2e_hysteria_loopback() {
        let hy_cfg = HysteriaTransportConfig {
            version: Some(2),
            auth: Some("hysteria2-secret-pass".to_string()),
            ..Default::default()
        };
        let settings = StreamSettings {
            network: "hysteria".to_string(),
            security: "none".to_string(),
            hysteria_settings: Some(hy_cfg),
            ..Default::default()
        };
        run_echo_roundtrip(settings.clone(), settings).await;
    }
}

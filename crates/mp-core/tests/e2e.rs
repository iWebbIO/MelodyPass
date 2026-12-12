//! End-to-end `Instance` integration tests spinning up real MelodyPass `Instance`s
//! from Xray-core JSON configs.

use std::net::SocketAddr;
use std::time::Duration;

use mp_config::{load_config_str, ConfigFormat};
use mp_core::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Allocate an available localhost TCP port for test configs.
async fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// Spawn a multi-connection local TCP echo server and return its bound address.
async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Connect through a SOCKS5 proxy (no-auth) to an IPv4 target.
async fn socks5_connect_ipv4(proxy_addr: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);

    let ipv4 = match target.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("expected IPv4 target"),
    };
    let port = target.port().to_be_bytes();
    // CONNECT request: VER=5, CMD=1, RSV=0, ATYP=1 (IPv4)
    let req = [
        0x05, 0x01, 0x00, 0x01, ipv4[0], ipv4[1], ipv4[2], ipv4[3], port[0], port[1],
    ];
    stream.write_all(&req).await.unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 0x05);
    assert_eq!(hdr[1], 0x00, "SOCKS5 CONNECT failed with code {}", hdr[1]);
    // Drain bound address + port
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.unwrap();
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected SOCKS5 atyp: {other}"),
    }
    stream
}

/// Wait briefly for a TCP listener to accept connections.
async fn wait_for_port(port: u16) {
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for _ in 0..40 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn e2e_socks5_router_freedom_echo() {
    let echo_addr = spawn_echo_server().await;
    let socks_port = pick_free_port().await;

    let json = format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [
                {{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": {socks_port},
                    "protocol": "socks",
                    "settings": {{ "auth": "noauth", "udp": false }}
                }}
            ],
            "outbounds": [
                {{
                    "tag": "direct",
                    "protocol": "freedom"
                }}
            ],
            "routing": {{
                "domainStrategy": "AsIs",
                "rules": [
                    {{
                        "type": "field",
                        "inboundTag": ["socks-in"],
                        "outboundTag": "direct"
                    }}
                ]
            }}
        }}"#
    );

    let cfg = load_config_str(&json, ConfigFormat::Json).unwrap();
    let instance = Instance::new(cfg).unwrap();
    instance.start().await.unwrap();
    wait_for_port(socks_port).await;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
    let mut client = socks5_connect_ipv4(proxy_addr, echo_addr).await;

    let payload = b"hello melodypass socks5 -> router -> freedom!";
    client.write_all(payload).await.unwrap();
    client.flush().await.unwrap();

    let mut reply = vec![0u8; payload.len()];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, payload);

    drop(client);
    instance.stop().await.unwrap();
    assert!(!instance.is_running());
}

#[tokio::test]
async fn e2e_full_vless_chain_with_stats() {
    let echo_addr = spawn_echo_server().await;
    let vless_port = pick_free_port().await;
    let socks_port = pick_free_port().await;
    let user_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";

    // Server instance: VLESS inbound -> Freedom outbound with stats enabled
    let server_json = format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "stats": {{}},
            "policy": {{
                "levels": {{
                    "0": {{
                        "statsUserUplink": true,
                        "statsUserDownlink": true
                    }}
                }},
                "system": {{
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }}
            }},
            "inbounds": [
                {{
                    "tag": "vless-in",
                    "listen": "127.0.0.1",
                    "port": {vless_port},
                    "protocol": "vless",
                    "settings": {{
                        "clients": [
                            {{
                                "id": "{user_uuid}",
                                "email": "alice@melodypass.local",
                                "level": 0
                            }}
                        ],
                        "decryption": "none"
                    }}
                }}
            ],
            "outbounds": [
                {{
                    "tag": "direct",
                    "protocol": "freedom"
                }}
            ]
        }}"#
    );

    // Client instance: SOCKS5 inbound -> VLESS outbound with stats enabled
    let client_json = format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "stats": {{}},
            "policy": {{
                "system": {{
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true
                }}
            }},
            "inbounds": [
                {{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": {socks_port},
                    "protocol": "socks",
                    "settings": {{ "auth": "noauth" }}
                }}
            ],
            "outbounds": [
                {{
                    "tag": "vless-out",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [
                            {{
                                "address": "127.0.0.1",
                                "port": {vless_port},
                                "users": [
                                    {{
                                        "id": "{user_uuid}",
                                        "encryption": "none"
                                    }}
                                ]
                            }}
                        ]
                    }}
                }}
            ]
        }}"#
    );

    let server_inst =
        Instance::new(load_config_str(&server_json, ConfigFormat::Json).unwrap()).unwrap();
    let client_inst =
        Instance::new(load_config_str(&client_json, ConfigFormat::Json).unwrap()).unwrap();

    server_inst.start().await.unwrap();
    client_inst.start().await.unwrap();
    wait_for_port(vless_port).await;
    wait_for_port(socks_port).await;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
    let mut sock = socks5_connect_ipv4(proxy_addr, echo_addr).await;

    let msg = b"end-to-end-vless-chain-payload-0123456789";
    sock.write_all(msg).await.unwrap();
    sock.flush().await.unwrap();

    let mut resp = vec![0u8; msg.len()];
    sock.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, msg);

    let _ = sock.shutdown().await;
    drop(sock);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Verify client-side stats
    let client_stats = client_inst.stats();
    let c_in_up = client_stats
        .get("inbound>>>socks-in>>>traffic>>>uplink")
        .unwrap_or(0);
    let c_in_down = client_stats
        .get("inbound>>>socks-in>>>traffic>>>downlink")
        .unwrap_or(0);
    let c_out_up = client_stats
        .get("outbound>>>vless-out>>>traffic>>>uplink")
        .unwrap_or(0);
    let c_out_down = client_stats
        .get("outbound>>>vless-out>>>traffic>>>downlink")
        .unwrap_or(0);

    assert!(
        c_in_up >= msg.len() as i64,
        "client inbound uplink = {c_in_up}"
    );
    assert!(
        c_in_down >= msg.len() as i64,
        "client inbound downlink = {c_in_down}"
    );
    assert!(
        c_out_up >= msg.len() as i64,
        "client outbound uplink = {c_out_up}"
    );
    assert!(
        c_out_down >= msg.len() as i64,
        "client outbound downlink = {c_out_down}"
    );

    // Verify server-side stats (inbound, outbound, and per-user)
    let server_stats = server_inst.stats();
    let s_in_up = server_stats
        .get("inbound>>>vless-in>>>traffic>>>uplink")
        .unwrap_or(0);
    let s_in_down = server_stats
        .get("inbound>>>vless-in>>>traffic>>>downlink")
        .unwrap_or(0);
    let s_user_up = server_stats
        .get("user>>>alice@melodypass.local>>>traffic>>>uplink")
        .unwrap_or(0);
    let s_user_down = server_stats
        .get("user>>>alice@melodypass.local>>>traffic>>>downlink")
        .unwrap_or(0);

    assert!(
        s_in_up >= msg.len() as i64,
        "server inbound uplink = {s_in_up}"
    );
    assert!(
        s_in_down >= msg.len() as i64,
        "server inbound downlink = {s_in_down}"
    );
    assert!(
        s_user_up >= msg.len() as i64,
        "server user uplink = {s_user_up}"
    );
    assert!(
        s_user_down >= msg.len() as i64,
        "server user downlink = {s_user_down}"
    );

    client_inst.stop().await.unwrap();
    server_inst.stop().await.unwrap();
}

#[tokio::test]
async fn e2e_routing_blackhole_vs_freedom_with_sniffing() {
    let echo_addr = spawn_echo_server().await;
    let socks_port = pick_free_port().await;

    // Sniff HTTP Host header on connections addressed to raw IP (127.0.0.1:<echo_addr>).
    // With routeOnly=true, routing uses the sniffed domain while dialing still connects
    // to 127.0.0.1:<echo_addr>.
    let json = format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [
                {{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": {socks_port},
                    "protocol": "socks",
                    "settings": {{ "auth": "noauth" }},
                    "sniffing": {{
                        "enabled": true,
                        "destOverride": ["http", "tls"],
                        "routeOnly": true
                    }}
                }}
            ],
            "outbounds": [
                {{
                    "tag": "direct",
                    "protocol": "freedom"
                }},
                {{
                    "tag": "block",
                    "protocol": "blackhole",
                    "settings": {{ "response": {{ "type": "none" }} }}
                }}
            ],
            "routing": {{
                "domainStrategy": "AsIs",
                "rules": [
                    {{
                        "type": "field",
                        "domain": ["domain:blocked.example.com"],
                        "outboundTag": "block"
                    }},
                    {{
                        "type": "field",
                        "domain": ["domain:allowed.example.com"],
                        "outboundTag": "direct"
                    }}
                ]
            }}
        }}"#
    );

    let cfg = load_config_str(&json, ConfigFormat::Json).unwrap();
    let instance = Instance::new(cfg).unwrap();
    instance.start().await.unwrap();
    wait_for_port(socks_port).await;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();

    // 1. Allowed domain: sniffed as HTTP Host: allowed.example.com -> routed to freedom -> echoed
    {
        let mut sock = socks5_connect_ipv4(proxy_addr, echo_addr).await;
        let http_req =
            b"GET /ok HTTP/1.1\r\nHost: allowed.example.com\r\nConnection: close\r\n\r\n";
        sock.write_all(http_req).await.unwrap();
        sock.flush().await.unwrap();

        let mut resp = vec![0u8; http_req.len()];
        sock.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, http_req);
    }

    // 2. Blocked domain: sniffed as HTTP Host: blocked.example.com -> routed to blackhole -> closed (EOF / 0 bytes)
    {
        let mut sock = socks5_connect_ipv4(proxy_addr, echo_addr).await;
        let http_req =
            b"GET /secret HTTP/1.1\r\nHost: ads.blocked.example.com\r\nConnection: close\r\n\r\n";
        sock.write_all(http_req).await.unwrap();
        sock.flush().await.unwrap();

        let mut buf = [0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect("blackhole should close connection promptly")
            .unwrap_or(0);
        assert_eq!(n, 0, "blocked domain must receive 0 bytes from blackhole");
    }

    instance.stop().await.unwrap();
}

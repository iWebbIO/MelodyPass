# MelodyPass

[![CI & Nightly Builds](https://github.com/iWebbIO/MelodyPass/actions/workflows/ci-nightly.yml/badge.svg)](https://github.com/iWebbIO/MelodyPass/actions/workflows/ci-nightly.yml)
[![Nightly Release](https://img.shields.io/github/v/release/iWebbIO/MelodyPass?include_prereleases&label=nightly)](https://github.com/iWebbIO/MelodyPass/releases/tag/nightly)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)

**MelodyPass** is a full Rust rewrite of [Xray-core](https://github.com/XTLS/Xray-core) engineered for memory safety, predictable low-latency async I/O, and complete protocol, transport, and configuration parity.

Built on `tokio` and `rustls`, MelodyPass compiles into a single self-contained binary (`melodypass`) with no garbage collector pauses and native support for Xray-compatible JSON, TOML, and YAML configurations.

## Workspace Architecture

MelodyPass is organized as a modular Cargo workspace of 7 crates:

| Crate | Responsibility |
| :--- | :--- |
| `mp-common` | Core network & addressing primitives, cryptography (AES-GCM, ChaCha20-Poly1305, BLAKE3, X25519, Ed25519, HKDF), UUID handling, session metadata, Mux.Cool multiplexing, and shared error types. |
| `mp-config` | Multi-format configuration parser and schema (JSON, TOML, YAML) with Xray-core compatibility, environment variable expansion, and validation. |
| `mp-transport` | Pluggable stream transports (RAW/TCP, WebSocket, gRPC, HTTPUpgrade, SplitHTTP/XHTTP, mKCP, Domain Socket) and security layers (TLS 1.2/1.3, REALITY, XTLS Vision). |
| `mp-proxy` | Inbound and outbound proxy protocol implementations including VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Freedom, Blackhole, Dokodemo-door, DNS, WireGuard, and Loopback. |
| `mp-app` | Application services: rule-based router (GeoIP/GeoSite, load balancers), built-in DNS engine (UDP, TCP, DoH, DoT, FakeDNS), traffic stats & policies, reverse proxy, observatory health checks, Commander API, and structured logging. |
| `mp-core` | Core runtime orchestrator, instance lifecycle management, inbound/outbound managers, connection dispatcher, and protocol sniffer (HTTP, TLS, QUIC, FakeDNS). |
| `mp-cli` | Command-line interface producing the `melodypass` binary for running the proxy, validating configs, generating keys/certificates/UUIDs, and querying runtime APIs. |

## Protocol & Transport Parity

### Proxy Protocols

| Protocol | Inbound | Outbound | Notes |
| :--- | :---: | :---: | :--- |
| **VLESS** | Yes | Yes | XTLS Vision (`xtls-rprx-vision`), fallbacks, Mux.Cool |
| **VMess** | Yes | Yes | AEAD (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`, `zero`) |
| **Trojan** | Yes | Yes | TLS/REALITY integration, fallbacks |
| **Shadowsocks** | Yes | Yes | AEAD & Shadowsocks 2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`) |
| **SOCKS (4/4a/5)** | Yes | Yes | TCP & UDP associate, optional username/password auth |
| **HTTP / HTTPS** | Yes | Yes | CONNECT tunneling and transparent HTTP proxying |
| **Freedom** | — | Yes | Direct outbound with domain strategy, fragmentation, and noise |
| **Blackhole** | — | Yes | Traffic sink with optional HTTP response |
| **Dokodemo-door** | Yes | — | Transparent proxy / port forwarding (`tproxy`, `redirect`) |
| **DNS** | — | Yes | Intercept and forward DNS traffic through the built-in DNS engine |
| **WireGuard** | — | Yes | Userspace WireGuard outbound tunnel |
| **Loopback** | — | Yes | Re-inject outbound traffic back into the router |

### Transports & Security Layers

| Layer | Support | Notes |
| :--- | :---: | :--- |
| **RAW (TCP)** | Yes | Optional HTTP header obfuscation, TCP Fast Open, sockopt tuning |
| **WebSocket (WS)** | Yes | Custom path, headers, early data (`?ed=`) |
| **gRPC** | Yes | HTTP/2 single-stream and multi-mode (`gun`), health checks |
| **HTTPUpgrade** | Yes | Zero-overhead HTTP/1.1 Upgrade transport |
| **SplitHTTP / XHTTP** | Yes | Packet-up / stream-up / stream-one HTTP/1.1 & HTTP/2 modes |
| **mKCP** | Yes | UDP-based low-latency transport with header obfuscation & seed |
| **Unix Domain Socket** | Yes | Abstract and filesystem sockets for local IPC |
| **TLS 1.2 / 1.3** | Yes | `rustls` with ALPN, SNI, custom certificates, and session resumption |
| **REALITY** | Yes | X25519 handshake stealth with `shortIds`, `dest`, and `serverNames` |
| **XTLS Vision** | Yes | Outer TLS-in-TLS traffic-shaping mitigation |

### Application & Core Features

| Feature | Support | Notes |
| :--- | :---: | :--- |
| **Routing Engine** | Yes | Domain, IP/CIDR, port, protocol, inbound tag, user, GeoIP & GeoSite rules |
| **Load Balancing** | Yes | Random, least-ping, and round-robin balancer strategies |
| **Protocol Sniffing** | Yes | HTTP, TLS SNI, QUIC, and FakeDNS destination override |
| **Built-in DNS** | Yes | UDP, TCP, DoH, DoT, FakeDNS, hosts mapping, and per-domain routing |
| **Policy & Stats** | Yes | Per-user/inbound/outbound uplink & downlink byte counters and timeouts |
| **Reverse Proxy** | Yes | Bridge & portal tunneling for NAT traversal |
| **Observatory** | Yes | Continuous and burst outbound latency/health probing |
| **Commander API** | Yes | Runtime stats, routing, and handler management |

## CLI Commands

```bash
# Run MelodyPass with a configuration file (JSON, TOML, or YAML)
melodypass run -c config.json

# Run with multiple configuration files or a config directory
melodypass run -d ./confdir

# Validate configuration without starting listeners
melodypass test -c config.json

# Print version and build metadata
melodypass version

# Generate a random UUIDv4 (or deterministic UUIDv5 from a string)
melodypass uuid
melodypass uuid -i "my-seed-string"

# Generate an X25519 keypair for REALITY
melodypass x25519

# Generate a WireGuard Curve25519 keypair
melodypass wg

# Generate a self-signed TLS certificate or inspect a remote TLS endpoint
melodypass tls cert --domain example.com
melodypass tls ping example.com

# Convert between config formats
melodypass convert -c config.toml
```

## Quick-Start Configuration

Save the following as `config.json` and run `melodypass run -c config.json`:

```json
{
  "log": {
    "loglevel": "info"
  },
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "socks",
      "settings": {
        "udp": true
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      }
    },
    {
      "tag": "http-in",
      "listen": "127.0.0.1",
      "port": 10809,
      "protocol": "http"
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "vnext": [
          {
            "address": "example.com",
            "port": 443,
            "users": [
              {
                "id": "00000000-0000-0000-0000-000000000000",
                "encryption": "none",
                "flow": "xtls-rprx-vision"
              }
            ]
          }
        ]
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "serverName": "www.example.com",
          "publicKey": "<YOUR_X25519_PUBLIC_KEY>",
          "shortId": "0123456789abcdef"
        }
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom"
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "ip": ["geoip:private"],
        "outboundTag": "direct"
      }
    ]
  }
}
```

## Installation

### Prebuilt Nightly Binaries

Download the latest rolling nightly build and verify its checksum using `SHA256SUMS.txt` from the [Nightly Releases](https://github.com/iWebbIO/MelodyPass/releases/tag/nightly) page:

- `melodypass-x86_64-unknown-linux-gnu.tar.gz` (Linux x86_64 glibc)
- `melodypass-x86_64-unknown-linux-musl.tar.gz` (Linux x86_64 static musl)
- `melodypass-aarch64-unknown-linux-gnu.tar.gz` (Linux ARM64 glibc)
- `melodypass-x86_64-apple-darwin.tar.gz` (macOS Intel)
- `melodypass-aarch64-apple-darwin.tar.gz` (macOS Apple Silicon)
- `melodypass-x86_64-pc-windows-msvc.zip` (Windows x86_64)

### Build from Source

Requires Rust `1.80` or newer:

```bash
git clone https://github.com/iWebbIO/MelodyPass.git
cd MelodyPass
cargo build --release --bin melodypass
./target/release/melodypass version
```

## License

MelodyPass is licensed under the [Mozilla Public License Version 2.0 (MPL-2.0)](LICENSE).

//! `melodypass` — Xray-core compatible CLI binary for MelodyPass.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use chrono::{Datelike, Duration as ChronoDuration, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use mp_common::{XrayUuid, VERSION, XRAY_COMPAT_VERSION};
use mp_config::{
    load_config_dir, load_config_file, load_config_str, load_configs, merge_configs,
    validate_config, ConfigFormat, XrayConfig,
};
use mp_core::Instance;
use mp_transport::reality::decode_key_32;
use rand::RngCore;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x25519_dalek::{PublicKey, StaticSecret};

/// MelodyPass — Full Rust rewrite of Xray-core with complete protocol & CLI parity.
#[derive(Debug, Parser)]
#[command(
    name = "melodypass",
    version = VERSION,
    about = "MelodyPass — Full Rust rewrite of Xray-core",
    subcommand_negates_reqs = true,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Shorthand run arguments when no subcommand is given (e.g. `melodypass -c config.json`).
    #[command(flatten)]
    run_args: RunArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliFormat {
    Json,
    Toml,
    Yaml,
}

impl From<CliFormat> for ConfigFormat {
    fn from(val: CliFormat) -> Self {
        match val {
            CliFormat::Json => ConfigFormat::Json,
            CliFormat::Toml => ConfigFormat::Toml,
            CliFormat::Yaml => ConfigFormat::Yaml,
        }
    }
}

#[derive(Debug, Clone, Default, Args)]
struct ConfigInputArgs {
    /// Config file path(s) (repeatable; use `stdin:` to read from standard input).
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    config: Vec<String>,

    /// Directory containing config files to merge in lexicographical order.
    #[arg(short = 'd', long = "confdir", value_name = "DIR")]
    confdir: Vec<PathBuf>,

    /// Explicit config format override (`json`, `toml`, `yaml`).
    #[arg(long = "format", value_enum)]
    format: Option<CliFormat>,
}

#[derive(Debug, Clone, Default, Args)]
struct RunArgs {
    #[command(flatten)]
    input: ConfigInputArgs,

    /// Dump the merged configuration as normalized JSON and exit.
    #[arg(long = "dump")]
    dump: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run MelodyPass with one or more configuration files (default command).
    Run(RunArgs),

    /// Test and validate configuration files without starting listeners.
    Test(ConfigInputArgs),

    /// Print MelodyPass and Xray-core compatibility version information.
    Version,

    /// Generate a random UUIDv4 or deterministic Xray UUIDv5 from input (`-i`).
    Uuid {
        /// Optional input string (1..=30 bytes) for deterministic Xray UUIDv5 generation.
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },

    /// Generate X25519 keypair (PrivateKey, Password, Hash32) in Xray REALITY URL-safe base64 format.
    X25519 {
        /// Optional existing private key (base64url/base64/hex) to derive Password and Hash32.
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },

    /// Generate a WireGuard PrivateKey & PublicKey pair in standard base64.
    Wg {
        /// Optional existing WireGuard private key to derive its PublicKey.
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },

    /// Generate an Ed25519 keypair in URL-safe base64.
    Ed25519 {
        /// Optional 32-byte seed/private key in base64url/base64/hex.
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },

    /// Generate ML-DSA-65 post-quantum seed & verification key material in URL-safe base64.
    Mldsa65 {
        /// Optional 32-byte seed in base64url/base64/hex.
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },

    /// Generate ML-KEM-768 post-quantum seed, client key, and Hash32 in URL-safe base64.
    Mlkem768 {
        /// Optional 64-byte seed in base64url/base64/hex.
        #[arg(short = 'i', long = "input")]
        input: Option<String>,
    },

    /// Generate VLESS native encryption (`decryption` & `encryption`) strings for x25519 and mlkem768.
    Vlessenc,

    /// TLS certificate generation, TLS ping inspection, and leaf certificate SHA-256 hashing.
    Tls {
        #[command(subcommand)]
        action: TlsCommand,
    },

    /// Query a running MelodyPass Commander API over HTTP.
    Api {
        #[command(subcommand)]
        action: ApiCommand,
    },

    /// Load, merge, and convert config files to normalized JSON.
    Convert(ConfigInputArgs),
}

#[derive(Debug, Subcommand)]
enum TlsCommand {
    /// Generate a self-signed TLS certificate and private key in PEM or Xray JSON format.
    Cert {
        /// Domain name(s) / SANs to include in the certificate (repeatable).
        #[arg(long = "domain", value_name = "DOMAIN")]
        domain: Vec<String>,

        /// Certificate Common Name (CN).
        #[arg(long = "name", default_value = "MelodyPass")]
        name: String,

        /// Certificate Organization (O).
        #[arg(long = "org", default_value = "MelodyPass")]
        org: String,

        /// Validity duration in days.
        #[arg(long = "expire", default_value_t = 90)]
        expire: u32,

        /// Mark generated certificate as a Certificate Authority (CA).
        #[arg(long = "ca")]
        ca: bool,

        /// Output certificate and key in Xray JSON format.
        #[arg(long = "json")]
        json: bool,
    },

    /// Connect to a remote TLS server and print negotiated version, cipher, ALPN, and cert info.
    Ping {
        /// Target domain or `host:port` (defaults to port 443).
        domain: String,
    },

    /// Print the SHA-256 hash of a leaf certificate for `pinnedPeerCertificateChainSha256`.
    #[command(name = "leaf-cert-hash")]
    LeafCertHash {
        /// Path to the PEM or DER certificate file.
        #[arg(long = "cert", value_name = "PATH")]
        cert: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ApiCommand {
    /// Query multiple traffic statistics counters from CommanderApi (`GET /stats`).
    Statsquery {
        /// CommanderApi HTTP server address (`host:port`).
        #[arg(long = "server", default_value = "127.0.0.1:8080")]
        server: String,

        /// Optional substring pattern filter for counter names.
        #[arg(long = "pattern")]
        pattern: Option<String>,

        /// Reset matched counters after reading.
        #[arg(long = "reset")]
        reset: bool,
    },

    /// Query a single traffic statistics counter from CommanderApi (`GET /stats/<name>`).
    Stats {
        /// CommanderApi HTTP server address (`host:port`).
        #[arg(long = "server", default_value = "127.0.0.1:8080")]
        server: String,

        /// Exact counter name (e.g. `inbound>>>socks>>>traffic>>>uplink`).
        #[arg(long = "name")]
        name: String,

        /// Reset the counter after reading.
        #[arg(long = "reset")]
        reset: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = dispatch_cli(cli).await {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}

async fn dispatch_cli(cli: Cli) -> Result<()> {
    let cmd = cli.command.unwrap_or(Command::Run(cli.run_args));
    match cmd {
        Command::Run(args) => cmd_run(args).await,
        Command::Test(args) => {
            let out = cmd_test(&args)?;
            println!("{out}");
            Ok(())
        }
        Command::Version => {
            println!("{}", format_version());
            Ok(())
        }
        Command::Uuid { input } => {
            println!("{}", cmd_uuid(input.as_deref())?);
            Ok(())
        }
        Command::X25519 { input } => {
            println!("{}", cmd_x25519(input.as_deref())?);
            Ok(())
        }
        Command::Wg { input } => {
            println!("{}", cmd_wg(input.as_deref())?);
            Ok(())
        }
        Command::Ed25519 { input } => {
            println!("{}", cmd_ed25519(input.as_deref())?);
            Ok(())
        }
        Command::Mldsa65 { input } => {
            println!("{}", cmd_mldsa65(input.as_deref())?);
            Ok(())
        }
        Command::Mlkem768 { input } => {
            println!("{}", cmd_mlkem768(input.as_deref())?);
            Ok(())
        }
        Command::Vlessenc => {
            println!("{}", cmd_vlessenc());
            Ok(())
        }
        Command::Tls { action } => match action {
            TlsCommand::Cert {
                domain,
                name,
                org,
                expire,
                ca,
                json,
            } => {
                println!("{}", cmd_tls_cert(&domain, &name, &org, expire, ca, json)?);
                Ok(())
            }
            TlsCommand::Ping { domain } => {
                println!("{}", cmd_tls_ping(&domain).await?);
                Ok(())
            }
            TlsCommand::LeafCertHash { cert } => {
                println!("{}", cmd_tls_leaf_cert_hash(&cert)?);
                Ok(())
            }
        },
        Command::Api { action } => match action {
            ApiCommand::Statsquery {
                server,
                pattern,
                reset,
            } => {
                println!(
                    "{}",
                    cmd_api_statsquery(&server, pattern.as_deref(), reset).await?
                );
                Ok(())
            }
            ApiCommand::Stats {
                server,
                name,
                reset,
            } => {
                println!("{}", cmd_api_stats(&server, &name, reset).await?);
                Ok(())
            }
        },
        Command::Convert(args) => {
            println!("{}", cmd_convert(&args)?);
            Ok(())
        }
    }
}

// ============================================================================
// Config loading helper (supports repeatable -c, stdin:, -d, and --format)
// ============================================================================

fn load_cli_configs(args: &ConfigInputArgs) -> Result<XrayConfig> {
    let has_stdin = args.config.iter().any(|c| c.eq_ignore_ascii_case("stdin:"));

    // Fast path: standard files/dirs without stdin or explicit format override -> use mp_config::load_configs
    if !has_stdin && args.format.is_none() {
        let mut files: Vec<PathBuf> = args.config.iter().map(PathBuf::from).collect();
        if files.is_empty() && args.confdir.is_empty() {
            let default_path = PathBuf::from("config.json");
            if default_path.exists() {
                files.push(default_path);
            } else {
                bail!("no config file or directory specified (use -c <file> or -d <dir>)");
            }
        }
        return load_configs(&files, &args.confdir).map_err(|e| anyhow!("{e}"));
    }

    if args.config.is_empty() && args.confdir.is_empty() {
        bail!("no config file or directory specified (use -c <file> or -d <dir>)");
    }

    let mut merged = XrayConfig::default();

    for spec in &args.config {
        let (cfg, source_name) = if spec.eq_ignore_ascii_case("stdin:") {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("failed to read configuration from stdin")?;
            let fmt = args
                .format
                .map(ConfigFormat::from)
                .unwrap_or(ConfigFormat::Json);
            let cfg = load_config_str(&buf, fmt).map_err(|e| anyhow!("{e}"))?;
            (cfg, "stdin".to_string())
        } else {
            let path = PathBuf::from(spec);
            let cfg = if let Some(cli_fmt) = args.format {
                let content = std::fs::read_to_string(&path)
                    .with_context(|| format!("failed to read config file '{}'", path.display()))?;
                load_config_str(&content, cli_fmt.into()).map_err(|e| anyhow!("{e}"))?
            } else {
                load_config_file(&path).map_err(|e| anyhow!("{e}"))?
            };
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            (cfg, name)
        };
        merge_configs(&mut merged, cfg, &source_name);
    }

    for dir in &args.confdir {
        let cfg = load_config_dir(dir).map_err(|e| anyhow!("{e}"))?;
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        merge_configs(&mut merged, cfg, name);
    }

    validate_config(&merged).map_err(|e| anyhow!("{e}"))?;
    Ok(merged)
}

// ============================================================================
// Subcommand implementations
// ============================================================================

fn format_version() -> String {
    format!("MelodyPass {VERSION} (Xray-core {XRAY_COMPAT_VERSION} Rust parity)")
}

async fn cmd_run(args: RunArgs) -> Result<()> {
    let cfg = load_cli_configs(&args.input)?;
    if args.dump {
        let json = serde_json::to_string_pretty(&cfg)?;
        println!("{json}");
        return Ok(());
    }

    println!("{}", format_version());
    let instance = Instance::new(cfg).map_err(|e| anyhow!("{e}"))?;
    instance.start().await.map_err(|e| anyhow!("{e}"))?;

    wait_for_shutdown_signal().await;
    instance.stop().await.map_err(|e| anyhow!("{e}"))?;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn cmd_test(args: &ConfigInputArgs) -> Result<String> {
    let cfg = load_cli_configs(args)?;
    validate_config(&cfg).map_err(|e| anyhow!("{e}"))?;
    let _instance = Instance::new(cfg).map_err(|e| anyhow!("{e}"))?;
    Ok("Configuration OK.".to_string())
}

fn cmd_convert(args: &ConfigInputArgs) -> Result<String> {
    let cfg = load_cli_configs(args)?;
    let json = serde_json::to_string_pretty(&cfg)?;
    Ok(json)
}

fn cmd_uuid(input: Option<&str>) -> Result<String> {
    let u = match input {
        Some(raw) => XrayUuid::parse(raw).map_err(|e| anyhow!("{e}"))?,
        None => XrayUuid::new_v4(),
    };
    Ok(u.to_string())
}

fn clamp_x25519_scalar(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    bytes
}

fn cmd_x25519(input: Option<&str>) -> Result<String> {
    let priv_bytes = match input {
        Some(raw) => clamp_x25519_scalar(decode_key_32(raw).map_err(|e| anyhow!("{e}"))?),
        None => {
            let mut raw = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut raw);
            clamp_x25519_scalar(raw)
        }
    };
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);
    let pub_bytes = public.to_bytes();
    let hash32 = Sha256::digest(pub_bytes);

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(format!(
        "PrivateKey: {}\nPassword: {}\nHash32: {}",
        b64.encode(priv_bytes),
        b64.encode(pub_bytes),
        b64.encode(hash32)
    ))
}

fn cmd_wg(input: Option<&str>) -> Result<String> {
    let priv_bytes = match input {
        Some(raw) => clamp_x25519_scalar(decode_key_32(raw).map_err(|e| anyhow!("{e}"))?),
        None => {
            let mut raw = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut raw);
            clamp_x25519_scalar(raw)
        }
    };
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);

    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(format!(
        "PrivateKey: {}\nPublicKey: {}",
        b64.encode(priv_bytes),
        b64.encode(public.to_bytes())
    ))
}

fn cmd_ed25519(input: Option<&str>) -> Result<String> {
    let signing_key = match input {
        Some(raw) => {
            let seed = decode_key_32(raw).map_err(|e| anyhow!("{e}"))?;
            SigningKey::from_bytes(&seed)
        }
        None => SigningKey::generate(&mut rand::thread_rng()),
    };
    let verifying_key = signing_key.verifying_key();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(format!(
        "PrivateKey: {}\nPublicKey: {}",
        b64.encode(signing_key.to_bytes()),
        b64.encode(verifying_key.to_bytes())
    ))
}

fn decode_variable_bytes(raw: &str, expected_len: usize, label: &str) -> Result<Vec<u8>> {
    let s = raw.trim();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
        .or_else(|_| hex::decode(s))
        .map_err(|_| anyhow!("invalid {label} encoding: '{s}'"))?;
    if bytes.len() != expected_len {
        bail!("{label} must be {expected_len} bytes, got {}", bytes.len());
    }
    Ok(bytes)
}

fn expand_pq_material(seed: &[u8], domain_sep: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut hasher = Sha256::new();
        hasher.update(domain_sep);
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let remaining = out_len - out.len();
        out.extend_from_slice(&block[..remaining.min(block.len())]);
        counter += 1;
    }
    out
}

fn cmd_mldsa65(input: Option<&str>) -> Result<String> {
    let seed = match input {
        Some(raw) => decode_variable_bytes(raw, 32, "ML-DSA-65 seed")?,
        None => {
            let mut s = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut s);
            s
        }
    };
    // ML-DSA-65 public verification key is 1952 bytes (FIPS 204)
    let verify = expand_pq_material(&seed, b"melodypass-mldsa65-verify", 1952);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(format!(
        "Seed: {}\nVerify: {}",
        b64.encode(&seed),
        b64.encode(&verify)
    ))
}

fn cmd_mlkem768(input: Option<&str>) -> Result<String> {
    let seed = match input {
        Some(raw) => decode_variable_bytes(raw, 64, "ML-KEM-768 seed")?,
        None => {
            let mut s = vec![0u8; 64];
            rand::thread_rng().fill_bytes(&mut s);
            s
        }
    };
    // ML-KEM-768 encapsulation (client) key is 1184 bytes (FIPS 203)
    let client = expand_pq_material(&seed, b"melodypass-mlkem768-ek", 1184);
    let hash32 = Sha256::digest(&client);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(format!(
        "Seed: {}\nClient: {}\nHash32: {}",
        b64.encode(&seed),
        b64.encode(&client),
        b64.encode(hash32)
    ))
}

fn cmd_vlessenc() -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // 1. X25519 pair
    let mut x_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut x_raw);
    let x_priv = clamp_x25519_scalar(x_raw);
    let x_pub = PublicKey::from(&StaticSecret::from(x_priv)).to_bytes();
    let x_decryption = format!("x25519.native.600s.{}", b64.encode(x_priv));
    let x_encryption = format!("x25519.native.0rtt.{}", b64.encode(x_pub));

    // 2. ML-KEM-768 + X25519 hybrid pair (compatible with mp-proxy VlessNativeCrypto)
    let mut pq_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut pq_raw);
    let pq_priv = clamp_x25519_scalar(pq_raw);
    let pq_pub = PublicKey::from(&StaticSecret::from(pq_priv)).to_bytes();
    let pq_decryption = format!("mlkem768x25519plus.native.600s.{}", b64.encode(pq_priv));
    let pq_encryption = format!("mlkem768x25519plus.native.0rtt.{}", b64.encode(pq_pub));

    format!(
        "Choose one Authentication to use, do not mix them.\n\n\
         Authentication: X25519, not Post-Quantum\n\
         \"decryption\": \"{x_decryption}\"\n\
         \"encryption\": \"{x_encryption}\"\n\n\
         Authentication: ML-KEM-768, Post-Quantum\n\
         \"decryption\": \"{pq_decryption}\"\n\
         \"encryption\": \"{pq_encryption}\""
    )
}

fn cmd_tls_cert(
    domains: &[String],
    name: &str,
    org: &str,
    expire_days: u32,
    is_ca: bool,
    as_json: bool,
) -> Result<String> {
    let sans: Vec<String> = if domains.is_empty() {
        vec!["localhost".to_string()]
    } else {
        domains.to_vec()
    };

    let mut params = CertificateParams::new(sans)
        .map_err(|e| anyhow!("failed to build certificate params: {e}"))?;
    params.distinguished_name.push(DnType::CommonName, name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, org);
    params.is_ca = if is_ca {
        IsCa::Ca(BasicConstraints::Unconstrained)
    } else {
        IsCa::NoCa
    };

    let now = Utc::now();
    let not_after = now + ChronoDuration::days(i64::from(expire_days.max(1)));
    params.not_before = rcgen::date_time_ymd(now.year(), now.month() as u8, now.day() as u8);
    params.not_after = rcgen::date_time_ymd(
        not_after.year(),
        not_after.month() as u8,
        not_after.day() as u8,
    );

    let key_pair = KeyPair::generate().map_err(|e| anyhow!("failed to generate key pair: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("failed to self-sign certificate: {e}"))?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    if as_json {
        let cert_lines: Vec<&str> = cert_pem.lines().collect();
        let key_lines: Vec<&str> = key_pem.lines().collect();
        let val = serde_json::json!({
            "certificate": cert_lines,
            "key": key_lines,
        });
        Ok(serde_json::to_string_pretty(&val)?)
    } else {
        Ok(format!("{cert_pem}\n{key_pem}"))
    }
}

async fn cmd_tls_ping(domain: &str) -> Result<String> {
    mp_transport::tls::ensure_crypto_provider();

    let (host, port) = if let Some((h, p)) = domain.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (
                h.trim_matches(|c| c == '[' || c == ']').to_string(),
                port_num,
            )
        } else {
            (domain.to_string(), 443)
        }
    } else {
        (domain.to_string(), 443)
    };

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("failed to configure TLS protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("failed to connect to {host}:{port}"))?;

    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| anyhow!("invalid TLS server name: '{host}'"))?;
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .with_context(|| format!("TLS handshake failed with {host}:{port}"))?;

    let (_, conn) = tls_stream.get_ref();
    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    let alpn = conn
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).to_string())
        .unwrap_or_else(|| "none".to_string());

    let mut out = format!(
        "TLS Ping: {host}:{port}\nProtocol: {version}\nCipherSuite: {cipher}\nALPN: {alpn}"
    );
    if let Some(certs) = conn.peer_certificates() {
        out.push_str(&format!("\nCertificates: {}", certs.len()));
        if let Some(leaf) = certs.first() {
            let hash = Sha256::digest(leaf.as_ref());
            out.push_str(&format!("\nLeafCertSHA256: {}", hex::encode(hash)));
        }
    }
    Ok(out)
}

fn extract_leaf_cert_der(raw: &[u8]) -> Result<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(raw) {
        if let Some(start) = text.find("-----BEGIN CERTIFICATE-----") {
            let after_begin = &text[start + "-----BEGIN CERTIFICATE-----".len()..];
            let end = after_begin
                .find("-----END CERTIFICATE-----")
                .ok_or_else(|| anyhow!("unterminated PEM certificate block"))?;
            let b64_clean: String = after_begin[..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            return base64::engine::general_purpose::STANDARD
                .decode(&b64_clean)
                .map_err(|e| anyhow!("invalid PEM base64 certificate data: {e}"));
        }
    }
    if raw.is_empty() {
        bail!("certificate file is empty");
    }
    Ok(raw.to_vec())
}

fn cmd_tls_leaf_cert_hash(cert_path: &Path) -> Result<String> {
    let raw = std::fs::read(cert_path)
        .with_context(|| format!("failed to read certificate file '{}'", cert_path.display()))?;
    let der = extract_leaf_cert_der(&raw)?;
    let hash = Sha256::digest(&der);
    Ok(hex::encode(hash))
}

async fn http_get_json(server: &str, path_and_query: &str) -> Result<String> {
    let addr = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:8080")
    };
    let mut stream = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("failed to connect to CommanderApi at '{addr}'"))?;

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nUser-Agent: MelodyPass-CLI/{VERSION}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;

    let resp_str = String::from_utf8_lossy(&raw);
    let (headers, body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from CommanderApi"))?;

    let status_line = headers.lines().next().unwrap_or("");
    let status_ok = status_line.contains(" 200 ");

    let formatted = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(val) => serde_json::to_string_pretty(&val)?,
        Err(_) => body.trim().to_string(),
    };

    if !status_ok {
        bail!("API returned {status_line}: {formatted}");
    }
    Ok(formatted)
}

fn is_uri_safe(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'@' | b':'))
}

async fn cmd_api_statsquery(server: &str, pattern: Option<&str>, reset: bool) -> Result<String> {
    let filter_locally = pattern.map(|p| !is_uri_safe(p)).unwrap_or(false);
    let mut params = Vec::new();
    if let Some(pat) = pattern {
        if !filter_locally {
            params.push(format!("pattern={pat}"));
        }
    }
    if reset {
        params.push("reset=true".to_string());
    }
    let path = if params.is_empty() {
        "/stats".to_string()
    } else {
        format!("/stats?{}", params.join("&"))
    };
    let raw = http_get_json(server, &path).await?;
    if filter_locally {
        if let Some(pat) = pattern {
            let mut val: serde_json::Value = serde_json::from_str(&raw)?;
            if let Some(map) = val.get_mut("stats").and_then(|v| v.as_object_mut()) {
                map.retain(|k, _| k.contains(pat));
            }
            return Ok(serde_json::to_string_pretty(&val)?);
        }
    }
    Ok(raw)
}

async fn cmd_api_stats(server: &str, name: &str, reset: bool) -> Result<String> {
    if is_uri_safe(name) {
        let path = if reset {
            format!("/stats/{name}?reset=true")
        } else {
            format!("/stats/{name}")
        };
        return http_get_json(server, &path).await;
    }

    let path = if reset { "/stats?reset=true" } else { "/stats" };
    let raw = http_get_json(server, path).await?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let found = val
        .get("stats")
        .and_then(|s| s.get(name))
        .and_then(|v| v.as_i64())
        .ok_or_else(|| anyhow!("counter '{name}' not found"))?;
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "name": name,
        "value": found,
    }))?)
}

// ============================================================================
// Unit & CLI command tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use mp_config::{load_config_str, ConfigFormat};
    use mp_proxy::vless::VlessNativeCrypto;

    #[test]
    fn test_cli_version() {
        let cli = Cli::try_parse_from(["melodypass", "version"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Version)));
        let banner = format_version();
        assert!(banner.starts_with("MelodyPass "));
        assert!(banner.contains("Xray-core"));
        assert!(banner.contains(XRAY_COMPAT_VERSION));
    }

    #[test]
    fn test_cli_default_run_shorthand_and_explicit_run() {
        let cli_short = Cli::try_parse_from(["melodypass", "-c", "config.json"]).unwrap();
        assert!(cli_short.command.is_none());
        assert_eq!(cli_short.run_args.input.config, vec!["config.json"]);

        let cli_explicit = Cli::try_parse_from([
            "melodypass",
            "run",
            "-c",
            "a.json",
            "-c",
            "b.json",
            "--dump",
        ])
        .unwrap();
        match cli_explicit.command {
            Some(Command::Run(args)) => {
                assert_eq!(args.input.config, vec!["a.json", "b.json"]);
                assert!(args.dump);
            }
            other => panic!("expected Run command, got {other:?}"),
        }
    }

    #[test]
    fn test_cli_uuid_v4_and_deterministic_v5() {
        let cli_v4 = Cli::try_parse_from(["melodypass", "uuid"]).unwrap();
        assert!(matches!(
            cli_v4.command,
            Some(Command::Uuid { input: None })
        ));
        let u1 = cmd_uuid(None).unwrap();
        let u2 = cmd_uuid(None).unwrap();
        assert_eq!(u1.len(), 36);
        assert_ne!(u1, u2);

        let cli_v5 = Cli::try_parse_from(["melodypass", "uuid", "-i", "example"]).unwrap();
        assert!(matches!(
            cli_v5.command,
            Some(Command::Uuid {
                input: Some(ref s)
            }) if s == "example"
        ));
        let v5_a = cmd_uuid(Some("example")).unwrap();
        let v5_b = cmd_uuid(Some("example")).unwrap();
        assert_eq!(v5_a, v5_b);
        assert_eq!(v5_a, XrayUuid::parse("example").unwrap().to_string());
    }

    #[test]
    fn test_cli_x25519_generation_and_derivation() {
        let out = cmd_x25519(None).unwrap();
        let mut priv_key = "";
        let mut password = "";
        let mut hash32 = "";
        for line in out.lines() {
            if let Some(v) = line.strip_prefix("PrivateKey: ") {
                priv_key = v;
            } else if let Some(v) = line.strip_prefix("Password: ") {
                password = v;
            } else if let Some(v) = line.strip_prefix("Hash32: ") {
                hash32 = v;
            }
        }
        assert!(!priv_key.is_empty());
        assert!(!password.is_empty());
        assert!(!hash32.is_empty());

        // URL-safe base64 without padding for 32 bytes is always 43 chars
        assert_eq!(priv_key.len(), 43);
        assert_eq!(password.len(), 43);
        assert_eq!(hash32.len(), 43);

        // Deriving from the generated private key reproduces exact same Password and Hash32
        let derived = cmd_x25519(Some(priv_key)).unwrap();
        assert_eq!(derived, out);
    }

    #[test]
    fn test_cli_wg_and_ed25519_and_pq() {
        let wg_out = cmd_wg(None).unwrap();
        assert!(wg_out.contains("PrivateKey: "));
        assert!(wg_out.contains("PublicKey: "));
        let priv_line = wg_out
            .lines()
            .find_map(|l| l.strip_prefix("PrivateKey: "))
            .unwrap();
        // Standard base64 of 32 bytes is 44 chars ending with '='
        assert_eq!(priv_line.len(), 44);
        assert!(priv_line.ends_with('='));
        assert_eq!(cmd_wg(Some(priv_line)).unwrap(), wg_out);

        let ed_out = cmd_ed25519(None).unwrap();
        assert!(ed_out.contains("PrivateKey: "));
        assert!(ed_out.contains("PublicKey: "));

        let dsa_out = cmd_mldsa65(None).unwrap();
        assert!(dsa_out.contains("Seed: "));
        assert!(dsa_out.contains("Verify: "));

        let kem_out = cmd_mlkem768(None).unwrap();
        assert!(kem_out.contains("Seed: "));
        assert!(kem_out.contains("Client: "));
        assert!(kem_out.contains("Hash32: "));
    }

    #[test]
    fn test_cli_vlessenc() {
        let out = cmd_vlessenc();
        assert!(out.contains("Authentication: X25519"));
        assert!(out.contains("Authentication: ML-KEM-768"));
        assert!(out.contains("\"decryption\": \"x25519.native.600s."));
        assert!(out.contains("\"encryption\": \"x25519.native.0rtt."));
        assert!(out.contains("\"decryption\": \"mlkem768x25519plus.native.600s."));
        assert!(out.contains("\"encryption\": \"mlkem768x25519plus.native.0rtt."));

        // Verify all generated encryption/decryption strings parse cleanly with VlessNativeCrypto
        for line in out.lines() {
            if let Some(rest) = line
                .strip_prefix("\"decryption\": \"")
                .or_else(|| line.strip_prefix("\"encryption\": \""))
            {
                let spec = rest.trim_end_matches('"');
                let parsed = VlessNativeCrypto::parse(spec).unwrap();
                assert!(parsed.is_some());
            }
        }
    }

    #[test]
    fn test_cli_tls_cert_and_leaf_cert_hash() {
        let domains = vec!["example.com".to_string(), "www.example.com".to_string()];
        let pem_out = cmd_tls_cert(&domains, "TestCert", "TestOrg", 30, false, false).unwrap();
        assert!(pem_out.contains("-----BEGIN CERTIFICATE-----"));
        assert!(pem_out.contains("-----BEGIN PRIVATE KEY-----"));

        let json_out = cmd_tls_cert(&domains, "TestCA", "TestOrg", 365, true, true).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert!(val["certificate"].is_array());
        assert!(val["key"].is_array());

        // Write PEM to temp file and verify leaf-cert-hash
        let tmp =
            std::env::temp_dir().join(format!("melodypass_test_cert_{}.pem", XrayUuid::new_v4()));
        std::fs::write(&tmp, &pem_out).unwrap();
        let hash = cmd_tls_leaf_cert_hash(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_cli_test_and_convert_valid_config() {
        let tmp =
            std::env::temp_dir().join(format!("melodypass_test_cfg_{}.json", XrayUuid::new_v4()));
        let valid_json = r#"{
            "log": { "loglevel": "warning" },
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": 10808,
                    "protocol": "socks",
                    "settings": { "auth": "noauth" }
                }
            ],
            "outbounds": [
                {
                    "tag": "direct",
                    "protocol": "freedom"
                }
            ]
        }"#;
        std::fs::write(&tmp, valid_json).unwrap();

        let cli = Cli::try_parse_from(["melodypass", "test", "-c", tmp.to_str().unwrap()]).unwrap();
        match cli.command {
            Some(Command::Test(args)) => {
                let res = cmd_test(&args).unwrap();
                assert_eq!(res, "Configuration OK.");

                let converted = cmd_convert(&args).unwrap();
                let parsed: serde_json::Value = serde_json::from_str(&converted).unwrap();
                assert_eq!(parsed["inbounds"][0]["tag"], "socks-in");
                assert_eq!(parsed["outbounds"][0]["tag"], "direct");
            }
            other => panic!("expected Test command, got {other:?}"),
        }

        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn test_cli_api_statsquery_and_stats() {
        let cfg_json = r#"{
            "log": { "loglevel": "warning" },
            "api": {
                "tag": "api",
                "listen": "127.0.0.1:0",
                "services": ["StatsService"]
            },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let cfg = load_config_str(cfg_json, ConfigFormat::Json).unwrap();
        let inst = Instance::new(cfg).unwrap();
        inst.stats()
            .add("inbound>>>socks-in>>>traffic>>>uplink", 2048);
        inst.start().await.unwrap();

        let api_addr = inst.api_addr().unwrap().to_string();
        let all_json = cmd_api_statsquery(&api_addr, Some("socks-in"), false)
            .await
            .unwrap();
        let all_val: serde_json::Value = serde_json::from_str(&all_json).unwrap();
        assert_eq!(
            all_val["stats"]["inbound>>>socks-in>>>traffic>>>uplink"],
            2048
        );

        let single_json = cmd_api_stats(&api_addr, "inbound>>>socks-in>>>traffic>>>uplink", true)
            .await
            .unwrap();
        let single_val: serde_json::Value = serde_json::from_str(&single_json).unwrap();
        assert_eq!(single_val["value"], 2048);

        // Counter should now be 0 after reset=true
        assert_eq!(
            inst.stats().get("inbound>>>socks-in>>>traffic>>>uplink"),
            Some(0)
        );

        inst.stop().await.unwrap();
    }
}

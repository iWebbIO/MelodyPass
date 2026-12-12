//! TLS client & server transport wrapper built on `rustls` and `tokio-rustls`.

use std::io::BufReader;
use std::sync::{Arc, Once, OnceLock};

use base64::Engine as _;
use mp_common::{BoxedStream, MpError, Result};
use mp_config::schema::{TlsCertificateConfig, TlsConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static INIT_CRYPTO: Once = Once::new();
static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// Return the shared ring `CryptoProvider` configured by the workspace.
#[allow(deprecated)]
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// Ensure the ring CryptoProvider is installed as the default for rustls 0.23.
pub fn ensure_crypto_provider() {
    INIT_CRYPTO.call_once(|| {
        let _ = (*crypto_provider()).clone().install_default();
    });
}

/// Generate an ephemeral self-signed certificate and private key for the given SANs via `rcgen`.
pub fn generate_self_signed_cert(
    sans: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let names: Vec<String> = if sans.is_empty() {
        vec!["localhost".to_string(), "127.0.0.1".to_string()]
    } else {
        sans.to_vec()
    };
    let certified = rcgen::generate_simple_self_signed(names)
        .map_err(|e| MpError::Crypto(format!("rcgen self-signed cert generation failed: {e}")))?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    Ok((vec![cert_der], key_der))
}

/// Custom certificate verifier for `allow_insecure: true`.
#[derive(Debug)]
struct InsecureCertVerifier {
    provider: Arc<CryptoProvider>,
    schemes: Vec<SignatureScheme>,
}

impl InsecureCertVerifier {
    fn new() -> Self {
        let provider = crypto_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Self { provider, schemes }
    }
}

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Certificate verifier that checks SHA-256 hashes of peer certificate chain against pinned values.
#[derive(Debug)]
struct PinnedCertVerifier {
    provider: Arc<CryptoProvider>,
    pinned_hashes: Vec<[u8; 32]>,
    schemes: Vec<SignatureScheme>,
}

impl PinnedCertVerifier {
    fn from_strings(pins: &[String]) -> Result<Self> {
        let provider = crypto_provider();
        let mut pinned_hashes = Vec::with_capacity(pins.len());
        for raw in pins {
            let trimmed = raw.trim().replace(':', "");
            let decoded = if let Ok(bytes) = hex::decode(&trimmed) {
                bytes
            } else if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&trimmed) {
                bytes
            } else if let Ok(bytes) =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&trimmed)
            {
                bytes
            } else if let Ok(bytes) =
                base64::engine::general_purpose::STANDARD_NO_PAD.decode(&trimmed)
            {
                bytes
            } else {
                return Err(MpError::Config(format!(
                    "invalid pinned_peer_certificate_chain_sha256 entry: '{raw}'"
                )));
            };
            if decoded.len() != 32 {
                return Err(MpError::Config(format!(
                    "pinned SHA-256 must be 32 bytes, got {}",
                    decoded.len()
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&decoded);
            pinned_hashes.push(arr);
        }
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Ok(Self {
            provider,
            pinned_hashes,
            schemes,
        })
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.as_ref());
        for inter in intermediates {
            chain.push(inter.as_ref());
        }

        for cert_bytes in chain {
            let digest = Sha256::digest(cert_bytes);
            if self
                .pinned_hashes
                .iter()
                .any(|pin| pin.as_slice() == digest.as_slice())
            {
                return Ok(ServerCertVerified::assertion());
            }
        }

        Err(rustls::Error::General(
            "peer certificate chain did not match any pinned SHA-256 fingerprint".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Compute the SHA-256 digest of a DER-encoded certificate.
pub fn cert_sha256(cert: &CertificateDer<'_>) -> [u8; 32] {
    let digest = Sha256::digest(cert.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Load a PEM certificate chain and private key from a `TlsCertificateConfig`.
pub fn load_cert_and_key(
    entry: &TlsCertificateConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem = if let Some(ref path) = entry.certificate_file {
        std::fs::read(path).map_err(|e| {
            MpError::Config(format!("failed to read certificate file '{path}': {e}"))
        })?
    } else if !entry.certificate.is_empty() {
        entry.certificate.join("\n").into_bytes()
    } else {
        return Err(MpError::Config(
            "TLS certificate entry missing certificate/certificateFile".into(),
        ));
    };

    let key_pem = if let Some(ref path) = entry.key_file {
        std::fs::read(path)
            .map_err(|e| MpError::Config(format!("failed to read key file '{path}': {e}")))?
    } else if !entry.key.is_empty() {
        entry.key.join("\n").into_bytes()
    } else {
        return Err(MpError::Config(
            "TLS certificate entry missing key/keyFile".into(),
        ));
    };

    let mut cert_reader = BufReader::new(cert_pem.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| MpError::Config(format!("failed to parse PEM certificates: {e}")))?;
    if certs.is_empty() {
        return Err(MpError::Config("no certificates found in PEM".into()));
    }

    let mut key_reader = BufReader::new(key_pem.as_slice());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| MpError::Config(format!("failed to parse PEM private key: {e}")))?
        .ok_or_else(|| MpError::Config("no private key found in PEM".into()))?;

    Ok((certs, key))
}

/// Build a `rustls::ClientConfig` from `TlsConfig`.
pub fn build_client_config(
    cfg: &TlsConfig,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ClientConfig>> {
    ensure_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| MpError::Crypto(format!("TLS client protocol versions error: {e}")))?;

    let mut client_cfg = if !cfg.pinned_peer_certificate_chain_sha256.is_empty() {
        let verifier = PinnedCertVerifier::from_strings(&cfg.pinned_peer_certificate_chain_sha256)?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    } else if cfg.allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier::new()))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        if !cfg.disable_system_root {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        // Also load any custom CA certificates configured in `cfg.certificates`
        for cert_cfg in &cfg.certificates {
            let pem_bytes = if let Some(ref path) = cert_cfg.certificate_file {
                std::fs::read(path).ok()
            } else if !cert_cfg.certificate.is_empty() {
                Some(cert_cfg.certificate.join("\n").into_bytes())
            } else {
                None
            };
            if let Some(pem) = pem_bytes {
                let mut reader = BufReader::new(pem.as_slice());
                for cert in rustls_pemfile::certs(&mut reader).flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    let alpn_list: Vec<Vec<u8>> = if !cfg.alpn.is_empty() {
        cfg.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    client_cfg.alpn_protocols = alpn_list;

    Ok(Arc::new(client_cfg))
}

/// Build a `rustls::ServerConfig` from `TlsConfig`.
/// If no certificates are provided, generates an ephemeral self-signed certificate via `rcgen`.
pub fn build_server_config(
    cfg: &TlsConfig,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();

    let (certs, key) = if let Some(first) = cfg.certificates.first() {
        load_cert_and_key(first)?
    } else {
        let mut sans = Vec::new();
        if let Some(ref sni) = cfg.server_name {
            if !sni.is_empty() {
                sans.push(sni.clone());
            }
        }
        if sans.is_empty() {
            sans.push("localhost".to_string());
            sans.push("127.0.0.1".to_string());
        }
        generate_self_signed_cert(&sans)?
    };

    let mut server_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| MpError::Crypto(format!("TLS server protocol versions error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| MpError::Crypto(format!("invalid TLS server cert/key: {e}")))?;

    let alpn_list: Vec<Vec<u8>> = if !cfg.alpn.is_empty() {
        cfg.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    server_cfg.alpn_protocols = alpn_list;

    Ok(Arc::new(server_cfg))
}

/// Perform a client-side TLS handshake over an existing `BoxedStream`.
pub async fn connect_tls(
    stream: BoxedStream,
    cfg: &TlsConfig,
    fallback_sni: &str,
    default_alpn: &[&str],
) -> Result<BoxedStream> {
    let client_cfg = build_client_config(cfg, default_alpn)?;
    let connector = TlsConnector::from(client_cfg);

    let sni_str = cfg
        .server_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_sni);

    let server_name = ServerName::try_from(sni_str.to_string()).or_else(|_| {
        ServerName::try_from("localhost".to_string())
            .map_err(|e| MpError::Transport(format!("invalid TLS server name '{sni_str}': {e}")))
    })?;

    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| MpError::Transport(format!("TLS client handshake failed: {e}")))?;

    Ok(Box::new(tls_stream))
}

/// Perform a server-side TLS handshake over an existing `BoxedStream`.
pub async fn accept_tls(
    stream: BoxedStream,
    cfg: &TlsConfig,
    default_alpn: &[&str],
) -> Result<BoxedStream> {
    let server_cfg = build_server_config(cfg, default_alpn)?;
    accept_tls_with_config(stream, server_cfg).await
}

/// Perform a server-side TLS handshake using a pre-built `Arc<rustls::ServerConfig>`.
pub async fn accept_tls_with_config(
    stream: BoxedStream,
    server_cfg: Arc<rustls::ServerConfig>,
) -> Result<BoxedStream> {
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_stream = acceptor
        .accept(stream)
        .await
        .map_err(|e| MpError::Transport(format!("TLS server handshake failed: {e}")))?;
    Ok(Box::new(tls_stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tls_loopback_self_signed_and_pinned() {
        let (certs, key) = generate_self_signed_cert(&["localhost".to_string()]).unwrap();
        let pin_hex = hex::encode(cert_sha256(&certs[0]));

        let server_cfg = {
            ensure_crypto_provider();
            Arc::new(
                rustls::ServerConfig::builder_with_provider(crypto_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap(),
            )
        };

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut s = accept_tls_with_config(Box::new(server_io), server_cfg)
                .await
                .unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let client_tls_cfg = TlsConfig {
            server_name: Some("localhost".to_string()),
            pinned_peer_certificate_chain_sha256: vec![pin_hex],
            ..Default::default()
        };

        let mut c = connect_tls(Box::new(client_io), &client_tls_cfg, "localhost", &[])
            .await
            .unwrap();
        c.write_all(b"hello tls pinned").await.unwrap();
        c.flush().await.unwrap();
        let mut resp = [0u8; 32];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"hello tls pinned");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn tls_loopback_allow_insecure() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_cfg = TlsConfig {
            server_name: Some("test.local".to_string()),
            alpn: vec!["h2".to_string()],
            ..Default::default()
        };
        let client_cfg = TlsConfig {
            server_name: Some("test.local".to_string()),
            allow_insecure: true,
            alpn: vec!["h2".to_string()],
            ..Default::default()
        };

        let srv = tokio::spawn(async move {
            let mut s = accept_tls(Box::new(server_io), &server_cfg, &[])
                .await
                .unwrap();
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let mut c = connect_tls(Box::new(client_io), &client_cfg, "test.local", &[])
            .await
            .unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 16];
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ping");
        srv.await.unwrap();
    }
}

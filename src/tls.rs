use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::config::TlsConfig;

#[cfg(not(any(feature = "crypto-aws-lc", feature = "fips")))]
compile_error!("Enable either the default `crypto-aws-lc` feature or the `fips` feature.");

/// Returns `true` when compiled with the `fips` feature (AWS-LC FIPS 140-3).
pub const fn is_fips_enabled() -> bool {
    cfg!(feature = "fips")
}

/// Returns the active rustls `CryptoProvider` (AWS-LC, or AWS-LC FIPS 140-3 when `fips` is enabled).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Installs the active crypto provider once per process.
pub fn init_crypto_provider() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(feature = "fips")]
    assert!(
        provider.fips(),
        "rprox was built with `fips` feature, but rustls CryptoProvider is not in FIPS mode"
    );
    let _ = provider.install_default();
}

/// Thread-safe, hot-reloadable TLS certificate resolver shared by both TCP TLS
/// (HTTP/1.1, HTTP/2, WSS) and QUIC TLS 1.3 (HTTP/3).
#[derive(Debug)]
pub struct ReloadableCertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableCertResolver {
    pub fn new(initial: CertifiedKey) -> Self {
        Self {
            current: RwLock::new(Arc::new(initial)),
        }
    }

    pub fn update(&self, next: CertifiedKey) {
        if let Ok(mut guard) = self.current.write() {
            *guard = Arc::new(next);
        }
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|guard| Arc::clone(&guard))
    }
}

/// Polls mounted TLS certificate files (e.g. cert-manager Kubernetes Secrets where
/// kubelet atomically rotates `..data` symlinks) and hot-reloads without downtime.
pub struct CertWatcher {
    cert_path: PathBuf,
    key_path: PathBuf,
    interval: Duration,
    resolver: Arc<ReloadableCertResolver>,
    provider: Arc<CryptoProvider>,
    last_cert_bytes: Vec<u8>,
    last_key_bytes: Vec<u8>,
}

impl CertWatcher {
    pub fn spawn(mut self, mut shutdown_rx: watch::Receiver<bool>) {
        info!(
            cert = %self.cert_path.display(),
            key = %self.key_path.display(),
            interval_ms = self.interval.as_millis() as u64,
            "TLS certificate hot-reload watcher enabled"
        );

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick since we just loaded the initial certs.
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        self.check_and_reload().await;
                    }
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        debug!("TLS certificate watcher shutting down");
                        break;
                    }
                }
            }
        });
    }

    async fn check_and_reload(&mut self) {
        let cert_bytes = match tokio::fs::read(&self.cert_path).await {
            Ok(b) => b,
            Err(err) => {
                warn!(path = %self.cert_path.display(), %err, "failed to read TLS cert during reload check");
                return;
            }
        };
        let key_bytes = match tokio::fs::read(&self.key_path).await {
            Ok(b) => b,
            Err(err) => {
                warn!(path = %self.key_path.display(), %err, "failed to read TLS key during reload check");
                return;
            }
        };

        if cert_bytes == self.last_cert_bytes && key_bytes == self.last_key_bytes {
            return;
        }

        match parse_certified_key(&cert_bytes, &key_bytes, &self.provider) {
            Ok(certified) => {
                self.resolver.update(certified);
                self.last_cert_bytes = cert_bytes;
                self.last_key_bytes = key_bytes;
                info!(
                    cert = %self.cert_path.display(),
                    key = %self.key_path.display(),
                    "reloaded TLS certificate"
                );
            }
            Err(err) => {
                warn!(
                    cert = %self.cert_path.display(),
                    key = %self.key_path.display(),
                    %err,
                    "failed to parse updated TLS certificate; keeping previous certificate"
                );
            }
        }
    }
}

pub struct TlsServerMaterials {
    pub tcp_config: Arc<rustls::ServerConfig>,
    pub quic_config: quinn::ServerConfig,
    /// DER-encoded leaf certificate (useful for integration tests and diagnostics).
    pub leaf_cert_der: CertificateDer<'static>,
    /// Optional hot-reload watcher for cert-manager / file-backed TLS certificates.
    pub cert_watcher: Option<CertWatcher>,
}

pub fn build_server_tls(
    tls: &TlsConfig,
    route_hosts: &[String],
    quic_idle_timeout: Option<Duration>,
) -> Result<TlsServerMaterials> {
    init_crypto_provider();
    let provider = crypto_provider();

    #[cfg(feature = "fips")]
    ensure!(
        provider.fips(),
        "FIPS mode requested, but CryptoProvider::fips() returned false"
    );

    let (certified_key, leaf_cert_der, cert_watcher_seed) = if tls.self_signed {
        let (certs, key) = generate_self_signed_cert(tls, route_hosts)?;
        let leaf = certs
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("generated TLS certificate chain is empty"))?;
        let ck = build_certified_key(certs, key, &provider)?;
        (ck, leaf, None)
    } else {
        let (cert_path, key_path) = tls.resolved_cert_and_key().ok_or_else(|| {
            anyhow!("TLS requires cert_dir, explicit cert/key paths, or self_signed = true")
        })?;
        let cert_bytes = fs::read(&cert_path)
            .with_context(|| format!("failed to read TLS certificate '{}'", cert_path.display()))?;
        let key_bytes = fs::read(&key_path)
            .with_context(|| format!("failed to read TLS private key '{}'", key_path.display()))?;
        let ck = parse_certified_key(&cert_bytes, &key_bytes, &provider).with_context(|| {
            format!(
                "failed to load TLS certificate '{}' and key '{}'",
                cert_path.display(),
                key_path.display()
            )
        })?;
        let leaf = ck
            .cert
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("TLS certificate chain is empty"))?;
        (ck, leaf, Some((cert_path, key_path, cert_bytes, key_bytes)))
    };

    let resolver = Arc::new(ReloadableCertResolver::new(certified_key));

    // TCP TLS config supporting HTTP/2 (ALPN "h2") and HTTP/1.1 (ALPN "http/1.1").
    let mut tcp_server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    tcp_server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    #[cfg(feature = "fips")]
    ensure!(
        tcp_server_config.fips(),
        "TCP TLS ServerConfig is not FIPS compliant"
    );

    // QUIC TLS 1.3 config supporting HTTP/3 (ALPN "h3").
    let mut quic_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure QUIC TLS 1.3 protocol version")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    quic_tls.max_early_data_size = u32::MAX;
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];

    #[cfg(feature = "fips")]
    ensure!(
        quic_tls.fips(),
        "QUIC HTTP/3 TLS ServerConfig is not FIPS compliant"
    );

    let quic_crypto = QuicServerConfig::try_from(quic_tls)
        .context("failed to convert rustls ServerConfig into QuicServerConfig")?;
    let mut quic_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(20)));
    if let Some(idle) = quic_idle_timeout
        && let Ok(idle_timeout) = idle.try_into()
    {
        transport.max_idle_timeout(Some(idle_timeout));
    }
    quic_config.transport_config(Arc::new(transport));

    let cert_watcher = match (cert_watcher_seed, tls.reload_interval) {
        (Some((cert_path, key_path, last_cert_bytes, last_key_bytes)), Some(interval)) => {
            Some(CertWatcher {
                cert_path,
                key_path,
                interval,
                resolver,
                provider,
                last_cert_bytes,
                last_key_bytes,
            })
        }
        _ => None,
    };

    Ok(TlsServerMaterials {
        tcp_config: Arc::new(tcp_server_config),
        quic_config,
        leaf_cert_der,
        cert_watcher,
    })
}

fn parse_certified_key(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    provider: &CryptoProvider,
) -> Result<CertifiedKey> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse PEM certificate chain")?;

    ensure!(!certs.is_empty(), "PEM certificate file contains no certs");

    let key =
        PrivateKeyDer::from_pem_slice(key_bytes).context("failed to parse PEM private key")?;

    build_certified_key(certs, key, provider)
}

fn build_certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    provider: &CryptoProvider,
) -> Result<CertifiedKey> {
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .context("failed to load private key with crypto provider")?;
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match()
        .context("TLS certificate and private key do not match")?;
    Ok(ck)
}

fn generate_self_signed_cert(
    tls: &TlsConfig,
    route_hosts: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut sans = BTreeSet::new();
    sans.insert("localhost".to_string());
    sans.insert("127.0.0.1".to_string());
    sans.insert("::1".to_string());

    for h in &tls.hosts {
        sans.insert(h.clone());
    }
    for h in route_hosts {
        if !h.starts_with('*') {
            sans.insert(h.clone());
        }
    }

    let san_vec: Vec<String> = sans.into_iter().collect();
    let certified = rcgen::generate_simple_self_signed(san_vec)
        .context("failed to generate self-signed TLS certificate")?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());

    Ok((vec![cert_der], key_der))
}

/// Builds a `rustls::ClientConfig` for connecting to `https://` / `wss://` upstreams.
pub fn build_upstream_tls_config(
    insecure_skip_verify: bool,
    alpn_protocols: Vec<Vec<u8>>,
) -> rustls::ClientConfig {
    init_crypto_provider();
    let provider = crypto_provider();

    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions should be valid");

    let mut cfg = if insecure_skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth()
    } else {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    cfg.alpn_protocols = alpn_protocols;

    #[cfg(feature = "fips")]
    assert!(
        cfg.fips(),
        "upstream TLS ClientConfig is not FIPS compliant"
    );

    cfg
}

/// Helper used by tests to verify whether a PEM cert file is present.
pub fn cert_pair_exists(dir: &Path) -> bool {
    TlsConfig::dir_has_tls_pair(dir)
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoCertificateVerification {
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::Parser;

use crate::config::{
    Config, DEFAULT_CERT_DIR, DEFAULT_LISTEN, DurationSetting, RawTimeouts, RawTlsConfig,
    TlsConfig, UpstreamProtocol,
};

const DEFAULT_CONFIG_FILE: &str = "rprox.toml";

#[cfg(feature = "fips")]
const VERSION: &str = match option_env!("RPROX_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => concat!(env!("CARGO_PKG_VERSION"), "-fips"),
};

#[cfg(not(feature = "fips"))]
const VERSION: &str = match option_env!("RPROX_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// rprox — a simple, Caddy-inspired HTTP/1.1, HTTP/2, HTTP/3, and WebSocket reverse proxy.
#[derive(Debug, Parser)]
#[command(name = "rprox", version = VERSION, about, long_about = None)]
pub struct Cli {
    /// Path to a TOML configuration file (defaults to ./rprox.toml if present and --to is not given).
    #[arg(short, long, value_name = "FILE", env = "RPROX_CONFIG")]
    pub config: Option<PathBuf>,

    /// Listen address for quick CLI mode or to override config listen (e.g. "127.0.0.1:8080" or ":8443").
    #[arg(short, long, value_name = "ADDR", env = "RPROX_LISTEN")]
    pub listen: Option<String>,

    /// Upstream target(s) for quick CLI mode (repeatable for round-robin load balancing).
    /// Examples: "127.0.0.1:3000", "https://backend:8443", "ws://127.0.0.1:4000".
    #[arg(long = "to", value_name = "UPSTREAM")]
    pub to: Vec<String>,

    /// Preserve incoming Host header instead of rewriting to upstream authority (quick CLI mode).
    #[arg(long)]
    pub preserve_host: bool,

    /// Upstream HTTP protocol in quick CLI mode: auto, h1, h2, or h2c.
    #[arg(long, default_value = "auto")]
    pub upstream_protocol: UpstreamProtocol,

    /// Skip TLS certificate verification for https:// / wss:// upstreams in quick CLI mode.
    #[arg(long)]
    pub upstream_insecure_skip_verify: bool,

    /// Directory containing cert-manager / Kubernetes TLS Secret files (`tls.crt` and `tls.key`).
    /// Auto-detected at `/etc/rprox/tls` when mounted unless `--no-tls` is set.
    #[arg(long, value_name = "DIR", env = "RPROX_TLS_CERT_DIR")]
    pub tls_cert_dir: Option<PathBuf>,

    /// TLS certificate PEM file (enables HTTPS with HTTP/2 and HTTP/3).
    #[arg(long, value_name = "FILE", env = "RPROX_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,

    /// TLS private key PEM file (required with --tls-cert).
    #[arg(long, value_name = "FILE", env = "RPROX_TLS_KEY")]
    pub tls_key: Option<PathBuf>,

    /// Hot-reload interval for mounted TLS certificates (e.g. "30s", "none").
    #[arg(long, value_parser = DurationSetting::parse, env = "RPROX_TLS_RELOAD_INTERVAL")]
    pub tls_reload_interval: Option<DurationSetting>,

    /// Generate an in-memory self-signed TLS certificate (for local dev/testing).
    #[arg(long)]
    pub tls_self_signed: bool,

    /// Disable TLS auto-detection from `/etc/rprox/tls`.
    #[arg(long)]
    pub no_tls: bool,

    /// Disable the HTTP/3 (QUIC/UDP) listener when TLS is enabled.
    #[arg(long)]
    pub no_http3: bool,

    /// Upstream TCP connect timeout in quick CLI mode (e.g. "5s", "500ms").
    #[arg(long, value_parser = DurationSetting::parse)]
    pub connect_timeout: Option<DurationSetting>,

    /// Upstream response header timeout in quick CLI mode (e.g. "30s", "none").
    #[arg(long, value_parser = DurationSetting::parse)]
    pub response_header_timeout: Option<DurationSetting>,

    /// Idle timeout for keep-alive pools and streaming/WebSocket connections in quick CLI mode (e.g. "60s", "none").
    #[arg(long, value_parser = DurationSetting::parse)]
    pub idle_timeout: Option<DurationSetting>,

    /// Optional total end-to-end HTTP request timeout in quick CLI mode (e.g. "30s", "none").
    #[arg(long, value_parser = DurationSetting::parse)]
    pub request_timeout: Option<DurationSetting>,

    /// Validate configuration and print resolved routes without starting the server.
    #[arg(long)]
    pub validate: bool,

    /// Log level filter (e.g. "info", "debug", "rprox=debug,hyper=warn").
    #[arg(long, default_value = "info", env = "RUST_LOG")]
    pub log_level: String,
}

impl Cli {
    pub fn resolve_config(&self) -> Result<Config> {
        if self.config.is_some() && !self.to.is_empty() {
            bail!(
                "cannot combine --config with --to; use either a TOML config file or quick CLI flags"
            );
        }

        if let Some(path) = &self.config {
            let mut cfg = Config::from_file(path)?;
            self.apply_overrides(&mut cfg)?;
            return Ok(cfg);
        }

        if !self.to.is_empty() {
            let listen = self.listen.as_deref().unwrap_or(DEFAULT_LISTEN);
            let tls = self.resolve_cli_tls();
            let timeouts = RawTimeouts {
                connect: self.connect_timeout,
                response_header: self.response_header_timeout,
                idle: self.idle_timeout,
                request: self.request_timeout,
            };
            return Ok(Config::from_quick_cli(
                listen,
                self.to.clone(),
                self.preserve_host,
                self.upstream_protocol,
                self.upstream_insecure_skip_verify,
                tls,
                timeouts,
            )?);
        }

        let default_path = PathBuf::from(DEFAULT_CONFIG_FILE);
        if default_path.exists() {
            let mut cfg = Config::from_file(&default_path)?;
            self.apply_overrides(&mut cfg)?;
            return Ok(cfg);
        }

        bail!(
            "no configuration found.\n\nQuick start:\n  rprox --listen :8080 --to 127.0.0.1:3000\n  rprox --listen :8443 --to 127.0.0.1:3000 --tls-cert-dir /etc/rprox/tls\n  rprox --config rprox.example.toml"
        );
    }

    fn apply_overrides(&self, cfg: &mut Config) -> Result<()> {
        if let Some(listen) = &self.listen {
            cfg.listen = crate::config::parse_listen_addr(listen)?;
        }
        if self.no_tls {
            cfg.tls = None;
        } else if cfg.tls.is_none()
            && let Some(raw_tls) = self.resolve_cli_tls()
        {
            cfg.tls = Some(TlsConfig::from_raw(raw_tls)?);
        }
        Ok(())
    }

    fn resolve_cli_tls(&self) -> Option<RawTlsConfig> {
        if self.no_tls {
            return None;
        }

        if self.tls_self_signed
            || self.tls_cert_dir.is_some()
            || self.tls_cert.is_some()
            || self.tls_key.is_some()
        {
            return Some(RawTlsConfig {
                cert_dir: self.tls_cert_dir.clone(),
                cert: self.tls_cert.clone(),
                key: self.tls_key.clone(),
                self_signed: self.tls_self_signed,
                hosts: Vec::new(),
                reload_interval: self.tls_reload_interval,
                http3: Some(!self.no_http3),
            });
        }

        // Auto-detect standard cert-manager / Kubernetes TLS secret mount at `/etc/rprox/tls`.
        let default_dir = Path::new(DEFAULT_CERT_DIR);
        if TlsConfig::dir_has_tls_pair(default_dir) {
            return Some(RawTlsConfig {
                cert_dir: Some(default_dir.to_path_buf()),
                cert: None,
                key: None,
                self_signed: false,
                hosts: Vec::new(),
                reload_interval: self.tls_reload_interval,
                http3: Some(!self.no_http3),
            });
        }

        None
    }
}

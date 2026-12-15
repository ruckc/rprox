use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;

use crate::config::{Config, DEFAULT_LISTEN, DurationSetting, RawTimeouts};

const DEFAULT_CONFIG_FILE: &str = "rprox.toml";

const VERSION: &str = match option_env!("RPROX_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

/// rprox — a simple, Caddy-inspired HTTP & WebSocket reverse proxy.
#[derive(Debug, Parser)]
#[command(name = "rprox", version = VERSION, about, long_about = None)]
pub struct Cli {
    /// Path to a TOML configuration file (defaults to ./rprox.toml if present and --to is not given).
    #[arg(short, long, value_name = "FILE", env = "RPROX_CONFIG")]
    pub config: Option<PathBuf>,

    /// Listen address for quick CLI mode (e.g. "127.0.0.1:8080" or ":8080").
    #[arg(short, long, value_name = "ADDR", env = "RPROX_LISTEN")]
    pub listen: Option<String>,

    /// Upstream target(s) for quick CLI mode (repeatable for round-robin load balancing).
    /// Examples: "127.0.0.1:3000", "http://127.0.0.1:3000", "ws://127.0.0.1:4000".
    #[arg(long = "to", value_name = "UPSTREAM")]
    pub to: Vec<String>,

    /// Preserve incoming Host header instead of rewriting to upstream authority (quick CLI mode).
    #[arg(long)]
    pub preserve_host: bool,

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
            if let Some(listen) = &self.listen {
                cfg.listen = crate::config::parse_listen_addr(listen)?;
            }
            return Ok(cfg);
        }

        if !self.to.is_empty() {
            let listen = self.listen.as_deref().unwrap_or(DEFAULT_LISTEN);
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
                timeouts,
            )?);
        }

        let default_path = PathBuf::from(DEFAULT_CONFIG_FILE);
        if default_path.exists() {
            let mut cfg = Config::from_file(&default_path)?;
            if let Some(listen) = &self.listen {
                cfg.listen = crate::config::parse_listen_addr(listen)?;
            }
            return Ok(cfg);
        }

        bail!(
            "no configuration found.\n\nQuick start:\n  rprox --listen :8080 --to 127.0.0.1:3000\n  rprox --config rprox.example.toml"
        );
    }
}

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use http::Uri;
use http::header::{HeaderName, HeaderValue};
use serde::Deserialize;
use serde::de::{self, Deserializer};
use thiserror::Error;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(30);
pub const DEFAULT_CERT_DIR: &str = "/etc/rprox/tls";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("invalid listen address '{0}': expected host:port or :port")]
    InvalidListenAddr(String),

    #[error("invalid TLS configuration: {0}")]
    InvalidTls(String),

    #[error("configuration must define at least one route")]
    NoRoutes,

    #[error("route '{route}': {message}")]
    InvalidRoute { route: String, message: String },
}

/// A duration value from TOML or CLI that can either set a positive duration or
/// explicitly disable a timeout via `"0s"`, `"none"`, `"off"`, or `"unlimited"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationSetting {
    Duration(Duration),
    Disabled,
}

impl DurationSetting {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("unlimited")
        {
            return Ok(Self::Disabled);
        }

        let dur = parse_human_duration(trimmed)
            .map_err(|e| format!("invalid duration '{trimmed}': {e}"))?;
        if dur.is_zero() {
            Ok(Self::Disabled)
        } else {
            Ok(Self::Duration(dur))
        }
    }

    pub fn into_option(self) -> Option<Duration> {
        match self {
            Self::Duration(d) => Some(d),
            Self::Disabled => None,
        }
    }
}

impl<'de> Deserialize<'de> for DurationSetting {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        DurationSetting::parse(&raw).map_err(de::Error::custom)
    }
}

/// Upstream HTTP protocol selection per route.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    /// Negotiates HTTP/2 or HTTP/1.1 via ALPN for `https://`, and uses HTTP/1.1 for `http://`.
    #[default]
    Auto,
    /// Forces HTTP/1.1 to upstreams.
    H1,
    /// Forces HTTP/2 (over TLS ALPN for `https://`, or cleartext h2c for `http://`).
    H2,
    /// Cleartext HTTP/2 prior knowledge (`http://` upstreams).
    H2c,
}

impl FromStr for UpstreamProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "h1" | "http1" | "http/1.1" => Ok(Self::H1),
            "h2" | "http2" | "http/2" => Ok(Self::H2),
            "h2c" => Ok(Self::H2c),
            other => Err(format!(
                "invalid upstream protocol '{other}': expected auto, h1, h2, or h2c"
            )),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTlsConfig {
    /// Directory containing `tls.crt` and `tls.key` (e.g. a Kubernetes / cert-manager TLS Secret mount).
    pub cert_dir: Option<PathBuf>,
    /// Explicit path to PEM certificate chain file.
    pub cert: Option<PathBuf>,
    /// Explicit path to PEM private key file.
    pub key: Option<PathBuf>,
    /// Generate an in-memory self-signed certificate (for local development/testing only).
    #[serde(default)]
    pub self_signed: bool,
    /// Additional SAN hostnames when `self_signed = true`.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Interval for polling `tls.crt` / `tls.key` changes for zero-downtime cert-manager rotation.
    /// Defaults to `"30s"`. Set to `"none"` or `"0s"` to disable hot-reloading.
    pub reload_interval: Option<DurationSetting>,
    /// Enable HTTP/3 (QUIC over UDP on the listen port). Defaults to `true` when `[tls]` is present.
    pub http3: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_dir: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub self_signed: bool,
    pub hosts: Vec<String>,
    pub reload_interval: Option<Duration>,
    pub http3: bool,
}

impl TlsConfig {
    pub fn from_raw(raw: RawTlsConfig) -> Result<Self, ConfigError> {
        let http3 = raw.http3.unwrap_or(true);
        let reload_interval = match raw.reload_interval {
            Some(setting) => setting.into_option(),
            None => Some(DEFAULT_TLS_RELOAD_INTERVAL),
        };

        if raw.self_signed {
            if raw.cert.is_some() || raw.key.is_some() || raw.cert_dir.is_some() {
                return Err(ConfigError::InvalidTls(
                    "cannot specify cert, key, or cert_dir together with self_signed = true"
                        .to_string(),
                ));
            }
        } else if let Some(ref dir) = raw.cert_dir {
            if raw.cert.is_some() || raw.key.is_some() {
                return Err(ConfigError::InvalidTls(
                    "specify either 'cert_dir' or explicit 'cert'/'key', not both".to_string(),
                ));
            }
            if dir.as_os_str().is_empty() {
                return Err(ConfigError::InvalidTls(
                    "'cert_dir' cannot be empty".to_string(),
                ));
            }
        } else if raw.cert.is_none() || raw.key.is_none() {
            return Err(ConfigError::InvalidTls(
                "specify 'cert_dir' (for cert-manager tls.crt/tls.key), both 'cert' and 'key', or 'self_signed = true'".to_string(),
            ));
        }

        Ok(Self {
            cert_dir: raw.cert_dir,
            cert: raw.cert,
            key: raw.key,
            self_signed: raw.self_signed,
            hosts: raw.hosts,
            reload_interval,
            http3,
        })
    }

    /// Returns resolved `(cert_path, key_path)` for file-backed / cert-manager TLS.
    pub fn resolved_cert_and_key(&self) -> Option<(PathBuf, PathBuf)> {
        if self.self_signed {
            return None;
        }
        if let Some(dir) = &self.cert_dir {
            return Some((dir.join("tls.crt"), dir.join("tls.key")));
        }
        match (&self.cert, &self.key) {
            (Some(c), Some(k)) => Some((c.clone(), k.clone())),
            _ => None,
        }
    }

    /// Checks whether a directory contains standard cert-manager `tls.crt` and `tls.key` files.
    pub fn dir_has_tls_pair(dir: &Path) -> bool {
        dir.join("tls.crt").is_file() && dir.join("tls.key").is_file()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTimeouts {
    pub connect: Option<DurationSetting>,
    pub response_header: Option<DurationSetting>,
    pub idle: Option<DurationSetting>,
    pub request: Option<DurationSetting>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHeaders {
    #[serde(default)]
    pub request_set: BTreeMap<String, String>,
    #[serde(default)]
    pub response_set: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRoute {
    pub name: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub preserve_host: bool,
    pub upstream: Option<String>,
    pub upstreams: Option<Vec<String>>,
    #[serde(default)]
    pub upstream_protocol: UpstreamProtocol,
    #[serde(default)]
    pub upstream_insecure_skip_verify: bool,
    #[serde(default)]
    pub timeouts: RawTimeouts,
    #[serde(default)]
    pub headers: RawHeaders,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    pub listen: Option<String>,
    pub shutdown_timeout: Option<DurationSetting>,
    pub tls: Option<RawTlsConfig>,
    #[serde(default)]
    pub timeouts: RawTimeouts,
    #[serde(default)]
    pub routes: Vec<RawRoute>,
}

/// Resolved per-route timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutConfig {
    /// TCP connect timeout to upstream.
    pub connect: Duration,
    /// Maximum wait for upstream to return HTTP response headers.
    /// Does not apply once response body streaming or WebSocket tunneling starts.
    pub response_header: Option<Duration>,
    /// Idle timeout for pooled keep-alive connections and inactive streaming/WebSocket connections.
    /// `None` disables idle timeouts for long-lived streams and WebSockets.
    pub idle: Option<Duration>,
    /// Optional total end-to-end request timeout (primarily for short-lived HTTP endpoints).
    /// `None` allows arbitrarily long-lived streaming responses and WebSockets.
    pub request: Option<Duration>,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect: DEFAULT_CONNECT_TIMEOUT,
            response_header: Some(DEFAULT_RESPONSE_HEADER_TIMEOUT),
            idle: Some(DEFAULT_IDLE_TIMEOUT),
            request: None,
        }
    }
}

impl TimeoutConfig {
    pub fn apply_raw(&self, raw: &RawTimeouts) -> Self {
        let connect = match raw.connect {
            Some(DurationSetting::Duration(d)) => d,
            Some(DurationSetting::Disabled) => DEFAULT_CONNECT_TIMEOUT,
            None => self.connect,
        };
        let response_header = match raw.response_header {
            Some(setting) => setting.into_option(),
            None => self.response_header,
        };
        let idle = match raw.idle {
            Some(setting) => setting.into_option(),
            None => self.idle,
        };
        let request = match raw.request {
            Some(setting) => setting.into_option(),
            None => self.request,
        };

        Self {
            connect,
            response_header,
            idle,
            request,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    Http,
    Https,
}

impl UpstreamScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn is_tls(self) -> bool {
        matches!(self, Self::Https)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub raw: String,
    pub scheme: UpstreamScheme,
    pub authority: String,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl Upstream {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("upstream address cannot be empty".to_string());
        }

        let (scheme, normalized) = if let Some(rest) = trimmed.strip_prefix("ws://") {
            (UpstreamScheme::Http, format!("http://{rest}"))
        } else if let Some(rest) = trimmed.strip_prefix("wss://") {
            (UpstreamScheme::Https, format!("https://{rest}"))
        } else if trimmed.starts_with("http://") {
            (UpstreamScheme::Http, trimmed.to_string())
        } else if trimmed.starts_with("https://") {
            (UpstreamScheme::Https, trimmed.to_string())
        } else if trimmed.contains("://") {
            return Err(format!(
                "unsupported upstream scheme in '{trimmed}'; expected http://, https://, ws://, wss://, or host:port"
            ));
        } else {
            (UpstreamScheme::Http, format!("http://{trimmed}"))
        };

        let uri: Uri = normalized
            .parse()
            .map_err(|e| format!("invalid upstream URI '{trimmed}': {e}"))?;

        let authority = uri
            .authority()
            .ok_or_else(|| format!("upstream '{trimmed}' is missing host/authority"))?;
        let host = authority.host().to_string();
        if host.is_empty() {
            return Err(format!("upstream '{trimmed}' has an empty host"));
        }
        let default_port = if scheme.is_tls() { 443 } else { 80 };
        let port = authority.port_u16().unwrap_or(default_port);
        let authority_str = authority.as_str().to_string();

        let raw_path = uri.path();
        let base_path = if raw_path == "/" || raw_path.is_empty() {
            String::new()
        } else {
            raw_path.trim_end_matches('/').to_string()
        };

        Ok(Self {
            raw: trimmed.to_string(),
            scheme,
            authority: authority_str,
            host,
            port,
            base_path,
        })
    }

    pub fn is_tls(&self) -> bool {
        self.scheme.is_tls()
    }

    /// TCP connect target (`host:port`, with IPv6 already bracketed by `http::Uri`).
    pub fn tcp_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Unbracketed hostname for TLS SNI `ServerName`.
    pub fn tls_server_name(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    /// Build the origin-form path and query (`/path?query`) for this upstream.
    pub fn build_origin_path_and_query(&self, req_path: &str, query: Option<&str>) -> String {
        let mut out = String::new();
        if self.base_path.is_empty() {
            if req_path.is_empty() {
                out.push('/');
            } else {
                out.push_str(req_path);
            }
        } else {
            out.push_str(&self.base_path);
            if req_path != "/" && !req_path.is_empty() {
                if !req_path.starts_with('/') {
                    out.push('/');
                }
                out.push_str(req_path);
            }
        }

        if let Some(q) = query {
            out.push('?');
            out.push_str(q);
        }
        out
    }

    /// Build the absolute `http(s)://authority/path?query` URI for hyper's client.
    pub fn build_uri(&self, req_path: &str, query: Option<&str>) -> Result<Uri, http::Error> {
        let path_and_query = self.build_origin_path_and_query(req_path, query);
        Uri::builder()
            .scheme(self.scheme.as_str())
            .authority(self.authority.as_str())
            .path_and_query(path_and_query)
            .build()
    }
}

#[derive(Debug, Clone)]
pub struct RouteConfig {
    pub name: String,
    pub host: Option<String>,
    pub path_prefix: String,
    pub strip_prefix: bool,
    pub preserve_host: bool,
    pub upstreams: Vec<Upstream>,
    pub upstream_protocol: UpstreamProtocol,
    pub upstream_insecure_skip_verify: bool,
    pub timeouts: TimeoutConfig,
    pub request_headers: Vec<(HeaderName, HeaderValue)>,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub shutdown_timeout: Duration,
    pub tls: Option<TlsConfig>,
    pub global_idle_timeout: Option<Duration>,
    pub routes: Vec<RouteConfig>,
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(content: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(content)?;
        Self::from_raw(raw)
    }

    pub fn from_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        let listen_str = raw.listen.as_deref().unwrap_or(DEFAULT_LISTEN);
        let listen = parse_listen_addr(listen_str)?;

        let shutdown_timeout = match raw.shutdown_timeout {
            Some(DurationSetting::Duration(d)) => d,
            Some(DurationSetting::Disabled) => Duration::ZERO,
            None => DEFAULT_SHUTDOWN_TIMEOUT,
        };

        let tls = match raw.tls {
            Some(raw_tls) => Some(TlsConfig::from_raw(raw_tls)?),
            None => None,
        };

        let global_timeouts = TimeoutConfig::default().apply_raw(&raw.timeouts);

        if raw.routes.is_empty() {
            return Err(ConfigError::NoRoutes);
        }

        let mut routes = Vec::with_capacity(raw.routes.len());
        for (idx, raw_route) in raw.routes.into_iter().enumerate() {
            let route_name = raw_route
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("route-{idx}"));

            let host = match raw_route.host {
                Some(h) => {
                    let normalized = normalize_host_pattern(&h).map_err(|message| {
                        ConfigError::InvalidRoute {
                            route: route_name.clone(),
                            message,
                        }
                    })?;
                    Some(normalized)
                }
                None => None,
            };

            let path_prefix =
                normalize_path_prefix(raw_route.path.as_deref()).map_err(|message| {
                    ConfigError::InvalidRoute {
                        route: route_name.clone(),
                        message,
                    }
                })?;

            let raw_upstreams = match (raw_route.upstream, raw_route.upstreams) {
                (Some(_), Some(_)) => {
                    return Err(ConfigError::InvalidRoute {
                        route: route_name,
                        message: "specify either 'upstream' or 'upstreams', not both".to_string(),
                    });
                }
                (Some(single), None) => vec![single],
                (None, Some(list)) => list,
                (None, None) => {
                    return Err(ConfigError::InvalidRoute {
                        route: route_name,
                        message: "must specify 'upstream' or 'upstreams'".to_string(),
                    });
                }
            };

            if raw_upstreams.is_empty() {
                return Err(ConfigError::InvalidRoute {
                    route: route_name,
                    message: "'upstreams' list cannot be empty".to_string(),
                });
            }

            let mut upstreams = Vec::with_capacity(raw_upstreams.len());
            for entry in &raw_upstreams {
                let parsed =
                    Upstream::parse(entry).map_err(|message| ConfigError::InvalidRoute {
                        route: route_name.clone(),
                        message,
                    })?;
                if raw_route.upstream_protocol == UpstreamProtocol::H2c && parsed.is_tls() {
                    return Err(ConfigError::InvalidRoute {
                        route: route_name.clone(),
                        message: format!(
                            "upstream '{}' uses TLS, which cannot be combined with upstream_protocol = \"h2c\"; use \"h2\" or \"auto\"",
                            parsed.raw
                        ),
                    });
                }
                upstreams.push(parsed);
            }

            let request_headers =
                parse_headers(&raw_route.headers.request_set, &route_name, "request_set")?;
            let response_headers =
                parse_headers(&raw_route.headers.response_set, &route_name, "response_set")?;

            let timeouts = global_timeouts.apply_raw(&raw_route.timeouts);

            routes.push(RouteConfig {
                name: route_name,
                host,
                path_prefix,
                strip_prefix: raw_route.strip_prefix,
                preserve_host: raw_route.preserve_host,
                upstreams,
                upstream_protocol: raw_route.upstream_protocol,
                upstream_insecure_skip_verify: raw_route.upstream_insecure_skip_verify,
                timeouts,
                request_headers,
                response_headers,
            });
        }

        Ok(Self {
            listen,
            shutdown_timeout,
            tls,
            global_idle_timeout: global_timeouts.idle,
            routes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_quick_cli(
        listen: &str,
        upstreams: Vec<String>,
        preserve_host: bool,
        upstream_protocol: UpstreamProtocol,
        upstream_insecure_skip_verify: bool,
        tls: Option<RawTlsConfig>,
        timeouts: RawTimeouts,
    ) -> Result<Self, ConfigError> {
        let raw = RawConfig {
            listen: Some(listen.to_string()),
            shutdown_timeout: None,
            tls,
            timeouts: RawTimeouts::default(),
            routes: vec![RawRoute {
                name: Some("default".to_string()),
                host: None,
                path: Some("/".to_string()),
                strip_prefix: false,
                preserve_host,
                upstream: None,
                upstreams: Some(upstreams),
                upstream_protocol,
                upstream_insecure_skip_verify,
                timeouts,
                headers: RawHeaders::default(),
            }],
        };
        Self::from_raw(raw)
    }
}

/// Parses human-readable durations such as `"500ms"`, `"5s"`, `"1m30s"`, `"2h"`, or `"1d"`.
pub fn parse_human_duration(input: &str) -> Result<Duration, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("duration cannot be empty".to_string());
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total = Duration::ZERO;
    let mut saw_part = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!("expected number at '{}'", &s[i..]));
        }
        let value: u64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("number overflow in '{}'", &s[num_start..i]))?;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == unit_start {
            return Err(format!("missing unit after '{value}'"));
        }
        let unit = &s[unit_start..i];

        let part = match unit.to_ascii_lowercase().as_str() {
            "ns" => Duration::from_nanos(value),
            "us" | "usec" => Duration::from_micros(value),
            "ms" | "msec" => Duration::from_millis(value),
            "s" | "sec" | "secs" => Duration::from_secs(value),
            "m" | "min" | "mins" => value
                .checked_mul(60)
                .map(Duration::from_secs)
                .ok_or_else(|| "duration overflow".to_string())?,
            "h" | "hr" | "hrs" => value
                .checked_mul(3600)
                .map(Duration::from_secs)
                .ok_or_else(|| "duration overflow".to_string())?,
            "d" | "day" | "days" => value
                .checked_mul(86_400)
                .map(Duration::from_secs)
                .ok_or_else(|| "duration overflow".to_string())?,
            other => return Err(format!("unknown duration unit '{other}'")),
        };

        total = total
            .checked_add(part)
            .ok_or_else(|| "duration overflow".to_string())?;
        saw_part = true;
    }

    if !saw_part {
        return Err("duration cannot be empty".to_string());
    }

    Ok(total)
}

/// Formats a `Duration` cleanly (e.g. `"500ms"`, `"10s"`, `"1m30s"`, `"2h"`).
pub fn format_human_duration(dur: Duration) -> String {
    if dur.is_zero() {
        return "0s".to_string();
    }

    let mut secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let mut out = String::new();

    if secs >= 86_400 {
        let days = secs / 86_400;
        secs %= 86_400;
        out.push_str(&format!("{days}d"));
    }
    if secs >= 3600 {
        let hours = secs / 3600;
        secs %= 3600;
        out.push_str(&format!("{hours}h"));
    }
    if secs >= 60 {
        let mins = secs / 60;
        secs %= 60;
        out.push_str(&format!("{mins}m"));
    }
    if secs > 0 {
        out.push_str(&format!("{secs}s"));
    }
    if millis > 0 {
        out.push_str(&format!("{millis}ms"));
    } else if out.is_empty() {
        out.push_str(&format!("{}ns", dur.subsec_nanos()));
    }

    out
}

/// Parses standard `SocketAddr` or Caddy-style `:8080` shorthand (mapped to `0.0.0.0:8080`).
pub fn parse_listen_addr(raw: &str) -> Result<SocketAddr, ConfigError> {
    let trimmed = raw.trim();
    let candidate = if let Some(port) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        trimmed.to_string()
    };

    candidate
        .parse::<SocketAddr>()
        .map_err(|_| ConfigError::InvalidListenAddr(raw.to_string()))
}

fn normalize_host_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("host pattern cannot be empty".to_string());
    }
    if trimmed.contains('/') || trimmed.contains(':') {
        return Err(format!(
            "invalid host '{raw}': specify hostname only (without scheme, port, or path)"
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err(format!("invalid wildcard host '{raw}'"));
        }
    } else if trimmed.contains('*') {
        return Err(format!(
            "invalid host '{raw}': wildcards are only supported as a leading '*.'"
        ));
    }
    Ok(trimmed)
}

fn normalize_path_prefix(raw: Option<&str>) -> Result<String, String> {
    let Some(path) = raw else {
        return Ok("/".to_string());
    };
    let trimmed = path.trim();
    if !trimmed.starts_with('/') {
        return Err(format!("path '{trimmed}' must start with '/'"));
    }
    let without_glob = trimmed.strip_suffix("/*").unwrap_or(trimmed);
    let normalized = without_glob.trim_end_matches('/');
    if normalized.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(normalized.to_string())
    }
}

fn parse_headers(
    map: &BTreeMap<String, String>,
    route_name: &str,
    section: &str,
) -> Result<Vec<(HeaderName, HeaderValue)>, ConfigError> {
    let mut parsed = Vec::with_capacity(map.len());
    for (k, v) in map {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| ConfigError::InvalidRoute {
            route: route_name.to_string(),
            message: format!("invalid header name '{k}' in headers.{section}: {e}"),
        })?;
        let value = HeaderValue::from_str(v).map_err(|e| ConfigError::InvalidRoute {
            route: route_name.to_string(),
            message: format!("invalid header value for '{k}' in headers.{section}: {e}"),
        })?;
        parsed.push((name, value));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_human_durations() {
        assert_eq!(parse_human_duration("0s").unwrap(), Duration::ZERO);
        assert_eq!(
            parse_human_duration("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            parse_human_duration("1m30s").unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            parse_human_duration("2h 15m").unwrap(),
            Duration::from_secs(2 * 3600 + 15 * 60)
        );
        assert!(parse_human_duration("10").is_err());
        assert!(parse_human_duration("10x").is_err());
        assert!(parse_human_duration("").is_err());

        assert_eq!(format_human_duration(Duration::ZERO), "0s");
        assert_eq!(format_human_duration(Duration::from_millis(250)), "250ms");
        assert_eq!(format_human_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(format_human_duration(Duration::from_secs(3600)), "1h");
    }

    #[test]
    fn parses_caddy_style_listen_shorthand() {
        assert_eq!(
            parse_listen_addr(":8080").unwrap(),
            "0.0.0.0:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_listen_addr("127.0.0.1:9090").unwrap(),
            "127.0.0.1:9090".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn parses_cert_manager_cert_dir_and_reload_interval() {
        let toml = r#"
            listen = ":8443"

            [tls]
            cert_dir = "/etc/rprox/tls"
            reload_interval = "15s"
            http3 = true

            [[routes]]
            path = "/"
            upstream = "127.0.0.1:3000"
        "#;

        let cfg = Config::from_toml_str(toml).unwrap();
        let tls = cfg.tls.as_ref().unwrap();
        assert_eq!(
            tls.resolved_cert_and_key(),
            Some((
                PathBuf::from("/etc/rprox/tls/tls.crt"),
                PathBuf::from("/etc/rprox/tls/tls.key"),
            ))
        );
        assert_eq!(tls.reload_interval, Some(Duration::from_secs(15)));
        assert!(tls.http3);
    }

    #[test]
    fn parses_full_toml_with_tls_http2_http3_and_overrides() {
        let toml = r#"
            listen = ":8443"
            shutdown_timeout = "15s"

            [tls]
            self_signed = true
            hosts = ["api.localhost"]
            http3 = true

            [timeouts]
            connect = "3s"
            response_header = "20s"
            idle = "45s"
            request = "60s"

            [[routes]]
            name = "api"
            host = "API.Localhost"
            path = "/v1/*"
            strip_prefix = true
            upstream_protocol = "h2c"
            upstreams = ["127.0.0.1:3001", "http://127.0.0.1:3002"]

            [[routes]]
            name = "secure-ws"
            path = "/ws"
            upstream = "wss://127.0.0.1:4443"
            upstream_insecure_skip_verify = true

            [routes.timeouts]
            idle = "none"
            request = "0s"
        "#;

        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:8443".parse().unwrap());
        assert_eq!(cfg.shutdown_timeout, Duration::from_secs(15));
        let tls = cfg.tls.as_ref().unwrap();
        assert!(tls.self_signed);
        assert!(tls.http3);
        assert_eq!(cfg.routes.len(), 2);

        let api = &cfg.routes[0];
        assert_eq!(api.host.as_deref(), Some("api.localhost"));
        assert_eq!(api.path_prefix, "/v1");
        assert!(api.strip_prefix);
        assert_eq!(api.upstream_protocol, UpstreamProtocol::H2c);
        assert_eq!(api.upstreams.len(), 2);
        assert_eq!(api.timeouts.connect, Duration::from_secs(3));
        assert_eq!(api.timeouts.response_header, Some(Duration::from_secs(20)));
        assert_eq!(api.timeouts.idle, Some(Duration::from_secs(45)));
        assert_eq!(api.timeouts.request, Some(Duration::from_secs(60)));

        let ws = &cfg.routes[1];
        assert!(ws.upstreams[0].is_tls());
        assert_eq!(ws.upstreams[0].authority, "127.0.0.1:4443");
        assert!(ws.upstream_insecure_skip_verify);
        assert_eq!(ws.timeouts.idle, None);
        assert_eq!(ws.timeouts.request, None);
    }

    #[test]
    fn rejects_ambiguous_upstream_fields() {
        let toml = r#"
            [[routes]]
            upstream = "127.0.0.1:3000"
            upstreams = ["127.0.0.1:3001"]
        "#;
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn upstream_builds_paths_cleanly() {
        let u = Upstream::parse("https://example.com/base/").unwrap();
        assert!(u.is_tls());
        assert_eq!(u.port, 443);
        assert_eq!(u.base_path, "/base");
        assert_eq!(u.build_origin_path_and_query("/", None), "/base");
        assert_eq!(
            u.build_origin_path_and_query("/users", Some("page=2")),
            "/base/users?page=2"
        );
    }
}

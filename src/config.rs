use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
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

        let dur = humantime::parse_duration(trimmed)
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
    pub timeouts: RawTimeouts,
    #[serde(default)]
    pub headers: RawHeaders,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    pub listen: Option<String>,
    pub shutdown_timeout: Option<DurationSetting>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub raw: String,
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

        let normalized = if let Some(rest) = trimmed.strip_prefix("ws://") {
            format!("http://{rest}")
        } else if trimmed.starts_with("https://") || trimmed.starts_with("wss://") {
            return Err(format!(
                "TLS upstreams ('{trimmed}') are not yet supported; use http://, ws://, or host:port"
            ));
        } else if trimmed.contains("://") {
            if !trimmed.starts_with("http://") {
                return Err(format!(
                    "unsupported upstream scheme in '{trimmed}'; expected http://, ws://, or host:port"
                ));
            }
            trimmed.to_string()
        } else {
            format!("http://{trimmed}")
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
        let port = authority.port_u16().unwrap_or(80);
        let authority_str = authority.as_str().to_string();

        let raw_path = uri.path();
        let base_path = if raw_path == "/" || raw_path.is_empty() {
            String::new()
        } else {
            raw_path.trim_end_matches('/').to_string()
        };

        Ok(Self {
            raw: trimmed.to_string(),
            authority: authority_str,
            host,
            port,
            base_path,
        })
    }

    /// TCP connect target (`host:port`, with IPv6 already bracketed by `http::Uri`).
    pub fn tcp_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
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

    /// Build the absolute `http://authority/path?query` URI for hyper's legacy client.
    pub fn build_http_uri(&self, req_path: &str, query: Option<&str>) -> Result<Uri, http::Error> {
        let path_and_query = self.build_origin_path_and_query(req_path, query);
        Uri::builder()
            .scheme("http")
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
    pub timeouts: TimeoutConfig,
    pub request_headers: Vec<(HeaderName, HeaderValue)>,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub shutdown_timeout: Duration,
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
                timeouts,
                request_headers,
                response_headers,
            });
        }

        Ok(Self {
            listen,
            shutdown_timeout,
            routes,
        })
    }

    pub fn from_quick_cli(
        listen: &str,
        upstreams: Vec<String>,
        preserve_host: bool,
        timeouts: RawTimeouts,
    ) -> Result<Self, ConfigError> {
        let raw = RawConfig {
            listen: Some(listen.to_string()),
            shutdown_timeout: None,
            timeouts: RawTimeouts::default(),
            routes: vec![RawRoute {
                name: Some("default".to_string()),
                host: None,
                path: Some("/".to_string()),
                strip_prefix: false,
                preserve_host,
                upstream: None,
                upstreams: Some(upstreams),
                timeouts,
                headers: RawHeaders::default(),
            }],
        };
        Self::from_raw(raw)
    }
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
    // Support Caddy-style `/api/*` shorthand by stripping a trailing `/*`.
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
    fn parses_full_toml_with_timeout_inheritance_and_overrides() {
        let toml = r#"
            listen = ":8080"
            shutdown_timeout = "15s"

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
            upstreams = ["127.0.0.1:3001", "http://127.0.0.1:3002"]

            [[routes]]
            name = "ws"
            path = "/ws"
            upstream = "ws://127.0.0.1:4000"

            [routes.timeouts]
            idle = "none"
            request = "0s"
        "#;

        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(cfg.shutdown_timeout, Duration::from_secs(15));
        assert_eq!(cfg.routes.len(), 2);

        let api = &cfg.routes[0];
        assert_eq!(api.host.as_deref(), Some("api.localhost"));
        assert_eq!(api.path_prefix, "/v1");
        assert!(api.strip_prefix);
        assert_eq!(api.upstreams.len(), 2);
        assert_eq!(api.timeouts.connect, Duration::from_secs(3));
        assert_eq!(api.timeouts.response_header, Some(Duration::from_secs(20)));
        assert_eq!(api.timeouts.idle, Some(Duration::from_secs(45)));
        assert_eq!(api.timeouts.request, Some(Duration::from_secs(60)));

        let ws = &cfg.routes[1];
        assert_eq!(ws.upstreams[0].authority, "127.0.0.1:4000");
        assert_eq!(ws.timeouts.idle, None);
        assert_eq!(ws.timeouts.request, None);
        assert_eq!(ws.timeouts.connect, Duration::from_secs(3));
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
        let u = Upstream::parse("http://127.0.0.1:3000/base/").unwrap();
        assert_eq!(u.base_path, "/base");
        assert_eq!(u.build_origin_path_and_query("/", None), "/base");
        assert_eq!(
            u.build_origin_path_and_query("/users", Some("page=2")),
            "/base/users?page=2"
        );
    }
}

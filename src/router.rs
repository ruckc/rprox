use std::sync::atomic::{AtomicUsize, Ordering};

use http::header::{HeaderName, HeaderValue};

use crate::config::{RouteConfig, TimeoutConfig, Upstream, UpstreamProtocol};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMatcher {
    Any,
    Exact(String),
    /// Stores the suffix including the leading dot, e.g. `.example.com`.
    Wildcard(String),
}

impl HostMatcher {
    fn from_pattern(pattern: Option<&str>) -> Self {
        match pattern {
            None => Self::Any,
            Some(p) => {
                if let Some(suffix) = p.strip_prefix('*') {
                    // `*.example.com` -> `.example.com`
                    Self::Wildcard(suffix.to_ascii_lowercase())
                } else {
                    Self::Exact(p.to_ascii_lowercase())
                }
            }
        }
    }

    /// Returns `(rank, specificity_len)` if the normalized hostname matches.
    fn match_rank(&self, host: Option<&str>) -> Option<(u8, usize)> {
        match self {
            Self::Any => Some((0, 0)),
            Self::Wildcard(suffix) => {
                let h = host?;
                if h.len() > suffix.len() && h.ends_with(suffix.as_str()) {
                    Some((1, suffix.len()))
                } else {
                    None
                }
            }
            Self::Exact(expected) => {
                let h = host?;
                if h == expected {
                    Some((2, expected.len()))
                } else {
                    None
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct Route {
    pub index: usize,
    pub name: String,
    pub host: HostMatcher,
    pub path_prefix: String,
    pub strip_prefix: bool,
    pub preserve_host: bool,
    pub upstreams: Vec<Upstream>,
    pub upstream_protocol: UpstreamProtocol,
    pub upstream_insecure_skip_verify: bool,
    next_upstream: AtomicUsize,
    pub timeouts: TimeoutConfig,
    pub request_headers: Vec<(HeaderName, HeaderValue)>,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
}

impl Route {
    fn from_config(index: usize, cfg: RouteConfig) -> Self {
        Self {
            index,
            name: cfg.name,
            host: HostMatcher::from_pattern(cfg.host.as_deref()),
            path_prefix: cfg.path_prefix,
            strip_prefix: cfg.strip_prefix,
            preserve_host: cfg.preserve_host,
            upstreams: cfg.upstreams,
            upstream_protocol: cfg.upstream_protocol,
            upstream_insecure_skip_verify: cfg.upstream_insecure_skip_verify,
            next_upstream: AtomicUsize::new(0),
            timeouts: cfg.timeouts,
            request_headers: cfg.request_headers,
            response_headers: cfg.response_headers,
        }
    }

    /// Select the next upstream using lock-free round-robin.
    pub fn pick_upstream(&self) -> &Upstream {
        if self.upstreams.len() == 1 {
            return &self.upstreams[0];
        }
        let idx = self.next_upstream.fetch_add(1, Ordering::Relaxed) % self.upstreams.len();
        &self.upstreams[idx]
    }

    fn matches_path(&self, req_path: &str) -> bool {
        if self.path_prefix == "/" {
            return true;
        }
        if let Some(rest) = req_path.strip_prefix(&self.path_prefix) {
            rest.is_empty() || rest.starts_with('/')
        } else {
            false
        }
    }

    pub fn rewrite_path(&self, req_path: &str) -> String {
        if !self.strip_prefix || self.path_prefix == "/" {
            return req_path.to_string();
        }
        match req_path.strip_prefix(&self.path_prefix) {
            Some("") | None => "/".to_string(),
            Some(rest) if rest.starts_with('/') => rest.to_string(),
            Some(rest) => format!("/{rest}"),
        }
    }
}

#[derive(Debug)]
pub struct RouteMatch<'a> {
    pub route: &'a Route,
    pub upstream: &'a Upstream,
    pub rewritten_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct MatchScore {
    host_rank: u8,
    host_specificity: usize,
    path_len: usize,
    reverse_index: usize,
}

#[derive(Debug)]
pub struct Router {
    routes: Vec<Route>,
}

impl Router {
    pub fn new(configs: Vec<RouteConfig>) -> Self {
        let routes = configs
            .into_iter()
            .enumerate()
            .map(|(i, cfg)| Route::from_config(i, cfg))
            .collect();
        Self { routes }
    }

    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Matches a request by host specificity (exact > wildcard > catch-all)
    /// and then longest matching path prefix. Ties preserve config order.
    pub fn match_request(&self, host_header: Option<&str>, path: &str) -> Option<RouteMatch<'_>> {
        let normalized_host = host_header.and_then(extract_hostname);
        let req_path = if path.is_empty() { "/" } else { path };

        let mut best: Option<(&Route, MatchScore)> = None;

        for route in &self.routes {
            let Some((host_rank, host_specificity)) =
                route.host.match_rank(normalized_host.as_deref())
            else {
                continue;
            };
            if !route.matches_path(req_path) {
                continue;
            }

            let path_len = if route.path_prefix == "/" {
                0
            } else {
                route.path_prefix.len()
            };
            // Higher score wins; `usize::MAX - route.index` breaks ties in favor of earlier routes.
            let score = MatchScore {
                host_rank,
                host_specificity,
                path_len,
                reverse_index: usize::MAX - route.index,
            };

            if best.is_none_or(|(_, best_score)| score > best_score) {
                best = Some((route, score));
            }
        }

        let (route, _) = best?;
        let upstream = route.pick_upstream();
        let rewritten_path = route.rewrite_path(req_path);

        Some(RouteMatch {
            route,
            upstream,
            rewritten_path,
        })
    }
}

/// Extracts and lowercases the hostname from a `Host` header value, stripping any `:port`.
pub fn extract_hostname(host_header: &str) -> Option<String> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Handle bracketed IPv6 like `[::1]:8080` or `[::1]`.
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return Some(trimmed[..=end].to_ascii_lowercase());
        }
        return None;
    }

    let host = match trimmed.rsplit_once(':') {
        Some((h, _port)) => h,
        None => trimmed,
    };

    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn test_router() -> Router {
        let cfg = Config::from_toml_str(
            r#"
            [[routes]]
            name = "catch-all"
            path = "/"
            upstream = "127.0.0.1:3000"

            [[routes]]
            name = "api-v1"
            host = "api.example.com"
            path = "/v1"
            strip_prefix = true
            upstreams = ["127.0.0.1:4001", "127.0.0.1:4002"]

            [[routes]]
            name = "api-root"
            host = "api.example.com"
            path = "/"
            upstream = "127.0.0.1:4000"

            [[routes]]
            name = "wildcard"
            host = "*.example.com"
            path = "/ws"
            upstream = "127.0.0.1:5000"

            [[routes]]
            name = "global-api"
            path = "/api"
            strip_prefix = true
            upstream = "127.0.0.1:6000"
            "#,
        )
        .unwrap();
        Router::new(cfg.routes)
    }

    #[test]
    fn prefers_exact_host_over_wildcard_and_catch_all() {
        let router = test_router();

        let m = router
            .match_request(Some("api.example.com:8080"), "/v1/users")
            .unwrap();
        assert_eq!(m.route.name, "api-v1");
        assert_eq!(m.rewritten_path, "/users");

        let m = router
            .match_request(Some("chat.example.com"), "/ws/room1")
            .unwrap();
        assert_eq!(m.route.name, "wildcard");
        assert_eq!(m.rewritten_path, "/ws/room1");

        // Wildcard should not match bare apex domain.
        let m = router.match_request(Some("example.com"), "/ws").unwrap();
        assert_eq!(m.route.name, "catch-all");
    }

    #[test]
    fn enforces_path_segment_boundaries() {
        let router = test_router();

        let m = router.match_request(None, "/api").unwrap();
        assert_eq!(m.route.name, "global-api");
        assert_eq!(m.rewritten_path, "/");

        let m = router.match_request(None, "/api/items").unwrap();
        assert_eq!(m.route.name, "global-api");
        assert_eq!(m.rewritten_path, "/items");

        // `/apiv2` must NOT match `/api`.
        let m = router.match_request(None, "/apiv2").unwrap();
        assert_eq!(m.route.name, "catch-all");
        assert_eq!(m.rewritten_path, "/apiv2");
    }

    #[test]
    fn round_robins_across_upstreams() {
        let router = test_router();

        let first = router
            .match_request(Some("api.example.com"), "/v1/ping")
            .unwrap();
        let second = router
            .match_request(Some("api.example.com"), "/v1/ping")
            .unwrap();
        let third = router
            .match_request(Some("api.example.com"), "/v1/ping")
            .unwrap();

        assert_eq!(first.upstream.authority, "127.0.0.1:4001");
        assert_eq!(second.upstream.authority, "127.0.0.1:4002");
        assert_eq!(third.upstream.authority, "127.0.0.1:4001");
    }
}

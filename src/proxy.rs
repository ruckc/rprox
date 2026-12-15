use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ALT_SVC, CONNECTION, HOST, HeaderName, HeaderValue, UPGRADE};
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::config::{Config, Upstream, UpstreamProtocol};
use crate::router::{Route, Router};
use crate::tls::build_upstream_tls_config;

const UPGRADE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE: Duration = Duration::from_secs(60);
const RELAY_BUF_SIZE: usize = 16 * 1024;

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Error)]
pub enum ProxyBodyError {
    #[error("upstream stream error: {0}")]
    Hyper(#[from] hyper::Error),

    #[error("http/3 stream error: {0}")]
    Http3(String),

    #[error("stream idle timeout exceeded")]
    IdleTimeout,

    #[error("total request timeout exceeded")]
    RequestTimeout,
}

pub type ProxyBody = BoxBody<Bytes, ProxyBodyError>;

/// Per-request transport metadata passed from TCP/TLS (HTTP/1.1, HTTP/2) or QUIC (HTTP/3) listeners.
pub struct RequestContext {
    pub client_addr: SocketAddr,
    pub is_tls: bool,
    pub alt_svc_port: Option<u16>,
    pub client_upgrade: Option<hyper::upgrade::OnUpgrade>,
}

/// Wraps a streaming HTTP body to enforce per-route idle timeouts and optional
/// total request deadlines without buffering response chunks.
pub struct TimeoutBody<B> {
    inner: B,
    idle_duration: Option<Duration>,
    idle_sleep: Option<Pin<Box<Sleep>>>,
    request_sleep: Option<Pin<Box<Sleep>>>,
}

impl<B> TimeoutBody<B> {
    pub fn new(
        inner: B,
        idle_duration: Option<Duration>,
        request_deadline: Option<Instant>,
    ) -> Self {
        let idle_sleep = idle_duration.map(|d| Box::pin(tokio::time::sleep(d)));
        let request_sleep = request_deadline.map(|dl| Box::pin(tokio::time::sleep_until(dl)));
        Self {
            inner,
            idle_duration,
            idle_sleep,
            request_sleep,
        }
    }
}

impl<B> Body for TimeoutBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<ProxyBodyError>,
{
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();

        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(dur), Some(sleep)) = (this.idle_duration, this.idle_sleep.as_mut()) {
                    sleep.as_mut().reset(Instant::now() + dur);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if let Some(sleep) = this.request_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Some(Err(ProxyBodyError::RequestTimeout)));
                }
                if let Some(sleep) = this.idle_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Some(Err(ProxyBodyError::IdleTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

type UpstreamClient = Client<HttpsConnector<HttpConnector>, ProxyBody>;

pub struct ProxyState {
    router: Router,
    clients: Vec<UpstreamClient>,
    shutdown_rx: watch::Receiver<bool>,
}

impl ProxyState {
    pub fn new(config: &Config, shutdown_rx: watch::Receiver<bool>) -> Self {
        let router = Router::new(config.routes.clone());
        let clients = router.routes().iter().map(build_route_client).collect();

        Self {
            router,
            clients,
            shutdown_rx,
        }
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    pub async fn handle_request(
        self: Arc<Self>,
        req: Request<ProxyBody>,
        ctx: RequestContext,
    ) -> Response<ProxyBody> {
        let started_at = Instant::now();
        let method = req.method().clone();
        let client_version = req.version();
        let req_path = req.uri().path().to_string();
        let req_query = req.uri().query().map(str::to_string);
        let original_host = extract_request_host(&req);

        let Some(matched) = self
            .router
            .match_request(original_host.as_deref(), &req_path)
        else {
            debug!(
                client_addr = %ctx.client_addr,
                %method,
                ?client_version,
                host = original_host.as_deref().unwrap_or(""),
                path = %req_path,
                "no matching route"
            );
            return text_response(StatusCode::NOT_FOUND, "404 Not Found: no matching route\n");
        };

        let route = matched.route;
        let upstream = matched.upstream;
        let rewritten_path = matched.rewritten_path;
        let is_upgrade = ctx.client_upgrade.is_some() && is_upgrade_request(req.headers());

        let mut resp = if is_upgrade {
            let client_upgrade = ctx.client_upgrade.expect("checked is_some above");
            self.proxy_upgrade(
                req,
                client_upgrade,
                route,
                upstream,
                &rewritten_path,
                req_query.as_deref(),
                original_host.as_deref(),
                ctx.client_addr,
                ctx.is_tls,
                started_at,
            )
            .await
        } else {
            self.proxy_http(
                req,
                route,
                upstream,
                &rewritten_path,
                req_query.as_deref(),
                original_host.as_deref(),
                ctx.client_addr,
                ctx.is_tls,
                started_at,
            )
            .await
        };

        // Advertise HTTP/3 availability to TLS HTTP/1.1 & HTTP/2 clients.
        if let Some(port) = ctx.alt_svc_port
            && resp.status() != StatusCode::SWITCHING_PROTOCOLS
            && !resp.headers().contains_key(ALT_SVC)
            && let Ok(val) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
        {
            resp.headers_mut().insert(ALT_SVC, val);
        }

        info!(
            client_addr = %ctx.client_addr,
            %method,
            proto = ?client_version,
            host = original_host.as_deref().unwrap_or("-"),
            path = %req_path,
            route = %route.name,
            upstream = %upstream.raw,
            upgrade = is_upgrade,
            status = resp.status().as_u16(),
            latency_ms = started_at.elapsed().as_millis() as u64,
            "proxied request"
        );

        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_http(
        &self,
        req: Request<ProxyBody>,
        route: &Route,
        upstream: &Upstream,
        rewritten_path: &str,
        query: Option<&str>,
        original_host: Option<&str>,
        client_addr: SocketAddr,
        is_tls: bool,
        started_at: Instant,
    ) -> Response<ProxyBody> {
        let target_uri = match upstream.build_uri(rewritten_path, query) {
            Ok(uri) => uri,
            Err(err) => {
                warn!(route = %route.name, %err, "failed to build upstream URI");
                return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway\n");
            }
        };

        let request_deadline = route.timeouts.request.map(|d| started_at + d);
        let (mut parts, incoming_body) = req.into_parts();
        parts.uri = target_uri;
        parts.version = match route.upstream_protocol {
            UpstreamProtocol::H2c => Version::HTTP_2,
            UpstreamProtocol::H2 if !upstream.is_tls() => Version::HTTP_2,
            _ => Version::HTTP_11,
        };

        prepare_upstream_headers(
            &mut parts.headers,
            route,
            upstream,
            original_host,
            client_addr,
            is_tls,
            false,
            false,
        );

        let body: ProxyBody =
            TimeoutBody::new(incoming_body, route.timeouts.idle, request_deadline).boxed();
        let upstream_req = Request::from_parts(parts, body);

        let client = &self.clients[route.index];
        let header_wait = effective_header_timeout(route.timeouts, request_deadline);

        let upstream_res = match header_wait {
            Some(dur) => match tokio::time::timeout(dur, client.request(upstream_req)).await {
                Ok(res) => res,
                Err(_) => {
                    warn!(
                        route = %route.name,
                        upstream = %upstream.raw,
                        timeout_ms = dur.as_millis() as u64,
                        "upstream response header timeout"
                    );
                    return text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "504 Gateway Timeout: upstream did not respond in time\n",
                    );
                }
            },
            None => client.request(upstream_req).await,
        };

        let upstream_res = match upstream_res {
            Ok(res) => res,
            Err(err) => {
                warn!(
                    route = %route.name,
                    upstream = %upstream.raw,
                    %err,
                    "upstream HTTP request failed"
                );
                if err.is_connect() && err.to_string().to_ascii_lowercase().contains("timed out") {
                    return text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "504 Gateway Timeout: upstream connect timed out\n",
                    );
                }
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    "502 Bad Gateway: upstream connection failed\n",
                );
            }
        };

        let (mut res_parts, res_body) = upstream_res.into_parts();
        strip_hop_by_hop_headers(&mut res_parts.headers, false);
        apply_header_overrides(&mut res_parts.headers, &route.response_headers);

        let streaming_body: ProxyBody =
            TimeoutBody::new(res_body, route.timeouts.idle, request_deadline).boxed();

        Response::from_parts(res_parts, streaming_body)
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_upgrade(
        &self,
        req: Request<ProxyBody>,
        client_upgrade: hyper::upgrade::OnUpgrade,
        route: &Route,
        upstream: &Upstream,
        rewritten_path: &str,
        query: Option<&str>,
        original_host: Option<&str>,
        client_addr: SocketAddr,
        is_tls: bool,
        started_at: Instant,
    ) -> Response<ProxyBody> {
        let tcp_addr = upstream.tcp_addr();
        let tcp_stream =
            match tokio::time::timeout(route.timeouts.connect, TcpStream::connect(&tcp_addr)).await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    warn!(
                        route = %route.name,
                        upstream = %tcp_addr,
                        %err,
                        "failed to connect to upstream for upgrade"
                    );
                    return text_response(
                        StatusCode::BAD_GATEWAY,
                        "502 Bad Gateway: upstream connection failed\n",
                    );
                }
                Err(_) => {
                    warn!(
                        route = %route.name,
                        upstream = %tcp_addr,
                        "upstream connect timed out for upgrade"
                    );
                    return text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "504 Gateway Timeout: upstream connect timed out\n",
                    );
                }
            };

        let _ = tcp_stream.set_nodelay(true);

        if upstream.is_tls() {
            let tls_cfg = build_upstream_tls_config(
                route.upstream_insecure_skip_verify,
                vec![b"http/1.1".to_vec()],
            );
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let server_name = match ServerName::try_from(upstream.tls_server_name().to_string()) {
                Ok(name) => name,
                Err(err) => {
                    warn!(route = %route.name, upstream = %upstream.raw, %err, "invalid TLS server name");
                    return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway\n");
                }
            };

            let tls_stream = match tokio::time::timeout(
                route.timeouts.connect,
                connector.connect(server_name, tcp_stream),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    warn!(route = %route.name, upstream = %upstream.raw, %err, "upstream TLS handshake failed for upgrade");
                    return text_response(
                        StatusCode::BAD_GATEWAY,
                        "502 Bad Gateway: upstream TLS handshake failed\n",
                    );
                }
                Err(_) => {
                    return text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "504 Gateway Timeout: upstream TLS handshake timed out\n",
                    );
                }
            };

            self.finish_upgrade_handshake(
                tls_stream,
                req,
                client_upgrade,
                route,
                upstream,
                rewritten_path,
                query,
                original_host,
                client_addr,
                is_tls,
                started_at,
            )
            .await
        } else {
            self.finish_upgrade_handshake(
                tcp_stream,
                req,
                client_upgrade,
                route,
                upstream,
                rewritten_path,
                query,
                original_host,
                client_addr,
                is_tls,
                started_at,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_upgrade_handshake<S>(
        &self,
        stream: S,
        req: Request<ProxyBody>,
        client_upgrade: hyper::upgrade::OnUpgrade,
        route: &Route,
        upstream: &Upstream,
        rewritten_path: &str,
        query: Option<&str>,
        original_host: Option<&str>,
        client_addr: SocketAddr,
        is_tls: bool,
        started_at: Instant,
    ) -> Response<ProxyBody>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let handshake = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(false)
            .handshake(TokioIo::new(stream));

        let (mut sender, conn) = match tokio::time::timeout(route.timeouts.connect, handshake).await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                warn!(route = %route.name, upstream = %upstream.raw, %err, "upstream HTTP/1.1 handshake failed");
                return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway\n");
            }
            Err(_) => {
                return text_response(StatusCode::GATEWAY_TIMEOUT, "504 Gateway Timeout\n");
            }
        };

        // Drive the upstream connection with upgrade support enabled so
        // `hyper::upgrade::on(&mut upstream_res)` resolves after a 101 response.
        tokio::spawn(async move {
            if let Err(err) = conn.with_upgrades().await {
                debug!(%err, "upstream upgrade connection driver ended");
            }
        });

        let origin_path = upstream.build_origin_path_and_query(rewritten_path, query);
        let origin_uri: Uri = match origin_path.parse() {
            Ok(u) => u,
            Err(err) => {
                warn!(route = %route.name, %err, "failed to parse upstream origin URI");
                return text_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway\n");
            }
        };

        let (mut parts, incoming_body) = req.into_parts();
        parts.uri = origin_uri;
        parts.version = Version::HTTP_11;

        prepare_upstream_headers(
            &mut parts.headers,
            route,
            upstream,
            original_host,
            client_addr,
            is_tls,
            true,
            true,
        );

        let upstream_req = Request::from_parts(parts, incoming_body);

        let request_deadline = route.timeouts.request.map(|d| started_at + d);
        let header_wait = effective_header_timeout(route.timeouts, request_deadline);

        let upstream_res = match header_wait {
            Some(dur) => match tokio::time::timeout(dur, sender.send_request(upstream_req)).await {
                Ok(res) => res,
                Err(_) => {
                    warn!(
                        route = %route.name,
                        upstream = %upstream.raw,
                        "upstream upgrade response header timeout"
                    );
                    return text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "504 Gateway Timeout: upstream upgrade did not respond in time\n",
                    );
                }
            },
            None => sender.send_request(upstream_req).await,
        };

        let mut upstream_res = match upstream_res {
            Ok(res) => res,
            Err(err) => {
                warn!(
                    route = %route.name,
                    upstream = %upstream.raw,
                    %err,
                    "upstream upgrade request failed"
                );
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    "502 Bad Gateway: upstream upgrade request failed\n",
                );
            }
        };

        if upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut upstream_res);
            let mut client_res_builder = Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .version(Version::HTTP_11);

            if let Some(headers) = client_res_builder.headers_mut() {
                *headers = upstream_res.headers().clone();
                strip_hop_by_hop_headers(headers, true);
                apply_header_overrides(headers, &route.response_headers);
            }

            let client_res = match client_res_builder.body(empty_body()) {
                Ok(r) => r,
                Err(_) => return text_response(StatusCode::INTERNAL_SERVER_ERROR, "500 Error\n"),
            };

            let idle_timeout = route.timeouts.idle;
            let route_name = route.name.clone();
            let upstream_authority = upstream.authority.clone();
            let shutdown_rx = self.shutdown_rx.clone();

            tokio::spawn(async move {
                relay_upgraded(
                    client_upgrade,
                    upstream_upgrade,
                    idle_timeout,
                    shutdown_rx,
                    client_addr,
                    route_name,
                    upstream_authority,
                )
                .await;
            });

            client_res
        } else {
            let (mut res_parts, res_body) = upstream_res.into_parts();
            strip_hop_by_hop_headers(&mut res_parts.headers, false);
            apply_header_overrides(&mut res_parts.headers, &route.response_headers);

            let streaming_body: ProxyBody =
                TimeoutBody::new(res_body, route.timeouts.idle, request_deadline).boxed();
            Response::from_parts(res_parts, streaming_body)
        }
    }
}

async fn relay_upgraded(
    client_upgrade: hyper::upgrade::OnUpgrade,
    upstream_upgrade: hyper::upgrade::OnUpgrade,
    idle_timeout: Option<Duration>,
    mut shutdown_rx: watch::Receiver<bool>,
    client_addr: SocketAddr,
    route_name: String,
    upstream_authority: String,
) {
    let pair = tokio::time::timeout(UPGRADE_HANDSHAKE_TIMEOUT, async {
        tokio::try_join!(client_upgrade, upstream_upgrade)
    })
    .await;

    let (client_upgraded, upstream_upgraded) = match pair {
        Ok(Ok(upgraded)) => upgraded,
        Ok(Err(err)) => {
            warn!(%client_addr, route = %route_name, upstream = %upstream_authority, %err, "upgrade completion failed");
            return;
        }
        Err(_) => {
            warn!(%client_addr, route = %route_name, upstream = %upstream_authority, "upgrade completion timed out");
            return;
        }
    };

    let mut client_io = TokioIo::new(client_upgraded);
    let mut upstream_io = TokioIo::new(upstream_upgraded);
    let tunnel_start = Instant::now();

    debug!(%client_addr, route = %route_name, upstream = %upstream_authority, "upgraded tunnel established");

    let result = match idle_timeout {
        None => {
            tokio::select! {
                res = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io) => {
                    res.map(|(c2u, u2c)| (c2u, u2c, "closed"))
                }
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    Ok((0, 0, "shutdown"))
                }
            }
        }
        Some(idle) => {
            copy_bidirectional_with_idle_timeout(client_io, upstream_io, idle, &mut shutdown_rx)
                .await
        }
    };

    match result {
        Ok((c2u, u2c, reason)) => {
            info!(
                %client_addr,
                route = %route_name,
                upstream = %upstream_authority,
                bytes_client_to_upstream = c2u,
                bytes_upstream_to_client = u2c,
                duration_ms = tunnel_start.elapsed().as_millis() as u64,
                reason,
                "upgraded tunnel finished"
            );
        }
        Err(err) => {
            debug!(
                %client_addr,
                route = %route_name,
                upstream = %upstream_authority,
                duration_ms = tunnel_start.elapsed().as_millis() as u64,
                %err,
                "upgraded tunnel ended with io error"
            );
        }
    }
}

/// Pumps bytes bidirectionally across two independent half-duplex tasks so slow
/// writes in one direction never block the other, while resetting a shared idle
/// deadline whenever bytes flow in either direction.
async fn copy_bidirectional_with_idle_timeout<A, B>(
    a: A,
    b: B,
    idle_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> std::io::Result<(u64, u64, &'static str)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);

    let origin = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let a_to_b = {
        let last = Arc::clone(&last_activity_ms);
        async move {
            let mut buf = vec![0u8; RELAY_BUF_SIZE];
            let mut total = 0u64;
            loop {
                let n = a_read.read(&mut buf).await?;
                if n == 0 {
                    let _ = b_write.shutdown().await;
                    return Ok::<u64, std::io::Error>(total);
                }
                last.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                b_write.write_all(&buf[..n]).await?;
                b_write.flush().await?;
                total += n as u64;
            }
        }
    };

    let b_to_a = {
        let last = Arc::clone(&last_activity_ms);
        async move {
            let mut buf = vec![0u8; RELAY_BUF_SIZE];
            let mut total = 0u64;
            loop {
                let n = b_read.read(&mut buf).await?;
                if n == 0 {
                    let _ = a_write.shutdown().await;
                    return Ok::<u64, std::io::Error>(total);
                }
                last.store(origin.elapsed().as_millis() as u64, Ordering::Relaxed);
                a_write.write_all(&buf[..n]).await?;
                a_write.flush().await?;
                total += n as u64;
            }
        }
    };

    let idle_watchdog = {
        let last = Arc::clone(&last_activity_ms);
        async move {
            let idle_ms = idle_timeout.as_millis().max(1) as u64;
            loop {
                let now_ms = origin.elapsed().as_millis() as u64;
                let seen_ms = last.load(Ordering::Relaxed);
                let elapsed_since_activity = now_ms.saturating_sub(seen_ms);
                if elapsed_since_activity >= idle_ms {
                    return;
                }
                let remaining = Duration::from_millis(idle_ms - elapsed_since_activity);
                tokio::time::sleep(remaining).await;
            }
        }
    };

    tokio::select! {
        res = async { tokio::try_join!(a_to_b, b_to_a) } => {
            let (c2u, u2c) = res?;
            Ok((c2u, u2c, "closed"))
        }
        _ = idle_watchdog => {
            Ok((0, 0, "idle_timeout"))
        }
        _ = wait_for_shutdown(shutdown_rx) => {
            Ok((0, 0, "shutdown"))
        }
    }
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

fn build_route_client(route: &Route) -> UpstreamClient {
    let mut http_connector = HttpConnector::new();
    http_connector.set_connect_timeout(Some(route.timeouts.connect));
    http_connector.set_nodelay(true);
    http_connector.set_keepalive(Some(TCP_KEEPALIVE));
    http_connector.enforce_http(false);

    // Leave ALPN empty for HttpsConnectorBuilder; `.enable_http1()` / `.enable_http2()`
    // configures ALPN automatically and asserts it is not pre-populated.
    let tls_cfg = build_upstream_tls_config(route.upstream_insecure_skip_verify, Vec::new());

    let connector = match route.upstream_protocol {
        UpstreamProtocol::H1 => HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http_connector),
        UpstreamProtocol::H2 | UpstreamProtocol::H2c => HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http2()
            .wrap_connector(http_connector),
        UpstreamProtocol::Auto => HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http_connector),
    };

    let mut builder = Client::builder(TokioExecutor::new());
    builder
        .pool_timer(TokioTimer::new())
        .http1_preserve_header_case(true)
        .http1_title_case_headers(false)
        .pool_idle_timeout(route.timeouts.idle);

    if matches!(
        route.upstream_protocol,
        UpstreamProtocol::H2 | UpstreamProtocol::H2c
    ) {
        builder.http2_only(true);
    }

    builder.build(connector)
}

fn effective_header_timeout(
    timeouts: crate::config::TimeoutConfig,
    request_deadline: Option<Instant>,
) -> Option<Duration> {
    let remaining_request = request_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
    match (timeouts.response_header, remaining_request) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn extract_request_host<B>(req: &Request<B>) -> Option<String> {
    req.headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))
}

pub fn is_upgrade_request(headers: &HeaderMap) -> bool {
    if !headers.contains_key(UPGRADE) {
        return false;
    }
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

#[allow(clippy::too_many_arguments)]
fn prepare_upstream_headers(
    headers: &mut HeaderMap,
    route: &Route,
    upstream: &Upstream,
    original_host: Option<&str>,
    client_addr: SocketAddr,
    is_tls: bool,
    is_upgrade: bool,
    require_explicit_host: bool,
) {
    strip_hop_by_hop_headers(headers, is_upgrade);

    if route.preserve_host {
        if let Some(host) = original_host
            && let Ok(val) = HeaderValue::from_str(host)
        {
            headers.insert(HOST, val);
        }
    } else if require_explicit_host {
        if let Ok(val) = HeaderValue::from_str(&upstream.authority) {
            headers.insert(HOST, val);
        }
    } else {
        // Removing Host lets hyper derive Host (HTTP/1.1) or :authority (HTTP/2)
        // cleanly from the upstream request URI without HTTP/2 authority conflicts.
        headers.remove(HOST);
    }

    // X-Forwarded-For: append client IP.
    let client_ip = client_addr.ip().to_string();
    let xff_value = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.is_empty() => format!("{existing}, {client_ip}"),
        _ => client_ip,
    };
    if let Ok(val) = HeaderValue::from_str(&xff_value) {
        headers.insert(X_FORWARDED_FOR.clone(), val);
    }

    // X-Forwarded-Host: set if not already present.
    if !headers.contains_key(&X_FORWARDED_HOST)
        && let Some(host) = original_host
        && let Ok(val) = HeaderValue::from_str(host)
    {
        headers.insert(X_FORWARDED_HOST.clone(), val);
    }

    // X-Forwarded-Proto: set to https/http if not already present.
    if !headers.contains_key(&X_FORWARDED_PROTO) {
        let proto = if is_tls { "https" } else { "http" };
        headers.insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static(proto));
    }

    apply_header_overrides(headers, &route.request_headers);
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    let dynamic_tokens: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    for token in dynamic_tokens {
        if preserve_upgrade && token == "upgrade" {
            continue;
        }
        if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
            headers.remove(name);
        }
    }

    for &name in HOP_BY_HOP_HEADERS {
        if preserve_upgrade && (name == "upgrade" || name == "connection") {
            continue;
        }
        headers.remove(name);
    }

    if preserve_upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }
}

fn apply_header_overrides(headers: &mut HeaderMap, overrides: &[(HeaderName, HeaderValue)]) {
    for (name, value) in overrides {
        headers.insert(name.clone(), value.clone());
    }
}

pub fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn text_response(status: StatusCode, body: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from_static(body.as_bytes()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("static error response should always build")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_upgrade_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        assert!(is_upgrade_request(&h));

        let mut plain = HeaderMap::new();
        plain.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(!is_upgrade_request(&plain));
    }

    #[test]
    fn strips_hop_by_hop_headers_respecting_upgrade() {
        let mut h = HeaderMap::new();
        h.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, X-Custom-Hop, Upgrade"),
        );
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        h.insert("x-custom-hop", HeaderValue::from_static("secret"));
        h.insert("x-app-header", HeaderValue::from_static("keep-me"));

        let mut normal = h.clone();
        strip_hop_by_hop_headers(&mut normal, false);
        assert!(!normal.contains_key(CONNECTION));
        assert!(!normal.contains_key(UPGRADE));
        assert!(!normal.contains_key("x-custom-hop"));
        assert_eq!(normal.get("x-app-header").unwrap(), "keep-me");

        let mut upgrade = h;
        strip_hop_by_hop_headers(&mut upgrade, true);
        assert_eq!(upgrade.get(CONNECTION).unwrap(), "upgrade");
        assert_eq!(upgrade.get(UPGRADE).unwrap(), "websocket");
        assert!(!upgrade.contains_key("x-custom-hop"));
        assert_eq!(upgrade.get("x-app-header").unwrap(), "keep-me");
    }
}

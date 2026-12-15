use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::http3::serve_http3;
use crate::proxy::{ProxyBody, ProxyBodyError, ProxyState, RequestContext, is_upgrade_request};
use crate::tls::{CertWatcher, build_server_tls, init_crypto_provider, is_fips_enabled};

const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

pub struct Server {
    listener: TcpListener,
    local_addr: SocketAddr,
    shutdown_timeout: Duration,
    state: Arc<ProxyState>,
    shutdown_tx: watch::Sender<bool>,
    tls_acceptor: Option<TlsAcceptor>,
    h3_endpoint: Option<quinn::Endpoint>,
    leaf_cert_der: Option<CertificateDer<'static>>,
    cert_watcher: Option<CertWatcher>,
}

impl Server {
    pub async fn bind(config: Config) -> Result<Self> {
        init_crypto_provider();

        let (listener, local_addr, tls_acceptor, h3_endpoint, leaf_cert_der, cert_watcher) =
            if let Some(ref tls_cfg) = config.tls {
                let route_hosts: Vec<String> = config
                    .routes
                    .iter()
                    .filter_map(|r| r.host.clone())
                    .collect();
                let materials =
                    build_server_tls(tls_cfg, &route_hosts, config.global_idle_timeout)?;
                let acceptor = TlsAcceptor::from(materials.tcp_config);

                let (listener, local_addr, endpoint) = if tls_cfg.http3 {
                    bind_tcp_and_quic(config.listen, materials.quic_config).await?
                } else {
                    let l = TcpListener::bind(config.listen)
                        .await
                        .with_context(|| format!("failed to bind listener on {}", config.listen))?;
                    let addr = l.local_addr()?;
                    (l, addr, None)
                };

                (
                    listener,
                    local_addr,
                    Some(acceptor),
                    endpoint,
                    Some(materials.leaf_cert_der),
                    materials.cert_watcher,
                )
            } else {
                let listener = TcpListener::bind(config.listen)
                    .await
                    .with_context(|| format!("failed to bind listener on {}", config.listen))?;
                let local_addr = listener.local_addr()?;
                (listener, local_addr, None, None, None, None)
            };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(ProxyState::new(&config, shutdown_rx));

        Ok(Self {
            listener,
            local_addr,
            shutdown_timeout: config.shutdown_timeout,
            state,
            shutdown_tx,
            tls_acceptor,
            h3_endpoint,
            leaf_cert_der,
            cert_watcher,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn http3_enabled(&self) -> bool {
        self.h3_endpoint.is_some()
    }

    pub fn leaf_cert_der(&self) -> Option<&CertificateDer<'static>> {
        self.leaf_cert_der.as_ref()
    }

    /// Runs TCP/TLS (HTTP/1.1 + HTTP/2 + WebSockets) and optional QUIC (HTTP/3) listeners
    /// until `shutdown` resolves, then gracefully drains in-flight connections.
    pub async fn serve<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let (drain_tx, mut drain_rx) = mpsc::channel::<()>(1);
        tokio::pin!(shutdown);

        let is_tls = self.tls_acceptor.is_some();
        let alt_svc_port = self.h3_endpoint.as_ref().map(|_| self.local_addr.port());

        if let Some(watcher) = self.cert_watcher {
            watcher.spawn(self.shutdown_tx.subscribe());
        }

        if let Some(endpoint) = self.h3_endpoint {
            let h3_state = Arc::clone(&self.state);
            let h3_shutdown = self.shutdown_tx.subscribe();
            let h3_drain = drain_tx.clone();
            tokio::spawn(async move {
                serve_http3(endpoint, h3_state, h3_shutdown, h3_drain).await;
            });
        }

        info!(
            addr = %self.local_addr,
            tls = is_tls,
            http2 = true,
            http3 = alt_svc_port.is_some(),
            fips = is_fips_enabled(),
            routes = self.state.router().routes().len(),
            "rprox listening"
        );

        loop {
            tokio::select! {
                accept_res = self.listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            warn!(%err, "failed to accept TCP connection");
                            continue;
                        }
                    };

                    let _ = stream.set_nodelay(true);
                    let state = Arc::clone(&self.state);
                    let conn_shutdown = self.shutdown_tx.subscribe();
                    let drain_guard = drain_tx.clone();
                    let tls_acceptor = self.tls_acceptor.clone();

                    tokio::spawn(async move {
                        let _guard = drain_guard;
                        if let Some(acceptor) = tls_acceptor {
                            match acceptor.accept(stream).await {
                                Ok(tls_stream) => {
                                    serve_auto_connection(
                                        tls_stream,
                                        peer_addr,
                                        true,
                                        alt_svc_port,
                                        state,
                                        conn_shutdown,
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    debug!(%peer_addr, %err, "TLS handshake failed");
                                }
                            }
                        } else {
                            serve_auto_connection(
                                stream,
                                peer_addr,
                                false,
                                None,
                                state,
                                conn_shutdown,
                            )
                            .await;
                        }
                    });
                }
                _ = &mut shutdown => {
                    info!("shutdown signal received; draining connections");
                    break;
                }
            }
        }

        let _ = self.shutdown_tx.send(true);
        drop(drain_tx);

        if self.shutdown_timeout.is_zero() {
            return Ok(());
        }

        tokio::select! {
            _ = drain_rx.recv() => {
                info!("all connections drained cleanly");
            }
            _ = tokio::time::sleep(self.shutdown_timeout) => {
                warn!(
                    timeout_ms = self.shutdown_timeout.as_millis() as u64,
                    "graceful shutdown timeout reached; closing remaining connections"
                );
            }
        }

        Ok(())
    }
}

async fn bind_tcp_and_quic(
    requested: SocketAddr,
    quic_config: quinn::ServerConfig,
) -> Result<(TcpListener, SocketAddr, Option<quinn::Endpoint>)> {
    if requested.port() != 0 {
        let listener = TcpListener::bind(requested)
            .await
            .with_context(|| format!("failed to bind TCP listener on {requested}"))?;
        let local_addr = listener.local_addr()?;
        let endpoint = quinn::Endpoint::server(quic_config, local_addr)
            .with_context(|| format!("failed to bind UDP/QUIC HTTP/3 endpoint on {local_addr}"))?;
        return Ok((listener, local_addr, Some(endpoint)));
    }

    // For ephemeral `:0` binds (common in tests), retry briefly if the chosen TCP port's
    // matching UDP port happens to be busy.
    let mut last_err = None;
    for _ in 0..8 {
        let listener = TcpListener::bind(requested)
            .await
            .with_context(|| format!("failed to bind TCP listener on {requested}"))?;
        let local_addr = listener.local_addr()?;
        match quinn::Endpoint::server(quic_config.clone(), local_addr) {
            Ok(endpoint) => return Ok((listener, local_addr, Some(endpoint))),
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(anyhow::anyhow!(
        "failed to bind matching TCP+UDP ephemeral port for HTTP/3: {:?}",
        last_err
    ))
}

async fn serve_auto_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    is_tls: bool,
    alt_svc_port: Option<u16>,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |mut req: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move {
            let client_upgrade = if is_upgrade_request(req.headers()) {
                Some(hyper::upgrade::on(&mut req))
            } else {
                None
            };
            let req = req.map(|b| b.map_err(ProxyBodyError::Hyper).boxed());
            let ctx = RequestContext {
                client_addr: peer_addr,
                is_tls,
                alt_svc_port,
                client_upgrade,
            };
            Ok::<Response<ProxyBody>, Infallible>(state.handle_request(req, ctx).await)
        }
    });

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .preserve_header_case(true)
        .title_case_headers(false)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(H2_KEEPALIVE_INTERVAL))
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT);

    let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
    tokio::pin!(conn);

    tokio::select! {
        res = &mut conn => {
            if let Err(err) = res {
                debug!(%peer_addr, %err, "client connection closed");
            }
        }
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            conn.as_mut().graceful_shutdown();
            if let Err(err) = conn.await {
                debug!(%peer_addr, %err, "client connection closed during shutdown");
            }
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

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::proxy::{ProxyBody, ProxyState};

pub struct Server {
    listener: TcpListener,
    local_addr: SocketAddr,
    shutdown_timeout: Duration,
    state: Arc<ProxyState>,
    shutdown_tx: watch::Sender<bool>,
}

impl Server {
    pub async fn bind(config: Config) -> Result<Self> {
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("failed to bind listener on {}", config.listen))?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(ProxyState::new(&config, shutdown_rx));

        Ok(Self {
            listener,
            local_addr,
            shutdown_timeout: config.shutdown_timeout,
            state,
            shutdown_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the accept loop until `shutdown` resolves, then gracefully drains
    /// in-flight connections up to `shutdown_timeout`.
    pub async fn serve<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        let (drain_tx, mut drain_rx) = mpsc::channel::<()>(1);
        tokio::pin!(shutdown);

        info!(addr = %self.local_addr, routes = self.state.router().routes().len(), "rprox listening");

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
                    let mut conn_shutdown = self.shutdown_tx.subscribe();
                    let drain_guard = drain_tx.clone();

                    let svc = service_fn(move |req: Request<Incoming>| {
                        let state = Arc::clone(&state);
                        async move {
                            Ok::<Response<ProxyBody>, Infallible>(
                                state.handle_request(req, peer_addr).await,
                            )
                        }
                    });

                    let conn = http1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(false)
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades();

                    tokio::spawn(async move {
                        let _guard = drain_guard;
                        tokio::pin!(conn);
                        tokio::select! {
                            res = &mut conn => {
                                if let Err(err) = res {
                                    debug!(%peer_addr, %err, "client connection closed");
                                }
                            }
                            _ = wait_for_shutdown(&mut conn_shutdown) => {
                                conn.as_mut().graceful_shutdown();
                                if let Err(err) = conn.await {
                                    debug!(%peer_addr, %err, "client connection closed during shutdown");
                                }
                            }
                        }
                    });
                }
                _ = &mut shutdown => {
                    info!("shutdown signal received; draining connections");
                    break;
                }
            }
        }

        // Notify HTTP connections and upgraded tunnels (e.g. WebSockets) that shutdown began.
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

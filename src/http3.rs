use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use http::{Request, Response, Version};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::proxy::{ProxyBody, ProxyBodyError, ProxyState, RequestContext};

const H3_BODY_CHANNEL_CAPACITY: usize = 16;

/// Streaming `http_body::Body` backed by a bounded channel fed from an HTTP/3 `RecvStream`.
struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, ProxyBodyError>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

/// Runs the QUIC / HTTP/3 accept loop until shutdown is signaled, draining active connections.
pub async fn serve_http3(
    endpoint: quinn::Endpoint,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
    drain_tx: mpsc::Sender<()>,
) {
    let local_addr = endpoint.local_addr().ok();
    info!(addr = ?local_addr, "rprox HTTP/3 (QUIC) listening");

    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let state = Arc::clone(&state);
                let conn_shutdown = shutdown_rx.clone();
                let drain_guard = drain_tx.clone();
                tokio::spawn(async move {
                    let _guard = drain_guard;
                    handle_quic_connection(incoming, state, conn_shutdown).await;
                });
            }
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("HTTP/3 listener received shutdown signal");
                break;
            }
        }
    }

    endpoint.close(0u32.into(), b"shutdown");
}

async fn handle_quic_connection(
    incoming: quinn::Incoming,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn = match incoming.await {
        Ok(c) => c,
        Err(err) => {
            debug!(%err, "failed to accept QUIC connection");
            return;
        }
    };

    let peer_addr = conn.remote_address();
    let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
        Ok(c) => c,
        Err(err) => {
            debug!(%peer_addr, %err, "failed to initialize HTTP/3 connection");
            return;
        }
    };

    loop {
        tokio::select! {
            accept_res = h3_conn.accept() => {
                match accept_res {
                    Ok(Some(resolver)) => {
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_h3_request(resolver, peer_addr, state).await;
                        });
                    }
                    Ok(None) => {
                        debug!(%peer_addr, "HTTP/3 connection closed gracefully");
                        break;
                    }
                    Err(err) => {
                        debug!(%peer_addr, %err, "HTTP/3 connection error");
                        break;
                    }
                }
            }
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = h3_conn.shutdown(0).await;
                break;
            }
        }
    }
}

async fn handle_h3_request(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer_addr: SocketAddr,
    state: Arc<ProxyState>,
) {
    let (req_head, stream) = match resolver.resolve_request().await {
        Ok(pair) => pair,
        Err(err) => {
            debug!(%peer_addr, %err, "failed to resolve HTTP/3 request headers");
            return;
        }
    };

    let (mut send_stream, mut recv_stream) = stream.split();
    let (body_tx, body_rx) = mpsc::channel(H3_BODY_CHANNEL_CAPACITY);

    // Stream incoming HTTP/3 request data & trailers without buffering the full body.
    tokio::spawn(async move {
        loop {
            match recv_stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    if body_tx.send(Ok(Frame::data(bytes))).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = body_tx
                        .send(Err(ProxyBodyError::Http3(err.to_string())))
                        .await;
                    return;
                }
            }
        }

        match recv_stream.recv_trailers().await {
            Ok(Some(trailers)) => {
                let _ = body_tx.send(Ok(Frame::trailers(trailers))).await;
            }
            Ok(None) => {}
            Err(err) => {
                let _ = body_tx
                    .send(Err(ProxyBodyError::Http3(err.to_string())))
                    .await;
            }
        }
    });

    let (mut parts, ()) = req_head.into_parts();
    parts.version = Version::HTTP_3;
    let req_body: ProxyBody = ChannelBody { rx: body_rx }.boxed();
    let req = Request::from_parts(parts, req_body);

    let resp = state
        .handle_request(
            req,
            RequestContext {
                client_addr: peer_addr,
                is_tls: true,
                alt_svc_port: None,
                client_upgrade: None,
            },
        )
        .await;

    let (mut res_parts, mut res_body) = resp.into_parts();
    res_parts.version = Version::HTTP_3;
    let res_head = Response::from_parts(res_parts, ());

    if let Err(err) = send_stream.send_response(res_head).await {
        debug!(%peer_addr, %err, "failed to send HTTP/3 response headers");
        return;
    }

    while let Some(frame_res) = res_body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if !data.is_empty()
                        && let Err(err) = send_stream.send_data(data.clone()).await
                    {
                        debug!(%peer_addr, %err, "failed to send HTTP/3 response data");
                        return;
                    }
                } else if let Ok(trailers) = frame.into_trailers()
                    && let Err(err) = send_stream.send_trailers(trailers).await
                {
                    debug!(%peer_addr, %err, "failed to send HTTP/3 response trailers");
                    return;
                }
            }
            Err(err) => {
                warn!(%peer_addr, %err, "upstream body error while streaming HTTP/3 response");
                send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }

    if let Err(err) = send_stream.finish().await {
        debug!(%peer_addr, %err, "failed to finish HTTP/3 response stream");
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

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use rprox::config::Config;
use rprox::server::Server;
use rprox::tls::{crypto_provider, init_crypto_provider};

type TestBody = BoxBody<Bytes, Infallible>;

fn full_body(s: impl Into<Bytes>) -> TestBody {
    Full::new(s.into()).boxed()
}

/// Spawns a lightweight hyper HTTP/1.1 test backend on an ephemeral localhost port.
async fn spawn_http_backend<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<TestBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<Response<TestBody>, Infallible>(handler(req).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    addr
}

/// Spawns a cleartext HTTP/2 (h2c) test backend on an ephemeral localhost port.
async fn spawn_h2c_backend<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<TestBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<Response<TestBody>, Infallible>(handler(req).await) }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    addr
}

/// Spawns a real WebSocket echo backend using `tokio-tungstenite`.
async fn spawn_ws_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut seen_uri = String::new();
                let mut seen_xff = String::new();
                let ws_res = tokio_tungstenite::accept_hdr_async(
                    stream,
                    |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        seen_uri = req.uri().to_string();
                        if let Some(xff) = req.headers().get("x-forwarded-for") {
                            seen_xff = xff.to_str().unwrap_or("").to_string();
                        }
                        Ok(resp)
                    },
                )
                .await;

                let Ok(mut ws) = ws_res else {
                    return;
                };

                let _ = ws
                    .send(Message::Text(
                        format!("connected:{seen_uri}|xff:{seen_xff}").into(),
                    ))
                    .await;

                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(txt) => {
                            if ws
                                .send(Message::Text(format!("echo:{txt}").into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Message::Binary(bin) => {
                            if ws.send(Message::Binary(bin)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => {
                            let _ = ws.close(None).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    addr
}

/// Spawns rprox with the given TOML config and returns its bound address, optional cert, and shutdown trigger.
async fn spawn_proxy(
    toml_cfg: &str,
) -> (
    SocketAddr,
    Option<CertificateDer<'static>>,
    oneshot::Sender<()>,
) {
    init_crypto_provider();
    let cfg = Config::from_toml_str(toml_cfg).expect("valid test config");
    let server = Server::bind(cfg).await.expect("bind test proxy");
    let addr = server.local_addr();
    let cert = server.leaf_cert_der().cloned();
    let (tx, rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    (addr, cert, tx)
}

fn http_client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn h2c_client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http()
}

fn https_h2_client(
    cert: CertificateDer<'static>,
) -> Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>> {
    init_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_cfg)
        .https_only()
        .enable_http2()
        .build();

    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(connector)
}

#[tokio::test]
async fn http_basic_headers_and_body_proxying() {
    let backend = spawn_http_backend(|req| async move {
        let method = req.method().to_string();
        let uri = req.uri().to_string();
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xff = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xfh = req
            .headers()
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xfp = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let custom = req
            .headers()
            .get("x-injected")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body);

        Response::builder()
            .status(StatusCode::OK)
            .body(full_body(format!(
                "{method} {uri} | host={host} | xff={xff} | xfh={xfh} | xfp={xfp} | custom={custom} | body={body_str}"
            )))
            .unwrap()
    })
    .await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "default"
        path = "/"
        upstream = "http://{backend}"

        [routes.headers.request_set]
        X-Injected = "from-rprox"

        [routes.headers.response_set]
        X-Proxy-Resp = "ok"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{proxy_addr}/hello?a=1&b=2"))
        .header("host", "client.example.test:8080")
        .body(Full::new(Bytes::from("payload-data")))
        .unwrap();

    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("x-proxy-resp").unwrap(), "ok");

    let text =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(text.contains("POST /hello?a=1&b=2"), "got: {text}");
    assert!(text.contains(&format!("host={backend}")), "got: {text}");
    assert!(text.contains("xff=127.0.0.1"), "got: {text}");
    assert!(text.contains("xfh=client.example.test:8080"), "got: {text}");
    assert!(text.contains("xfp=http"), "got: {text}");
    assert!(text.contains("custom=from-rprox"), "got: {text}");
    assert!(text.contains("body=payload-data"), "got: {text}");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn host_path_routing_strip_prefix_and_404() {
    let api_backend =
        spawn_http_backend(
            |req| async move { Response::new(full_body(format!("api:{}", req.uri()))) },
        )
        .await;
    let wildcard_backend =
        spawn_http_backend(
            |req| async move { Response::new(full_body(format!("wild:{}", req.uri()))) },
        )
        .await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "api-v1"
        host = "api.test"
        path = "/v1"
        strip_prefix = true
        upstream = "http://{api_backend}"

        [[routes]]
        name = "wildcard"
        host = "*.app.test"
        path = "/"
        upstream = "http://{wildcard_backend}"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/v1/users?limit=5"))
        .header("host", "api.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"api:/users?limit=5");

    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/v10/users"))
        .header("host", "api.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/dashboard"))
        .header("host", "tenant1.app.test:8080")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"wild:/dashboard");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn round_robin_load_balancing_across_upstreams() {
    let u1 = spawn_http_backend(|_| async { Response::new(full_body("u1")) }).await;
    let u2 = spawn_http_backend(|_| async { Response::new(full_body("u2")) }).await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "lb"
        path = "/"
        upstreams = ["http://{u1}", "http://{u2}"]
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    let mut seen = Vec::new();
    for _ in 0..6 {
        let req = Request::builder()
            .uri(format!("http://{proxy_addr}/"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let res = client.request(req).await.unwrap();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        seen.push(String::from_utf8(body.to_vec()).unwrap());
    }

    assert_eq!(seen, vec!["u1", "u2", "u1", "u2", "u1", "u2"]);
    let _ = shutdown.send(());
}

#[tokio::test]
async fn long_lived_http_streaming_flushes_without_buffering() {
    let stream_backend = spawn_http_backend(|_| async move {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        tokio::spawn(async move {
            for i in 1..=3 {
                let _ = tx
                    .send(Ok(Frame::data(Bytes::from(format!("data: event-{i}\n\n")))))
                    .await;
                if i < 3 {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                }
            }
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let body: TestBody = BodyExt::boxed(StreamBody::new(stream));

        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(body)
            .unwrap()
    })
    .await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "sse"
        path = "/events"
        upstream = "http://{stream_backend}"

        [routes.timeouts]
        response_header = "150ms"
        idle = "400ms"
        request = "none"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    let start = tokio::time::Instant::now();
    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/events"))
        .body(Full::new(Bytes::new()))
        .unwrap();

    let mut res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let first_frame = res.body_mut().frame().await.unwrap().unwrap();
    let first_data = first_frame.into_data().unwrap();
    assert_eq!(&first_data[..], b"data: event-1\n\n");
    assert!(
        start.elapsed() < Duration::from_millis(120),
        "first chunk should stream immediately without waiting for remaining chunks"
    );

    let mut rest = Vec::new();
    while let Some(frame) = res.body_mut().frame().await {
        let data = frame.unwrap().into_data().unwrap();
        rest.extend_from_slice(&data);
    }
    assert_eq!(
        String::from_utf8(rest).unwrap(),
        "data: event-2\n\ndata: event-3\n\n"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn enforces_response_header_timeout_and_bad_gateway() {
    let slow_backend = spawn_http_backend(|_| async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        Response::new(full_body("too-late"))
    })
    .await;

    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "slow"
        path = "/slow"
        upstream = "http://{slow_backend}"

        [routes.timeouts]
        response_header = "80ms"

        [[routes]]
        name = "down"
        path = "/down"
        upstream = "http://{closed_addr}"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    let res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/slow"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::GATEWAY_TIMEOUT);

    let res = client
        .request(
            Request::builder()
                .uri(format!("http://{proxy_addr}/down"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn http2_cleartext_h2c_downstream_and_upstream() {
    let h2c_backend = spawn_h2c_backend(|req| async move {
        let ver = format!("{:?}", req.version());
        let path = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("")
            .to_string();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body);
        Response::new(full_body(format!("h2c:{ver}:{path}:{body_str}")))
    })
    .await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "h2c-route"
        path = "/grpc"
        strip_prefix = true
        upstream = "http://{h2c_backend}"
        upstream_protocol = "h2c"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;
    let client = h2c_client();

    let req = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri(format!("http://{proxy_addr}/grpc/say.Hello?x=1"))
        .body(Full::new(Bytes::from("hello-h2c")))
        .unwrap();

    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.version(), Version::HTTP_2);

    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8(body.to_vec()).unwrap(),
        "h2c:HTTP/2.0:/say.Hello?x=1:hello-h2c"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn https_http2_and_http3_end_to_end() {
    let backend = spawn_http_backend(|req| async move {
        let method = req.method().to_string();
        let uri = req.uri().to_string();
        let xfp = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body);
        Response::new(full_body(format!(
            "{method} {uri} proto={xfp} body={body_str}"
        )))
    })
    .await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [tls]
        self_signed = true
        http3 = true

        [[routes]]
        name = "secure"
        path = "/"
        upstream = "http://{backend}"
        "#
    );

    let (proxy_addr, cert, shutdown) = spawn_proxy(&toml).await;
    let cert = cert.expect("self-signed cert should be present");

    // 1. Verify HTTPS over HTTP/2 (ALPN h2) + Alt-Svc header advertising HTTP/3.
    let h2_client = https_h2_client(cert.clone());
    let h2_req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/via-h2?ok=1",
            proxy_addr.port()
        ))
        .body(Full::new(Bytes::from("from-h2")))
        .unwrap();
    let h2_res = h2_client.request(h2_req).await.unwrap();
    assert_eq!(h2_res.status(), StatusCode::OK);
    assert_eq!(h2_res.version(), Version::HTTP_2);
    assert_eq!(
        h2_res.headers().get("alt-svc").unwrap(),
        &format!("h3=\":{}\"; ma=86400", proxy_addr.port())
    );
    let h2_body = h2_res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8(h2_body.to_vec()).unwrap(),
        "POST /via-h2?ok=1 proto=https body=from-h2"
    );

    // 2. Verify HTTP/3 (QUIC over UDP) end-to-end on the exact same port.
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut quic_tls = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_client_cfg =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(quic_tls).unwrap()));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_cfg);

    let quic_conn = endpoint
        .connect(proxy_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(quic_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let h3_req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/via-h3?fast=true",
            proxy_addr.port()
        ))
        .body(())
        .unwrap();

    let mut req_stream = send_request.send_request(h3_req).await.unwrap();
    req_stream
        .send_data(Bytes::from("from-h3-chunk1-"))
        .await
        .unwrap();
    req_stream.send_data(Bytes::from("chunk2")).await.unwrap();
    req_stream.finish().await.unwrap();

    let h3_res = req_stream.recv_response().await.unwrap();
    assert_eq!(h3_res.status(), StatusCode::OK);

    let mut h3_body = Vec::new();
    while let Some(mut chunk) = req_stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            h3_body.extend_from_slice(slice);
            let len = slice.len();
            chunk.advance(len);
        }
    }
    assert_eq!(
        String::from_utf8(h3_body).unwrap(),
        "POST /via-h3?fast=true proto=https body=from-h3-chunk1-chunk2"
    );

    drop(send_request);
    driver_task.abort();
    endpoint.close(0u32.into(), b"done");
    let _ = shutdown.send(());
}

#[tokio::test]
async fn websocket_short_and_long_lived_bidirectional_tunnel() {
    let ws_backend = spawn_ws_echo_backend().await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "ws"
        path = "/ws"
        strip_prefix = true
        upstream = "ws://{ws_backend}"

        [routes.timeouts]
        connect = "2s"
        response_header = "120ms"
        idle = "250ms"
        request = "none"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;

    let ws_req = format!("ws://{proxy_addr}/ws/chat?room=42")
        .into_client_request()
        .unwrap();
    let (mut ws_stream, resp) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    let hello = ws_stream.next().await.unwrap().unwrap();
    assert_eq!(
        hello.into_text().unwrap().as_str(),
        "connected:/chat?room=42|xff:127.0.0.1"
    );

    for i in 1..=4 {
        tokio::time::sleep(Duration::from_millis(90)).await;
        ws_stream
            .send(Message::Text(format!("msg-{i}").into()))
            .await
            .unwrap();
        let reply = ws_stream.next().await.unwrap().unwrap();
        assert_eq!(reply.into_text().unwrap().as_str(), format!("echo:msg-{i}"));
    }

    let payload = vec![1u8, 2, 3, 250, 255];
    ws_stream
        .send(Message::Binary(payload.clone().into()))
        .await
        .unwrap();
    let bin_reply = ws_stream.next().await.unwrap().unwrap();
    assert_eq!(bin_reply.into_data().as_ref(), payload.as_slice());

    ws_stream.close(None).await.unwrap();
    let _ = shutdown.send(());
}

#[tokio::test]
async fn websocket_idle_timeout_closes_inactive_connection() {
    let ws_backend = spawn_ws_echo_backend().await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "ws-idle"
        path = "/ws"
        upstream = "ws://{ws_backend}"

        [routes.timeouts]
        idle = "140ms"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;

    let (mut ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/ws"))
        .await
        .unwrap();

    let _ = ws_stream.next().await.unwrap().unwrap();

    let closed = tokio::time::timeout(Duration::from_millis(500), ws_stream.next())
        .await
        .expect("idle WebSocket should be closed by proxy within 500ms");

    assert!(
        matches!(closed, None | Some(Err(_)) | Some(Ok(Message::Close(_)))),
        "expected closed/ended stream, got: {closed:?}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn websocket_upgrade_rejected_forwards_http_status() {
    let rejecting_backend = spawn_http_backend(|_| async move {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(full_body("missing token"))
            .unwrap()
    })
    .await;

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [[routes]]
        name = "ws-auth"
        path = "/ws"
        upstream = "http://{rejecting_backend}"
        "#
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;

    let err = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/ws"))
        .await
        .expect_err("expected 401 rejection");

    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 error, got: {other:?}"),
    }

    let _ = shutdown.send(());
}

#[tokio::test]
async fn tls_cert_manager_dir_hot_reloads_rotated_certificates() {
    use std::os::unix::fs::symlink;

    let backend = spawn_http_backend(|_| async { Response::new(full_body("ok-rotated")) }).await;

    let base_dir =
        std::env::temp_dir().join(format!("rprox-cert-manager-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_dir);
    let v1_dir = base_dir.join("..v1");
    let v2_dir = base_dir.join("..v2");
    std::fs::create_dir_all(&v1_dir).unwrap();
    std::fs::create_dir_all(&v2_dir).unwrap();

    // Generate two distinct certificates (simulating cert-manager issuance & renewal).
    let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

    std::fs::write(v1_dir.join("tls.crt"), cert1.cert.pem()).unwrap();
    std::fs::write(v1_dir.join("tls.key"), cert1.signing_key.serialize_pem()).unwrap();
    std::fs::write(v2_dir.join("tls.crt"), cert2.cert.pem()).unwrap();
    std::fs::write(v2_dir.join("tls.key"), cert2.signing_key.serialize_pem()).unwrap();

    // Mirror Kubernetes Secret volume layout: `tls.crt -> ..data/tls.crt`, `..data -> ..v1`.
    let data_link = base_dir.join("..data");
    symlink(&v1_dir, &data_link).unwrap();
    symlink(data_link.join("tls.crt"), base_dir.join("tls.crt")).unwrap();
    symlink(data_link.join("tls.key"), base_dir.join("tls.key")).unwrap();

    let toml = format!(
        r#"
        listen = "127.0.0.1:0"

        [tls]
        cert_dir = "{}"
        reload_interval = "50ms"
        http3 = true

        [[routes]]
        path = "/"
        upstream = "http://{backend}"
        "#,
        base_dir.display()
    );

    let (proxy_addr, _, shutdown) = spawn_proxy(&toml).await;

    // 1. Client trusting ONLY cert1 succeeds initially.
    let c1 = https_h2_client(cert1.cert.der().clone());
    let res1 = c1
        .request(
            Request::builder()
                .uri(format!("https://localhost:{}/", proxy_addr.port()))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res1.status(), StatusCode::OK);

    // 2. Atomically swap `..data` symlink to `..v2` (just like kubelet / cert-manager rotation).
    let tmp_link = base_dir.join("..data_tmp");
    symlink(&v2_dir, &tmp_link).unwrap();
    std::fs::rename(&tmp_link, &data_link).unwrap();

    // 3. Wait for reload watcher to pick up cert2, then verify both HTTP/2 and HTTP/3 serve cert2!
    let mut reloaded = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let c2 = https_h2_client(cert2.cert.der().clone());
        let attempt = c2
            .request(
                Request::builder()
                    .uri(format!("https://localhost:{}/", proxy_addr.port()))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await;
        if let Ok(resp) = attempt
            && resp.status() == StatusCode::OK
        {
            reloaded = true;
            break;
        }
    }
    assert!(
        reloaded,
        "HTTPS HTTP/2 should serve rotated cert2 without restart"
    );

    // Verify HTTP/3 (QUIC) ALSO immediately serves rotated cert2 via the shared ReloadableCertResolver.
    let mut roots = RootCertStore::empty();
    roots.add(cert2.cert.der().clone()).unwrap();
    let mut quic_tls = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client_cfg =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(quic_tls).unwrap()));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_cfg);

    let quic_conn = endpoint
        .connect(proxy_addr, "localhost")
        .unwrap()
        .await
        .expect("HTTP/3 QUIC handshake should succeed with rotated cert2");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(quic_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut req_stream = send_request
        .send_request(
            Request::builder()
                .uri(format!("https://localhost:{}/", proxy_addr.port()))
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    req_stream.finish().await.unwrap();
    let h3_res = req_stream.recv_response().await.unwrap();
    assert_eq!(h3_res.status(), StatusCode::OK);

    drop(send_request);
    driver_task.abort();
    endpoint.close(0u32.into(), b"done");
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(&base_dir);
}

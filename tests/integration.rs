use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use rprox::config::Config;
use rprox::server::Server;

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
    let handler = std::sync::Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = std::sync::Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let handler = std::sync::Arc::clone(&handler);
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

                // Send handshake metadata as first frame so tests can verify forwarding.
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

/// Spawns rprox with the given TOML config and returns its bound address + shutdown trigger.
async fn spawn_proxy(toml_cfg: &str) -> (SocketAddr, oneshot::Sender<()>) {
    let cfg = Config::from_toml_str(toml_cfg).expect("valid test config");
    let server = Server::bind(cfg).await.expect("bind test proxy");
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    (addr, tx)
}

fn http_client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    // Exact host + strip_prefix.
    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/v1/users?limit=5"))
        .header("host", "api.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"api:/users?limit=5");

    // Path boundary: /v10 should NOT match /v1 -> 404 since no catch-all.
    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/v10/users"))
        .header("host", "api.test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Wildcard host match.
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;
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
    // Upstream sends headers immediately, then emits 3 chunks spaced 90ms apart (270ms total).
    // Proxy has response_header = 120ms, idle = 400ms, request = none.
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;
    let client = http_client();

    let start = tokio::time::Instant::now();
    let req = Request::builder()
        .uri(format!("http://{proxy_addr}/events"))
        .body(Full::new(Bytes::new()))
        .unwrap();

    let mut res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // First chunk must arrive promptly (proving zero full-body buffering).
    let first_frame = res.body_mut().frame().await.unwrap().unwrap();
    let first_data = first_frame.into_data().unwrap();
    assert_eq!(&first_data[..], b"data: event-1\n\n");
    assert!(
        start.elapsed() < Duration::from_millis(120),
        "first chunk should stream immediately without waiting for remaining chunks"
    );

    // Remaining chunks arrive over ~180ms (total > response_header timeout).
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

    // Bind and immediately drop a listener to obtain a guaranteed closed port.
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;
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
async fn websocket_short_and_long_lived_bidirectional_tunnel() {
    let ws_backend = spawn_ws_echo_backend().await;

    // Set response_header = 120ms and idle = 250ms, then send messages across 360ms
    // (exceeding both response_header and idle individually) to prove activity keeps the tunnel open.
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;

    let ws_req = format!("ws://{proxy_addr}/ws/chat?room=42")
        .into_client_request()
        .unwrap();
    let (mut ws_stream, resp) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    // First message from backend confirms stripped path, query, and X-Forwarded-For.
    let hello = ws_stream.next().await.unwrap().unwrap();
    assert_eq!(
        hello.into_text().unwrap().as_str(),
        "connected:/chat?room=42|xff:127.0.0.1"
    );

    // Send 4 text messages spaced 90ms apart (total 360ms > idle 250ms and > response_header 120ms).
    for i in 1..=4 {
        tokio::time::sleep(Duration::from_millis(90)).await;
        ws_stream
            .send(Message::Text(format!("msg-{i}").into()))
            .await
            .unwrap();
        let reply = ws_stream.next().await.unwrap().unwrap();
        assert_eq!(reply.into_text().unwrap().as_str(), format!("echo:msg-{i}"));
    }

    // Verify binary frame round-trip as well.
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;

    let (mut ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{proxy_addr}/ws"))
        .await
        .unwrap();

    // Drain initial connected message.
    let _ = ws_stream.next().await.unwrap().unwrap();

    // Stay completely idle; proxy should close the tunnel shortly after 140ms.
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

    let (proxy_addr, shutdown) = spawn_proxy(&toml).await;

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

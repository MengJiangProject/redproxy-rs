//! End-to-end tests for the httpx listener's HTTP/2 support (h2c prior knowledge).
//!
//! Each test starts a full ProxyServer (httpx listener with HTTP/2 enabled -> direct
//! connector) and talks to it with hyper's HTTP/2 client.

use std::{convert::Infallible, io::Write, net::SocketAddr, time::Duration};

use anyhow::Result;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use redproxy_rs::server::ProxyServer;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

type ClientBody = BoxBody<Bytes, Infallible>;

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// HTTP/1.1 origin that describes the request it received
async fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    |req: Request<hyper::body::Incoming>| async move {
                        // All values of a header, joined, so repeated fields are visible
                        let header = |name: &str| {
                            let values: Vec<&str> = req
                                .headers()
                                .get_all(name)
                                .iter()
                                .filter_map(|v| v.to_str().ok())
                                .collect();
                            if values.is_empty() {
                                "-".to_string()
                            } else {
                                values.join(", ")
                            }
                        };
                        let line = format!(
                            "method={} target={} version={:?} host={} via={} xff={} proxy-auth={} cookie-fields={} cookie={} expect={} cl={} te={}",
                            req.method(),
                            req.uri(),
                            req.version(),
                            header("host"),
                            header("via"),
                            header("x-forwarded-for"),
                            header("proxy-authorization"),
                            req.headers().get_all("cookie").iter().count(),
                            header("cookie"),
                            header("expect"),
                            header("content-length"),
                            header("transfer-encoding"),
                        );
                        let collected = req.into_body().collect().await.unwrap();
                        let trailer = collected
                            .trailers()
                            .and_then(|t| t.get("x-digest"))
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-")
                            .to_string();
                        let body = collected.to_bytes();
                        let text = format!(
                            "{}\nbody-bytes={} trailer-x-digest={}\n",
                            line,
                            body.len(),
                            trailer
                        );
                        Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from(text))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// Plain TCP echo server for CONNECT tunnels
async fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

struct Proxy {
    addr: SocketAddr,
    _config: NamedTempFile,
    server: tokio::task::JoinHandle<Result<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn start_proxy() -> Proxy {
    start_proxy_with("").await
}

/// `listener_extra` is YAML appended to the listener entry
async fn start_proxy_with(listener_extra: &str) -> Proxy {
    start_proxy_cfg(listener_extra, 30).await
}

async fn start_proxy_cfg(listener_extra: &str, idle_secs: u64) -> Proxy {
    let port = free_port().await;
    let config = format!(
        r#"
listeners:
  - name: h2
    type: httpx
    bind: "127.0.0.1:{port}"
    protocols:
      http1: {{ enable: true }}
      http2: {{ enable: true }}
{listener_extra}
connectors:
  - name: direct
    type: direct
rules:
  - filter: "true"
    target: direct
timeouts:
  idle: {idle_secs}
"#
    );
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(config.as_bytes()).unwrap();
    let server = ProxyServer::from_config_file(file.path().to_str().unwrap())
        .await
        .unwrap();
    let handle = tokio::spawn(async move { server.run().await });
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Proxy {
        addr,
        _config: file,
        server: handle,
    }
}

/// HTTP/2 connection to the proxy with prior knowledge (h2c)
async fn h2_client(proxy: SocketAddr) -> hyper::client::conn::http2::SendRequest<ClientBody> {
    let stream = TcpStream::connect(proxy).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);
    sender
}

fn body(data: &'static [u8]) -> ClientBody {
    Full::new(Bytes::from_static(data)).boxed()
}

async fn text(resp: hyper::Response<hyper::body::Incoming>) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn h2c_forward_request_reaches_origin_in_origin_form() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    let req = Request::builder()
        .uri(format!("http://{origin}/path?x=1"))
        .header("proxy-authorization", "Basic c2VjcmV0")
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let text = text(resp).await;
    assert!(
        text.contains("method=GET target=/path?x=1 version=HTTP/1.1"),
        "{text}"
    );
    assert!(text.contains(&format!("host={origin}")), "{text}");
    assert!(text.contains("via=2 redproxy-"), "{text}");
    assert!(text.contains("xff=127.0.0.1"), "{text}");
    // Credentials meant for the proxy never reach the origin
    assert!(text.contains("proxy-auth=-"), "{text}");
}

#[tokio::test]
async fn h2c_streams_request_bodies_without_content_length() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    // A body sent as several DATA frames with no content-length
    let frames = futures::stream::iter(
        (0..4).map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'x'; 10_000])))),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/upload"))
        .body(StreamBody::new(frames).boxed())
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = text(resp).await;
    assert!(text.contains("body-bytes=40000"), "{text}");
}

#[tokio::test]
async fn h2c_multiplexes_concurrent_requests_on_one_connection() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let client = h2_client(proxy.addr).await;

    let requests = (0..20).map(|i| {
        let mut client = client.clone();
        async move {
            let req = Request::builder()
                .uri(format!("http://{origin}/r{i}"))
                .body(body(b""))
                .unwrap();
            let resp = client.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let text = text(resp).await;
            assert!(text.contains(&format!("target=/r{i} ")), "{text}");
        }
    });
    futures::future::join_all(requests).await;
}

#[tokio::test]
async fn h2c_connect_tunnels_bytes() {
    let echo = start_echo().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(echo.to_string())
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut tunnel = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    tunnel.write_all(b"ping over h2").await.unwrap();
    let mut buf = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(3), tunnel.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ping over h2");
}

#[tokio::test]
async fn h2c_connect_to_closed_port_returns_502() {
    let closed = free_port().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("127.0.0.1:{closed}"))
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn http1_still_works_on_an_http2_enabled_listener() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(
            format!(
                "GET http://{origin}/h1 HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("target=/h1"), "{out}");
}

#[tokio::test]
async fn h2c_proxy_authentication() {
    let origin = start_origin().await;
    let proxy = start_proxy_with(
        "    auth:\n      required: true\n      users:\n        - username: u\n          password: p\n",
    )
    .await;
    let mut client = h2_client(proxy.addr).await;

    let unauthenticated = Request::builder()
        .uri(format!("http://{origin}/a"))
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(unauthenticated).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert_eq!(
        resp.headers().get("proxy-authenticate").unwrap(),
        "Basic realm=\"redproxy\""
    );

    // base64("u:p")
    let authenticated = Request::builder()
        .uri(format!("http://{origin}/b"))
        .header("proxy-authorization", "Basic dTpw")
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(authenticated).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = text(resp).await;
    assert!(
        text.contains("target=/b") && text.contains("proxy-auth=-"),
        "{text}"
    );
}

#[tokio::test]
async fn h2c_forward_through_upstream_proxy_uses_absolute_uri_and_credentials() {
    let origin = start_origin().await;
    let h2_port = free_port().await;
    let upstream_port = free_port().await;
    let config = format!(
        r#"
listeners:
  - name: h2
    type: httpx
    bind: "127.0.0.1:{h2_port}"
    protocols:
      http2: {{ enable: true }}
  - name: upstream
    type: http
    bind: "127.0.0.1:{upstream_port}"
    auth:
      required: true
      users:
        - username: up
          password: secret
connectors:
  - name: via-upstream
    type: http
    server: 127.0.0.1
    port: {upstream_port}
    auth:
      username: up
      password: secret
  - name: direct
    type: direct
rules:
  - filter: 'request.listener == "h2"'
    target: via-upstream
  - filter: "true"
    target: direct
"#
    );
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(config.as_bytes()).unwrap();
    let server = ProxyServer::from_config_file(file.path().to_str().unwrap())
        .await
        .unwrap();
    let handle = tokio::spawn(async move { server.run().await });
    let proxy = Proxy {
        addr: format!("127.0.0.1:{h2_port}").parse().unwrap(),
        _config: file,
        server: handle,
    };
    for _ in 0..50 {
        if TcpStream::connect(proxy.addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut client = h2_client(proxy.addr).await;
    let req = Request::builder()
        .uri(format!("http://{origin}/chained"))
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    // 407 here would mean the upstream credentials were not sent
    assert_eq!(resp.status(), StatusCode::OK);
    let text = text(resp).await;
    // The upstream proxy found the origin, so it got the absolute URI from the HTTP/2 hop.
    // (The legacy http listener then forwards that absolute URI to the origin as-is.)
    assert!(
        text.contains(&format!("target=http://{origin}/chained")),
        "{text}"
    );
    // Both hops are recorded, the HTTP/2 hop first (the legacy listener's id starts with "id-")
    assert!(text.contains("via=2 redproxy-"), "{text}");
    assert!(text.contains(", 1.1 id-"), "{text}");
    assert!(text.contains("proxy-auth=-"), "{text}");
}

/// Origin that sends response headers and part of the body, then stalls
async fn start_stalling_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
                    .await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h2c_stalled_response_body_is_ended_by_the_idle_timeout() {
    let origin = start_stalling_origin().await;
    let proxy = start_proxy_cfg("", 1).await;
    let mut client = h2_client(proxy.addr).await;

    let req = Request::builder()
        .uri(format!("http://{origin}/stall"))
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
        .await
        .expect("a stalled body must not hold the stream open");
    assert!(
        collected.is_err(),
        "the body is incomplete, so the stream must be reset"
    );
}

#[tokio::test]
async fn h2c_upload_longer_than_the_idle_timeout_succeeds_while_data_flows() {
    let origin = start_origin().await;
    let proxy = start_proxy_cfg("", 1).await;
    let mut client = h2_client(proxy.addr).await;

    // 5 chunks, 600 ms apart: 3 s in total with the idle timeout at 1 s
    let frames = futures::stream::unfold(0, |i| async move {
        if i == 5 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        Some((
            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"0123456789"))),
            i + 1,
        ))
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/slow-upload"))
        .body(StreamBody::new(frames).boxed())
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = text(resp).await;
    assert!(text.contains("body-bytes=50"), "{text}");
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn h2c_forwarded_bodies_update_the_byte_counters() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;
    let metrics = redproxy_rs::copy::io_metrics();
    let client_before = metrics.client_bytes.with_label_values(&["h2"]).get();
    let server_before = metrics.server_bytes.with_label_values(&["direct"]).get();

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/metrics"))
        .body(body(&[b'u'; 1000]))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let response_len = text(resp).await.len() as u64;

    // Other tests in this binary may add to the same counters concurrently
    assert!(metrics.client_bytes.with_label_values(&["h2"]).get() - client_before >= 1000);
    assert!(
        metrics.server_bytes.with_label_values(&["direct"]).get() - server_before >= response_len
    );
}

/// While a request is uploading, its context must not stay locked: the live-contexts API
/// (and forced shutdown) need to read it.
#[cfg(feature = "metrics")]
#[tokio::test]
async fn h2c_context_is_not_locked_while_a_request_uploads() {
    let origin = start_origin().await;
    let api_port = free_port().await;
    let proxy = start_proxy_cfg(
        &format!("metrics:\n  bind: \"127.0.0.1:{api_port}\"\n  apiPrefix: /api\n"),
        30,
    )
    .await;
    let mut client = h2_client(proxy.addr).await;

    let frames = futures::stream::unfold(0, |i| async move {
        if i == 6 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        Some((
            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"chunk"))),
            i + 1,
        ))
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/slow"))
        .body(StreamBody::new(frames).boxed())
        .unwrap();
    let upload = tokio::spawn(async move { client.send_request(req).await.map(|r| r.status()) });

    tokio::time::sleep(Duration::from_millis(1000)).await;
    let live = async {
        let mut api = TcpStream::connect(("127.0.0.1", api_port)).await.unwrap();
        api.write_all(b"GET /api/live HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        api.read_to_string(&mut out).await.unwrap();
        out
    };
    let out = tokio::time::timeout(Duration::from_secs(1), live)
        .await
        .expect("live contexts API blocked: the uploading context is locked");
    assert!(
        out.contains("/slow") || out.contains(&origin.to_string()),
        "{out}"
    );

    assert_eq!(upload.await.unwrap().unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn h2c_split_cookies_are_joined() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/cookies"))
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(body(b"payload"))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = text(resp).await;
    assert!(text.contains("cookie-fields=1 cookie=a=1; b=2"), "{text}");
    assert!(text.contains("body-bytes=7"), "{text}");
}

#[tokio::test]
async fn h2c_connection_without_a_request_is_closed_after_the_timeout() {
    let proxy = start_proxy_cfg("", 1).await;
    // The preface only: the HTTP/2 handshake never completes and no request arrives
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut chunk = [0u8; 1024];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await
    .expect("connection without a request was kept open");
}

#[tokio::test]
async fn h2c_relays_100_continue_from_the_origin() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;

    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/continue"))
        .header("expect", "100-continue")
        .header("content-length", "7")
        .body(())
        .unwrap();
    let (mut response, mut body) = client.send_request(req, false).unwrap();

    // The client sends nothing until it is told to continue
    let informational = tokio::time::timeout(
        Duration::from_secs(3),
        std::future::poll_fn(|cx| response.poll_informational(cx)),
    )
    .await
    .expect("no 100 Continue relayed")
    .expect("stream ended without an informational response")
    .unwrap();
    assert_eq!(informational.status(), StatusCode::CONTINUE);

    body.send_data(Bytes::from_static(b"payload"), true)
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    let mut text = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        text.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&text);
    assert!(
        text.contains("expect=100-continue") && text.contains("body-bytes=7"),
        "{text}"
    );
}

/// Origin that answers every request with a 1 MiB body
async fn start_big_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
                        Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from(
                            vec![b'z'; 1 << 20],
                        ))))
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h2c_client_that_stops_reading_is_cut_off_by_the_idle_timeout() {
    let origin = start_big_origin().await;
    let proxy = start_proxy_cfg("", 1).await;

    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    // A small window, so the proxy soon waits for the client to read
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(16 * 1024)
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    tokio::spawn(connection);
    let req = Request::builder()
        .uri(format!("http://{origin}/big"))
        .body(())
        .unwrap();
    let (response, _) = client.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Stop reading for longer than the idle timeout, then try to read everything
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut body = response.into_body();
    let mut received = 0;
    let mut failed = false;
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(chunk) => {
                received += chunk.len();
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert!(
        failed && received < 1 << 20,
        "stream was not reset (received {received} bytes)"
    );
}

/// Origin that answers every request with a body of `size` bytes, sent as one write
async fn start_sized_origin(size: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    move |_req: Request<hyper::body::Incoming>| async move {
                        Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from(vec![
                            b's';
                            size
                        ]))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h2c_slow_but_steady_reader_is_not_cut_off() {
    const SIZE: usize = 64 * 1024;
    let origin = start_sized_origin(SIZE).await;
    let proxy = start_proxy_cfg("", 1).await;

    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut client, connection) = h2::client::Builder::new()
        .initial_window_size(4096)
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    tokio::spawn(connection);
    let req = Request::builder()
        .uri(format!("http://{origin}/slow-read"))
        .body(())
        .unwrap();
    let (response, _) = client.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    let mut body = response.into_body();
    // 4 KiB every 300 ms: about 5 s in total, with the idle timeout at 1 s
    let mut received = 0;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("an actively reading client must not be reset");
        received += chunk.len();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    assert_eq!(received, SIZE);
}

#[tokio::test]
async fn h2c_known_lengths_are_kept_for_uploads_and_head_responses() {
    let origin = start_origin().await;
    let sized = start_sized_origin(1234).await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    // An upload with content-length is not turned into a chunked upload
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/upload"))
        .header("content-length", "7")
        .body(body(b"payload"))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let text = text(resp).await;
    assert!(
        text.contains("cl=7 te=-") && text.contains("body-bytes=7"),
        "{text}"
    );

    // A HEAD response keeps the representation's length
    let req = Request::builder()
        .method(Method::HEAD)
        .uri(format!("http://{sized}/head"))
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("content-length").unwrap(), "1234");
}

#[tokio::test]
async fn h2c_get_with_a_body_and_no_length_keeps_its_body() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    let frames = futures::stream::iter(
        (0..3).map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"query")))),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{origin}/search"))
        .body(StreamBody::new(frames).boxed())
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let text = text(resp).await;
    assert!(
        text.contains("method=GET") && text.contains("body-bytes=15"),
        "{text}"
    );
    assert!(text.contains("te=chunked"), "{text}");
}

#[tokio::test]
async fn h2c_server_wide_options_reaches_the_origin_as_asterisk() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);

    let uri = http::Uri::builder()
        .scheme("http")
        .authority(origin.to_string())
        .path_and_query("*")
        .build()
        .unwrap();
    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri(uri)
        .body(())
        .unwrap();
    let (response, _) = client.send_request(req, true).unwrap();
    let response = response.await.unwrap();
    let mut recv = response.into_body();
    let mut text = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        text.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("method=OPTIONS target=* "), "{text}");
}

#[tokio::test]
async fn h2c_upload_trailers_reach_the_origin_even_with_a_content_length() {
    let origin = start_origin().await;
    let proxy = start_proxy().await;
    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/signed"))
        .header("content-length", "5")
        .header("trailer", "x-digest")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(req, false).unwrap();
    send.send_data(Bytes::from_static(b"hello"), false).unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-digest", "abc".parse().unwrap());
    send.send_trailers(trailers).unwrap();

    let response = tokio::time::timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    let mut recv = response.into_body();
    let mut text = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.unwrap();
        let _ = recv.flow_control().release_capacity(chunk.len());
        text.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("body-bytes=5 trailer-x-digest=abc"), "{text}");
}

/// Origin that answers right away, then keeps reading the request body and reports
/// how many body bytes it got
async fn start_early_answer_origin() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut chunk = [0u8; 4096];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&chunk[..n]);
                }
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
                // The body is chunked; count the payload bytes up to the last chunk
                let mut rest =
                    seen.split_off(seen.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4);
                while !rest.ends_with(b"0\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    rest.extend_from_slice(&chunk[..n]);
                }
                let text = String::from_utf8_lossy(&rest);
                let payload = text.matches('u').count();
                let _ = tx.send(payload);
            });
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn h2c_upload_continues_after_an_early_complete_response() {
    let (origin, mut received) = start_early_answer_origin().await;
    let proxy = start_proxy().await;
    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/early"))
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(req, false).unwrap();
    send.send_data(Bytes::from_static(b"uuu"), false).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The response is complete; the upload goes on
    tokio::time::sleep(Duration::from_millis(300)).await;
    send.send_data(Bytes::from_static(b"uuuu"), true).unwrap();

    let got = tokio::time::timeout(Duration::from_secs(3), received.recv())
        .await
        .expect("origin did not finish reading the upload")
        .unwrap();
    assert_eq!(got, 7, "the upload was cut off after the response");
}

/// Origin that sends a response trailer (hyper only does when the request has TE: trailers)
async fn start_trailer_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("x-digest", "xyz".parse().unwrap());
                        let frames = futures::stream::iter([
                            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"data"))),
                            Ok(Frame::trailers(trailers)),
                        ]);
                        let mut response = hyper::Response::new(StreamBody::new(frames));
                        response
                            .headers_mut()
                            .insert("trailer", "x-digest".parse().unwrap());
                        Ok::<_, Infallible>(response)
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h2c_response_trailers_reach_a_client_that_accepts_them() {
    let origin = start_trailer_origin().await;
    let proxy = start_proxy().await;
    let mut client = h2_client(proxy.addr).await;

    let req = Request::builder()
        .uri(format!("http://{origin}/trailers"))
        .header("te", "trailers")
        .body(body(b""))
        .unwrap();
    let resp = client.send_request(req).await.unwrap();
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned().expect("no trailers relayed");
    assert_eq!(trailers.get("x-digest").unwrap(), "xyz");
    assert_eq!(&collected.to_bytes()[..], b"data");
}

/// Send a forward request with a `Via` header over HTTP/2 and return the status
async fn h2_status_with_via(proxy: SocketAddr, origin: SocketAddr, via: &str) -> StatusCode {
    let mut client = h2_client(proxy).await;
    let req = Request::builder()
        .uri(format!("http://{origin}/loop"))
        .header("via", via)
        .body(body(b""))
        .unwrap();
    client.send_request(req).await.unwrap().status()
}

/// Send a forward request with a `Via` header over HTTP/1.1 and return the response text
async fn h1_response_with_via(proxy: SocketAddr, origin: SocketAddr, via: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(
            format!(
                "GET http://{origin}/loop HTTP/1.1\r\nHost: {origin}\r\nVia: {via}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    out
}

/// This proxy's identifier as the origin sees it in `Via` ("redproxy-xxxxxxxx")
async fn own_proxy_id(proxy: SocketAddr, origin: SocketAddr) -> String {
    let mut client = h2_client(proxy).await;
    let req = Request::builder()
        .uri(format!("http://{origin}/id"))
        .body(body(b""))
        .unwrap();
    let text = text(client.send_request(req).await.unwrap()).await;
    let start = text.find("via=2 ").expect("no Via at the origin") + "via=2 ".len();
    text[start..].split_whitespace().next().unwrap().to_string()
}

#[tokio::test]
async fn loop_detect_rejects_own_via_and_too_many_hops_with_508() {
    let origin = start_origin().await;
    let proxy = start_proxy_with("    loopDetect: { enable: true, maxHops: 2 }").await;
    let id = own_proxy_id(proxy.addr, origin).await;

    // Already passed through this proxy
    let own = format!("1.1 other, 2 {id}");
    assert_eq!(
        h2_status_with_via(proxy.addr, origin, &own).await,
        StatusCode::LOOP_DETECTED
    );
    let out = h1_response_with_via(proxy.addr, origin, &own).await;
    assert!(out.starts_with("HTTP/1.1 508"), "{out}");

    // More hops than maxHops, none of them this proxy
    let long = "1.1 a, 1.1 b, 1.1 c";
    assert_eq!(
        h2_status_with_via(proxy.addr, origin, long).await,
        StatusCode::LOOP_DETECTED
    );
    let out = h1_response_with_via(proxy.addr, origin, long).await;
    assert!(out.starts_with("HTTP/1.1 508"), "{out}");

    // Within the limit, and a foreign proxy: passes
    let ok = "1.1 a, 1.1 b";
    assert_eq!(
        h2_status_with_via(proxy.addr, origin, ok).await,
        StatusCode::OK
    );
    let out = h1_response_with_via(proxy.addr, origin, ok).await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[tokio::test]
async fn loop_detect_disabled_lets_looping_requests_through() {
    let origin = start_origin().await;
    let proxy = start_proxy_with("    loopDetect: { enable: false, maxHops: 1 }").await;
    let id = own_proxy_id(proxy.addr, origin).await;
    let looping = format!("1.1 a, 1.1 b, 2 {id}");

    assert_eq!(
        h2_status_with_via(proxy.addr, origin, &looping).await,
        StatusCode::OK
    );
    let out = h1_response_with_via(proxy.addr, origin, &looping).await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

/// Origin that reads the request headers, answers 413 and never reads the body
async fn start_rejecting_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut chunk = [0u8; 4096];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => seen.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 4\r\n\r\nnope")
                    .await;
                // Keep the connection open without reading, so the upload meets backpressure
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    addr
}

const REJECTED_UPLOAD: usize = 64 * 1024 * 1024;

#[tokio::test]
async fn h2c_early_response_while_the_upload_is_blocked_is_forwarded() {
    let origin = start_rejecting_origin().await;
    let proxy = start_proxy_cfg("", 30).await;
    let mut client = h2_client(proxy.addr).await;

    let frames = futures::stream::iter(
        (0..REJECTED_UPLOAD / 65_536)
            .map(|_| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'x'; 65_536])))),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/upload"))
        .body(StreamBody::new(frames).boxed())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
        .await
        .expect("the early response was not forwarded")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(text(resp).await, "nope");
}

#[tokio::test]
async fn http1_early_response_while_the_upload_is_blocked_is_forwarded() {
    let origin = start_rejecting_origin().await;
    let proxy = start_proxy_cfg("", 30).await;
    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut reader, mut writer) = stream.into_split();
    let head = format!(
        "POST http://{origin}/upload HTTP/1.1\r\nHost: {origin}\r\nContent-Length: {REJECTED_UPLOAD}\r\n\r\n"
    );
    let sender = tokio::spawn(async move {
        writer.write_all(head.as_bytes()).await?;
        let block = vec![b'x'; 65_536];
        for _ in 0..REJECTED_UPLOAD / block.len() {
            writer.write_all(&block).await?;
        }
        std::io::Result::Ok(writer)
    });

    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut chunk = [0u8; 4096];
        while !out.ends_with(b"nope") {
            let n = reader.read(&mut chunk).await.unwrap_or(0);
            assert!(
                n > 0,
                "connection ended before the response: {:?}",
                String::from_utf8_lossy(&out)
            );
            out.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .expect("the early response was not forwarded");
    let out = String::from_utf8_lossy(&out).to_lowercase();
    assert!(out.starts_with("http/1.1 413"), "{out}");
    assert!(out.contains("connection: close"), "{out}");
    sender.abort();
}

//! End-to-end tests for the httpx listener's HTTP/3 support.
//!
//! Each test starts a full ProxyServer (httpx listener with HTTP/3 enabled on the same
//! port number as TCP -> direct connector) and talks to it with an h3 client over quinn.
#![cfg(feature = "h3")]

use std::{convert::Infallible, io::Write, net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Buf, Bytes};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use redproxy_rs::server::ProxyServer;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// HTTP/1.1 origin that describes the request it received
async fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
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
                            "method={} target={} host={} via={} proxy-auth={} cl={} te={}",
                            req.method(),
                            req.uri(),
                            header("host"),
                            header("via"),
                            header("proxy-authorization"),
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
                    });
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
    cert: rustls::pki_types::CertificateDer<'static>,
    _files: Vec<NamedTempFile>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn temp_file(content: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    file
}

/// A port that is free for both TCP and UDP
async fn free_port() -> u16 {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

async fn start_proxy(listener_extra: &str) -> Proxy {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_file = temp_file(&certified.cert.pem());
    let key_file = temp_file(&certified.signing_key.serialize_pem());

    let port = free_port().await;
    let config = format!(
        r#"
listeners:
  - name: h3
    type: httpx
    bind: "127.0.0.1:{port}"
    tls:
      cert: "{cert}"
      key: "{key}"
    protocols:
      http1: {{ enable: true }}
      http2: {{ enable: true }}
      http3: {{ enable: true }}
{listener_extra}
connectors:
  - name: direct
    type: direct
rules:
  - filter: "true"
    target: direct
timeouts:
  idle: 30
"#,
        cert = cert_file.path().display(),
        key = key_file.path().display(),
    );
    let config_file = temp_file(&config);
    let server = ProxyServer::from_config_file(config_file.path().to_str().unwrap())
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
        cert: certified.cert.der().clone(),
        _files: vec![cert_file, key_file, config_file],
        server: handle,
    }
}

/// HTTP/3 connection to the proxy, trusting its test certificate
async fn h3_client(proxy: &Proxy) -> H3Sender {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(proxy.cert.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let connection = endpoint
        .connect(proxy.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    sender
}

/// Send a request with an optional body and return the status and response body
async fn exchange(
    sender: &mut H3Sender,
    request: Request<()>,
    body: Option<&'static [u8]>,
) -> (StatusCode, String) {
    let mut stream = sender.send_request(request).await.unwrap();
    if let Some(body) = body {
        stream.send_data(Bytes::from_static(body)).await.unwrap();
    }
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    let mut text = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        text.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (
        response.status(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[tokio::test]
async fn h3_forward_request_reaches_origin_in_origin_form_without_framing() {
    let origin = start_origin().await;
    let proxy = start_proxy("").await;
    let mut client = h3_client(&proxy).await;

    let req = Request::builder()
        .uri(format!("http://{origin}/path?x=1"))
        .header("proxy-authorization", "Basic c2VjcmV0")
        .body(())
        .unwrap();
    let (status, text) = exchange(&mut client, req, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("method=GET target=/path?x=1 "), "{text}");
    assert!(text.contains(&format!("host={origin}")), "{text}");
    assert!(text.contains("via=3 redproxy-"), "{text}");
    assert!(text.contains("proxy-auth=-"), "{text}");
    // A GET without a body is not sent chunked
    assert!(text.contains("cl=- te=-"), "{text}");
}

#[tokio::test]
async fn h3_uploads_keep_a_known_length_and_chunk_otherwise() {
    let origin = start_origin().await;
    let proxy = start_proxy("").await;
    let mut client = h3_client(&proxy).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/sized"))
        .header("content-length", "7")
        .body(())
        .unwrap();
    let (_, text) = exchange(&mut client, req, Some(b"payload")).await;
    assert!(
        text.contains("cl=7 te=-") && text.contains("body-bytes=7"),
        "{text}"
    );

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/streamed"))
        .body(())
        .unwrap();
    let (_, text) = exchange(&mut client, req, Some(b"streamed")).await;
    assert!(
        text.contains("te=chunked") && text.contains("body-bytes=8"),
        "{text}"
    );
}

#[tokio::test]
async fn h3_multiplexes_concurrent_requests_on_one_connection() {
    let origin = start_origin().await;
    let proxy = start_proxy("").await;
    let client = h3_client(&proxy).await;

    let requests = (0..20).map(|i| {
        let mut client = client.clone();
        async move {
            let req = Request::builder()
                .uri(format!("http://{origin}/r{i}"))
                .body(())
                .unwrap();
            let (status, text) = exchange(&mut client, req, None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(text.contains(&format!("target=/r{i} ")), "{text}");
        }
    });
    futures::future::join_all(requests).await;
}

#[tokio::test]
async fn h3_connect_tunnels_bytes() {
    let echo = start_echo().await;
    let proxy = start_proxy("").await;
    let mut client = h3_client(&proxy).await;

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(echo.to_string())
        .body(())
        .unwrap();
    let mut stream = client.send_request(req).await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    stream
        .send_data(Bytes::from_static(b"ping over h3"))
        .await
        .unwrap();
    let mut echoed = Vec::new();
    while echoed.len() < 12 {
        let chunk = tokio::time::timeout(Duration::from_secs(3), stream.recv_data())
            .await
            .expect("no echo through the tunnel")
            .unwrap()
            .expect("tunnel ended");
        let mut chunk = chunk;
        echoed.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(&echoed, b"ping over h3");
}

#[tokio::test]
async fn h3_connect_to_closed_port_returns_502() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let proxy = start_proxy("").await;
    let mut client = h3_client(&proxy).await;

    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(closed.to_string())
        .body(())
        .unwrap();
    let mut stream = client.send_request(req).await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn h3_proxy_authentication() {
    let origin = start_origin().await;
    let proxy = start_proxy(
        "    auth:\n      required: true\n      users:\n        - username: u\n          password: p\n",
    )
    .await;
    let mut client = h3_client(&proxy).await;

    let req = Request::builder()
        .uri(format!("http://{origin}/a"))
        .body(())
        .unwrap();
    let mut stream = client.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert_eq!(
        response.headers().get("proxy-authenticate").unwrap(),
        "Basic realm=\"redproxy\""
    );

    let req = Request::builder()
        .uri(format!("http://{origin}/b"))
        .header("proxy-authorization", "Basic dTpw")
        .body(())
        .unwrap();
    let (status, text) = exchange(&mut client, req, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        text.contains("target=/b") && text.contains("proxy-auth=-"),
        "{text}"
    );
}

#[tokio::test]
async fn h3_and_tcp_share_the_port_number() {
    let origin = start_origin().await;
    let proxy = start_proxy("").await;

    // HTTP/1.1 over TLS on the TCP side of the same port
    let mut roots = rustls::RootCertStore::empty();
    roots.add(proxy.cert.clone()).unwrap();
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let tcp = TcpStream::connect(proxy.addr).await.unwrap();
    let mut stream = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    stream
        .write_all(
            format!(
                "GET http://{origin}/tcp HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out)).await;
    let out = String::from_utf8_lossy(&out);
    assert!(
        out.starts_with("HTTP/1.1 200") && out.contains("target=/tcp"),
        "{out}"
    );

    // and HTTP/3 on its UDP side
    let mut client = h3_client(&proxy).await;
    let req = Request::builder()
        .uri(format!("http://{origin}/udp"))
        .body(())
        .unwrap();
    let (status, text) = exchange(&mut client, req, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("target=/udp"), "{text}");
}

/// Origin that answers as soon as it has the request head, then reads the body and
/// reports its length
async fn start_answer_first_origin() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<String>) {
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
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&chunk[..n]);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                    .await;
                while !seen.ends_with(b"0\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    seen.extend_from_slice(&chunk[..n]);
                }
                let _ = tx.send(String::from_utf8_lossy(&seen).into_owned());
            });
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn h3_request_head_is_forwarded_before_the_body_arrives() {
    let (origin, mut seen) = start_answer_first_origin().await;
    let proxy = start_proxy("").await;
    let mut client = h3_client(&proxy).await;

    // A duplex client: it sends its body only after the response has started
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/duplex"))
        .body(())
        .unwrap();
    let mut stream = client.send_request(req).await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .expect("the request head was held back waiting for the body")
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    stream
        .send_data(Bytes::from_static(b"late body"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let request = tokio::time::timeout(Duration::from_secs(3), seen.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(request.contains("late body"), "{request}");
}

#[tokio::test]
async fn h3_trailers_of_a_request_without_data_reach_the_origin() {
    let origin = start_origin().await;
    let proxy = start_proxy("").await;
    let mut client = h3_client(&proxy).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{origin}/trailer-only"))
        .header("trailer", "x-digest")
        .body(())
        .unwrap();
    let mut stream = client.send_request(req).await.unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-digest", "abc".parse().unwrap());
    stream.send_trailers(trailers).await.unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut text = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        text.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("body-bytes=0 trailer-x-digest=abc"), "{text}");
}

//! End-to-end tests for connection reuse in the httpx connector with `protocol: http/1.1`
//! and `enable_forward_proxy: true` (issue #722).
//!
//! A ProxyServer (httpx listener -> httpx connector) forwards plain HTTP requests to an
//! upstream HTTP/1.1 proxy written here, which counts the TCP connections it accepts.

use std::{
    io::Write,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use redproxy_rs::server::ProxyServer;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

/// What the upstream does with a connection after it answered a request
#[derive(Clone, Copy)]
enum Behavior {
    /// Keep the connection open for more requests
    KeepAlive,
    /// Answer `413` as soon as the headers arrive, without reading the request body
    EarlyReply,
    /// Answer with `Connection: close` and close
    CloseHeader,
    /// Advertise keep-alive, then close the connection while it is idle
    CloseWhileIdle,
}

/// Upstream HTTP/1.1 proxy that answers every request with its request line
struct Upstream {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

impl Upstream {
    async fn start(behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let (accepted_count, request_count, closed_count) =
            (accepted.clone(), requests.clone(), closed.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted_count.fetch_add(1, Ordering::SeqCst);
                let request_count = request_count.clone();
                let closed_count = closed_count.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            closed_count.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let mut content_length = 0usize;
                        loop {
                            let mut header = String::new();
                            match reader.read_line(&mut header).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) if header == "\r\n" => break,
                                Ok(_) => {
                                    if let Some(v) =
                                        header.to_ascii_lowercase().strip_prefix("content-length:")
                                    {
                                        content_length = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                        if !matches!(behavior, Behavior::EarlyReply) {
                            let mut body = vec![0u8; content_length];
                            if reader.read_exact(&mut body).await.is_err() {
                                return;
                            }
                        }
                        request_count.fetch_add(1, Ordering::SeqCst);
                        let body = line.trim_end().to_string();
                        let connection = match behavior {
                            Behavior::CloseHeader => "Connection: close\r\n",
                            _ => "",
                        };
                        let status = match behavior {
                            Behavior::EarlyReply => "413 Payload Too Large",
                            _ => "200 OK",
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{connection}\r\n{body}",
                            body.len(),
                        );
                        if reader
                            .get_mut()
                            .write_all(response.as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                        match behavior {
                            Behavior::KeepAlive => {}
                            Behavior::EarlyReply => {
                                // The unread body would be parsed as requests; stop here
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                return;
                            }
                            Behavior::CloseHeader => return,
                            Behavior::CloseWhileIdle => {
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                return;
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            accepted,
            requests,
            closed,
        }
    }
}

struct Proxy {
    addr: SocketAddr,
    _config: NamedTempFile,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn start_proxy(upstream_port: u16) -> Proxy {
    start_proxy_with(upstream_port, "").await
}

/// `connector_extra` is YAML appended to the connector entry
async fn start_proxy_with(upstream_port: u16, connector_extra: &str) -> Proxy {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let config = format!(
        r#"
listeners:
  - name: front
    type: httpx
    bind: "127.0.0.1:{port}"
    protocols:
      http1: {{ enable: true }}
connectors:
  - name: up
    type: httpx
    server: "127.0.0.1"
    port: {upstream_port}
    enable_forward_proxy: true
    protocol:
      type: http/1.1
{connector_extra}
rules:
  - filter: "true"
    target: up
timeouts:
  idle: 30
"#
    );
    let mut config_file = NamedTempFile::new().unwrap();
    config_file.write_all(config.as_bytes()).unwrap();
    let server = ProxyServer::from_config_file(config_file.path().to_str().unwrap())
        .await
        .unwrap();
    let server = tokio::spawn(async move { server.run().await });
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Proxy {
        addr,
        _config: config_file,
        server,
    }
}

/// Send one forwarded request on its own client connection and read the whole response.
/// The client connection is closed by the proxy after the exchange is over, so the
/// upstream connection has been handled by the time this returns.
async fn forwarded_get(proxy: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(
            format!(
                "GET http://origin.test{path} HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
        .await
        .expect("response timed out")
        .unwrap();
    response
}

/// POST a body of `len` bytes on its own client connection and read the whole response.
/// The body is sent while the response is read, since the server may answer early.
async fn forwarded_post(proxy: SocketAddr, path: &str, len: usize) -> String {
    let (mut read, mut write) = TcpStream::connect(proxy).await.unwrap().into_split();
    let head = format!(
        "POST http://origin.test{path} HTTP/1.1\r\nHost: origin.test\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    );
    tokio::spawn(async move {
        // Errors are expected when the proxy stops reading after an early response
        let _ = write.write_all(head.as_bytes()).await;
        let _ = write.write_all(&vec![b'x'; len]).await;
    });
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(10), read.read_to_string(&mut response))
        .await
        .expect("response timed out")
        .unwrap();
    response
}

#[tokio::test]
async fn sequential_requests_reuse_one_upstream_connection() {
    let upstream = Upstream::start(Behavior::KeepAlive).await;
    let proxy = start_proxy(upstream.addr.port()).await;

    for i in 0..3 {
        let response = forwarded_get(proxy.addr, &format!("/{i}")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.ends_with(&format!("GET http://origin.test/{i} HTTP/1.1")),
            "{response}"
        );
    }

    assert_eq!(upstream.requests.load(Ordering::SeqCst), 3);
    assert_eq!(
        upstream.accepted.load(Ordering::SeqCst),
        1,
        "all requests should share one upstream TCP connection"
    );
}

#[tokio::test]
async fn upstream_connection_close_is_not_reused() {
    let upstream = Upstream::start(Behavior::CloseHeader).await;
    let proxy = start_proxy(upstream.addr.port()).await;

    for i in 0..2 {
        let response = forwarded_get(proxy.addr, &format!("/{i}")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stale_pooled_connection_is_replaced() {
    let upstream = Upstream::start(Behavior::CloseWhileIdle).await;
    let proxy = start_proxy(upstream.addr.port()).await;

    let response = forwarded_get(proxy.addr, "/first").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // The upstream closes the pooled connection while it is idle
    tokio::time::sleep(Duration::from_millis(400)).await;

    let response = forwarded_get(proxy.addr, "/second").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("GET http://origin.test/second HTTP/1.1"),
        "{response}"
    );
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn idle_pooled_connections_are_closed_without_new_requests() {
    let upstream = Upstream::start(Behavior::KeepAlive).await;
    let proxy = start_proxy_with(
        upstream.addr.port(),
        "    pool:\n      idle_timeout_secs: 1",
    )
    .await;

    let response = forwarded_get(proxy.addr, "/first").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(upstream.closed.load(Ordering::SeqCst), 0);

    // No further request arrives, so only the pool's cleanup can close the connection
    for _ in 0..50 {
        if upstream.closed.load(Ordering::SeqCst) == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the idle pooled connection was not closed");
}

#[tokio::test]
async fn connection_is_reused_after_a_large_upload() {
    let upstream = Upstream::start(Behavior::KeepAlive).await;
    let proxy = start_proxy(upstream.addr.port()).await;

    // Larger than the 64 KiB the upload may send before the response is watched
    let response = forwarded_post(proxy.addr, "/upload", 1024 * 1024).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let response = forwarded_get(proxy.addr, "/after").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    assert_eq!(upstream.requests.load(Ordering::SeqCst), 2);
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn connection_is_not_reused_after_an_early_response() {
    let upstream = Upstream::start(Behavior::EarlyReply).await;
    let proxy = start_proxy(upstream.addr.port()).await;

    let response = forwarded_post(proxy.addr, "/upload", 8 * 1024 * 1024).await;
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    let response = forwarded_get(proxy.addr, "/after").await;
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");

    // The first connection has an unread request body; the second request needs a new one
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
}

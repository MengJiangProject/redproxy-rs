//! End-to-end tests for the httpx connector speaking HTTP/2 to an upstream proxy.
//!
//! A ProxyServer (httpx listener -> httpx connector with `protocol: h2`) sends every
//! request as a `CONNECT` stream to an upstream HTTP/2 proxy. Most tests use a small
//! upstream written here on the `h2` crate, which records what it receives; one test
//! uses a second ProxyServer's httpx listener over TLS (ALPN `h2`).

use std::{
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use redproxy_rs::server::ProxyServer;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::broadcast,
};

fn temp_file(content: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    file
}

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// Plain TCP echo server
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

/// HTTP/1.1 origin that answers every request with its request line
async fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    return;
                }
                loop {
                    let mut header = String::new();
                    match reader.read_line(&mut header).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) if header == "\r\n" => break,
                        Ok(_) => {}
                    }
                }
                let body = line.trim_end().to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = reader.get_mut().write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

/// What the upstream saw for one `CONNECT` stream
#[derive(Debug, Clone)]
struct SeenConnect {
    connection: usize,
    authority: String,
    proxy_auth: Option<String>,
}

/// An upstream HTTP/2 proxy (h2c prior knowledge) that tunnels `CONNECT` streams to
/// their authority over TCP
struct Upstream {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<SeenConnect>>>,
    kill: broadcast::Sender<()>,
}

impl Upstream {
    async fn start(required_auth: Option<&'static str>) -> Self {
        Self::start_with(required_auth, false).await
    }

    /// An upstream that resets every stream with `REFUSED_STREAM`
    async fn start_refusing() -> Self {
        Self::start_with(None, true).await
    }

    async fn start_with(required_auth: Option<&'static str>, refuse: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (kill, _) = broadcast::channel(1);
        let upstream = Self {
            addr,
            accepted: accepted.clone(),
            closed: closed.clone(),
            seen: seen.clone(),
            kill: kill.clone(),
        };
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let index = accepted.fetch_add(1, Ordering::SeqCst);
                let closed = closed.clone();
                let seen = seen.clone();
                let mut kill = kill.subscribe();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(tcp).await else {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    loop {
                        tokio::select! {
                            accepted = connection.accept() => match accepted {
                                Some(Ok((_, mut respond))) if refuse => {
                                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                                }
                                Some(Ok((request, respond))) => {
                                    let auth = request
                                        .headers()
                                        .get("proxy-authorization")
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_string);
                                    let authority = request
                                        .uri()
                                        .authority()
                                        .map(|a| a.to_string())
                                        .unwrap_or_default();
                                    assert_eq!(request.method(), Method::CONNECT);
                                    seen.lock().unwrap().push(SeenConnect {
                                        connection: index,
                                        authority: authority.clone(),
                                        proxy_auth: auth.clone(),
                                    });
                                    let allowed = required_auth.is_none_or(|r| auth.as_deref() == Some(r));
                                    tokio::spawn(tunnel(request.into_body(), respond, authority, allowed));
                                }
                                _ => break,
                            },
                            _ = kill.recv() => break,
                        }
                    }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        upstream
    }

    fn seen(&self) -> Vec<SeenConnect> {
        self.seen.lock().unwrap().clone()
    }

    /// Drop every open connection
    fn kill_connections(&self) {
        let _ = self.kill.send(());
    }
}

fn status(code: StatusCode) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = code;
    response
}

/// Answer one `CONNECT` stream and copy it to and from a TCP connection
async fn tunnel(
    mut recv: h2::RecvStream,
    mut respond: h2::server::SendResponse<Bytes>,
    authority: String,
    allowed: bool,
) {
    if !allowed {
        let _ = respond.send_response(status(StatusCode::PROXY_AUTHENTICATION_REQUIRED), true);
        return;
    }
    let Ok(tcp) = TcpStream::connect(&authority).await else {
        let _ = respond.send_response(status(StatusCode::BAD_GATEWAY), true);
        return;
    };
    let mut send = respond
        .send_response(status(StatusCode::OK), false)
        .unwrap();
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let upload = async move {
        while let Some(Ok(data)) = recv.data().await {
            let _ = recv.flow_control().release_capacity(data.len());
            if tcp_write.write_all(&data).await.is_err() {
                return;
            }
        }
        let _ = tcp_write.shutdown().await;
    };
    let download = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match tcp_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send.send_data(Bytes::new(), true);
                    return;
                }
                Ok(n) => n,
            };
            let mut data = Bytes::copy_from_slice(&buf[..n]);
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                    Some(Ok(0)) => continue,
                    Some(Ok(cap)) => {
                        let chunk = data.split_to(cap.min(data.len()));
                        if send.send_data(chunk, false).is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
            }
        }
    };
    tokio::join!(upload, download);
}

struct Proxy {
    addr: SocketAddr,
    _files: Vec<NamedTempFile>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn run_proxy(config: String, files: Vec<NamedTempFile>, port: u16) -> Proxy {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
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
    let mut files = files;
    files.push(config_file);
    Proxy {
        addr,
        _files: files,
        server: handle,
    }
}

/// Proxy whose httpx connector speaks HTTP/2 to `upstream_port`. `connector_extra` is
/// YAML appended to the connector entry.
async fn start_proxy(upstream_port: u16, connector_extra: &str) -> Proxy {
    let port = free_port().await;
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
    protocol:
      type: h2
{connector_extra}
rules:
  - filter: "true"
    target: up
timeouts:
  idle: 30
"#
    );
    run_proxy(config, vec![], port).await
}

/// Open a CONNECT tunnel through the proxy with HTTP/1.1; returns the status code
async fn connect_tunnel(proxy: SocketAddr, target: SocketAddr) -> (u16, BufReader<TcpStream>) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let code = line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
            break;
        }
    }
    (code, reader)
}

async fn echo_roundtrip(tunnel: &mut BufReader<TcpStream>, data: &[u8]) {
    tunnel.get_mut().write_all(data).await.unwrap();
    let mut buf = vec![0u8; data.len()];
    tokio::time::timeout(Duration::from_secs(5), tunnel.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(buf, data);
}

async fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn connect_is_tunnelled_as_an_h2_connect_stream() {
    let echo = start_echo().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(upstream.addr.port(), "").await;

    let (code, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"hello over h2").await;

    let seen = upstream.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].authority, echo.to_string());
    assert_eq!(seen[0].proxy_auth, None);
}

#[tokio::test]
async fn plain_requests_go_through_a_connect_tunnel() {
    let origin = start_origin().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(upstream.addr.port(), "").await;

    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(
            format!(
                "GET http://{origin}/path HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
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
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // The origin got the request in origin form, through the tunnel
    assert!(response.ends_with("GET /path HTTP/1.1"), "{response}");
    assert_eq!(upstream.seen()[0].authority, origin.to_string());
}

#[tokio::test]
async fn concurrent_tunnels_share_one_connection() {
    let echo = start_echo().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(upstream.addr.port(), "").await;

    let mut tunnels = Vec::new();
    for _ in 0..3 {
        let (code, tunnel) = connect_tunnel(proxy.addr, echo).await;
        assert_eq!(code, 200);
        tunnels.push(tunnel);
    }
    for (i, tunnel) in tunnels.iter_mut().enumerate() {
        echo_roundtrip(tunnel, format!("tunnel {i}").as_bytes()).await;
    }
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 1);
    assert!(upstream.seen().iter().all(|s| s.connection == 0));
}

#[tokio::test]
async fn a_full_connection_makes_the_pool_open_another() {
    let echo = start_echo().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(
        upstream.addr.port(),
        "      max_concurrent_streams: 1\n    pool:\n      max_connections: 2\n",
    )
    .await;

    let (_, mut a) = connect_tunnel(proxy.addr, echo).await;
    let (_, mut b) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut a, b"a").await;
    echo_roundtrip(&mut b, b"b").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);

    // At max_connections, a third tunnel shares a connection instead of failing
    let (code, mut c) = connect_tunnel(proxy.addr, echo).await;
    drop(a);
    assert_eq!(code, 200);
    echo_roundtrip(&mut c, b"c").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn credentials_are_sent_as_proxy_authorization() {
    let echo = start_echo().await;
    // base64("u:p:w")
    let upstream = Upstream::start(Some("Basic dTpwOnc=")).await;
    let proxy = start_proxy(
        upstream.addr.port(),
        "    auth:\n      username: u\n      password: p:w\n",
    )
    .await;
    let (code, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"authorized").await;
}

#[tokio::test]
async fn a_refused_connect_fails_the_request() {
    let echo = start_echo().await;
    let upstream = Upstream::start(Some("Basic dTpwOnc=")).await;
    let proxy = start_proxy(upstream.addr.port(), "").await;
    let (code, _) = connect_tunnel(proxy.addr, echo).await;
    assert_ne!(code, 200);
    assert!(code >= 500, "{code}");
}

#[tokio::test]
async fn idle_pooled_connections_are_closed() {
    let echo = start_echo().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(
        upstream.addr.port(),
        "    pool:\n      idle_timeout_secs: 1\n",
    )
    .await;
    let (_, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut tunnel, b"x").await;
    // Still in use: stays open past the idle timeout
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(upstream.closed.load(Ordering::SeqCst), 0);
    echo_roundtrip(&mut tunnel, b"y").await;

    drop(tunnel);
    wait_for("the idle connection to close", || {
        upstream.closed.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test]
async fn a_connection_closed_by_the_server_is_replaced() {
    let echo = start_echo().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(upstream.addr.port(), "").await;

    let (_, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut tunnel, b"first").await;
    drop(tunnel);
    upstream.kill_connections();
    wait_for("the connection to close", || {
        upstream.closed.load(Ordering::SeqCst) == 1
    })
    .await;

    let (code, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"second").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn without_pooling_each_tunnel_has_its_own_connection() {
    let echo = start_echo().await;
    let upstream = Upstream::start(None).await;
    let proxy = start_proxy(upstream.addr.port(), "    pool:\n      enable: false\n").await;

    let (_, mut a) = connect_tunnel(proxy.addr, echo).await;
    let (_, mut b) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut a, b"a").await;
    echo_roundtrip(&mut b, b"b").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);

    // The connection closes with its tunnel
    drop(a);
    wait_for("the connection to close", || {
        upstream.closed.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test]
async fn tunnels_reach_an_httpx_listener_over_tls_with_alpn_h2() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let echo = start_echo().await;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_file = temp_file(&certified.cert.pem());
    let key_file = temp_file(&certified.signing_key.serialize_pem());

    // Upstream: a second proxy with an httpx listener that serves HTTP/2 only over TLS
    let back_port = free_port().await;
    let back_config = format!(
        r#"
listeners:
  - name: back
    type: httpx
    bind: "127.0.0.1:{back_port}"
    tls:
      cert: "{cert}"
      key: "{key}"
    protocols:
      http1: {{ enable: false }}
      http2: {{ enable: true }}
connectors:
  - name: direct
    type: direct
rules:
  - filter: "true"
    target: direct
"#,
        cert = cert_file.path().display(),
        key = key_file.path().display(),
    );
    let _back = run_proxy(back_config, vec![cert_file, key_file], back_port).await;
    let front = start_proxy(back_port, "    tls:\n      insecure: true\n").await;

    let (code, mut tunnel) = connect_tunnel(front.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"through two proxies").await;
}

#[tokio::test]
async fn refused_streams_do_not_make_the_pool_grow() {
    let echo = start_echo().await;
    let upstream = Upstream::start_refusing().await;
    let proxy = start_proxy(
        upstream.addr.port(),
        "    pool:\n      max_connections: 1\n",
    )
    .await;
    for _ in 0..3 {
        let (code, _) = connect_tunnel(proxy.addr, echo).await;
        assert!(code >= 500, "{code}");
    }
    // Retries of refused streams stay within max_connections
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 1);
}

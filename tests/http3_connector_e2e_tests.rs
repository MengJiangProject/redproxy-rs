//! End-to-end tests for the httpx connector speaking HTTP/3 to an upstream proxy.
//!
//! A ProxyServer (httpx listener -> httpx connector with `protocol: h3`) sends every
//! request as a `CONNECT` stream over QUIC. Most tests use a small upstream written
//! here on `h3` and `quinn`, which records what it receives; others use a second
//! ProxyServer's httpx listener with HTTP/3 enabled.
#![cfg(feature = "h3")]

use std::{
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{Method, Response, StatusCode};
use redproxy_rs::server::ProxyServer;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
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

/// A port that is free for both TCP and UDP
async fn free_dual_port() -> u16 {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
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

struct Cert {
    certified: rcgen::CertifiedKey<rcgen::KeyPair>,
}

impl Cert {
    fn new() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        Self {
            certified: rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap(),
        }
    }
}

/// An upstream HTTP/3 proxy that tunnels `CONNECT` streams to their authority over TCP
struct Upstream {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    authorities: Arc<Mutex<Vec<String>>>,
    proxy_auth: Arc<Mutex<Vec<Option<String>>>>,
    _endpoint: quinn::Endpoint,
}

impl Upstream {
    async fn start() -> Self {
        let cert = Cert::new();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            cert.certified.signing_key.serialize_der().into(),
        );
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.certified.cert.der().clone()], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let upstream = Self {
            addr: endpoint.local_addr().unwrap(),
            accepted: Arc::default(),
            closed: Arc::default(),
            authorities: Arc::default(),
            proxy_auth: Arc::default(),
            _endpoint: endpoint.clone(),
        };
        let (accepted, closed) = (upstream.accepted.clone(), upstream.closed.clone());
        let (authorities, proxy_auth) = (upstream.authorities.clone(), upstream.proxy_auth.clone());
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let closed = closed.clone();
                let authorities = authorities.clone();
                let proxy_auth = proxy_auth.clone();
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    let mut h3 = h3::server::builder()
                        .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                        .await
                        .unwrap();
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let Ok((request, stream)) = resolver.resolve_request().await else {
                            continue;
                        };
                        assert_eq!(request.method(), Method::CONNECT);
                        let authority = request.uri().authority().unwrap().to_string();
                        authorities.lock().unwrap().push(authority.clone());
                        proxy_auth.lock().unwrap().push(
                            request
                                .headers()
                                .get("proxy-authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                        );
                        tokio::spawn(tunnel(stream, authority));
                    }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        upstream
    }
}

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Answer one `CONNECT` stream and copy it to and from a TCP connection
async fn tunnel(mut stream: ServerStream, authority: String) {
    let Ok(tcp) = TcpStream::connect(&authority).await else {
        let mut response = Response::new(());
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return;
    };
    stream.send_response(Response::new(())).await.unwrap();
    let (mut send, mut recv) = stream.split();
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let upload = async move {
        while let Ok(Some(mut data)) = recv.recv_data().await {
            let data = data.copy_to_bytes(data.remaining());
            if tcp_write.write_all(&data).await.is_err() {
                return;
            }
        }
        let _ = tcp_write.shutdown().await;
    };
    let download = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send.finish().await;
                    return;
                }
                Ok(n) => {
                    if send
                        .send_data(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        return;
                    }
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

/// Proxy whose httpx connector speaks HTTP/3 to `upstream`. `connector_extra` is YAML
/// appended to the connector entry.
async fn start_proxy(upstream: SocketAddr, connector_extra: &str) -> Proxy {
    let port = free_port().await;
    let upstream_port = upstream.port();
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
    tls:
      insecure: true
    protocol:
      type: h3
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

/// A second proxy with an httpx listener serving HTTP/3; `listener_extra` is YAML
/// appended to the listener entry
async fn start_h3_listener(listener_extra: &str) -> Proxy {
    let cert = Cert::new();
    let cert_file = temp_file(&cert.certified.cert.pem());
    let key_file = temp_file(&cert.certified.signing_key.serialize_pem());
    let port = free_dual_port().await;
    let config = format!(
        r#"
listeners:
  - name: back
    type: httpx
    bind: "127.0.0.1:{port}"
    tls:
      cert: "{cert}"
      key: "{key}"
    protocols:
      http1: {{ enable: true }}
      http3: {{ enable: true }}
{listener_extra}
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
    run_proxy(config, vec![cert_file, key_file], port).await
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
    tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .expect("no CONNECT response")
        .unwrap();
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
async fn connect_is_tunnelled_as_an_h3_connect_stream() {
    let echo = start_echo().await;
    let upstream = Upstream::start().await;
    let proxy = start_proxy(upstream.addr, "").await;

    let (code, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"hello over h3").await;
    echo_roundtrip(&mut tunnel, &vec![b'x'; 200_000]).await;
    assert_eq!(*upstream.authorities.lock().unwrap(), [echo.to_string()]);
    assert_eq!(*upstream.proxy_auth.lock().unwrap(), [None]);
}

#[tokio::test]
async fn concurrent_tunnels_share_one_quic_connection() {
    let echo = start_echo().await;
    let upstream = Upstream::start().await;
    let proxy = start_proxy(upstream.addr, "").await;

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

    // The connection outlives its tunnels
    drop(tunnels);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (code, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"again").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn max_bi_streams_limits_tunnels_per_connection() {
    let echo = start_echo().await;
    let upstream = Upstream::start().await;
    let proxy = start_proxy(upstream.addr, "      quic:\n        max_bi_streams: 1\n").await;
    let (_, mut a) = connect_tunnel(proxy.addr, echo).await;
    let (_, mut b) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut a, b"a").await;
    echo_roundtrip(&mut b, b"b").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn idle_pooled_connections_are_closed() {
    let echo = start_echo().await;
    let upstream = Upstream::start().await;
    let proxy = start_proxy(upstream.addr, "    pool:\n      idle_timeout_secs: 1\n").await;
    let (_, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut tunnel, b"x").await;
    drop(tunnel);
    wait_for("the idle connection to close", || {
        upstream.closed.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test]
async fn without_pooling_the_connection_closes_after_its_tunnel() {
    let echo = start_echo().await;
    let upstream = Upstream::start().await;
    let proxy = start_proxy(upstream.addr, "    pool:\n      enable: false\n").await;
    let (_, mut a) = connect_tunnel(proxy.addr, echo).await;
    let (_, mut b) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut a, b"a").await;
    echo_roundtrip(&mut b, b"b").await;
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 2);
    drop(a);
    wait_for("the connection to close", || {
        upstream.closed.load(Ordering::SeqCst) == 1
    })
    .await;
    // The other tunnel is unaffected
    echo_roundtrip(&mut b, b"still open").await;
}

#[tokio::test]
async fn tunnels_reach_an_httpx_listener_over_http3() {
    let echo = start_echo().await;
    let back = start_h3_listener("").await;
    let front = start_proxy(back.addr, "").await;
    let (code, mut tunnel) = connect_tunnel(front.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"through two proxies").await;
}

#[tokio::test]
async fn plain_requests_go_through_the_tunnel() {
    let origin = start_origin().await;
    let back = start_h3_listener("").await;
    let front = start_proxy(back.addr, "").await;

    let mut stream = TcpStream::connect(front.addr).await.unwrap();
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
    assert!(response.ends_with("GET /path HTTP/1.1"), "{response}");
}

#[tokio::test]
async fn credentials_are_checked_by_the_upstream_listener() {
    let echo = start_echo().await;
    let back = start_h3_listener(
        "    auth:\n      required: true\n      users:\n        - username: u\n          password: p\n",
    )
    .await;
    let with = start_proxy(
        back.addr,
        "    auth:\n      username: u\n      password: p\n",
    )
    .await;
    let (code, mut tunnel) = connect_tunnel(with.addr, echo).await;
    assert_eq!(code, 200);
    echo_roundtrip(&mut tunnel, b"authorized").await;

    let without = start_proxy(back.addr, "").await;
    let (code, _) = connect_tunnel(without.addr, echo).await;
    assert!(code >= 500, "{code}");
}

#[tokio::test]
async fn connections_close_when_the_connector_is_dropped() {
    let echo = start_echo().await;
    let upstream = Upstream::start().await;
    // Pooled connections never expire here; only dropping the connector ends them
    let proxy = start_proxy(upstream.addr, "    pool:\n      idle_timeout_secs: 0\n").await;
    let (_, mut tunnel) = connect_tunnel(proxy.addr, echo).await;
    echo_roundtrip(&mut tunnel, b"x").await;
    drop(tunnel);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(upstream.closed.load(Ordering::SeqCst), 0);
    drop(proxy);
    wait_for("the connection to close", || {
        upstream.closed.load(Ordering::SeqCst) == 1
    })
    .await;
}

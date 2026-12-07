//! Every listener must stop accepting and release its port when the shutdown token is cancelled.
//! The server cancels that token in phase 1 of its graceful shutdown (see `ProxyServer::start`).

#[cfg(feature = "quic")]
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "quic")]
use quinn::{ClientConfig, Endpoint, crypto::rustls::QuicClientConfig};
#[cfg(target_os = "linux")]
use redproxy_rs::common::frames::frames_from_stream;
use redproxy_rs::config::Timeouts;
use redproxy_rs::context::{ContextManager, ContextRef};
use redproxy_rs::listeners::{self, Listener};
#[cfg(feature = "quic")]
use rustls::pki_types::CertificateDer;
#[cfg(feature = "quic")]
use tempfile::NamedTempFile;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

struct Running {
    token: CancellationToken,
    // Kept so the context manager and queue outlive the listener
    _handle: JoinHandle<()>,
    _queue: mpsc::Receiver<ContextRef>,
}

/// A port that is free for both TCP and UDP
fn free_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

#[cfg(feature = "quic")]
fn temp_file(content: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    file
}

async fn start(yaml: &str) -> Running {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(yaml).unwrap();
    let mut listener = listeners::from_value(&value).unwrap();
    listener.init().await.unwrap();
    let listener: Arc<dyn Listener> = Arc::from(listener);
    let (tx, rx) = mpsc::channel(16);
    let contexts = Arc::new(ContextManager::default());
    let token = CancellationToken::new();
    let task_token = token.clone();
    let handle = tokio::spawn(async move {
        listener
            .listen(contexts, Timeouts::default(), tx, task_token)
            .await
            .unwrap();
    });
    Running {
        token,
        _handle: handle,
        _queue: rx,
    }
}

async fn wait_until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done().await {
        assert!(Instant::now() < deadline, "timed out: {what}");
        sleep(Duration::from_millis(50)).await;
    }
}

/// TCP: accepts before shutdown, refuses connections after
async fn check_tcp_stops(yaml: &str, port: u16) {
    let running = start(yaml).await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    wait_until("listener accepts connections", async || {
        TcpStream::connect(addr).await.is_ok()
    })
    .await;

    running.token.cancel();

    wait_until("listener stops accepting after shutdown", async || {
        TcpStream::connect(addr).await.is_err()
    })
    .await;
}

/// UDP: the port is held before shutdown and free after
async fn check_udp_released(yaml: &str, port: u16) {
    let running = start(yaml).await;
    wait_until("listener binds the UDP port", async || {
        UdpSocket::bind(("127.0.0.1", port)).is_err()
    })
    .await;

    running.token.cancel();

    wait_until(
        "listener releases the UDP port after shutdown",
        async || UdpSocket::bind(("127.0.0.1", port)).is_ok(),
    )
    .await;
}

#[cfg(feature = "quic")]
fn tls_files() -> (NamedTempFile, NamedTempFile) {
    let (cert, key, _) = tls_material();
    (cert, key)
}

#[cfg(feature = "quic")]
fn tls_material() -> (NamedTempFile, NamedTempFile, CertificateDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    (
        temp_file(&certified.cert.pem()),
        temp_file(&certified.signing_key.serialize_pem()),
        certified.cert.der().clone(),
    )
}

#[tokio::test]
async fn http_listener_stops_accepting_on_shutdown() {
    let port = free_port();
    let yaml = format!("name: t\ntype: http\nbind: \"127.0.0.1:{port}\"\n");
    check_tcp_stops(&yaml, port).await;
}

#[tokio::test]
async fn httpx_listener_stops_accepting_on_shutdown() {
    let port = free_port();
    let yaml = format!("name: t\ntype: httpx\nbind: \"127.0.0.1:{port}\"\n");
    check_tcp_stops(&yaml, port).await;
}

#[tokio::test]
async fn socks_listener_stops_accepting_on_shutdown() {
    let port = free_port();
    let yaml = format!("name: t\ntype: socks\nbind: \"127.0.0.1:{port}\"\n");
    check_tcp_stops(&yaml, port).await;
}

#[tokio::test]
async fn reverse_tcp_listener_stops_accepting_on_shutdown() {
    let port = free_port();
    let yaml = format!(
        "name: t\ntype: reverse\nbind: \"127.0.0.1:{port}\"\ntarget: \"127.0.0.1:9\"\nprotocol: tcp\n"
    );
    check_tcp_stops(&yaml, port).await;
}

#[tokio::test]
async fn reverse_udp_listener_releases_port_on_shutdown() {
    let port = free_port();
    let yaml = format!(
        "name: t\ntype: reverse\nbind: \"127.0.0.1:{port}\"\ntarget: \"127.0.0.1:9\"\nprotocol: udp\n"
    );
    check_udp_released(&yaml, port).await;
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn httpx_http3_endpoint_releases_port_on_shutdown() {
    let port = free_port();
    let (cert, key) = tls_files();
    let yaml = format!(
        r#"
name: t
type: httpx
bind: "127.0.0.1:{port}"
tls:
  cert: "{}"
  key: "{}"
protocols:
  http3: {{ enable: true }}
"#,
        cert.path().display(),
        key.path().display()
    );
    let running = start(&yaml).await;
    wait_until("HTTP/3 endpoint binds the UDP port", async || {
        UdpSocket::bind(("127.0.0.1", port)).is_err()
    })
    .await;

    running.token.cancel();

    wait_until("HTTP/3 endpoint releases the UDP port", async || {
        UdpSocket::bind(("127.0.0.1", port)).is_ok()
    })
    .await;
    // The TCP side stops too
    wait_until("TCP side stops accepting", async || {
        TcpStream::connect(("127.0.0.1", port)).await.is_err()
    })
    .await;
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn quic_listener_releases_port_on_shutdown() {
    let port = free_port();
    let (cert, key) = tls_files();
    let yaml = format!(
        "name: t\ntype: quic\nbind: \"127.0.0.1:{port}\"\ntls:\n  cert: \"{}\"\n  key: \"{}\"\n",
        cert.path().display(),
        key.path().display()
    );
    check_udp_released(&yaml, port).await;
}

#[cfg(feature = "ssh")]
#[tokio::test]
async fn ssh_listener_stops_accepting_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("host_key");
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .expect("ssh-keygen is required for the SSH tests");
    assert!(status.success());

    let port = free_port();
    let yaml = format!(
        "name: t\ntype: ssh\nbind: \"127.0.0.1:{port}\"\nhostKeyPath: \"{}\"\nallowPassword: true\npasswordUsers:\n  u: p\n",
        key_path.display()
    );
    check_tcp_stops(&yaml, port).await;
}

/// A client whose handshake never completes must not keep the QUIC listener open to new
/// connections after shutdown
#[cfg(feature = "quic")]
#[tokio::test]
async fn quic_listener_keeps_accepting_and_stops_while_a_handshake_is_pending() {
    let port = free_port();
    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (cert, key, cert_der) = tls_material();
    let yaml = format!(
        "name: t\ntype: quic\nbind: \"127.0.0.1:{port}\"\ntls:\n  cert: \"{}\"\n  key: \"{}\"\n",
        cert.path().display(),
        key.path().display()
    );
    let running = start(&yaml).await;
    wait_until("listener binds the UDP port", async || {
        UdpSocket::bind(("127.0.0.1", port)).is_err()
    })
    .await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http".to_vec()];
    let client_config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));

    // Relay that passes the first datagram of a client to the server and drops the rest,
    // so the server sees a connection attempt that never finishes its handshake
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let (n, _) = relay.recv_from(&mut buf).await.unwrap();
        relay.send_to(&buf[..n], server_addr).await.unwrap();
        loop {
            let _ = relay.recv_from(&mut buf).await;
        }
    });
    let mut stalled = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    stalled.set_default_client_config(client_config.clone());
    let _pending = stalled.connect(relay_addr, "localhost").unwrap();
    sleep(Duration::from_millis(300)).await;

    // A second client must still get through while the first handshake hangs
    let mut fresh = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    fresh.set_default_client_config(client_config.clone());
    let attempt = tokio::time::timeout(
        Duration::from_secs(3),
        fresh.connect(server_addr, "localhost").unwrap(),
    )
    .await;
    assert!(
        matches!(attempt, Ok(Ok(_))),
        "a pending handshake blocks the accept loop: {:?}",
        attempt.map(|r| r.map(|_| ()))
    );

    // Shutdown while the first handshake is still pending reaches the accept loop
    running.token.cancel();
    let mut late = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    late.set_default_client_config(client_config);
    sleep(Duration::from_millis(300)).await;
    let attempt = tokio::time::timeout(
        Duration::from_secs(1),
        late.connect(server_addr, "localhost").unwrap(),
    )
    .await;
    assert!(
        !matches!(attempt, Ok(Ok(_))),
        "new QUIC connection accepted after shutdown"
    );
}

/// Full-cone TPROXY UDP sessions get client packets only through the listener socket, so the
/// listener keeps delivering to them during shutdown, while refusing new sessions.
/// Needs CAP_NET_ADMIN for IP_TRANSPARENT; skipped without it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn tproxy_full_cone_sessions_keep_receiving_during_shutdown() {
    let port = free_port();
    let yaml = format!(
        "name: t\ntype: tproxy\nbind: \"127.0.0.1:{port}\"\nprotocol: udp\nudpFullCone: true\n"
    );
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml).unwrap();
    let mut listener = listeners::from_value(&value).unwrap();
    listener.init().await.unwrap();
    let listener: Arc<dyn Listener> = Arc::from(listener);
    let (tx, mut queue) = mpsc::channel(16);
    let token = CancellationToken::new();
    let result = listener
        .listen(
            Arc::new(ContextManager::default()),
            Timeouts::default(),
            tx,
            token.clone(),
        )
        .await;
    if let Err(e) = result {
        eprintln!("skipped, cannot bind a transparent socket: {e:#}");
        return;
    }

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"a", ("127.0.0.1", port)).await.unwrap();
    let ctx = tokio::time::timeout(Duration::from_secs(2), queue.recv())
        .await
        .expect("a session is created")
        .unwrap();
    let (dummy, _peer) = tokio::io::duplex(64);
    let (mut reader, _writer) = {
        let mut ctx = ctx.write().await;
        ctx.set_server_frames(frames_from_stream(0, dummy));
        ctx.take_frames().unwrap().0
    };
    let first = reader.read().await.unwrap().unwrap();
    assert_eq!(first.body().as_ref(), b"a");

    token.cancel();
    sleep(Duration::from_millis(100)).await;

    client.send_to(b"b", ("127.0.0.1", port)).await.unwrap();
    let second = tokio::time::timeout(Duration::from_secs(2), reader.read())
        .await
        .expect("existing session must keep receiving during shutdown")
        .unwrap()
        .unwrap();
    assert_eq!(second.body().as_ref(), b"b");

    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    other.send_to(b"c", ("127.0.0.1", port)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), queue.recv())
            .await
            .is_err(),
        "no new session may start during shutdown"
    );
    drop(ctx);
}

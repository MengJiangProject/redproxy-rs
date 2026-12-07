//! Every listener must stop accepting and release its port when the shutdown token is cancelled.
//! The server cancels that token in phase 1 of its graceful shutdown (see `ProxyServer::start`).

use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use redproxy_rs::config::Timeouts;
use redproxy_rs::context::{ContextManager, ContextRef};
use redproxy_rs::listeners::{self, Listener};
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

fn tls_files() -> (NamedTempFile, NamedTempFile) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    (
        temp_file(&certified.cert.pem()),
        temp_file(&certified.signing_key.serialize_pem()),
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

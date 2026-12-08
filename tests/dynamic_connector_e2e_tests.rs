#![cfg(feature = "ssh")]

//! End-to-end tests of `targetScript` rules: real listeners, real local
//! upstream proxies (SOCKS5, HTTP CONNECT, SSH) and an echo server.

use anyhow::{Context, Result, bail};
use redproxy_rs::server::ProxyServer;
use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::{NamedTempFile, TempDir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

fn install_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

async fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

type Seen = Arc<Mutex<Vec<String>>>;

async fn relay(mut client: TcpStream, target: &str) {
    if let Ok(mut up) = TcpStream::connect(target).await {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    }
}

/// A SOCKS5 proxy that records `auth:<user>:<pass> target:<host:port>`.
async fn mock_socks5(seen: Seen) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let _ = async {
                    let mut head = [0u8; 2];
                    s.read_exact(&mut head).await?;
                    let mut methods = vec![0u8; head[1] as usize];
                    s.read_exact(&mut methods).await?;
                    let mut auth = String::from("none");
                    if methods.contains(&2) {
                        s.write_all(&[5, 2]).await?;
                        let mut b = [0u8; 2];
                        s.read_exact(&mut b).await?;
                        let mut user = vec![0u8; b[1] as usize];
                        s.read_exact(&mut user).await?;
                        let mut l = [0u8; 1];
                        s.read_exact(&mut l).await?;
                        let mut pass = vec![0u8; l[0] as usize];
                        s.read_exact(&mut pass).await?;
                        s.write_all(&[1, 0]).await?;
                        auth = format!(
                            "{}:{}",
                            String::from_utf8_lossy(&user),
                            String::from_utf8_lossy(&pass)
                        );
                    } else {
                        s.write_all(&[5, 0]).await?;
                    }
                    let mut req = [0u8; 4];
                    s.read_exact(&mut req).await?;
                    let host = match req[3] {
                        1 => {
                            let mut a = [0u8; 4];
                            s.read_exact(&mut a).await?;
                            std::net::Ipv4Addr::from(a).to_string()
                        }
                        3 => {
                            let mut n = [0u8; 1];
                            s.read_exact(&mut n).await?;
                            let mut d = vec![0u8; n[0] as usize];
                            s.read_exact(&mut d).await?;
                            String::from_utf8_lossy(&d).into_owned()
                        }
                        t => bail!("atyp {t}"),
                    };
                    let mut p = [0u8; 2];
                    s.read_exact(&mut p).await?;
                    let target = format!("{host}:{}", u16::from_be_bytes(p));
                    seen.lock()
                        .unwrap()
                        .push(format!("auth:{auth} target:{target}"));
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    relay(s, &target).await;
                    anyhow::Ok(())
                }
                .await;
            });
        }
    });
    port
}

/// An HTTP proxy for CONNECT that records `auth:<Proxy-Authorization> target:<host:port>`.
async fn mock_http_proxy(seen: Seen) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    buf.push(b[0]);
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or("")
                    .to_owned();
                let auth = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Proxy-Authorization: "))
                    .unwrap_or("none")
                    .to_owned();
                seen.lock()
                    .unwrap()
                    .push(format!("auth:{auth} target:{target}"));
                if s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                relay(s, &target).await;
            });
        }
    });
    port
}

async fn http_connect(proxy: u16, echo: u16) -> Result<TcpStream> {
    let mut c = TcpStream::connect(("127.0.0.1", proxy)).await?;
    c.write_all(
        format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\nHost: 127.0.0.1:{echo}\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut buf = [0u8; 512];
    let n = c.read(&mut buf).await?;
    let head = String::from_utf8_lossy(&buf[..n]);
    if !head.contains(" 200") {
        bail!("connect refused: {head}");
    }
    Ok(c)
}

async fn socks5_connect(proxy: u16, user: Option<&str>, echo: u16) -> Result<TcpStream> {
    let mut c = TcpStream::connect(("127.0.0.1", proxy)).await?;
    match user {
        Some(u) => {
            c.write_all(&[5, 1, 2]).await?;
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await?;
            if m[1] != 2 {
                bail!("method {m:?}");
            }
            let mut msg = vec![1, u.len() as u8];
            msg.extend(u.as_bytes());
            msg.push(2);
            msg.extend(b"pw");
            c.write_all(&msg).await?;
            let mut r = [0u8; 2];
            c.read_exact(&mut r).await?;
            if r[1] != 0 {
                bail!("auth rejected");
            }
        }
        None => {
            c.write_all(&[5, 1, 0]).await?;
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await?;
        }
    }
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend(echo.to_be_bytes());
    c.write_all(&req).await?;
    let mut reply = [0u8; 10];
    c.read_exact(&mut reply).await.context("socks reply")?;
    if reply[1] != 0 {
        bail!("socks reply code {}", reply[1]);
    }
    Ok(c)
}

async fn assert_echo(c: &mut TcpStream) {
    c.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    timeout(Duration::from_secs(5), c.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .expect("echo failed");
    assert_eq!(&buf, b"ping");
}

/// The tunnel must not open: the proxy closes or refuses it.
async fn assert_refused(c: Result<TcpStream>) {
    let Ok(mut c) = c else { return };
    let _ = c.write_all(b"ping").await;
    let mut buf = [0u8; 4];
    match timeout(Duration::from_secs(5), c.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("tunnel unexpectedly worked: {other:?}"),
    }
}

struct Proxy {
    _dir: TempDir,
    log: std::path::PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    async fn start(yaml: &str, dir: TempDir) -> Proxy {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(yaml.as_bytes()).unwrap();
        let server = ProxyServer::from_config_file(f.path().to_str().unwrap())
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            if let Err(e) = server.run().await {
                eprintln!("proxy exited: {e:#}");
            }
        });
        sleep(Duration::from_millis(300)).await;
        let log = dir.path().join("access.log");
        Proxy {
            _dir: dir,
            log,
            task,
        }
    }

    /// The access log entry (JSON) of the connection whose `extra.user` or
    /// `listener` matches; waits for it to be written.
    async fn log_entry(&self, key: &str, value: &str) -> serde_json::Value {
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&self.log) {
                for line in text.lines() {
                    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                        continue;
                    };
                    let hit = match key {
                        "user" => v["extra"]["user"] == value,
                        k => v[k] == value,
                    };
                    if hit {
                        return v;
                    }
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("no access log entry with {key}={value}");
    }
}

struct Upstreams {
    echo: u16,
    socks: u16,
    http: u16,
    socks_seen: Seen,
    http_seen: Seen,
    ssh_port: u16,
    _ssh: Option<Proxy>,
}

fn gen_host_key(dir: &Path) -> String {
    let path = dir.join("host_key");
    let out = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-q", "-f"])
        .arg(&path)
        .output()
        .expect("ssh-keygen is needed for the SSH test");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    path.to_string_lossy().into_owned()
}

async fn upstreams() -> Upstreams {
    let echo = echo_server().await;
    let socks_seen = Seen::default();
    let http_seen = Seen::default();
    let socks = mock_socks5(socks_seen.clone()).await;
    let http = mock_http_proxy(http_seen.clone()).await;

    // An SSH server: a second redproxy with an SSH listener.
    let dir = TempDir::new().unwrap();
    let key = gen_host_key(dir.path());
    let ssh_port = free_port().await;
    let ssh_yaml = format!(
        r#"
listeners:
  - name: ssh_in
    type: ssh
    bind: "127.0.0.1:{ssh_port}"
    hostKeyPath: "{key}"
    allowPassword: true
    passwordUsers:
      sshuser: sshpass
connectors:
  - name: direct
rules:
  - target: direct
"#
    );
    let ssh = Proxy::start(&ssh_yaml, dir).await;
    Upstreams {
        echo,
        socks,
        http,
        socks_seen,
        http_seen,
        ssh_port,
        _ssh: Some(ssh),
    }
}

struct Ports {
    http_in: u16,
    http_in2: u16,
    socks_in: u16,
}

const ROUTER_SCRIPT: &str = r#"
match extra(request, "user") with
| Some(u) ->
    if u == "alice" then Connector::Derive({
      base: "tpl_socks", server: "127.0.0.1", port: @SOCKS@,
      auth: { username: u, password: `pw-${u}` }, tag: "via_socks" })
    else if u == "bob" then Connector::Derive({
      base: "tpl_http", server: "127.0.0.1", port: @HTTP@, forceConnect: true,
      auth: { username: u, password: `pw-${u}` } })
    else if u == "carol" then Connector::Derive({
      base: "tpl_ssh", server: "127.0.0.1", port: @SSH@,
      username: "sshuser", password: "sshpass" })
    else if u == "dave" then Connector::Derive({
      base: "tpl_direct", bind: "127.0.0.1" })
    else if u == "erin" then Connector::Static("plain_direct")
    else if u == "frank" then Connector::Socks({
      server: "127.0.0.1", port: @SOCKS@,
      auth: { username: u, password: "direct-pw" }, tag: "built_socks" })
    else if u == "grace" then Connector::Http({
      server: "127.0.0.1", port: @HTTP@, forceConnect: true,
      auth: { username: u, password: "http-pw" } })
    else if u == "heidi" then Connector::Ssh({
      server: "127.0.0.1", port: @SSH@, username: "sshuser", password: "sshpass" })
    else if u == "ivan" then Connector::Direct({ bind: "127.0.0.1", fwmark: 0, keepalive: true })
    else if u == "judy" then Connector::Httpx({
      server: "127.0.0.1", port: @HTTP@, protocol: HttpProtocol::Http1({ keepAlive: true }),
      auth: { username: u, password: "hx-pw" }, tag: "built_httpx" })
    else if u == "kim" then Connector::Derive({
      base: "tpl_httpx", server: "127.0.0.1", port: @HTTP@,
      auth: { username: u, password: "tpl-pw" } })
    else if u == "boom" then Connector::Derive({
      base: "tpl_socks", port: 1 / (request.source.port - request.source.port) })
    else if u == "bigport" then Connector::Derive({
      base: "tpl_socks", server: "127.0.0.1", port: 70000 })
    else Connector::Deny
| None -> Connector::Deny
end
"#;

async fn start_main(up: &Upstreams, extra_rules: &str) -> (Proxy, Ports) {
    let ports = Ports {
        http_in: free_port().await,
        http_in2: free_port().await,
        socks_in: free_port().await,
    };
    let dir = TempDir::new().unwrap();
    let log = dir.path().join("access.log");
    let script = ROUTER_SCRIPT
        .replace("@SOCKS@", &up.socks.to_string())
        .replace("@HTTP@", &up.http.to_string())
        .replace("@SSH@", &up.ssh_port.to_string());
    let script: String = script.lines().map(|l| format!("      {l}\n")).collect();
    let yaml = format!(
        r#"
listeners:
  - name: http_in
    type: http
    bind: "127.0.0.1:{}"
  - name: http_in2
    type: http
    bind: "127.0.0.1:{}"
  - name: socks_in
    type: socks
    bind: "127.0.0.1:{}"
connectors:
  - name: plain_direct
    type: direct
  - name: tpl_direct
    type: direct
    template: true
  - name: tpl_socks
    type: socks
    template: true
    server: 127.0.0.1
    port: 1
  - name: tpl_http
    type: http
    template: true
    server: 127.0.0.1
    port: 1
  - name: tpl_httpx
    type: httpx
    template: true
    server: 127.0.0.1
    port: 1
    protocol:
      type: http/1.1
  - name: tpl_ssh
    type: ssh
    template: true
    server: 127.0.0.1
    port: 22
    username: placeholder
    auth:
      type: password
      password: placeholder
rules:
  - name: socks_router
    filter: request.listener == "socks_in"
    targetScript: |
{script}
  - name: http_named
    filter: request.listener == "http_in"
    targetScript: |
      Connector::Derive({{ base: "tpl_direct" }})
  - filter: request.listener == "http_in2"
    targetScript: |
      Connector::Derive({{ base: "tpl_direct", keepalive: false }})
{extra_rules}
  - target: plain_direct
accessLog:
  path: "{}"
  format: json
timeouts:
  idle: 30
  udp: 30
  shutdownConnection: 1
  shutdownListener: 1
"#,
        ports.http_in,
        ports.http_in2,
        ports.socks_in,
        log.display(),
    );
    (Proxy::start(&yaml, dir).await, ports)
}

#[tokio::test]
async fn target_script_routes_through_derived_connectors() -> Result<()> {
    install_crypto();
    let up = upstreams().await;
    let (proxy, ports) = start_main(&up, "").await;

    // Derive from a socks template: the mock SOCKS5 proxy sees the credentials
    // the script built and the real target.
    let mut c = socks5_connect(ports.socks_in, Some("alice"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    {
        let seen = up.socks_seen.lock().unwrap();
        assert_eq!(
            *seen,
            vec![format!("auth:alice:pw-alice target:127.0.0.1:{}", up.echo)]
        );
    }
    let e = proxy.log_entry("user", "alice").await;
    // `tag` is the low-cardinality label; the detail is the real upstream
    assert_eq!(e["connector"], "via_socks");
    assert_eq!(
        e["connector_detail"],
        format!("socks://127.0.0.1:{}", up.socks)
    );

    // Derive from an http template
    let mut c = socks5_connect(ports.socks_in, Some("bob"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    {
        let seen = up.http_seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        // Basic auth of bob:pw-bob
        assert_eq!(
            seen[0],
            format!("auth:Basic Ym9iOnB3LWJvYg== target:127.0.0.1:{}", up.echo)
        );
    }
    let e = proxy.log_entry("user", "bob").await;
    assert_eq!(e["connector"], "socks_router");
    assert_eq!(
        e["connector_detail"],
        format!("http://127.0.0.1:{}", up.http)
    );

    // Derive from an ssh template: a real SSH tunnel through a second redproxy
    let mut c = socks5_connect(ports.socks_in, Some("carol"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "carol").await;
    assert_eq!(
        e["connector_detail"],
        format!("ssh://sshuser@127.0.0.1:{}", up.ssh_port)
    );

    // Derive from a direct template, overriding the bind address
    let mut c = socks5_connect(ports.socks_in, Some("dave"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "dave").await;
    assert_eq!(e["connector_detail"], "direct(bind=127.0.0.1)");

    // Static from a script
    let mut c = socks5_connect(ports.socks_in, Some("erin"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "erin").await;
    assert_eq!(e["connector"], "plain_direct");
    assert!(e.get("connector_detail").is_none(), "{e}");

    // Deny: no user, and an unlisted user
    assert_refused(socks5_connect(ports.socks_in, None, up.echo).await).await;
    assert_refused(socks5_connect(ports.socks_in, Some("mallory"), up.echo).await).await;
    let e = proxy.log_entry("user", "mallory").await;
    assert!(
        e["error"].as_str().unwrap().contains("access denied"),
        "{e}"
    );
    Ok(())
}

#[tokio::test]
async fn labels_follow_tag_then_rule_name_then_base() -> Result<()> {
    install_crypto();
    let up = upstreams().await;
    let (proxy, ports) = start_main(&up, "").await;

    // named rule, no tag
    let mut c = http_connect(ports.http_in, up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("listener", "http_in").await;
    assert_eq!(e["connector"], "http_named");
    assert_eq!(e["connector_detail"], "direct");

    // unnamed rule, no tag
    let mut c = http_connect(ports.http_in2, up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("listener", "http_in2").await;
    assert_eq!(e["connector"], "dynamic:derive:tpl_direct");
    assert_eq!(e["connector_detail"], "direct");

    // the tag wins over the rule name
    let mut c = socks5_connect(ports.socks_in, Some("alice"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    assert_eq!(
        proxy.log_entry("user", "alice").await["connector"],
        "via_socks"
    );
    Ok(())
}

#[tokio::test]
async fn script_failures_refuse_the_request_and_skip_later_rules() -> Result<()> {
    install_crypto();
    let up = upstreams().await;
    // `plain_direct` is the catch-all after the router: it must not serve
    // a request whose script failed.
    let (proxy, ports) = start_main(&up, "").await;

    // runtime error in the script (division by zero)
    assert_refused(socks5_connect(ports.socks_in, Some("boom"), up.echo).await).await;
    let e = proxy.log_entry("user", "boom").await;
    let err = e["error"].as_str().unwrap();
    assert!(err.contains("rule evaluation failed"), "{e}");
    assert!(err.contains("division by zero"), "{e}");
    assert!(e["connector"].is_null(), "{e}");

    // an out-of-range port is refused when the decision is made
    assert_refused(socks5_connect(ports.socks_in, Some("bigport"), up.echo).await).await;
    let e = proxy.log_entry("user", "bigport").await;
    assert!(
        e["error"]
            .as_str()
            .unwrap()
            .contains("out of range (1-65535)"),
        "{e}"
    );
    assert!(e["connector"].is_null(), "{e}");
    // nothing reached any upstream
    assert!(up.socks_seen.lock().unwrap().is_empty());

    // the proxy keeps serving other requests
    let mut c = socks5_connect(ports.socks_in, Some("erin"), up.echo).await?;
    assert_echo(&mut c).await;
    Ok(())
}

#[tokio::test]
async fn directly_built_connectors_reach_real_upstreams() -> Result<()> {
    install_crypto();
    let up = upstreams().await;
    let (proxy, ports) = start_main(&up, "").await;

    // Connector::Socks
    let mut c = socks5_connect(ports.socks_in, Some("frank"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    {
        let seen = up.socks_seen.lock().unwrap();
        assert_eq!(
            *seen,
            vec![format!("auth:frank:direct-pw target:127.0.0.1:{}", up.echo)]
        );
    }
    let e = proxy.log_entry("user", "frank").await;
    assert_eq!(e["connector"], "built_socks");
    assert_eq!(
        e["connector_detail"],
        format!("socks://127.0.0.1:{}", up.socks)
    );

    // Connector::Http
    let mut c = socks5_connect(ports.socks_in, Some("grace"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "grace").await;
    assert_eq!(e["connector"], "socks_router");
    assert_eq!(
        e["connector_detail"],
        format!("http://127.0.0.1:{}", up.http)
    );
    assert!(
        up.http_seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains(&format!("target:127.0.0.1:{}", up.echo))),
    );

    // Connector::Ssh through a real SSH server
    let mut c = socks5_connect(ports.socks_in, Some("heidi"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "heidi").await;
    assert_eq!(
        e["connector_detail"],
        format!("ssh://sshuser@127.0.0.1:{}", up.ssh_port)
    );
    assert_eq!(e["connector"], "socks_router");

    // Connector::Direct keeps the bind address
    let mut c = socks5_connect(ports.socks_in, Some("ivan"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "ivan").await;
    assert_eq!(e["connector_detail"], "direct(bind=127.0.0.1,fwmark=0)");
    Ok(())
}

#[tokio::test]
async fn httpx_connectors_serve_many_requests_through_the_pool() -> Result<()> {
    install_crypto();
    let up = upstreams().await;
    let (proxy, ports) = start_main(&up, "").await;

    // Connector::Httpx (pooled): every request is served through the same
    // upstream proxy with the credentials of the script
    for _ in 0..3 {
        let mut c = socks5_connect(ports.socks_in, Some("judy"), up.echo).await?;
        assert_echo(&mut c).await;
    }
    let e = proxy.log_entry("user", "judy").await;
    assert_eq!(e["connector"], "built_httpx");
    assert_eq!(
        e["connector_detail"],
        format!("httpx+h1://127.0.0.1:{}", up.http)
    );
    {
        let seen = up.http_seen.lock().unwrap();
        assert!(!seen.is_empty());
        // Basic auth of judy:hx-pw
        assert!(
            seen.iter()
                .all(|s| s.starts_with("auth:Basic anVkeTpoeC1wdw== target:127.0.0.1:")),
            "{seen:?}"
        );
    }

    // Derive from an httpx template
    let mut c = socks5_connect(ports.socks_in, Some("kim"), up.echo).await?;
    assert_echo(&mut c).await;
    drop(c);
    let e = proxy.log_entry("user", "kim").await;
    assert_eq!(e["connector"], "socks_router");
    assert_eq!(
        e["connector_detail"],
        format!("httpx+h1://127.0.0.1:{}", up.http)
    );
    // Basic auth of kim:tpl-pw
    assert!(
        up.http_seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.starts_with("auth:Basic a2ltOnRwbC1wdw==")),
    );
    Ok(())
}

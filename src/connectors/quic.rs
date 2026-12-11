use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use chashmap_async::CHashMap;
use quinn::{Connection, Endpoint};
use serde::{Deserialize, Serialize};
use std::{
    io::Result as IoResult,
    net::SocketAddr,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
};
use tracing::debug;

use super::ConnectorRef;
use crate::{
    common::{
        frames::{Frame, FrameIO, FrameWriter},
        http_proxy::{HttpProxyContextExt, http_forward_proxy_connect},
        quic::{
            QuicFrameSessions, QuicStream, create_quic_client, create_quic_frames,
            quic_frames_thread,
        },
        tls::TlsClientConfig,
    },
    context::{ContextRef, Feature, make_buffered_stream},
};

/// How long an evicted QUIC connection stays open after its last active
/// session finishes so in-flight stream data and FIN frames can be acknowledged
/// before `CONNECTION_CLOSE` (matches `protocols::http::upstream::LINGER`).
const CLOSE_LINGER: Duration = Duration::from_secs(2);

/// Closes the underlying QUIC connection once neither the connector cache nor
/// any active session still references it, after a bounded linger period so
/// final stream data/FIN can drain. Closing wakes `quic_frames_thread` so
/// evicted pool entries do not leak connections, UDP sockets, or tasks.
#[derive(Debug)]
struct QuicConnGuard {
    conn: Connection,
    linger: Duration,
}

impl Drop for QuicConnGuard {
    fn drop(&mut self) {
        if self.conn.close_reason().is_some() {
            return;
        }
        let conn = self.conn.clone();
        let linger = self.linger;
        if linger.is_zero() {
            conn.close(0u32.into(), b"idle shutdown");
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                tokio::select! {
                    _ = conn.closed() => {}
                    _ = tokio::time::sleep(linger) => {
                        conn.close(0u32.into(), b"idle shutdown");
                    }
                }
            });
        } else {
            conn.close(0u32.into(), b"idle shutdown");
        }
    }
}

#[derive(Debug, Clone)]
struct QuicConn {
    conn: Connection,
    sessions: QuicFrameSessions,
    guard: Arc<QuicConnGuard>,
}

pin_project_lite::pin_project! {
    struct GuardedQuicStream {
        #[pin]
        inner: QuicStream,
        _guard: Arc<QuicConnGuard>,
    }
}

impl AsyncRead for GuardedQuicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<IoResult<()>> {
        self.project().inner.poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedQuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<IoResult<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<IoResult<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<IoResult<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

struct GuardedFrameWriter {
    inner: Box<dyn FrameWriter>,
    _guard: Arc<QuicConnGuard>,
}

#[async_trait]
impl FrameWriter for GuardedFrameWriter {
    async fn write(&mut self, frame: Frame) -> IoResult<usize> {
        self.inner.write(frame).await
    }

    async fn shutdown(&mut self) -> IoResult<()> {
        self.inner.shutdown().await
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct QuicConnectorConfig {
    name: String,
    server: String,
    port: u16,
    tls: TlsClientConfig,
    #[serde(default = "default_bind_addr")]
    bind: String,
    #[serde(default = "default_bbr")]
    bbr: bool,
    #[serde(default = "default_inline_udp")]
    inline_udp: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuicConnector {
    #[serde(flatten)]
    config: QuicConnectorConfig,
    #[serde(skip)]
    endpoint: Option<Endpoint>,
    #[serde(skip)]
    connection: Arc<Mutex<Option<QuicConn>>>,
    #[serde(skip)]
    close_linger: Duration,
}

impl Deref for QuicConnector {
    type Target = QuicConnectorConfig;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

impl DerefMut for QuicConnector {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.config
    }
}

fn default_bind_addr() -> String {
    "[::]:0".to_owned()
}

fn default_bbr() -> bool {
    true
}

fn default_inline_udp() -> bool {
    false
}

pub fn from_value(value: &serde_yaml_ng::Value) -> Result<ConnectorRef> {
    let config: QuicConnectorConfig =
        serde_yaml_ng::from_value(value.clone()).context("parse quic connector config")?;
    let ret = QuicConnector {
        config,
        endpoint: None,
        connection: Arc::new(Mutex::new(None)),
        close_linger: CLOSE_LINGER,
    };
    Ok(Box::new(ret))
}

#[async_trait]
impl super::Connector for QuicConnector {
    fn name(&self) -> &str {
        self.name.as_str()
    }

    fn set_tls_config(&mut self, tls: TlsClientConfig) -> Result<()> {
        self.config.tls = tls;
        Ok(())
    }

    fn derive_with(
        &self,
        merged_yaml: &serde_yaml_ng::Value,
        _shared: &super::SharedDynamicResources,
    ) -> Result<ConnectorRef> {
        let mut config: QuicConnectorConfig = serde_yaml_ng::from_value(merged_yaml.clone())
            .context("parse derived quic connector config")?;
        // Every dynamic endpoint takes a port of its own: the base's fixed
        // port would be taken already.
        config.bind = super::script_schema::QUIC_DYNAMIC_BIND.to_owned();
        // Reuse the TLS client config the base has built.
        config.tls.share_client_config_from(&self.config.tls);
        Ok(Box::new(QuicConnector {
            config,
            endpoint: None,
            connection: Arc::new(Mutex::new(None)),
            close_linger: CLOSE_LINGER,
        }))
    }

    async fn shutdown(&self) -> Result<()> {
        tracing::debug!("{}: shutting down connector", self.name);
        self.clear_connection().await;
        Ok(())
    }

    fn features(&self) -> &[Feature] {
        &[Feature::TcpForward, Feature::UdpForward, Feature::UdpBind]
    }

    async fn init(&mut self) -> Result<()> {
        self.tls.init()?;
        let cfg = create_quic_client(&self.tls, self.bbr)?;
        let bind = self.bind.parse().context("parse bind")?;
        let mut endpoint = Endpoint::client(bind).context("bind")?;
        endpoint.set_default_client_config(cfg);
        self.endpoint = Some(endpoint);
        Ok(())
    }

    async fn validate_dry_run(&mut self) -> Result<()> {
        self.tls.init()?;
        let _ = create_quic_client(&self.tls, self.bbr)?;
        let _: SocketAddr = self.bind.parse().context("parse bind")?;
        Ok(())
    }

    async fn connect(self: Arc<Self>, ctx: ContextRef) -> Result<()> {
        let quic = self.get_connection().await?;
        let remote = quic.conn.remote_address();
        let local = self
            .endpoint
            .as_ref()
            .unwrap()
            .local_addr()
            .context("local_addr")?;
        let ret = self
            .clone()
            .handshake(quic, ctx.clone(), remote, local)
            .await;
        match ret {
            Ok(()) => Ok(()),
            Err(e) => {
                if e.to_string().starts_with("quic:") {
                    self.clear_connection().await;
                }
                Err(e)
            }
        }
    }
}

impl QuicConnector {
    async fn handshake(
        self: Arc<Self>,
        quic: QuicConn,
        ctx: ContextRef,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Result<()> {
        let QuicConn {
            conn,
            sessions,
            guard,
        } = quic;
        let server: QuicStream = conn
            .open_bi()
            .await
            .context("quic: failed to open bi-stream")?
            .into();

        let server = make_buffered_stream(GuardedQuicStream {
            inner: server,
            _guard: guard.clone(),
        });
        let channel = if self.inline_udp {
            "inline"
        } else {
            "quic-datagrams"
        };

        // Set proxy configuration in context
        {
            let mut ctx_write = ctx.write().await;
            ctx_write
                .set_local_addr(local)
                .set_server_addr(remote)
                .set_proxy_frame_channel(channel)
                .set_proxy_force_connect(false)
                .set_proxy_udp_protocol("custom"); // QUIC always uses custom protocol
        }

        let frames = move |id| async move {
            let (reader, writer): FrameIO = create_quic_frames(conn, id, sessions).await;
            let writer: Box<dyn FrameWriter> = Box::new(GuardedFrameWriter {
                inner: writer,
                _guard: guard,
            });
            (reader, writer)
        };
        //TODO: Implement authentication for QUIC connectors
        http_forward_proxy_connect(server, ctx, frames).await?;
        Ok(())
    }

    async fn get_connection(self: &Arc<Self>) -> Result<QuicConn> {
        let mut c = self.connection.lock().await;
        if let Some(existing) = c.as_ref()
            && existing.conn.close_reason().is_some()
        {
            *c = None;
        }
        if c.is_none() {
            *c = Some(self.create_connection().await?);
        }
        Ok(c.clone().unwrap())
    }

    async fn clear_connection(&self) {
        let old = {
            let mut c = self.connection.lock().await;
            c.take()
        };
        drop(old);
        debug!("{}: connection cleared", self.name);
    }

    async fn create_connection(self: &Arc<Self>) -> Result<QuicConn> {
        let remote = tokio::net::lookup_host((self.server.as_str(), self.port))
            .await
            .context("resolve")?
            .next()
            .ok_or_else(|| anyhow!("unable to resolve address: {}", self.server))?;

        // if it's a insecure connection, we don't care whar domain name it is.
        // this could fixes InvalidDnsName error when connecting with a bare IP
        let server = if self.tls.insecure {
            "example.com"
        } else {
            self.server.as_str()
        };
        let conn = self
            .endpoint
            .as_ref()
            .unwrap()
            .connect(remote, server)
            .context("quic connect")?
            .await
            .context("quic connect")?;
        debug!("{}: new connection to {:?}", self.name, remote);
        let sessions = Arc::new(CHashMap::new());
        let guard = Arc::new(QuicConnGuard {
            conn: conn.clone(),
            linger: self.close_linger,
        });
        tokio::spawn(quic_frames_thread(
            self.name.to_owned(),
            sessions.clone(),
            conn.clone(),
        ));
        Ok(QuicConn {
            conn,
            sessions,
            guard,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::{SharedDynamicResources, from_value as connector_from_value};

    fn yaml(s: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    fn downcast(c: &ConnectorRef) -> &QuicConnector {
        (c.as_ref() as &dyn std::any::Any)
            .downcast_ref::<QuicConnector>()
            .unwrap()
    }

    #[tokio::test]
    async fn derived_quic_reuses_tls_and_takes_its_own_port() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut base = connector_from_value(&yaml(
            "name: tpl\ntype: quic\nserver: 127.0.0.1\nport: 1\nbind: '127.0.0.1:5555'\ntls:\n  insecure: true\n",
        ))
        .unwrap();
        base.validate_dry_run().await.unwrap();
        let base_tls = downcast(&base).config.tls.clone();
        let merged = yaml(
            "name: dyn#1\ntype: quic\nserver: q.example\nport: 4433\nbind: '127.0.0.1:5555'\ntls:\n  insecure: true\n",
        );
        let mut d = base
            .derive_with(&merged, &SharedDynamicResources::new())
            .unwrap();
        let derived = downcast(&d);
        assert_eq!(
            derived.config.bind, "[::]:0",
            "the base's fixed port is not inherited"
        );
        assert_eq!(
            (derived.config.server.as_str(), derived.config.port),
            ("q.example", 4433)
        );
        assert!(derived.config.tls.shares_client_config_with(&base_tls));
        // binds its own UDP port, next to the base's fixed one
        d.init().await.unwrap();
        d.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_profile_config_is_injected_and_survives_init() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut profile: TlsClientConfig = serde_yaml_ng::from_str("insecure: true\n").unwrap();
        profile.init().unwrap();
        let mut c = connector_from_value(&yaml(
            "name: d\ntype: quic\nserver: h\nport: 2\nbind: '[::]:0'\ntls: {}\n",
        ))
        .unwrap();
        c.set_tls_config(profile.clone()).unwrap();
        c.init().await.unwrap();
        assert!(downcast(&c).config.tls.shares_client_config_with(&profile));
        c.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn derived_and_profile_quic_never_reread_deleted_pem_files() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, cert.cert.pem()).unwrap();

        // 1. Template base validated while file exists, then file removed before derive + init.
        let mut base = connector_from_value(&yaml(&format!(
            "name: tpl\ntype: quic\nserver: 127.0.0.1\nport: 1\nbind: '[::]:0'\ntls:\n  ca: {}\n",
            ca_path.display()
        )))
        .unwrap();
        base.validate_dry_run().await.unwrap();

        // 2. Profile initialized while file exists.
        let mut profile: TlsClientConfig =
            serde_yaml_ng::from_str(&format!("ca: {}\n", ca_path.display())).unwrap();
        profile.init().unwrap();

        // Remove PEM from disk: both derived and profile-backed init must still succeed
        // using the cached rustls ClientConfig snapshot.
        std::fs::remove_file(&ca_path).unwrap();

        let merged = yaml(&format!(
            "name: dyn#1\ntype: quic\nserver: localhost\nport: 4433\nbind: '[::]:0'\ntls:\n  ca: {}\n",
            ca_path.display()
        ));
        let mut derived = base
            .derive_with(&merged, &SharedDynamicResources::new())
            .unwrap();
        derived.init().await.unwrap();
        derived.shutdown().await.unwrap();

        let mut from_profile = connector_from_value(&yaml(
            "name: dyn#2\ntype: quic\nserver: localhost\nport: 4433\nbind: '[::]:0'\ntls: {}\n",
        ))
        .unwrap();
        from_profile.set_tls_config(profile).unwrap();
        from_profile.init().await.unwrap();
        from_profile.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_closes_idle_quic_connection_and_waits_for_active_sessions() {
        use crate::common::quic::create_quic_server;
        use crate::common::tls::TlsServerConfig;
        use std::time::Duration;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let srv_tls: TlsServerConfig = serde_yaml_ng::from_str(&format!(
            "cert: {}\nkey: {}\n",
            cert_path.display(),
            key_path.display()
        ))
        .unwrap();
        let srv_cfg = create_quic_server(&srv_tls).unwrap();
        let srv_ep = Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Some(inc) = srv_ep.accept().await {
                if let Ok(c) = inc.await {
                    conns.push(c);
                }
            }
            conns
        });

        let linger = Duration::from_millis(120);
        let mut c: QuicConnector = QuicConnector {
            config: serde_yaml_ng::from_value(yaml(&format!(
                "name: q\nserver: 127.0.0.1\nport: {}\nbind: '127.0.0.1:0'\ntls:\n  insecure: true\n",
                srv_addr.port()
            )))
            .unwrap(),
            endpoint: None,
            connection: Arc::new(Mutex::new(None)),
            close_linger: linger,
        };
        crate::connectors::Connector::init(&mut c).await.unwrap();
        let c = Arc::new(c);

        // Case 1: active session holds a guard -> shutdown() must NOT interrupt it;
        // once the last active guard drops, the connection lingers briefly for
        // in-flight data/FIN to drain and then closes cleanly.
        let active = c.get_connection().await.unwrap();
        let conn_ref = active.conn.clone();
        crate::connectors::Connector::shutdown(c.as_ref())
            .await
            .unwrap();
        assert!(
            conn_ref.close_reason().is_none(),
            "shutdown must not close a connection with active sessions"
        );
        drop(active);
        // Still open right after drop while lingering for outstanding data.
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            conn_ref.close_reason().is_none(),
            "connection should linger briefly before closing"
        );
        tokio::time::timeout(Duration::from_secs(2), conn_ref.closed())
            .await
            .expect("connection should close once the linger period elapses");

        // Case 2: idle connection (only cached in connector) -> shutdown() closes it after linger.
        let conn_ref2 = {
            let idle = c.get_connection().await.unwrap();
            idle.conn.clone()
        };
        assert!(conn_ref2.close_reason().is_none());
        crate::connectors::Connector::shutdown(c.as_ref())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), conn_ref2.closed())
            .await
            .expect("shutdown should close an idle QUIC connection after linger");

        accept_task.abort();
    }
}

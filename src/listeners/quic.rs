use anyhow::{Context, Result};
use async_trait::async_trait;
use chashmap_async::CHashMap;
use futures_util::TryFutureExt;
use quinn::{Connection, Endpoint, congestion};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::common::auth::AuthData;
use crate::common::http_proxy::http_forward_proxy_handshake;
use crate::common::quic::{QuicStream, create_quic_frames, create_quic_server, quic_frames_thread};
use crate::common::tls::TlsServerConfig;
use crate::config::Timeouts;
use crate::context::ContextManager;
use crate::context::{ContextRef, make_buffered_stream};
use crate::listeners::Listener;

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct QuicListener {
    name: String,
    bind: SocketAddr,
    tls: TlsServerConfig,
    #[serde(default = "default_bbr")]
    bbr: bool,
    #[serde(default)]
    auth: AuthData,
}

fn default_bbr() -> bool {
    true
}

pub fn from_value(value: &serde_yaml_ng::Value) -> Result<Box<dyn Listener>> {
    let ret: QuicListener =
        serde_yaml_ng::from_value(value.clone()).with_context(|| "parse quic listener config")?;
    Ok(Box::new(ret))
}

#[async_trait]
impl Listener for QuicListener {
    fn name(&self) -> &str {
        &self.name
    }
    async fn init(&mut self) -> Result<()> {
        self.tls.init()?;
        self.auth.init().await?;
        Ok(())
    }
    async fn listen(
        self: Arc<Self>,
        contexts: Arc<ContextManager>,
        timeouts: Timeouts,
        queue: Sender<ContextRef>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        info!("{} listening on {}", self.name, self.bind);
        let mut cfg = create_quic_server(&self.tls)?;
        if self.bbr {
            let transport = Arc::get_mut(&mut cfg.transport).unwrap();
            transport.congestion_controller_factory(Arc::new(congestion::BbrConfig::default()));
        }
        let endpoint = Endpoint::server(cfg, self.bind).with_context(|| "quic_listen")?;
        let listener = self.clone();
        tokio::spawn(async move {
            if let Err(e) = listener
                .accept(endpoint, contexts, timeouts, queue, shutdown)
                .await
            {
                tracing::error!("QUIC listener accept error: {} cause: {:?}", e, e.source());
            }
        });
        Ok(())
    }
}
impl QuicListener {
    async fn accept(
        self: Arc<Self>,
        endpoint: Endpoint,
        contexts: Arc<ContextManager>,
        _timeouts: Timeouts,
        queue: Sender<ContextRef>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        loop {
            let conn = tokio::select! {
                _ = shutdown.cancelled() => {
                    // Refuse new connections but keep the established ones running
                    endpoint.set_server_config(None);
                    info!("{}: stopped accepting connections", self.name);
                    break;
                }
                conn = endpoint.accept() => match conn {
                    Some(conn) => conn,
                    None => break,
                },
            };
            let source = conn.remote_address();
            let source = crate::common::try_map_v4_addr(source);
            debug!("{}: QUIC connected from {:?}", self.name, source);
            // Handshake in its own task, so a slow client cannot keep this loop from
            // seeing the shutdown token
            let this = self.clone();
            let contexts = contexts.clone();
            let queue = queue.clone();
            tokio::spawn(async move {
                match conn.await.with_context(|| "connection") {
                    Ok(conn) => this.client_thread(conn, source, contexts, queue).await,
                    Err(e) => {
                        warn!(
                            "{}, Accept error: {}: cause: {:?}",
                            this.name,
                            e,
                            e.source()
                        );
                    }
                }
            });
        }
        Ok(())
    }
    async fn client_thread(
        self: Arc<Self>,
        conn: Connection,
        source: SocketAddr,
        contexts: Arc<ContextManager>,
        queue: Sender<ContextRef>,
    ) {
        let sessions = Arc::new(CHashMap::new());
        tokio::spawn(quic_frames_thread(
            self.name.to_owned(),
            sessions.clone(),
            conn.clone(),
        ));
        while let Ok(stream) = conn.accept_bi().await {
            debug!("{}: BiStream connected from {:?}", self.name, source);
            let stream: QuicStream = stream.into();
            let stream = make_buffered_stream(stream);
            let ctx = contexts.create_context(self.name.to_owned(), source).await;
            ctx.write().await.set_client_stream(stream);
            let this = self.clone();
            let conn = conn.clone();
            let sessions = sessions.clone();
            tokio::spawn(
                {
                    let auth_data = if this.auth.required {
                        Some(this.auth.clone())
                    } else {
                        None
                    };
                    http_forward_proxy_handshake(
                        ctx,
                        queue.clone(),
                        |_ch, id| async move { Ok(create_quic_frames(conn, id, sessions).await) },
                        auth_data,
                    )
                }
                .unwrap_or_else(move |e| {
                    warn!(
                        "{}: http_proxy handshake error: {}: {:?}",
                        this.name,
                        e,
                        e.source()
                    )
                }),
            );
        }
    }
}

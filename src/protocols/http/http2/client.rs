//! HTTP/2 connector side: `CONNECT` tunnels opened as streams on connections to an
//! upstream proxy, shared as described in [`upstream`](crate::protocols::http::upstream).

use std::future::Future;
use std::time::Duration;

use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::Reason;
use h2::client::SendRequest;
use tokio::sync::oneshot;
use tracing::debug;

use super::{H2Recv, H2Send, PING_INTERVAL, PING_TIMEOUT};
use crate::context::{IOBufStream, IOStream, make_buffered_stream};
use crate::io::SyncIo;
use crate::protocols::http::multiplexed::AbortOnDrop;
use crate::protocols::http::stream::StreamIo;
use crate::protocols::http::upstream::{
    Lease, Leased, Multiplexed, OpenError, Pool, PoolSettings, Slots, connect_request,
};

/// HTTP/2 settings for connections to the upstream proxy
#[derive(Debug, Clone, Default)]
pub struct ClientSettings {
    pub header_table_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub initial_window_size: Option<u32>,
    /// Tunnels per connection, in addition to the server's own limit
    pub max_concurrent_streams: Option<u32>,
}

#[derive(Clone)]
struct H2Conn(SendRequest<Bytes>);

impl Multiplexed for H2Conn {
    fn stream_limit(&self) -> usize {
        self.0.current_max_send_streams()
    }
}

/// Connections to one upstream proxy
pub struct Http2Upstream {
    name: String,
    settings: ClientSettings,
    pool: Pool<H2Conn>,
}

impl Http2Upstream {
    /// `name` identifies the upstream in logs and errors
    pub fn new(name: String, settings: ClientSettings, pool: PoolSettings) -> Self {
        Self {
            pool: Pool::new(name.clone(), settings.max_concurrent_streams, pool),
            name,
            settings,
        }
    }

    /// Open a `CONNECT` tunnel to `authority` (`host:port`), sending `credentials`
    /// (`user:password`) as `Proxy-Authorization`. `dial` opens a transport to the
    /// upstream proxy (TCP, and TLS with ALPN `h2`) when a new connection is needed.
    pub async fn connect<D, F>(
        &self,
        authority: &str,
        credentials: Option<&str>,
        dial: D,
    ) -> Result<IOBufStream>
    where
        D: Fn() -> F,
        F: Future<Output = Result<Box<dyn IOStream>>>,
    {
        self.pool
            .open(
                |slots, idle| {
                    let io = dial();
                    async move { self.handshake(io.await?, slots, idle).await }
                },
                |conn, lease| open(conn, lease, authority, credentials),
            )
            .await
    }

    /// Start HTTP/2 on `io` and run the connection in its own task
    async fn handshake(
        &self,
        io: Box<dyn IOStream>,
        slots: Slots,
        idle: Option<Duration>,
    ) -> Result<H2Conn> {
        let mut builder = h2::client::Builder::new();
        builder.enable_push(false);
        if let Some(n) = self.settings.header_table_size {
            builder.header_table_size(n);
        }
        if let Some(n) = self.settings.max_frame_size {
            builder.max_frame_size(n);
        }
        if let Some(n) = self.settings.initial_window_size {
            builder.initial_window_size(n);
        }
        let (send, connection) = builder
            .handshake::<_, Bytes>(io)
            .await
            .map_err(|e| anyhow!("HTTP/2 handshake with {}: {}", self.name, e))?;
        tokio::spawn(drive(connection, slots, idle, self.name.clone()));
        Ok(H2Conn(send))
    }
}

/// Run a connection until it fails, the server closes it, or it has been idle for
/// `idle`. Pings detect a dead server.
async fn drive<T>(
    mut connection: h2::client::Connection<T, Bytes>,
    slots: Slots,
    idle: Option<Duration>,
    name: String,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (dead_tx, mut dead_rx) = oneshot::channel::<()>();
    let _pinger = connection.ping_pong().map(|mut ping_pong| {
        AbortOnDrop(tokio::spawn(async move {
            loop {
                tokio::time::sleep(PING_INTERVAL).await;
                let pong =
                    tokio::time::timeout(PING_TIMEOUT, ping_pong.ping(h2::Ping::opaque())).await;
                if !matches!(pong, Ok(Ok(_))) {
                    let _ = dead_tx.send(());
                    return;
                }
            }
        }))
    });

    tokio::select! {
        result = &mut connection => {
            if let Err(e) = result {
                debug!("{}: HTTP/2 connection ended: {}", name, e);
            }
        }
        _ = slots.idle_expired(idle) => {
            debug!("{}: closing idle HTTP/2 connection", name);
        }
        _ = &mut dead_rx => {
            debug!("{}: HTTP/2 keepalive ping timed out", name);
        }
    }
    slots.mark_closed();
}

/// Send `CONNECT` on `conn` and turn the stream into a byte stream once it is accepted
async fn open(
    conn: H2Conn,
    lease: Lease,
    authority: &str,
    credentials: Option<&str>,
) -> std::result::Result<IOBufStream, OpenError> {
    let request = connect_request(authority, credentials)?;
    // These fail when the connection is gone
    let broken = |e: h2::Error| OpenError::Broken(anyhow!("HTTP/2 connection: {}", e));
    let mut send = conn.0.ready().await.map_err(broken)?;
    let (response, stream) = send.send_request(request, false).map_err(broken)?;
    let response = response.await.map_err(|e| {
        let error = anyhow!("CONNECT to {}: {}", authority, e);
        if e.reason() == Some(Reason::REFUSED_STREAM) {
            OpenError::Refused(error)
        } else {
            OpenError::Failed(error)
        }
    })?;
    if !response.status().is_success() {
        return Err(OpenError::Failed(anyhow!(
            "CONNECT tunnel establishment failed: {}",
            response.status()
        )));
    }
    let recv = Leased {
        recv: H2Recv(response.into_body()),
        lease,
    };
    let tunnel = StreamIo::new(recv, H2Send::Body(stream));
    Ok(make_buffered_stream(SyncIo::new(tunnel)))
}

//! HTTP/2 connector side: connections to an upstream proxy, and `CONNECT` tunnels opened
//! as streams on them.
//!
//! One connection carries many tunnels. A connection is reused while it has room for
//! another stream (the lower of the server's `SETTINGS_MAX_CONCURRENT_STREAMS` and the
//! configured limit); a new one is opened otherwise, up to `max_connections`. Idle
//! connections are closed after the pool's idle timeout.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::Reason;
use h2::client::SendRequest;
use http::{HeaderMap, HeaderValue, Method, Request, header};
use tracing::debug;

use super::{H2Recv, H2Send, PING_INTERVAL, PING_TIMEOUT};
use crate::context::{IOBufStream, IOStream, make_buffered_stream};
use crate::io::SyncIo;
use crate::protocols::http::multiplexed::AbortOnDrop;
use crate::protocols::http::stream::{RecvError, RecvHalf, StreamIo};

/// HTTP/2 settings for connections to the upstream proxy
#[derive(Debug, Clone, Default)]
pub struct ClientSettings {
    pub header_table_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub initial_window_size: Option<u32>,
    /// Tunnels per connection, in addition to the server's own limit
    pub max_concurrent_streams: Option<u32>,
}

/// How connections are shared
#[derive(Debug, Clone)]
pub struct PoolSettings {
    /// Share connections between tunnels; otherwise each tunnel has its own connection
    pub enable: bool,
    /// Connections opened before tunnels have to share a full one
    pub max_connections: usize,
    /// Close a connection that has had no tunnels for this long; zero keeps it open
    pub idle_timeout: Duration,
}

/// `streams` value of a connection that is closing because it was idle
const CLOSING: usize = usize::MAX;

/// One connection to the upstream proxy
struct Conn {
    send: SendRequest<Bytes>,
    slots: Slots,
}

/// Stream accounting of a connection, shared with its connection task
#[derive(Clone, Default)]
struct Slots {
    /// Open tunnels, or `CLOSING`
    streams: Arc<AtomicUsize>,
    /// The connection task has ended
    closed: Arc<AtomicBool>,
}

impl Slots {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.streams.load(Ordering::Acquire) == CLOSING
    }

    fn load(&self) -> usize {
        self.streams.load(Ordering::Acquire)
    }

    /// Take a stream slot if the connection is open and has fewer than `limit` streams
    fn lease(&self, limit: usize) -> Option<Lease> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut n = self.streams.load(Ordering::Acquire);
        loop {
            if n == CLOSING || n >= limit {
                return None;
            }
            match self
                .streams
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(Lease(self.streams.clone())),
                Err(current) => n = current,
            }
        }
    }

    /// Mark an idle connection as closing; fails if a tunnel took a slot meanwhile
    fn close_if_idle(&self) -> bool {
        self.streams
            .compare_exchange(0, CLOSING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// A tunnel's slot on its connection, released when the tunnel is dropped
struct Lease(Arc<AtomicUsize>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Why opening a tunnel failed
enum OpenError {
    /// The server did not process the request; it can be sent on another connection
    Retryable(anyhow::Error),
    Failed(anyhow::Error),
}

impl From<OpenError> for anyhow::Error {
    fn from(e: OpenError) -> Self {
        match e {
            OpenError::Retryable(e) | OpenError::Failed(e) => e,
        }
    }
}

/// Connections to one upstream proxy
pub struct Http2Upstream {
    name: String,
    settings: ClientSettings,
    pool: PoolSettings,
    conns: tokio::sync::Mutex<Vec<Arc<Conn>>>,
}

impl Http2Upstream {
    /// `name` identifies the upstream in logs and errors
    pub fn new(name: String, settings: ClientSettings, pool: PoolSettings) -> Self {
        Self {
            name,
            settings,
            pool,
            conns: tokio::sync::Mutex::new(Vec::new()),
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
        let (conn, lease, reused) = self.checkout(&dial).await?;
        match open(&conn, lease, authority, credentials).await {
            Ok(stream) => Ok(stream),
            // A shared connection can close (GOAWAY, idle shutdown by the server) just
            // as it is picked, or the server can refuse the stream; either way the
            // request was not processed, so it is tried once more. The retry goes
            // through the same limits: a refusing server does not get more connections.
            Err(OpenError::Retryable(e)) if reused => {
                debug!(
                    "{}: HTTP/2 request not processed ({}); retrying",
                    self.name, e
                );
                let (conn, lease, _) = self.checkout(&dial).await?;
                Ok(open(&conn, lease, authority, credentials).await?)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// A connection with a stream slot taken, and whether it was already open
    async fn checkout<D, F>(&self, dial: &D) -> Result<(Arc<Conn>, Lease, bool)>
    where
        D: Fn() -> F,
        F: Future<Output = Result<Box<dyn IOStream>>>,
    {
        if !self.pool.enable {
            // Closes by itself once the tunnel is done: nothing else holds the connection
            let (conn, lease) = self.handshake(dial().await?, None).await?;
            return Ok((conn, lease, false));
        }
        // Held while a new connection is set up, so concurrent tunnels share it instead
        // of each opening their own
        let mut conns = self.conns.lock().await;
        conns.retain(|c| !c.slots.is_closed());
        for conn in conns.iter() {
            if let Some(lease) = conn.slots.lease(self.stream_limit(conn)) {
                return Ok((conn.clone(), lease, true));
            }
        }
        if conns.len() >= self.pool.max_connections.max(1) {
            // Every connection is full: share the least busy one. Its stream waits
            // until the server allows another one.
            if let Some(conn) = conns.iter().min_by_key(|c| c.slots.load())
                && let Some(lease) = conn.slots.lease(CLOSING - 1)
            {
                return Ok((conn.clone(), lease, true));
            }
        }
        let idle = (!self.pool.idle_timeout.is_zero()).then_some(self.pool.idle_timeout);
        let (conn, lease) = self.handshake(dial().await?, idle).await?;
        conns.push(conn.clone());
        Ok((conn, lease, false))
    }

    fn stream_limit(&self, conn: &Conn) -> usize {
        let configured = self
            .settings
            .max_concurrent_streams
            .map_or(usize::MAX, |n| n as usize);
        conn.send.current_max_send_streams().min(configured)
    }

    /// Start HTTP/2 on `io`; the connection is closed after it has had no streams for
    /// `idle`. Returns it with one stream slot taken.
    async fn handshake(
        &self,
        io: Box<dyn IOStream>,
        idle: Option<Duration>,
    ) -> Result<(Arc<Conn>, Lease)> {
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
        let conn = Arc::new(Conn {
            send,
            slots: Slots::default(),
        });
        // Taken before the connection task runs, which closes connections without streams
        let lease = conn.slots.lease(1).expect("a new connection has room");
        tokio::spawn(drive(
            connection,
            conn.slots.clone(),
            idle,
            self.name.clone(),
        ));
        Ok((conn, lease))
    }
}

/// Run a connection until it fails, the server closes it, it has been idle for `idle`,
/// or (unpooled) its last stream and handle are gone. Pings detect a dead server.
async fn drive<T>(
    mut connection: h2::client::Connection<T, Bytes>,
    slots: Slots,
    idle: Option<Duration>,
    name: String,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (dead_tx, mut dead_rx) = tokio::sync::oneshot::channel::<()>();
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

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut idle_since = tokio::time::Instant::now();
    loop {
        tokio::select! {
            result = &mut connection => {
                if let Err(e) = result {
                    debug!("{}: HTTP/2 connection ended: {}", name, e);
                }
                break;
            }
            _ = tick.tick() => {
                if slots.load() != 0 {
                    idle_since = tokio::time::Instant::now();
                } else if let Some(idle) = idle
                    && idle_since.elapsed() >= idle
                    // Only while still idle: a tunnel taking a slot right now wins
                    && slots.close_if_idle()
                {
                    debug!("{}: closing idle HTTP/2 connection", name);
                    break;
                }
            }
            _ = &mut dead_rx => {
                debug!("{}: HTTP/2 keepalive ping timed out", name);
                break;
            }
        }
    }
    slots.closed.store(true, Ordering::Release);
}

/// Send `CONNECT` on `conn` and turn the stream into a byte stream once it is accepted
async fn open(
    conn: &Conn,
    lease: Lease,
    authority: &str,
    credentials: Option<&str>,
) -> std::result::Result<IOBufStream, OpenError> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(authority)
        .body(())
        .map_err(|e| OpenError::Failed(anyhow!("invalid CONNECT target {}: {}", authority, e)))?;
    if let Some(credentials) = credentials {
        use base64::Engine;
        let value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials)
        );
        let value = HeaderValue::from_str(&value)
            .map_err(|e| OpenError::Failed(anyhow!("invalid proxy credentials: {}", e)))?;
        request
            .headers_mut()
            .insert(header::PROXY_AUTHORIZATION, value);
    }

    // These fail when the connection is gone; it takes no more tunnels from then on
    let broken = |e: h2::Error| {
        conn.slots.closed.store(true, Ordering::Release);
        OpenError::Retryable(anyhow!("HTTP/2 connection: {}", e))
    };
    let mut send = conn.send.clone().ready().await.map_err(broken)?;
    let (response, stream) = send.send_request(request, false).map_err(broken)?;
    let response = response.await.map_err(|e| {
        let error = anyhow!("CONNECT to {}: {}", authority, e);
        if e.reason() == Some(Reason::REFUSED_STREAM) {
            OpenError::Retryable(error)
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
        _lease: lease,
    };
    let tunnel = StreamIo::new(recv, H2Send::Body(stream));
    Ok(make_buffered_stream(SyncIo::new(tunnel)))
}

/// The tunnel's receiving half, holding its stream slot
struct Leased {
    recv: H2Recv,
    _lease: Lease,
}

impl RecvHalf for Leased {
    fn poll_data(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Bytes, RecvError>>> {
        self.recv.poll_data(cx)
    }

    fn poll_trailers(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, RecvError>> {
        self.recv.poll_trailers(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_respect_the_limit_and_are_released_on_drop() {
        let slots = Slots::default();
        let a = slots.lease(2).unwrap();
        let _b = slots.lease(2).unwrap();
        assert!(slots.lease(2).is_none(), "full");
        drop(a);
        assert_eq!(slots.load(), 1);
        assert!(slots.lease(2).is_some());
    }

    #[test]
    fn an_idle_connection_closes_only_without_streams() {
        let slots = Slots::default();
        let lease = slots.lease(10).unwrap();
        assert!(!slots.close_if_idle(), "a tunnel is open");
        drop(lease);
        assert!(slots.close_if_idle());
        assert!(slots.is_closed());
        assert!(
            slots.lease(10).is_none(),
            "no new tunnels on a closing connection"
        );
    }

    #[test]
    fn an_ended_connection_takes_no_new_tunnels() {
        let slots = Slots::default();
        slots.closed.store(true, Ordering::Release);
        assert!(slots.is_closed());
        assert!(slots.lease(10).is_none());
    }
}

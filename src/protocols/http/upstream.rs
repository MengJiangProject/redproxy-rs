//! Connections to an upstream proxy shared by `CONNECT` tunnels, for the multiplexed
//! protocols (HTTP/2 and HTTP/3).
//!
//! A connection is reused while it has room for another stream (the lower of the
//! server's limit and the configured one); a new one is opened otherwise, up to
//! `max_connections`, after which tunnels share the least busy connection. Each protocol
//! opens connections, runs them (closing them when [`Slots::idle_expired`] says so) and
//! opens streams; the choice of connection is made here.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use anyhow::{Result, anyhow};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, header};
use tracing::debug;

use crate::protocols::http::stream::{RecvError, RecvHalf};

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

/// A connection's handle for opening streams
pub(crate) trait Multiplexed: Clone + Send + Sync + 'static {
    /// Streams the server allows at the moment
    fn stream_limit(&self) -> usize;
}

/// Why opening a tunnel failed
pub(crate) enum OpenError {
    /// The connection is gone; the request was not sent
    Broken(anyhow::Error),
    /// The server did not process the request (it refused the stream)
    Refused(anyhow::Error),
    Failed(anyhow::Error),
}

impl From<OpenError> for anyhow::Error {
    fn from(e: OpenError) -> Self {
        match e {
            OpenError::Broken(e) | OpenError::Refused(e) | OpenError::Failed(e) => e,
        }
    }
}

/// How long a connection the pool does not hold stays open after its last tunnel is
/// done. Closing a QUIC connection drops data that is not yet acknowledged, such as the
/// end of the tunnel.
const LINGER: Duration = Duration::from_secs(2);

/// `streams` value of a connection that is closing because it was idle
const CLOSING: usize = usize::MAX;

/// Stream accounting of a connection, shared with the task that runs it
#[derive(Clone, Default)]
pub(crate) struct Slots {
    /// Open tunnels, or `CLOSING`
    streams: Arc<AtomicUsize>,
    /// The connection has ended
    closed: Arc<AtomicBool>,
    /// The pool no longer holds the connection (it was dropped, or never shared it):
    /// the connection closes once its tunnels are done
    orphaned: Arc<AtomicBool>,
}

impl Slots {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.streams.load(Ordering::Acquire) == CLOSING
    }

    /// The connection has ended; it takes no more tunnels
    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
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

    /// Resolves once the connection has had no tunnels for `idle` (`None`: no limit),
    /// or for [`LINGER`] once the pool no longer holds it, and is marked as closing; the
    /// caller then closes it.
    pub(crate) async fn idle_expired(&self, idle: Option<Duration>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut idle_since = tokio::time::Instant::now();
        loop {
            tick.tick().await;
            let limit = if self.orphaned.load(Ordering::Acquire) {
                Some(idle.map_or(LINGER, |idle| idle.min(LINGER)))
            } else {
                idle
            };
            if self.load() != 0 {
                idle_since = tokio::time::Instant::now();
            } else if let Some(limit) = limit
                && idle_since.elapsed() >= limit
                // Only while still idle: a tunnel taking a slot right now wins
                && self.close_if_idle()
            {
                return;
            }
        }
    }
}

/// A tunnel's slot on its connection, released when the tunnel is dropped
pub(crate) struct Lease(Arc<AtomicUsize>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Entry<C> {
    conn: C,
    slots: Slots,
}

impl<C> Drop for Entry<C> {
    fn drop(&mut self) {
        self.slots.orphaned.store(true, Ordering::Release);
    }
}

/// Connections to one upstream proxy
pub(crate) struct Pool<C> {
    name: String,
    /// Configured streams per connection, in addition to the server's limit
    max_streams: Option<u32>,
    settings: PoolSettings,
    conns: tokio::sync::Mutex<Vec<Arc<Entry<C>>>>,
}

impl<C: Multiplexed> Pool<C> {
    pub(crate) fn new(name: String, max_streams: Option<u32>, settings: PoolSettings) -> Self {
        Self {
            name,
            max_streams,
            settings,
            conns: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Open a tunnel with `open` on a shared or new connection. `dial` opens a
    /// connection and starts running it with the given slots, closing it once
    /// [`Slots::idle_expired`] resolves for the given idle time.
    pub(crate) async fn open<T, D, DF, O, OF>(&self, dial: D, open: O) -> Result<T>
    where
        D: Fn(Slots, Option<Duration>) -> DF,
        DF: Future<Output = Result<C>>,
        O: Fn(C, Lease) -> OF,
        OF: Future<Output = std::result::Result<T, OpenError>>,
    {
        let (entry, lease, reused) = self.checkout(&dial).await?;
        let result = open(entry.conn.clone(), lease).await;
        if let Err(OpenError::Broken(_)) = &result {
            entry.slots.mark_closed();
        }
        match result {
            Ok(tunnel) => Ok(tunnel),
            // A shared connection can close (GOAWAY, idle shutdown by the server) just
            // as it is picked, or the server can refuse the stream; either way the
            // request was not processed, so it is tried once more. The retry goes
            // through the same limits: a refusing server does not get more connections.
            Err(OpenError::Broken(e) | OpenError::Refused(e)) if reused => {
                debug!("{}: request not processed ({}); retrying", self.name, e);
                let (entry, lease, _) = self.checkout(&dial).await?;
                let result = open(entry.conn.clone(), lease).await;
                if let Err(OpenError::Broken(_)) = &result {
                    entry.slots.mark_closed();
                }
                Ok(result?)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// A connection with a stream slot taken, and whether it was already open
    async fn checkout<D, DF>(&self, dial: &D) -> Result<(Arc<Entry<C>>, Lease, bool)>
    where
        D: Fn(Slots, Option<Duration>) -> DF,
        DF: Future<Output = Result<C>>,
    {
        if !self.settings.enable {
            // Not kept by the pool, so it closes shortly after its tunnel is done
            let (entry, lease) = self.connect(dial, None).await?;
            return Ok((entry, lease, false));
        }
        // Held while a new connection is set up, so concurrent tunnels share it instead
        // of each opening their own
        let mut conns = self.conns.lock().await;
        conns.retain(|e| !e.slots.is_closed());
        for entry in conns.iter() {
            if let Some(lease) = entry.slots.lease(self.stream_limit(&entry.conn)) {
                return Ok((entry.clone(), lease, true));
            }
        }
        if conns.len() >= self.settings.max_connections.max(1) {
            // Every connection is full: share the least busy one. Its stream waits
            // until the server allows another one.
            if let Some(entry) = conns.iter().min_by_key(|e| e.slots.load())
                && let Some(lease) = entry.slots.lease(CLOSING - 1)
            {
                return Ok((entry.clone(), lease, true));
            }
        }
        let idle = &self.settings.idle_timeout;
        let idle = (!idle.is_zero()).then_some(*idle);
        let (entry, lease) = self.connect(dial, idle).await?;
        conns.push(entry.clone());
        Ok((entry, lease, false))
    }

    async fn connect<D, DF>(
        &self,
        dial: &D,
        idle: Option<Duration>,
    ) -> Result<(Arc<Entry<C>>, Lease)>
    where
        D: Fn(Slots, Option<Duration>) -> DF,
        DF: Future<Output = Result<C>>,
    {
        let slots = Slots::default();
        // Taken before the connection runs, so it is not closed as idle right away
        let lease = slots.lease(1).expect("a new connection has room");
        let conn = dial(slots.clone(), idle).await?;
        Ok((Arc::new(Entry { conn, slots }), lease))
    }

    fn stream_limit(&self, conn: &C) -> usize {
        let configured = self.max_streams.map_or(usize::MAX, |n| n as usize);
        conn.stream_limit().min(configured)
    }
}

/// A `CONNECT` request for `authority` (`host:port`), with `credentials`
/// (`user:password`) as `Proxy-Authorization`
pub(crate) fn connect_request(
    authority: &str,
    credentials: Option<&str>,
) -> std::result::Result<Request<()>, OpenError> {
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
    Ok(request)
}

/// A tunnel's receiving half, holding its stream slot
pub(crate) struct Leased<R> {
    pub recv: R,
    /// Released when the tunnel is dropped
    #[allow(dead_code)]
    pub lease: Lease,
}

impl<R: RecvHalf> RecvHalf for Leased<R> {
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
        slots.mark_closed();
        assert!(slots.is_closed());
        assert!(slots.lease(10).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_the_pool_dropped_closes_after_its_tunnels() {
        let slots = Slots::default();
        let lease = slots.lease(10).unwrap();
        // No idle limit: only losing its owner closes it
        let watcher = tokio::spawn({
            let slots = slots.clone();
            async move { slots.idle_expired(None).await }
        });
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!watcher.is_finished());
        slots.orphaned.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(!watcher.is_finished(), "a tunnel is still open");
        drop(lease);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(watcher.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_expiry_waits_for_the_last_tunnel() {
        let slots = Slots::default();
        let lease = slots.lease(10).unwrap();
        let watcher = tokio::spawn({
            let slots = slots.clone();
            async move { slots.idle_expired(Some(Duration::from_secs(5))).await }
        });
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(!watcher.is_finished(), "a tunnel is open");
        drop(lease);
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert!(watcher.is_finished());
        assert!(slots.is_closed());
    }
}

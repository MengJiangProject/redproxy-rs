//! The pool of dynamically built connectors that hold expensive state
//! (`Httpx` connection pools, `Quic` endpoints).
//!
//! * Requests for the same [`CanonicalSpecKey`] share one connector.
//! * Concurrent requests for a key that is not built yet wait for a single
//!   initialization (single flight). It runs in its own task with its own
//!   timeout, so a cancelled requester cannot take the waiters down with
//!   it. A failed or timed out initialization is never cached.
//! * The pool holds at most `maxEntries` connectors (least recently used
//!   goes first) and drops those idle for `idleTimeoutSecs`.
//! * `Connector::shutdown` only releases idle resources; sessions that are
//!   running keep their `Arc` and finish.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex as StdMutex, MutexGuard},
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use tokio::{sync::broadcast, sync::watch, time::Instant};
use tracing::{debug, warn};

use super::Connector;
use crate::config::DynamicConnectorsConfig;

/// A connector configuration with every default made explicit, so two
/// scripts that mean the same upstream share one pool entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalSpecKey {
    /// `httpx` or `quic`
    pub kind: &'static str,
    /// Instance id of the connector a `Derive` is based on. A template that
    /// is rebuilt (changed, or reloaded with `force_refresh`) gets a new id,
    /// which retires the entries built from the old one.
    pub base_instance_id: Option<u64>,
    /// The name of the `Derive` base.
    pub base: Option<String>,
    /// Instance id of the `tlsProfile` in use (see `base_instance_id`).
    pub tls_profile_instance_id: Option<u64>,
    pub tls_profile: Option<String>,
    pub server: String,
    pub port: u64,
    pub auth: Option<(String, String)>,
    /// Httpx only
    pub protocol: Option<CanonicalProtocol>,
    pub enable_forward_proxy: bool,
    pub intercept_websocket_upgrades: bool,
    pub connect_timeout_secs: Option<u64>,
    /// Quic only
    pub bbr: bool,
    pub inline_udp: bool,
}

/// The protocol of an `Httpx` connector.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CanonicalProtocol {
    Http1 { keep_alive: bool },
    H2 { max_concurrent_streams: Option<u64> },
    H3,
    Other(String),
}

type InitResult = Result<Arc<dyn Connector>, Arc<String>>;

struct Entry {
    connector: Arc<dyn Connector>,
    last_used: Instant,
}

#[derive(Default)]
struct State {
    ready: HashMap<CanonicalSpecKey, Entry>,
    initializing: HashMap<CanonicalSpecKey, watch::Receiver<Option<InitResult>>>,
    closed: bool,
}

struct Inner {
    state: StdMutex<State>,
    config: StdMutex<DynamicConnectorsConfig>,
}

/// See the [module documentation](self).
#[derive(Clone)]
pub struct DynamicConnectorPool {
    inner: Arc<Inner>,
}

/// Why an entry left the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Eviction {
    Lru,
    Idle,
    Shutdown,
}

impl Eviction {
    fn label(self) -> &'static str {
        match self {
            Self::Lru => "lru",
            Self::Idle => "idle",
            Self::Shutdown => "shutdown",
        }
    }
}

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl DynamicConnectorPool {
    pub fn new(config: DynamicConnectorsConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: StdMutex::new(State::default()),
                config: StdMutex::new(config),
            }),
        }
    }

    /// Takes new limits (hot reload). Entries over a lowered `maxEntries`
    /// leave the pool at once, least recently used first.
    pub fn update_config(&self, config: DynamicConnectorsConfig) {
        let max = config.max_entries;
        *lock(&self.inner.config) = config;
        let mut dropped = Vec::new();
        {
            let mut st = lock(&self.inner.state);
            while max > 0 && st.ready.len() > max {
                match Self::take_lru(&mut st) {
                    Some(c) => dropped.push(c),
                    None => break,
                }
            }
            metrics::entries(st.ready.len());
        }
        for c in dropped {
            Self::shutdown_in_background(c, Some(Eviction::Lru));
        }
    }

    pub fn config(&self) -> DynamicConnectorsConfig {
        lock(&self.inner.config).clone()
    }

    /// Number of connectors ready for use.
    pub fn len(&self) -> usize {
        lock(&self.inner.state).ready.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether a connector for `key` is ready.
    pub fn contains(&self, key: &CanonicalSpecKey) -> bool {
        lock(&self.inner.state).ready.contains_key(key)
    }

    /// The connector for `key`. Builds it with `build` (which must also
    /// `init` and `verify` it) when it is not in the pool; of any number of
    /// concurrent callers, one runs its `build`.
    pub async fn get_or_init<F, Fut>(
        &self,
        key: CanonicalSpecKey,
        build: F,
    ) -> Result<Arc<dyn Connector>>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Arc<dyn Connector>>> + Send + 'static,
    {
        let mut rx = {
            let mut st = lock(&self.inner.state);
            if st.closed {
                bail!("the dynamic connector pool is shut down");
            }
            if let Some(e) = st.ready.get_mut(&key) {
                e.last_used = Instant::now();
                metrics::cache("hit");
                return Ok(e.connector.clone());
            }
            metrics::cache("miss");
            match st.initializing.get(&key) {
                Some(rx) => rx.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    st.initializing.insert(key.clone(), rx.clone());
                    self.spawn_init(key, build, tx);
                    rx
                }
            }
        };
        let done = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| anyhow!("dynamic connector initialization was aborted"))?;
        match done.as_ref() {
            Some(Ok(c)) => Ok(c.clone()),
            Some(Err(e)) => Err(anyhow!("{e}")),
            None => Err(anyhow!("dynamic connector initialization was aborted")),
        }
    }

    fn spawn_init<F, Fut>(
        &self,
        key: CanonicalSpecKey,
        build: F,
        tx: watch::Sender<Option<InitResult>>,
    ) where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Arc<dyn Connector>>> + Send + 'static,
    {
        let inner = self.inner.clone();
        let timeout = Duration::from_secs(lock(&inner.config).init_timeout_secs);
        tokio::spawn(async move {
            let started = Instant::now();
            // `build` runs in its own task so that a panic in it surfaces as
            // an error here and the key is always taken out of `initializing`.
            let mut handle = tokio::spawn(async move { build().await });
            let joined = if timeout.is_zero() {
                Ok((&mut handle).await)
            } else {
                tokio::time::timeout(timeout, &mut handle).await
            };
            let built = match joined {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => Err(anyhow!("initializing the dynamic connector failed: {e}")),
                Err(_) => {
                    handle.abort();
                    Err(anyhow!(
                        "initializing the dynamic connector timed out after {}s",
                        timeout.as_secs()
                    ))
                }
            };
            metrics::init_seconds(started.elapsed().as_secs_f64());

            let mut evicted = None;
            let mut late = None;
            let result: InitResult = {
                let mut st = lock(&inner.state);
                st.initializing.remove(&key);
                match built {
                    Ok(c) if st.closed => {
                        late = Some(c);
                        Err(Arc::new(
                            "the dynamic connector pool is shut down".to_owned(),
                        ))
                    }
                    Ok(c) => {
                        let max = lock(&inner.config).max_entries;
                        if max > 0 && st.ready.len() >= max {
                            evicted = Self::take_lru(&mut st);
                        }
                        st.ready.insert(
                            key,
                            Entry {
                                connector: c.clone(),
                                last_used: Instant::now(),
                            },
                        );
                        metrics::entries(st.ready.len());
                        Ok(c)
                    }
                    Err(e) => {
                        metrics::cache("error");
                        // never cached: the next request retries
                        Err(Arc::new(format!("{e:#}")))
                    }
                }
            };
            if let Some(old) = evicted {
                Self::shutdown_in_background(old, Some(Eviction::Lru));
            }
            if let Some(c) = late {
                // not an eviction: it never entered the pool
                Self::shutdown_in_background(c, None);
            }
            // the entry is in place before anybody is told
            let _ = tx.send(Some(result));
        });
    }

    /// Removes the entry used least recently.
    fn take_lru(st: &mut State) -> Option<Arc<dyn Connector>> {
        let key = st
            .ready
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| k.clone())?;
        st.ready.remove(&key).map(|e| e.connector)
    }

    fn shutdown_in_background(c: Arc<dyn Connector>, why: Option<Eviction>) {
        if let Some(why) = why {
            metrics::eviction(why.label());
        }
        tokio::spawn(async move {
            if let Err(e) = c.shutdown().await {
                warn!("error shutting down dynamic connector {}: {}", c.name(), e);
            }
        });
    }

    /// Drops the entries idle for longer than `idleTimeoutSecs`, and shuts
    /// them down. Returns how many.
    pub async fn reap_idle(&self) -> usize {
        let idle = Duration::from_secs(lock(&self.inner.config).idle_timeout_secs);
        if idle.is_zero() {
            return 0;
        }
        let now = Instant::now();
        let expired: Vec<Arc<dyn Connector>> = {
            let mut st = lock(&self.inner.state);
            let keys: Vec<_> = st
                .ready
                .iter()
                .filter(|(_, e)| now.saturating_duration_since(e.last_used) > idle)
                .map(|(k, _)| k.clone())
                .collect();
            let out = keys
                .iter()
                .filter_map(|k| st.ready.remove(k).map(|e| e.connector))
                .collect();
            metrics::entries(st.ready.len());
            out
        };
        let n = expired.len();
        for c in expired {
            debug!("dynamic connector {} idle, dropping", c.name());
            Self::shutdown_in_background(c, Some(Eviction::Idle));
        }
        n
    }

    /// Runs [`reap_idle`](Self::reap_idle) periodically until `shutdown`
    /// fires.
    pub fn spawn_reaper(
        &self,
        mut shutdown: broadcast::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        let pool = self.clone();
        tokio::spawn(async move {
            loop {
                let period = Duration::from_secs(
                    (lock(&pool.inner.config).idle_timeout_secs / 4).clamp(1, 30),
                );
                tokio::select! {
                    _ = shutdown.recv() => break,
                    _ = tokio::time::sleep(period) => {
                        pool.reap_idle().await;
                    }
                }
            }
        })
    }

    /// Removes and shuts down every connector, and refuses new requests.
    /// Part of the graceful shutdown.
    pub async fn shutdown_all(&self) {
        let all: Vec<Arc<dyn Connector>> = {
            let mut st = lock(&self.inner.state);
            st.closed = true;
            let out = st.ready.drain().map(|(_, e)| e.connector).collect();
            metrics::entries(0);
            out
        };
        for c in all {
            metrics::eviction(Eviction::Shutdown.label());
            if let Err(e) = c.shutdown().await {
                warn!("error shutting down dynamic connector {}: {}", c.name(), e);
            }
        }
    }
}

#[cfg(feature = "metrics")]
mod metrics {
    use std::sync::OnceLock;

    use prometheus::{
        Histogram, IntCounterVec, IntGauge, register_histogram, register_int_counter_vec,
        register_int_gauge,
    };

    struct PoolMetrics {
        entries: IntGauge,
        cache: IntCounterVec,
        evictions: IntCounterVec,
        init_seconds: Histogram,
    }

    fn get() -> &'static PoolMetrics {
        static M: OnceLock<PoolMetrics> = OnceLock::new();
        M.get_or_init(|| PoolMetrics {
            entries: register_int_gauge!(
                "dynamic_connector_pool_entries",
                "Connectors in the dynamic connector pool."
            )
            .expect("register dynamic_connector_pool_entries"),
            cache: register_int_counter_vec!(
                "dynamic_connector_cache_total",
                "Dynamic connector pool lookups by result.",
                &["result"]
            )
            .expect("register dynamic_connector_cache_total"),
            evictions: register_int_counter_vec!(
                "dynamic_connector_evictions_total",
                "Connectors removed from the dynamic connector pool by reason.",
                &["reason"]
            )
            .expect("register dynamic_connector_evictions_total"),
            init_seconds: register_histogram!(
                "dynamic_connector_init_seconds",
                "Time to build and initialize a pooled dynamic connector."
            )
            .expect("register dynamic_connector_init_seconds"),
        })
    }

    pub fn entries(n: usize) {
        get().entries.set(n as i64);
    }

    /// `result`: `hit`, `miss` or `error`
    pub fn cache(result: &str) {
        get().cache.with_label_values(&[result]).inc();
    }

    /// `reason`: `lru`, `idle` or `shutdown`
    pub fn eviction(reason: &str) {
        get().evictions.with_label_values(&[reason]).inc();
    }

    pub fn init_seconds(secs: f64) {
        get().init_seconds.observe(secs);
    }
}

#[cfg(not(feature = "metrics"))]
mod metrics {
    pub fn entries(_: usize) {}
    pub fn cache(_: &str) {}
    pub fn eviction(_: &str) {}
    pub fn init_seconds(_: f64) {}
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::context::ContextRef;

    /// A connector that counts its `shutdown` calls.
    struct Fake {
        name: String,
        shutdowns: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Connector for Fake {
        async fn connect(self: Arc<Self>, _ctx: ContextRef) -> Result<()> {
            Ok(())
        }
        async fn shutdown(&self) -> Result<()> {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn name(&self) -> &str {
            &self.name
        }
    }

    fn fake(name: &str, shutdowns: &Arc<AtomicUsize>) -> Arc<dyn Connector> {
        Arc::new(Fake {
            name: name.to_owned(),
            shutdowns: shutdowns.clone(),
        })
    }

    pub(crate) fn key(server: &str) -> CanonicalSpecKey {
        CanonicalSpecKey {
            kind: "httpx",
            base_instance_id: None,
            base: None,
            tls_profile_instance_id: None,
            tls_profile: None,
            server: server.to_owned(),
            port: 443,
            auth: None,
            protocol: Some(CanonicalProtocol::Http1 { keep_alive: true }),
            enable_forward_proxy: false,
            intercept_websocket_upgrades: false,
            connect_timeout_secs: None,
            bbr: true,
            inline_udp: false,
        }
    }

    fn cfg(max: usize, idle: u64, init: u64) -> DynamicConnectorsConfig {
        DynamicConnectorsConfig {
            enabled: true,
            max_entries: max,
            idle_timeout_secs: idle,
            init_timeout_secs: init,
        }
    }

    async fn eventually(what: &str, f: impl Fn() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test]
    async fn the_second_request_for_a_key_hits() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let built = Arc::new(AtomicUsize::new(0));
        let shut = Arc::new(AtomicUsize::new(0));
        let mut seen = Vec::new();
        for _ in 0..3 {
            let (b, s) = (built.clone(), shut.clone());
            let c = pool
                .get_or_init(key("a"), move || async move {
                    b.fetch_add(1, Ordering::SeqCst);
                    Ok(fake("a", &s))
                })
                .await
                .unwrap();
            seen.push(c);
        }
        assert_eq!(built.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&seen[0], &seen[2]));
        assert_eq!(pool.len(), 1);
        assert!(pool.contains(&key("a")));
        assert!(!pool.contains(&key("b")));
    }

    #[tokio::test]
    async fn concurrent_requests_share_one_initialization() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let built = Arc::new(AtomicUsize::new(0));
        let shut = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let (pool, b, s) = (pool.clone(), built.clone(), shut.clone());
            tasks.push(tokio::spawn(async move {
                pool.get_or_init(key("a"), move || async move {
                    b.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(fake("a", &s))
                })
                .await
            }));
        }
        let mut got = Vec::new();
        for t in tasks {
            got.push(t.await.unwrap().unwrap());
        }
        assert_eq!(built.load(Ordering::SeqCst), 1, "one initialization");
        assert!(got.iter().all(|c| Arc::ptr_eq(c, &got[0])));
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn a_cancelled_initiator_does_not_hurt_the_waiters() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let built = Arc::new(AtomicUsize::new(0));
        let shut = Arc::new(AtomicUsize::new(0));
        let slow = |b: Arc<AtomicUsize>, s: Arc<AtomicUsize>| {
            move || async move {
                b.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(fake("a", &s))
            }
        };
        let initiator = {
            let (pool, b, s) = (pool.clone(), built.clone(), shut.clone());
            tokio::spawn(async move { pool.get_or_init(key("a"), slow(b, s)).await.map(|_| ()) })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        let waiter = {
            let (pool, b, s) = (pool.clone(), built.clone(), shut.clone());
            tokio::spawn(async move { pool.get_or_init(key("a"), slow(b, s)).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        initiator.abort();
        let c = waiter
            .await
            .unwrap()
            .expect("the waiter still gets a connector");
        assert_eq!(c.name(), "a");
        assert_eq!(built.load(Ordering::SeqCst), 1);
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn failures_are_not_cached() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        let e = pool
            .get_or_init(key("a"), || async { Err(anyhow!("upstream is down")) })
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(e.to_string().contains("upstream is down"), "{e}");
        assert!(pool.is_empty());
        let s = shut.clone();
        pool.get_or_init(key("a"), move || async move { Ok(fake("a", &s)) })
            .await
            .expect("a retry builds again");
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn waiters_of_a_failed_initialization_all_fail_and_a_later_retry_works() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let built = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (pool, b) = (pool.clone(), built.clone());
            tasks.push(tokio::spawn(async move {
                pool.get_or_init(key("a"), move || async move {
                    b.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Err(anyhow!("refused"))
                })
                .await
                .map(|_| ())
            }));
        }
        for t in tasks {
            assert!(
                t.await
                    .unwrap()
                    .unwrap_err()
                    .to_string()
                    .contains("refused")
            );
        }
        assert_eq!(built.load(Ordering::SeqCst), 1);
        assert!(pool.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_initialization_times_out_and_is_not_cached() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 2));
        let shut = Arc::new(AtomicUsize::new(0));
        let s = shut.clone();
        let e = pool
            .get_or_init(key("a"), move || async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(fake("a", &s))
            })
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(e.to_string().contains("timed out after 2s"), "{e}");
        assert!(pool.is_empty());
        let s = shut.clone();
        pool.get_or_init(key("a"), move || async move { Ok(fake("a", &s)) })
            .await
            .expect("retry succeeds");
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_least_recently_used_entry_is_evicted_and_shut_down() {
        let pool = DynamicConnectorPool::new(cfg(2, 300, 10));
        let shut_a = Arc::new(AtomicUsize::new(0));
        let shut_b = Arc::new(AtomicUsize::new(0));
        let shut_c = Arc::new(AtomicUsize::new(0));
        for (k, s) in [("a", &shut_a), ("b", &shut_b)] {
            let s = s.clone();
            pool.get_or_init(key(k), move || async move { Ok(fake("x", &s)) })
                .await
                .unwrap();
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        // touch `a`: `b` is now the least recently used
        let s = shut_a.clone();
        pool.get_or_init(key("a"), move || async move { Ok(fake("x", &s)) })
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        let s = shut_c.clone();
        pool.get_or_init(key("c"), move || async move { Ok(fake("x", &s)) })
            .await
            .unwrap();
        assert_eq!(pool.len(), 2);
        assert!(pool.contains(&key("a")) && pool.contains(&key("c")));
        assert!(!pool.contains(&key("b")));
        eventually("b to be shut down", || shut_b.load(Ordering::SeqCst) == 1).await;
        assert_eq!(shut_a.load(Ordering::SeqCst), 0);
        assert_eq!(shut_c.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_entries_are_dropped_and_shut_down() {
        let pool = DynamicConnectorPool::new(cfg(8, 10, 10));
        let shut_a = Arc::new(AtomicUsize::new(0));
        let shut_b = Arc::new(AtomicUsize::new(0));
        for (k, s) in [("a", &shut_a), ("b", &shut_b)] {
            let s = s.clone();
            pool.get_or_init(key(k), move || async move { Ok(fake("x", &s)) })
                .await
                .unwrap();
        }
        tokio::time::advance(Duration::from_secs(8)).await;
        // `b` is used again, `a` is not
        let s = shut_b.clone();
        pool.get_or_init(key("b"), move || async move { Ok(fake("x", &s)) })
            .await
            .unwrap();
        assert_eq!(pool.reap_idle().await, 0, "nothing is idle for 10s yet");
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(pool.reap_idle().await, 1);
        assert!(!pool.contains(&key("a")));
        assert!(pool.contains(&key("b")));
        eventually("a to be shut down", || shut_a.load(Ordering::SeqCst) == 1).await;
        assert_eq!(shut_b.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_panicking_build_fails_the_waiters_and_does_not_poison_the_key() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let calls = Arc::new(AtomicUsize::new(0));
        let shut = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (pool, c) = (pool.clone(), calls.clone());
            tasks.push(tokio::spawn(async move {
                pool.get_or_init(key("a"), move || async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if true {
                        panic!("boom");
                    }
                    Err(anyhow!("unreachable"))
                })
                .await
                .map(|_| ())
            }));
        }
        for t in tasks {
            let e = t.await.unwrap().unwrap_err();
            assert!(e.to_string().contains("failed"), "{e}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(pool.is_empty());
        let s = shut.clone();
        pool.get_or_init(key("a"), move || async move { Ok(fake("a", &s)) })
            .await
            .expect("the key recovers after a panic");
        assert!(pool.contains(&key("a")));
    }

    #[tokio::test(start_paused = true)]
    async fn the_reaper_runs_until_shutdown() {
        let pool = DynamicConnectorPool::new(cfg(8, 4, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        let s = shut.clone();
        pool.get_or_init(key("a"), move || async move { Ok(fake("x", &s)) })
            .await
            .unwrap();
        let (tx, rx) = broadcast::channel(1);
        let reaper = pool.spawn_reaper(rx);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(pool.is_empty(), "the reaper dropped the idle entry");
        eventually("the shutdown", || shut.load(Ordering::SeqCst) == 1).await;
        tx.send(()).unwrap();
        reaper.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_all_clears_the_pool_and_refuses_new_requests() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        for k in ["a", "b", "c"] {
            let s = shut.clone();
            pool.get_or_init(key(k), move || async move { Ok(fake("x", &s)) })
                .await
                .unwrap();
        }
        assert_eq!(pool.len(), 3);
        pool.shutdown_all().await;
        assert!(pool.is_empty());
        assert_eq!(shut.load(Ordering::SeqCst), 3);
        let s = shut.clone();
        let e = pool
            .get_or_init(key("a"), move || async move { Ok(fake("x", &s)) })
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(e.to_string().contains("shut down"), "{e}");
    }

    #[tokio::test]
    async fn a_connector_built_while_shutting_down_is_shut_down_too() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        let s = shut.clone();
        let p2 = pool.clone();
        let pending = tokio::spawn(async move {
            p2.get_or_init(key("a"), move || async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(fake("x", &s))
            })
            .await
            .map(|_| ())
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        pool.shutdown_all().await;
        assert!(pending.await.unwrap().is_err());
        assert!(pool.is_empty());
        eventually("the late connector to be shut down", || {
            shut.load(Ordering::SeqCst) == 1
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn different_instance_ids_are_different_entries() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        let mut with_base = key("a");
        with_base.base = Some("tpl".into());
        with_base.base_instance_id = Some(1);
        let mut rebuilt = with_base.clone();
        rebuilt.base_instance_id = Some(2);
        let mut with_tls = key("a");
        with_tls.tls_profile = Some("p".into());
        with_tls.tls_profile_instance_id = Some(7);
        let mut reloaded_tls = with_tls.clone();
        reloaded_tls.tls_profile_instance_id = Some(8);
        let keys = [key("a"), with_base, rebuilt, with_tls, reloaded_tls];
        for k in keys.iter().cloned() {
            let s = shut.clone();
            pool.get_or_init(k, move || async move { Ok(fake("x", &s)) })
                .await
                .unwrap();
        }
        assert_eq!(pool.len(), keys.len());
    }

    #[tokio::test(start_paused = true)]
    async fn lowering_max_entries_trims_the_pool() {
        let pool = DynamicConnectorPool::new(cfg(8, 300, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        for k in ["a", "b", "c"] {
            let s = shut.clone();
            pool.get_or_init(key(k), move || async move { Ok(fake("x", &s)) })
                .await
                .unwrap();
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        pool.update_config(cfg(1, 300, 10));
        assert_eq!(pool.len(), 1);
        assert!(pool.contains(&key("c")), "the most recently used stays");
        eventually("two shutdowns", || shut.load(Ordering::SeqCst) == 2).await;
        assert_eq!(pool.config().max_entries, 1);
    }

    #[tokio::test]
    async fn max_entries_zero_means_no_limit() {
        let pool = DynamicConnectorPool::new(cfg(0, 300, 10));
        let shut = Arc::new(AtomicUsize::new(0));
        for i in 0..20 {
            let s = shut.clone();
            pool.get_or_init(
                key(&format!("h{i}")),
                move || async move { Ok(fake("x", &s)) },
            )
            .await
            .unwrap();
        }
        assert_eq!(pool.len(), 20);
        assert_eq!(shut.load(Ordering::SeqCst), 0);
    }
}

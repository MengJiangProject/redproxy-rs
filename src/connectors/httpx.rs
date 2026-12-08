#[cfg(feature = "h3")]
use crate::protocols::http::http3::client::{ClientSettings as Http3ClientSettings, Http3Upstream};
use crate::{
    TargetAddress,
    common::{
        connection_pool::{ConnectionManager, ConnectionPool, DefaultConnectionPool},
        parse_duration,
        socket_ops::SocketOps,
        tls::TlsClientConfig,
    },
    connectors::{Connector, ConnectorRef},
    context::{ContextRef, IOBufStream, IOStream, make_buffered_stream},
    protocols::http::context_ext::HttpContextExt,
    protocols::http::http2::client::{ClientSettings, Http2Upstream},
    protocols::http::upstream::PoolSettings as MuxPoolSettings,
};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::AsyncBufReadExt;
use tracing::{debug, info};

/// HTTP/2 settings sent to the upstream proxy. Server push is always disabled.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Http2Settings {
    pub header_table_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub initial_window_size: Option<u32>,
}

/// QUIC configuration for HTTP/3. Durations are a number with `ms`, `s`, `m` or `h`,
/// or plain seconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuicConfig {
    /// QUIC idle timeout; zero disables it
    pub max_idle_timeout: Option<String>,
    /// Interval of QUIC keep-alive packets
    pub keep_alive_interval: Option<String>,
    /// Tunnels per connection
    pub max_bi_streams: Option<u32>,
}

impl QuicConfig {
    fn duration(value: &Option<String>, field: &str) -> Result<Option<Duration>> {
        value
            .as_deref()
            .map(parse_duration)
            .transpose()
            .with_context(|| format!("quic.{field}"))
    }
}

/// Connection pool configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Maximum connections per target
    #[serde(default = "default_pool_max_connections")]
    pub max_connections: usize,
    /// Idle timeout for pooled connections (in seconds)  
    #[serde(default = "default_pool_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Enable connection pooling
    #[serde(default = "default_true")]
    pub enable: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 100,
            idle_timeout_secs: 60,
            enable: true,
        }
    }
}

impl PoolConfig {
    /// Get idle timeout as Duration
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }
}

/// HTTP protocol configuration with embedded protocol-specific settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HttpProtocolConfig {
    /// HTTP/1.1 configuration
    #[serde(rename = "http/1.1")]
    Http1 {
        /// Enable Connection: keep-alive for connection reuse
        #[serde(default = "default_true")]
        keep_alive: bool,
    },
    /// HTTP/2 configuration
    #[serde(rename = "h2")]
    Http2 {
        /// Maximum concurrent streams per connection
        max_concurrent_streams: Option<u32>,
        /// HTTP/2 settings frame parameters
        settings: Option<Http2Settings>,
    },
    /// HTTP/3 configuration
    #[serde(rename = "h3")]
    Http3 {
        /// QUIC connection settings
        quic: Option<QuicConfig>,
    },
    /// HTTP/1.1 over QUIC (legacy)
    #[serde(rename = "http1-over-quic")]
    Http1OverQuic {
        /// Enable Connection: keep-alive for connection reuse
        #[serde(default = "default_true")]
        keep_alive: bool,
        /// QUIC connection settings
        quic: Option<QuicConfig>,
    },
}

impl HttpProtocolConfig {
    /// Get the protocol identifier string
    pub fn protocol_id(&self) -> &'static str {
        match self {
            HttpProtocolConfig::Http1 { .. } => "http/1.1",
            HttpProtocolConfig::Http2 { .. } => "h2",
            HttpProtocolConfig::Http3 { .. } => "h3",
            HttpProtocolConfig::Http1OverQuic { .. } => "http/1.1-over-quic",
        }
    }

    /// Check if this protocol requires TLS
    pub fn requires_tls(&self) -> bool {
        match self {
            HttpProtocolConfig::Http1 { .. } => false,
            // Without TLS, HTTP/2 is spoken with prior knowledge (h2c)
            HttpProtocolConfig::Http2 { .. } => false,
            HttpProtocolConfig::Http3 { .. } => true,
            HttpProtocolConfig::Http1OverQuic { .. } => true,
        }
    }

    /// Check if this protocol supports keep-alive/connection reuse
    pub fn supports_keep_alive(&self) -> bool {
        match self {
            HttpProtocolConfig::Http1 { keep_alive, .. } => *keep_alive,
            HttpProtocolConfig::Http2 { .. } => true, // HTTP/2 always supports multiplexing
            HttpProtocolConfig::Http3 { .. } => true, // HTTP/3 always supports multiplexing
            HttpProtocolConfig::Http1OverQuic { keep_alive, .. } => *keep_alive,
        }
    }
}

impl Default for HttpProtocolConfig {
    fn default() -> Self {
        HttpProtocolConfig::Http1 { keep_alive: true }
    }
}

/// HTTP authentication data for upstream proxy
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpAuthData {
    pub username: String,
    pub password: String,
}

/// HttpX connector configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpxConnectorConfig {
    /// Connector name
    pub name: String,
    /// Proxy server hostname
    pub server: String,
    /// Proxy server port
    pub port: u16,
    /// Protocol configuration (combines protocol selection and settings)
    pub protocol: HttpProtocolConfig,
    /// Enable HTTP forward proxy mode
    #[serde(default)]
    pub enable_forward_proxy: bool,
    /// Intercept WebSocket upgrades and route through CONNECT tunneling
    /// This prevents HTTP proxies from stripping WebSocket upgrade headers
    #[serde(default)]
    pub intercept_websocket_upgrades: bool,
    /// HTTP proxy authentication for upstream proxy
    pub auth: Option<HttpAuthData>,
    /// UDP protocol for legacy support
    pub udp_protocol: Option<UdpProtocol>,
    /// Connection pool configuration
    #[serde(default)]
    pub pool: PoolConfig,
    /// TLS configuration for HTTPS
    pub tls: Option<TlsClientConfig>,
    /// Connect timeout (in seconds)
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Resolve timeout (in seconds)
    #[serde(default = "default_resolve_timeout_secs")]
    pub resolve_timeout_secs: u64,
}

/// UDP protocol variants for legacy support
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpProtocol {
    /// RFC 9298 compliant
    Rfc9298,
    /// Legacy format
    Legacy,
    /// No UDP support
    None,
}

/// Unified HTTP connector supporting HTTP/1.1, HTTP/2, and HTTP/3
#[derive(Clone)]
pub struct HttpxConnector<S = crate::common::socket_ops::RealSocketOps>
where
    S: SocketOps,
{
    config: HttpxConnectorConfig,
    socket_ops: Arc<S>,
    // Connection pools for different protocols
    h1_pool: Option<Arc<DefaultConnectionPool<Http1ConnectionManager>>>,
    /// Connections to an HTTP/2 upstream, which carry the tunnels as streams
    h2: Option<Arc<Http2Upstream>>,
    /// Connections to an HTTP/3 upstream; built by `init`, which sets up TLS
    #[cfg(feature = "h3")]
    h3: Option<Arc<Http3Upstream>>,
}

impl<S: SocketOps> std::fmt::Debug for HttpxConnector<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpxConnector")
            .field("config", &self.config)
            .field("h1_pool", &self.h1_pool.as_ref().map(|_| "<pool>"))
            .field("h2", &self.h2.as_ref().map(|_| "<connections>"))
            .finish()
    }
}

impl<S: SocketOps> HttpxConnector<S> {
    /// Create new HttpX connector
    pub fn new(config: HttpxConnectorConfig, socket_ops: Arc<S>) -> Self {
        // Initialize connection pools based on protocol and pool config
        let h1_pool = if matches!(
            config.protocol,
            HttpProtocolConfig::Http1 { .. } | HttpProtocolConfig::Http1OverQuic { .. }
        ) && config.pool.enable
        {
            let pool_config = crate::common::connection_pool::PoolConfig {
                max_connections_per_host: config.pool.max_connections as u32,
                max_total_connections: (config.pool.max_connections * 10) as u32,
                max_idle_time: Duration::from_secs(config.pool.idle_timeout_secs),
                max_lifetime: HTTP1_MAX_LIFETIME,
                cleanup_interval: Duration::from_secs(config.pool.idle_timeout_secs.clamp(1, 30)),
                max_requests_per_connection: Some(HTTP1_MAX_REQUESTS_PER_CONNECTION),
            };
            Some(Arc::new(DefaultConnectionPool::new(
                pool_config,
                Http1ConnectionManager::new(config.clone()),
            )))
        } else {
            None
        };

        let h2 = match &config.protocol {
            HttpProtocolConfig::Http2 {
                max_concurrent_streams,
                settings,
            } => {
                let settings = settings.clone().unwrap_or_default();
                Some(Arc::new(Http2Upstream::new(
                    config.name.clone(),
                    ClientSettings {
                        header_table_size: settings.header_table_size,
                        max_frame_size: settings.max_frame_size,
                        initial_window_size: settings.initial_window_size,
                        max_concurrent_streams: *max_concurrent_streams,
                    },
                    MuxPoolSettings {
                        enable: config.pool.enable,
                        max_connections: config.pool.max_connections,
                        idle_timeout: config.pool.idle_timeout(),
                    },
                )))
            }
            _ => None,
        };

        Self {
            config,
            socket_ops,
            h1_pool,
            h2,
            #[cfg(feature = "h3")]
            h3: None,
        }
    }

    /// Validate configuration
    pub fn validate(&self) -> Result<()> {
        match &self.config.protocol {
            HttpProtocolConfig::Http1 { .. } => {}
            HttpProtocolConfig::Http2 {
                max_concurrent_streams,
                settings,
            } => {
                if *max_concurrent_streams == Some(0) {
                    bail!(
                        "{}: max_concurrent_streams must be at least 1",
                        self.config.name
                    );
                }
                let settings = settings.clone().unwrap_or_default();
                // Limits from RFC 9113 section 6.5.2; the h2 builder panics outside them
                if let Some(n) = settings.max_frame_size
                    && !(16_384..=16_777_215).contains(&n)
                {
                    bail!(
                        "{}: settings.max_frame_size must be between 16384 and 16777215, got {}",
                        self.config.name,
                        n
                    );
                }
                if let Some(n) = settings.initial_window_size
                    && n > 2_147_483_647
                {
                    bail!(
                        "{}: settings.initial_window_size must be at most 2147483647, got {}",
                        self.config.name,
                        n
                    );
                }
                if self.config.enable_forward_proxy {
                    bail!(
                        "{}: enable_forward_proxy is not supported with protocol 'h2' yet; \
                         requests are sent through CONNECT tunnels",
                        self.config.name
                    );
                }
            }
            HttpProtocolConfig::Http3 { quic } => {
                if cfg!(not(feature = "h3")) {
                    bail!(
                        "{}: protocol 'h3' needs a build with the 'h3' feature",
                        self.config.name
                    );
                }
                let quic = quic.clone().unwrap_or_default();
                QuicConfig::duration(&quic.max_idle_timeout, "max_idle_timeout")?;
                if QuicConfig::duration(&quic.keep_alive_interval, "keep_alive_interval")?
                    .is_some_and(|d| d.is_zero())
                {
                    bail!(
                        "{}: quic.keep_alive_interval must not be zero",
                        self.config.name
                    );
                }
                if quic.max_bi_streams == Some(0) {
                    bail!(
                        "{}: quic.max_bi_streams must be at least 1",
                        self.config.name
                    );
                }
                if self.config.enable_forward_proxy {
                    bail!(
                        "{}: enable_forward_proxy is not supported with protocol 'h3' yet; \
                         requests are sent through CONNECT tunnels",
                        self.config.name
                    );
                }
            }
            other => bail!(
                "{}: protocol '{}' is not implemented yet; only http/1.1, h2 and h3 are supported",
                self.config.name,
                other.protocol_id()
            ),
        }
        // Check if TLS is required but not configured
        if self.config.protocol.requires_tls() && self.config.tls.is_none() {
            bail!(
                "{} requires TLS configuration",
                self.config.protocol.protocol_id()
            );
        }
        Ok(())
    }

    /// Open a transport to the upstream proxy: TCP, then TLS if configured
    async fn dial(&self) -> Result<Box<dyn IOStream>> {
        let socket_ops = self.socket_ops.as_ref();
        let addrs = resolve_with_timeout(
            socket_ops,
            &self.config.server,
            self.config.resolve_timeout_secs,
        )
        .await?;
        let server_addr = addrs
            .first()
            .ok_or_else(|| anyhow!("No address found for proxy server {}", self.config.server))?;
        let proxy_addr = std::net::SocketAddr::new(*server_addr, self.config.port);

        debug!(
            "{}: Connecting to proxy server at {}",
            self.config.name, proxy_addr
        );
        let (stream, _local_addr, _peer_addr) = socket_ops.tcp_connect(proxy_addr, None).await?;

        match &self.config.tls {
            Some(tls_config) => {
                debug!(
                    "{}: Performing TLS handshake with the proxy",
                    self.config.name
                );
                socket_ops
                    .tls_handshake_client(stream, &self.config.server, tls_config)
                    .await
            }
            None => Ok(stream),
        }
    }

    /// Connect using HTTP/1.1 protocol
    async fn connect_http1(&self, ctx: ContextRef, target: &TargetAddress) -> Result<()> {
        debug!(
            "{}: Connecting via HTTP/1.1 to {} using proxy {}:{}",
            self.config.name, target, self.config.server, self.config.port
        );

        // Check if this is a CONNECT request or WebSocket upgrade to determine handling mode
        // If no HTTP request exists (e.g., from reverse proxy), use CONNECT tunneling
        let is_connect = {
            let ctx_read = ctx.read().await;
            ctx_read
                .http_request()
                .map(|req| {
                    // Use CONNECT tunneling for:
                    // 1. Explicit CONNECT requests
                    // 2. Any request when forward proxying is disabled (CONNECT-only upstream)
                    // 3. WebSocket upgrade requests (if interception is enabled)
                    req.is_connect()
                        || !self.config.enable_forward_proxy
                        || (self.config.intercept_websocket_upgrades && req.is_websocket_upgrade())
                })
                .unwrap_or(true) // Default to CONNECT for non-HTTP traffic (e.g., reverse proxy)
        };

        // Use connection pool if enabled (for forward proxy only, CONNECT needs fresh connections)
        if let Some(pool) = &self.h1_pool
            && !is_connect
        {
            debug!(
                "{}: Using HTTP/1.1 connection pool for forward proxy to {}",
                self.config.name, target
            );

            // Try to get a pooled connection to proxy server (not target!)
            let proxy_target =
                TargetAddress::DomainPort(self.config.server.clone(), self.config.port);
            let Http1Upstream {
                stream,
                requests,
                created_at,
            } = pool.get(&proxy_target, ctx.clone()).await?;

            // Set HTTP context properties and store server stream
            {
                let mut ctx_write = ctx.write().await;
                ctx_write.set_server_stream(stream);

                // After a complete response with reusable framing, the HTTP/1.1 io loop
                // returns the connection here instead of dropping it
                let pool = pool.clone();
                ctx_write.set_server_recycler(Box::new(move |stream| {
                    Box::pin(async move {
                        let upstream = Http1Upstream {
                            stream,
                            requests: requests + 1,
                            created_at,
                        };
                        if let Err(e) = pool.put(&proxy_target, upstream).await {
                            debug!("HTTP/1.1 Pool: Failed to return connection: {}", e);
                        }
                    })
                }));

                // Configure HTTP/1.1 context properties for forward proxy
                ctx_write
                    .set_http_protocol(self.config.protocol.protocol_id())
                    .set_http_forward_proxy(self.config.enable_forward_proxy)
                    .set_http_keep_alive(self.config.protocol.supports_keep_alive());

                // Upstream proxy credentials, added to each forwarded request
                if let Some(auth_data) = &self.config.auth {
                    ctx_write.set_http_proxy_auth(&format!(
                        "{}:{}",
                        auth_data.username, auth_data.password
                    ));
                }

                // Set connection pool key for reuse
                let pool_key = format!(
                    "{}://{}:{}",
                    if self.config.tls.is_some() {
                        "https"
                    } else {
                        "http"
                    },
                    self.config.server,
                    self.config.port
                );
                ctx_write.set_http_pool_key(&pool_key);

                // Configure limits
                if let Ok(max_requests) = self.config.pool.max_connections.try_into() {
                    ctx_write.set_http_max_requests(max_requests);
                }
            }

            info!(
                "{}: HTTP/1.1 pooled forward proxy connection established to {}:{}",
                self.config.name, self.config.server, self.config.port
            );
            return Ok(());
        }

        // Direct connection to proxy server (not target!)
        let stream = self.dial().await?;

        // Handle CONNECT tunneling through proxy
        if is_connect {
            debug!(
                "{}: Establishing CONNECT tunnel through proxy to {}",
                self.config.name, target
            );

            // Create buffered stream for CONNECT negotiation
            let mut buffered_stream = make_buffered_stream(stream);

            // Send CONNECT request to proxy
            let connect_request = if let Some(auth_data) = &self.config.auth {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let credentials = format!("{}:{}", auth_data.username, auth_data.password);
                let encoded = STANDARD.encode(credentials.as_bytes());
                format!(
                    "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                    target, target, encoded
                )
            } else {
                format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", target, target)
            };

            use tokio::io::AsyncWriteExt;
            buffered_stream
                .write_all(connect_request.as_bytes())
                .await?;
            buffered_stream.flush().await?;

            // Read the CONNECT response (status line and headers are size-limited)
            let response = crate::protocols::http::http1::read_response(&mut buffered_stream)
                .await
                .context("reading CONNECT response from upstream proxy")?;
            // Any 2xx response to CONNECT establishes the tunnel (RFC 9110 section 9.3.6)
            if !(200..300).contains(&response.status_code) {
                return Err(anyhow!(
                    "CONNECT tunnel establishment failed: {} {}",
                    response.status_code,
                    response.reason_phrase
                ));
            }

            debug!(
                "{}: CONNECT tunnel established through proxy",
                self.config.name
            );

            // Set HTTP context properties for CONNECT tunnel
            {
                let mut ctx_write = ctx.write().await;
                ctx_write.set_server_stream(buffered_stream);

                // Configure for CONNECT tunnel (not forward proxy)
                ctx_write
                    .set_http_protocol(self.config.protocol.protocol_id())
                    .set_http_forward_proxy(false) // CONNECT tunnel, not forward proxy
                    .set_http_keep_alive(false); // CONNECT doesn't support keep-alive
            }
        } else {
            // Set HTTP context properties for forward proxy
            {
                let mut ctx_write = ctx.write().await;
                ctx_write.set_server_stream(make_buffered_stream(stream));

                // Configure HTTP/1.1 context properties for forward proxy
                ctx_write
                    .set_http_protocol(self.config.protocol.protocol_id())
                    .set_http_forward_proxy(self.config.enable_forward_proxy)
                    .set_http_keep_alive(self.config.protocol.supports_keep_alive());

                // Upstream proxy credentials, added to each forwarded request
                if let Some(auth_data) = &self.config.auth {
                    ctx_write.set_http_proxy_auth(&format!(
                        "{}:{}",
                        auth_data.username, auth_data.password
                    ));
                }

                // Set connection pool key for reuse (based on proxy, not target)
                let pool_key = format!(
                    "{}://{}:{}",
                    if self.config.tls.is_some() {
                        "https"
                    } else {
                        "http"
                    },
                    self.config.server,
                    self.config.port
                );
                ctx_write.set_http_pool_key(&pool_key);

                // Configure limits
                if let Ok(max_requests) = self.config.pool.max_connections.try_into() {
                    ctx_write.set_http_max_requests(max_requests);
                }
            }
        }

        info!(
            "{}: HTTP/1.1 connection established to proxy {}:{}",
            self.config.name, self.config.server, self.config.port
        );
        Ok(())
    }

    /// Connect using HTTP/2: a `CONNECT` stream on a shared connection to the proxy.
    /// Every request goes through the tunnel, as with HTTP/1.1 and forwarding disabled.
    async fn connect_http2(&self, ctx: ContextRef, target: &TargetAddress) -> Result<()> {
        let upstream = self
            .h2
            .as_ref()
            .ok_or_else(|| anyhow!("{}: HTTP/2 is not configured", self.config.name))?;
        debug!(
            "{}: Opening HTTP/2 CONNECT tunnel to {} through {}:{}",
            self.config.name, target, self.config.server, self.config.port
        );
        let credentials = self
            .config
            .auth
            .as_ref()
            .map(|auth| format!("{}:{}", auth.username, auth.password));
        let stream = upstream
            .connect(&target.to_string(), credentials.as_deref(), || self.dial())
            .await?;

        let mut ctx_write = ctx.write().await;
        ctx_write.set_server_stream(stream);
        ctx_write
            .set_http_protocol(self.config.protocol.protocol_id())
            .set_http_forward_proxy(false)
            .set_http_keep_alive(false);
        Ok(())
    }

    /// Connect using HTTP/3: a `CONNECT` stream on a shared QUIC connection to the proxy.
    /// Every request goes through the tunnel, as with HTTP/2.
    #[cfg(feature = "h3")]
    async fn connect_http3(&self, ctx: ContextRef, target: &TargetAddress) -> Result<()> {
        let upstream = self.h3.as_ref().ok_or_else(|| {
            anyhow!(
                "{}: HTTP/3 is not set up (the connector was not initialized)",
                self.config.name
            )
        })?;
        debug!(
            "{}: Opening HTTP/3 CONNECT tunnel to {} through {}:{}",
            self.config.name, target, self.config.server, self.config.port
        );
        let credentials = self
            .config
            .auth
            .as_ref()
            .map(|auth| format!("{}:{}", auth.username, auth.password));
        let resolve = || async {
            let addrs = resolve_with_timeout(
                self.socket_ops.as_ref(),
                &self.config.server,
                self.config.resolve_timeout_secs,
            )
            .await?;
            let ip = addrs.first().ok_or_else(|| {
                anyhow!("No address found for proxy server {}", self.config.server)
            })?;
            Ok(std::net::SocketAddr::new(*ip, self.config.port))
        };
        let stream = upstream
            .connect(&target.to_string(), credentials.as_deref(), resolve)
            .await?;

        let mut ctx_write = ctx.write().await;
        ctx_write.set_server_stream(stream);
        ctx_write
            .set_http_protocol(self.config.protocol.protocol_id())
            .set_http_forward_proxy(false)
            .set_http_keep_alive(false);
        Ok(())
    }

    #[cfg(not(feature = "h3"))]
    async fn connect_http3(&self, _ctx: ContextRef, _target: &TargetAddress) -> Result<()> {
        bail!("{}: built without HTTP/3 support", self.config.name)
    }

    /// Connect using HTTP/1.1 over QUIC (legacy)
    async fn connect_h1_over_quic(&self, ctx: ContextRef, target: &TargetAddress) -> Result<()> {
        debug!(
            "{}: Connecting via HTTP/1.1 over QUIC to {}",
            self.config.name, target
        );

        // Set HTTP/1.1 over QUIC context properties
        {
            let mut ctx_write = ctx.write().await;
            ctx_write
                .set_http_protocol(self.config.protocol.protocol_id())
                .set_http_forward_proxy(self.config.enable_forward_proxy)
                .set_http_keep_alive(self.config.protocol.supports_keep_alive());

            // Set connection pool key
            let pool_key = format!("h1-quic://{}", target);
            ctx_write.set_http_pool_key(&pool_key);
        }

        // TODO: Implement HTTP/1.1 over QUIC for legacy compatibility
        todo!("HTTP/1.1 over QUIC connector implementation for legacy support");
    }
}

#[async_trait::async_trait]
impl<S: SocketOps + Send + Sync + 'static> Connector for HttpxConnector<S> {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn set_tls_config(&mut self, tls: TlsClientConfig) -> Result<()> {
        self.config.tls = Some(tls);
        // the pools were built with the configuration as it was
        *self = Self::new(self.config.clone(), self.socket_ops.clone());
        Ok(())
    }

    fn derive_with(
        &self,
        merged_yaml: &serde_yaml_ng::Value,
        _shared: &crate::connectors::SharedDynamicResources,
    ) -> Result<ConnectorRef> {
        let mut config: HttpxConnectorConfig = serde_yaml_ng::from_value(merged_yaml.clone())
            .with_context(|| "parse derived httpx connector config")?;
        // Reuse the TLS client config the base has built, so nothing is
        // read from disk per request.
        if let (Some(tls), Some(base)) = (config.tls.as_mut(), self.config.tls.as_ref()) {
            if matches!(config.protocol, HttpProtocolConfig::Http2 { .. }) {
                tls.set_alpn_protocols(vec![b"h2".to_vec()]);
            }
            tls.share_client_config_from(base);
        }
        let connector = HttpxConnector::new(config, self.socket_ops.clone());
        connector.validate()?;
        Ok(Box::new(connector))
    }

    /// Validates the configuration and TLS credentials only. Creates no connection
    /// pool and spawns no background task.
    async fn validate_dry_run(&mut self) -> Result<()> {
        self.validate()?;
        if let Some(tls) = self.config.tls.as_mut() {
            if matches!(self.config.protocol, HttpProtocolConfig::Http2 { .. }) {
                tls.set_alpn_protocols(vec![b"h2".to_vec()]);
            }
            tls.init()?;
        }
        Ok(())
    }

    async fn init(&mut self) -> Result<()> {
        if let Some(tls) = self.config.tls.as_mut() {
            if matches!(self.config.protocol, HttpProtocolConfig::Http2 { .. }) {
                tls.set_alpn_protocols(vec![b"h2".to_vec()]);
            }
            tls.init()?;
            // The connection pools were built with a copy of the uninitialized config
            *self = Self::new(self.config.clone(), self.socket_ops.clone());
        }
        // Close idle pooled connections when no request is there to find them expired
        if let Some(pool) = &self.h1_pool {
            pool.start_cleanup_task();
        }
        #[cfg(feature = "h3")]
        if let HttpProtocolConfig::Http3 { quic } = &self.config.protocol {
            let tls =
                self.config.tls.as_ref().ok_or_else(|| {
                    anyhow!("{}: h3 requires TLS configuration", self.config.name)
                })?;
            let quic = quic.clone().unwrap_or_default();
            let settings = Http3ClientSettings {
                max_streams: quic.max_bi_streams,
                max_idle_timeout: QuicConfig::duration(&quic.max_idle_timeout, "max_idle_timeout")?,
                keep_alive_interval: QuicConfig::duration(
                    &quic.keep_alive_interval,
                    "keep_alive_interval",
                )?,
            };
            let server_name = tls
                .sni_hostname()
                .unwrap_or(&self.config.server)
                .to_string();
            self.h3 = Some(Arc::new(Http3Upstream::new(
                self.config.name.clone(),
                server_name,
                tls,
                settings,
                MuxPoolSettings {
                    enable: self.config.pool.enable,
                    max_connections: self.config.pool.max_connections,
                    idle_timeout: self.config.pool.idle_timeout(),
                },
            )?));
        }
        Ok(())
    }

    async fn connect(self: Arc<Self>, ctx: ContextRef) -> Result<()> {
        let target = {
            let ctx_guard = ctx.read().await;
            ctx_guard.target().clone()
        };

        debug!(
            "{}: Connecting to {} using protocol {}",
            self.config.name,
            target,
            self.config.protocol.protocol_id()
        );

        let cancellation_token = ctx.read().await.cancellation_token().clone();
        let connect_timeout = Duration::from_secs(self.config.connect_timeout_secs);
        // Everything up to a usable upstream stream (DNS, TCP, TLS, CONNECT handshake, pool)
        // is bounded by connect_timeout_secs and stops when the context is cancelled.
        let establish = async {
            let connect = async {
                match &self.config.protocol {
                    HttpProtocolConfig::Http1 { .. } => {
                        self.connect_http1(ctx.clone(), &target).await
                    }
                    HttpProtocolConfig::Http2 { .. } => {
                        self.connect_http2(ctx.clone(), &target).await
                    }
                    HttpProtocolConfig::Http3 { .. } => {
                        self.connect_http3(ctx.clone(), &target).await
                    }
                    HttpProtocolConfig::Http1OverQuic { .. } => {
                        self.connect_h1_over_quic(ctx.clone(), &target).await
                    }
                }
            };
            if connect_timeout.is_zero() {
                connect.await
            } else {
                tokio::time::timeout(connect_timeout, connect)
                    .await
                    .map_err(|_| {
                        anyhow!(
                            "timed out after {}s connecting through upstream proxy {}:{}",
                            self.config.connect_timeout_secs,
                            self.config.server,
                            self.config.port
                        )
                    })?
            }
        };

        tokio::select! {
            biased;
            _ = cancellation_token.cancelled() => {
                bail!("cancelled while connecting to upstream proxy");
            }
            result = establish => result?,
        }

        // Note: ctx.on_connect() is called by server.rs:460, not here
        // Removed duplicate call that was causing duplicate HTTP headers

        Ok(())
    }
}

/// Requests served by one pooled HTTP/1.1 connection before it is closed
const HTTP1_MAX_REQUESTS_PER_CONNECTION: u32 = 100;

/// Longest a pooled HTTP/1.1 connection is kept, however often it is used
const HTTP1_MAX_LIFETIME: Duration = Duration::from_secs(300);

/// A connection to the upstream proxy, with the usage that the pool cannot see
/// because it forgets a connection's history when it is returned
struct Http1Upstream {
    stream: IOBufStream,
    requests: u32,
    created_at: Instant,
}

#[derive(Debug)]
struct Http1ConnectionManager {
    config: HttpxConnectorConfig,
}

impl Http1ConnectionManager {
    fn new(config: HttpxConnectorConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl ConnectionManager for Http1ConnectionManager {
    type Connection = Http1Upstream;
    type Key = TargetAddress;

    async fn create(&self, _key: &Self::Key, _ctx: ContextRef) -> Result<Self::Connection> {
        // For httpx connector, we connect to the configured HTTP proxy server, not the target
        // The key represents the target, but we always connect to the proxy server
        debug!(
            "HTTP/1.1 Pool: Connecting to proxy {}:{}",
            self.config.server, self.config.port
        );

        // Use socket_ops to resolve the proxy server address and connect
        let socket_ops = Arc::new(crate::common::socket_ops::RealSocketOps);

        // Resolve the proxy server hostname to IP address
        let addrs = resolve_with_timeout(
            socket_ops.as_ref(),
            &self.config.server,
            self.config.resolve_timeout_secs,
        )
        .await?;
        let server_addr = addrs
            .first()
            .ok_or_else(|| anyhow!("No address found for proxy server {}", self.config.server))?;
        let proxy_addr = std::net::SocketAddr::new(*server_addr, self.config.port);

        let (stream, _local_addr, _peer_addr) = socket_ops.tcp_connect(proxy_addr, None).await?;

        let stream = if let Some(tls_config) = &self.config.tls {
            debug!(
                "HTTP/1.1 Pool: Performing TLS handshake for proxy {}:{}",
                self.config.server, self.config.port
            );
            // For TLS, we use the proxy server hostname, not the target hostname
            let proxy_host = &self.config.server;
            socket_ops
                .tls_handshake_client(stream, proxy_host, tls_config)
                .await?
        } else {
            stream
        };

        debug!(
            "HTTP/1.1 Pool: Created new connection to proxy {}:{}",
            self.config.server, self.config.port
        );
        Ok(Http1Upstream {
            stream: make_buffered_stream(stream),
            requests: 0,
            created_at: Instant::now(),
        })
    }

    async fn is_valid(&self, conn: &mut Self::Connection) -> Result<bool> {
        // An idle connection has nothing to read. A pending read means the peer is still
        // there; end of stream, an error or stray data mean it is unusable.
        let probe = conn.stream.fill_buf().now_or_never();
        Ok(probe.is_none())
    }

    async fn recycle(&self, _conn: &mut Self::Connection) -> Result<()> {
        Ok(())
    }

    fn is_reusable(&self, conn: &Self::Connection) -> bool {
        self.config.protocol.supports_keep_alive()
            && conn.requests < HTTP1_MAX_REQUESTS_PER_CONNECTION
            && conn.created_at.elapsed() < HTTP1_MAX_LIFETIME
    }
}

impl Clone for Http1ConnectionManager {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
        }
    }
}

// Helper functions for defaults
fn default_true() -> bool {
    true
}

fn default_pool_max_connections() -> usize {
    100
}

fn default_connect_timeout_secs() -> u64 {
    10
}

fn default_resolve_timeout_secs() -> u64 {
    5
}

fn default_pool_idle_timeout_secs() -> u64 {
    60
}

/// Resolve a host name, bounded by `timeout_secs` (0 means no limit)
async fn resolve_with_timeout<S: SocketOps + ?Sized>(
    socket_ops: &S,
    host: &str,
    timeout_secs: u64,
) -> Result<Vec<std::net::IpAddr>> {
    if timeout_secs == 0 {
        return socket_ops.resolve(host).await;
    }
    tokio::time::timeout(Duration::from_secs(timeout_secs), socket_ops.resolve(host))
        .await
        .map_err(|_| anyhow!("timed out after {}s resolving {}", timeout_secs, host))?
}

/// Create HttpX connector from configuration value
pub fn from_value(value: &serde_yaml_ng::Value) -> Result<ConnectorRef> {
    from_value_with_tls(value, None)
}

/// Create HttpX connector from configuration value, optionally injecting a
/// pre-built TLS configuration (from a `tlsProfile`) before validation runs so
/// protocols that require TLS (such as HTTP/3) validate cleanly.
pub fn from_value_with_tls(
    value: &serde_yaml_ng::Value,
    tls: Option<TlsClientConfig>,
) -> Result<ConnectorRef> {
    let mut config: HttpxConnectorConfig =
        serde_yaml_ng::from_value(value.clone()).with_context(|| "parse httpx connector config")?;
    if let Some(tls) = tls {
        config.tls = Some(tls);
    }

    let socket_ops = Arc::new(crate::common::socket_ops::RealSocketOps);
    let connector = HttpxConnector::new(config, socket_ops);
    connector.validate()?;

    Ok(Box::new(connector))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_protocol_config_defaults() {
        let config = HttpProtocolConfig::default();
        assert_eq!(config.protocol_id(), "http/1.1");
        assert!(config.supports_keep_alive());
        assert!(!config.requires_tls());
    }

    #[test]
    fn test_http_protocol_config_methods() {
        // Test H1 config
        let h1_config = HttpProtocolConfig::Http1 { keep_alive: false };
        assert_eq!(h1_config.protocol_id(), "http/1.1");
        assert!(!h1_config.supports_keep_alive());
        assert!(!h1_config.requires_tls());

        // Test H2 config
        let h2_config = HttpProtocolConfig::Http2 {
            max_concurrent_streams: Some(100),
            settings: None,
        };
        assert_eq!(h2_config.protocol_id(), "h2");
        assert!(h2_config.supports_keep_alive());
        assert!(!h2_config.requires_tls(), "h2c with prior knowledge");

        // Test H3 config
        let h3_config = HttpProtocolConfig::Http3 { quic: None };
        assert_eq!(h3_config.protocol_id(), "h3");
        assert!(h3_config.supports_keep_alive());
        assert!(h3_config.requires_tls());

        // Test H1OverQuic config
        let h1_quic_config = HttpProtocolConfig::Http1OverQuic {
            keep_alive: true,
            quic: None,
        };
        assert_eq!(h1_quic_config.protocol_id(), "http/1.1-over-quic");
        assert!(h1_quic_config.supports_keep_alive());
        assert!(h1_quic_config.requires_tls());
    }

    #[test]
    fn test_pool_config_defaults() {
        let config = PoolConfig::default();
        assert_eq!(config.max_connections, 100);
        assert_eq!(config.idle_timeout(), Duration::from_secs(60));
        assert!(config.enable);
    }

    #[test]
    fn test_unimplemented_protocols_rejected_at_config_load() {
        let yaml = "name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: http1-over-quic\n";
        let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(yaml).unwrap();
        // Must fail with an error, never reach a todo!() at connect time.
        assert!(from_value(&value).is_err());
    }

    #[cfg(feature = "h3")]
    #[test]
    fn h3_is_accepted_with_tls_and_valid_quic_settings() {
        let load = |extra: &str| {
            let yaml =
                format!("name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h3\n{extra}");
            from_value(&serde_yaml_ng::from_str(&yaml).unwrap())
        };
        assert!(load("tls: {}\n").is_ok());
        assert!(
            load("  quic:\n    max_idle_timeout: 30s\n    keep_alive_interval: 5s\n    max_bi_streams: 10\ntls: {}\n")
                .is_ok()
        );
        for bad in [
            "",
            "tls: {}\nenable_forward_proxy: true\n",
            "  quic:\n    max_idle_timeout: forever\ntls: {}\n",
            "  quic:\n    keep_alive_interval: 0s\ntls: {}\n",
            "  quic:\n    max_bi_streams: 0\ntls: {}\n",
        ] {
            assert!(load(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(not(feature = "h3"))]
    #[test]
    fn h3_is_rejected_without_h3_feature() {
        let yaml = "name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h3\ntls: {}\n";
        let err = from_value(&serde_yaml_ng::from_str(yaml).unwrap())
            .err()
            .unwrap();
        assert!(err.to_string().contains("h3"), "{err}");
    }

    #[test]
    fn h2_is_accepted_but_only_for_connect_tunnels() {
        let load = |extra: &str| {
            let yaml =
                format!("name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h2\n{extra}");
            from_value(&serde_yaml_ng::from_str(&yaml).unwrap())
        };
        assert!(load("").is_ok());
        let err = load("enable_forward_proxy: true\n").err().unwrap();
        assert!(err.to_string().contains("enable_forward_proxy"), "{err}");
    }

    #[test]
    fn h2_settings_outside_the_protocol_limits_are_rejected() {
        // The h2 builder panics on these, and panics abort the proxy
        let load = |protocol: &str| {
            let yaml =
                format!("name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h2\n{protocol}");
            from_value(&serde_yaml_ng::from_str(&yaml).unwrap())
        };
        for bad in [
            "  settings:\n    max_frame_size: 1024\n",
            "  settings:\n    max_frame_size: 16777216\n",
            "  settings:\n    initial_window_size: 2147483648\n",
            "  max_concurrent_streams: 0\n",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
        for good in [
            "  settings:\n    max_frame_size: 16384\n    initial_window_size: 2147483647\n",
            "  max_concurrent_streams: 1\n",
        ] {
            assert!(load(good).is_ok(), "{good}");
        }
    }

    fn connector_from_yaml<S: SocketOps>(yaml: &str, ops: Arc<S>) -> HttpxConnector<S> {
        let config: HttpxConnectorConfig = serde_yaml_ng::from_str(yaml).unwrap();
        HttpxConnector::new(config, ops)
    }

    async fn forward_ctx(request: crate::protocols::http::HttpRequest) -> ContextRef {
        let manager = Arc::new(crate::context::ContextManager::default());
        let ctx = manager
            .create_context("test".to_string(), "127.0.0.1:1234".parse().unwrap())
            .await;
        ctx.write()
            .await
            .set_target(TargetAddress::DomainPort("example.com".to_string(), 80))
            .set_http_request(request);
        ctx
    }

    fn plain_get() -> crate::protocols::http::HttpRequest {
        crate::protocols::http::HttpRequest::new(
            crate::protocols::http::HttpMethod::Get,
            "http://example.com/".to_string(),
            crate::protocols::http::HttpVersion::Http1_1,
        )
    }

    #[tokio::test]
    async fn init_initializes_tls_client_config() {
        // main() installs the process-wide provider; tests have to do it themselves
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let yaml = "name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: http/1.1\ntls:\n  insecure: true\n";
        let mut connector =
            connector_from_yaml(yaml, Arc::new(crate::common::socket_ops::RealSocketOps));
        assert!(connector.config.tls.as_ref().unwrap().connector().is_err());
        connector.init().await.unwrap();
        assert!(connector.config.tls.as_ref().unwrap().connector().is_ok());
        assert!(
            connector.h1_pool.is_some(),
            "pool is rebuilt with the initialized config"
        );
    }

    #[tokio::test]
    async fn validate_dry_run_initializes_tls_without_rebuilding_pools() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let yaml = "name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: http/1.1\ntls:\n  insecure: true\n";
        let mut connector =
            connector_from_yaml(yaml, Arc::new(crate::common::socket_ops::RealSocketOps));
        let pool_before = connector.h1_pool.clone().unwrap();
        connector.validate_dry_run().await.unwrap();
        connector.validate_dry_run().await.unwrap();
        assert!(connector.config.tls.as_ref().unwrap().connector().is_ok());
        assert!(Arc::ptr_eq(
            &pool_before,
            connector.h1_pool.as_ref().unwrap()
        ));
    }

    #[test]
    fn invalid_config_is_rejected_by_validate() {
        let yaml = "name: t\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h3\n";
        assert!(from_value(&serde_yaml_ng::from_str(yaml).unwrap()).is_err());
    }

    #[tokio::test]
    async fn forward_proxy_disabled_tunnels_plain_requests_with_connect() {
        use crate::common::socket_ops::test_utils::{MockSocketOps, StreamScript};
        use crate::protocols::http::context_ext::HttpContextExt;
        // The upstream must receive a CONNECT, never the GET itself
        let ops = Arc::new(MockSocketOps::new_with_builder(|| {
            StreamScript::new()
                .write(b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n")
                .read(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .build()
        }));
        let yaml = "name: t\nserver: 192.0.2.1\nport: 3128\nprotocol:\n  type: http/1.1\n";
        let connector = Arc::new(connector_from_yaml(yaml, ops));
        let ctx = forward_ctx(plain_get()).await;
        connector.connect(ctx.clone()).await.unwrap();
        let mut c = ctx.write().await;
        assert!(
            !c.http_forward_proxy(),
            "next hop is the origin through the tunnel"
        );
        // Dropping the mock checks that the scripted CONNECT exchange happened
        drop(c.take_server_stream());
    }

    #[tokio::test]
    async fn forward_proxy_enabled_sends_requests_to_upstream_with_credentials() {
        use crate::common::socket_ops::test_utils::{MockSocketOps, StreamScript};
        use crate::protocols::http::context_ext::HttpContextExt;
        // No CONNECT: the request itself is forwarded later by the listener callback
        let ops = Arc::new(MockSocketOps::new_with_builder(|| {
            StreamScript::new().build()
        }));
        let yaml = "name: t\nserver: 192.0.2.1\nport: 3128\nenable_forward_proxy: true\npool:\n  enable: false\nauth:\n  username: u\n  password: p:w\nprotocol:\n  type: http/1.1\n";
        let connector = Arc::new(connector_from_yaml(yaml, ops));
        let ctx = forward_ctx(plain_get()).await;
        connector.connect(ctx.clone()).await.unwrap();
        let c = ctx.read().await;
        assert!(c.http_forward_proxy());
        assert_eq!(c.http_proxy_auth(), Some("u:p:w"));
    }

    /// Upstream that accepts the CONNECT request and then never answers
    fn silent_upstream() -> Arc<crate::common::socket_ops::test_utils::MockSocketOps> {
        Arc::new(
            crate::common::socket_ops::test_utils::MockSocketOps::new_with_builder(|| {
                tokio_test::io::Builder::new()
                    .write(b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n")
                    .wait(Duration::from_secs(3600))
                    .build()
            }),
        )
    }

    #[tokio::test]
    async fn connect_handshake_is_bounded_by_connect_timeout() {
        let yaml = "name: t\nserver: 192.0.2.1\nport: 3128\nconnect_timeout_secs: 1\nprotocol:\n  type: http/1.1\n";
        let connector = Arc::new(connector_from_yaml(yaml, silent_upstream()));
        let ctx = forward_ctx(plain_get()).await;
        let err = tokio::time::timeout(Duration::from_secs(5), connector.connect(ctx))
            .await
            .expect("connect did not time out")
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn connect_handshake_honors_cancellation() {
        let yaml = "name: t\nserver: 192.0.2.1\nport: 3128\nconnect_timeout_secs: 0\nprotocol:\n  type: http/1.1\n";
        let connector = Arc::new(connector_from_yaml(yaml, silent_upstream()));
        let ctx = forward_ctx(plain_get()).await;
        let token = ctx.read().await.cancellation_token().clone();
        let task = tokio::spawn(connector.connect(ctx));
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
        let err = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("cancellation was not observed")
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");
    }

    #[tokio::test]
    async fn connect_response_must_be_2xx() {
        use crate::common::socket_ops::test_utils::{MockSocketOps, StreamScript};
        // A refusal whose reason phrase happens to contain "200" is still a refusal
        let ops = Arc::new(MockSocketOps::new_with_builder(|| {
            StreamScript::new()
                .write(b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n")
                .read(b"HTTP/1.1 407 Need auth (code 200 expected)\r\nContent-Length: 0\r\n\r\n")
                .build()
        }));
        let yaml = "name: t\nserver: 192.0.2.1\nport: 3128\nprotocol:\n  type: http/1.1\n";
        let connector = Arc::new(connector_from_yaml(yaml, ops));
        let err = connector
            .connect(forward_ctx(plain_get()).await)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("407"), "{err}");
    }

    fn downcast(c: &ConnectorRef) -> &HttpxConnector {
        (c.as_ref() as &dyn std::any::Any)
            .downcast_ref::<HttpxConnector>()
            .unwrap()
    }

    fn yaml(s: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    #[tokio::test]
    async fn derived_httpx_reuses_the_built_tls_config_for_its_alpn() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let shared = crate::connectors::SharedDynamicResources::new();
        for (protocol, alpn) in [("http/1.1", vec![]), ("h2", vec![b"h2".to_vec()])] {
            let mut base: ConnectorRef = from_value(&yaml(&format!(
                "name: tpl\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: {protocol}\ntls:\n  insecure: true\n"
            )))
            .unwrap();
            base.validate_dry_run().await.unwrap();
            let base_tls = downcast(&base).config.tls.clone().unwrap();
            let merged = yaml(&format!(
                "name: dyn#1\nserver: 10.0.0.5\nport: 8443\nprotocol:\n  type: {protocol}\ntls:\n  insecure: true\nauth:\n  username: u\n  password: p\n"
            ));
            let mut d = base.derive_with(&merged, &shared).unwrap();
            let tls = downcast(&d).config.tls.as_ref().unwrap();
            assert!(
                tls.shares_client_config_with(&base_tls),
                "{protocol}: shared before init"
            );
            d.init().await.unwrap();
            let derived = downcast(&d);
            assert!(
                derived
                    .config
                    .tls
                    .as_ref()
                    .unwrap()
                    .shares_client_config_with(&base_tls)
            );
            assert_eq!(
                derived
                    .config
                    .tls
                    .as_ref()
                    .unwrap()
                    .client_config()
                    .unwrap()
                    .alpn_protocols,
                alpn
            );
            assert_eq!(
                (derived.config.server.as_str(), derived.config.port),
                ("10.0.0.5", 8443)
            );
            assert_eq!(derived.config.auth.as_ref().unwrap().username, "u");
        }
    }

    #[tokio::test]
    async fn a_profile_config_is_injected_and_survives_init() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut profile: TlsClientConfig = serde_yaml_ng::from_str("insecure: true\n").unwrap();
        profile.set_alpn_protocols(vec![b"h2".to_vec()]);
        profile.init().unwrap();
        let mut c: ConnectorRef = from_value(&yaml(
            "name: d\nserver: h\nport: 2\nprotocol:\n  type: h2\n",
        ))
        .unwrap();
        assert!(downcast(&c).config.tls.is_none());
        c.set_tls_config(profile.clone()).unwrap();
        c.init().await.unwrap();
        assert!(
            downcast(&c)
                .config
                .tls
                .as_ref()
                .unwrap()
                .shares_client_config_with(&profile),
            "init found the configuration built for h2 and built nothing"
        );
    }
}

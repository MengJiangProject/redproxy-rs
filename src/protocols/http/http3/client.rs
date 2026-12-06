//! HTTP/3 connector side: `CONNECT` tunnels opened as request streams on QUIC
//! connections to an upstream proxy, shared as described in
//! [`upstream`](crate::protocols::http::upstream).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use http::{HeaderMap, Response};
use tracing::debug;

use super::{MAX_SEND_CHUNK, recv_error};
use crate::common::tls::TlsClientConfig;
use crate::context::{IOBufStream, make_buffered_stream};
use crate::io::SyncIo;
use crate::protocols::http::stream::{RecvError, RecvHalf, SendHalf, StreamIo};
use crate::protocols::http::upstream::{
    Lease, Leased, Multiplexed, OpenError, Pool, PoolSettings, Slots, connect_request,
};

/// QUIC settings for connections to the upstream proxy
#[derive(Debug, Clone, Default)]
pub struct ClientSettings {
    /// Tunnels per connection (QUIC does not tell how many the server allows)
    pub max_streams: Option<u32>,
    /// QUIC idle timeout; zero disables it. Defaults to quinn's (30 seconds).
    pub max_idle_timeout: Option<Duration>,
    /// Interval of QUIC keep-alive packets, which keep idle connections open
    pub keep_alive_interval: Option<Duration>,
}

/// Tunnels per connection when not configured: the usual server limit
const DEFAULT_MAX_STREAMS: u32 = 100;
const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(15);
/// `H3_NO_ERROR`, for closing an idle connection
const H3_NO_ERROR: u32 = 0x100;

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

#[derive(Clone)]
struct H3Conn(SendRequest);

impl Multiplexed for H3Conn {
    fn stream_limit(&self) -> usize {
        // Unknown; the configured limit applies
        usize::MAX
    }
}

/// Connections to one upstream proxy
pub struct Http3Upstream {
    name: String,
    /// TLS server name of the proxy
    server_name: String,
    quic: quinn::ClientConfig,
    pool: Pool<H3Conn>,
}

impl Http3Upstream {
    /// `tls` must be initialized; its ALPN is replaced by `h3`
    pub fn new(
        name: String,
        server_name: String,
        tls: &TlsClientConfig,
        settings: ClientSettings,
        pool: PoolSettings,
    ) -> Result<Self> {
        let mut crypto = (*tls.client_config()?).clone();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .context("TLS configuration cannot be used for QUIC (HTTP/3 needs TLS 1.3)")?;
        let mut quic = quinn::ClientConfig::new(Arc::new(crypto));

        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(
            settings.keep_alive_interval.unwrap_or(DEFAULT_KEEP_ALIVE),
        ));
        if let Some(idle) = settings.max_idle_timeout {
            transport.max_idle_timeout(if idle.is_zero() {
                None
            } else {
                Some(
                    idle.try_into()
                        .map_err(|_| anyhow!("QUIC idle timeout {:?} is too large", idle))?,
                )
            });
        }
        quic.transport_config(Arc::new(transport));

        let max_streams = settings.max_streams.unwrap_or(DEFAULT_MAX_STREAMS);
        Ok(Self {
            pool: Pool::new(name.clone(), Some(max_streams), pool),
            name,
            server_name,
            quic,
        })
    }

    /// Open a `CONNECT` tunnel to `authority` (`host:port`), sending `credentials`
    /// (`user:password`) as `Proxy-Authorization`. `resolve` gives the proxy's address
    /// when a new connection is needed.
    pub async fn connect<D, F>(
        &self,
        authority: &str,
        credentials: Option<&str>,
        resolve: D,
    ) -> Result<IOBufStream>
    where
        D: Fn() -> F,
        F: Future<Output = Result<SocketAddr>>,
    {
        self.pool
            .open(
                |slots, idle| {
                    let addr = resolve();
                    async move { self.handshake(addr.await?, slots, idle).await }
                },
                |conn, lease| open(conn, lease, authority, credentials),
            )
            .await
    }

    /// Connect over QUIC, start HTTP/3 and run the connection in its own task
    async fn handshake(
        &self,
        addr: SocketAddr,
        slots: Slots,
        idle: Option<Duration>,
    ) -> Result<H3Conn> {
        let local = match addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            IpAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
        };
        // An endpoint (UDP socket) per connection, kept with the connection's task
        let endpoint = quinn::Endpoint::client(local).context("bind a UDP socket for QUIC")?;
        let connection = endpoint
            .connect_with(self.quic.clone(), addr, &self.server_name)
            .map_err(|e| anyhow!("QUIC connection to {}: {}", addr, e))?
            .await
            .map_err(|e| anyhow!("QUIC handshake with {} ({}): {}", self.name, addr, e))?;
        let (driver, send) = h3::client::builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(|e| anyhow!("HTTP/3 setup with {}: {}", self.name, e))?;
        tokio::spawn(drive(
            driver,
            send.clone(),
            connection,
            endpoint,
            slots,
            idle,
            self.name.clone(),
        ));
        Ok(H3Conn(send))
    }
}

/// Run a connection until it fails, the server closes it, or it has been idle for
/// `idle`. `keep` holds the connection open: HTTP/3 closes it when the last request
/// sender is dropped.
async fn drive(
    mut driver: h3::client::Connection<h3_quinn::Connection, Bytes>,
    keep: SendRequest,
    quic: quinn::Connection,
    _endpoint: quinn::Endpoint,
    slots: Slots,
    idle: Option<Duration>,
    name: String,
) {
    tokio::select! {
        error = std::future::poll_fn(|cx| driver.poll_close(cx)) => {
            if !error.is_h3_no_error() {
                debug!("{}: HTTP/3 connection ended: {}", name, error);
            }
        }
        _ = slots.idle_expired(idle) => {
            debug!("{}: closing idle HTTP/3 connection", name);
            quic.close(H3_NO_ERROR.into(), b"idle");
        }
    }
    slots.mark_closed();
    drop(keep);
}

/// Whether a failure to send the request means the connection is gone
fn is_connection_gone(error: &StreamError) -> bool {
    matches!(
        error,
        StreamError::ConnectionError { .. } | StreamError::RemoteClosing { .. }
    )
}

/// Send `CONNECT` on `conn` and turn the stream into a byte stream once it is accepted
async fn open(
    conn: H3Conn,
    lease: Lease,
    authority: &str,
    credentials: Option<&str>,
) -> std::result::Result<IOBufStream, OpenError> {
    let request = connect_request(authority, credentials)?;
    let mut send = conn.0;
    let mut stream = send.send_request(request).await.map_err(|e| {
        let error = anyhow!("HTTP/3 connection: {}", e);
        if is_connection_gone(&e) {
            OpenError::Broken(error)
        } else {
            OpenError::Failed(error)
        }
    })?;
    let response = stream.recv_response().await.map_err(|e| {
        let refused = matches!(
            &e,
            StreamError::RemoteTerminate {
                code: Code::H3_REQUEST_REJECTED,
                ..
            }
        );
        let error = anyhow!("CONNECT to {}: {}", authority, e);
        if refused {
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
    let (send, recv) = stream.split();
    let recv = Leased {
        recv: H3ClientRecv(recv),
        lease,
    };
    let tunnel = StreamIo::new(recv, H3ClientSend::new(send));
    Ok(make_buffered_stream(SyncIo::new(tunnel)))
}

/// The response body of a request stream: the tunnel's incoming bytes
struct H3ClientRecv(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>);

impl RecvHalf for H3ClientRecv {
    fn poll_data(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Bytes, RecvError>>> {
        match self.0.poll_recv_data(cx) {
            Poll::Ready(Ok(Some(mut data))) => {
                Poll::Ready(Some(Ok(data.copy_to_bytes(data.remaining()))))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(recv_error(e)))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_trailers(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, RecvError>> {
        self.0.poll_recv_trailers(cx).map_err(recv_error)
    }

    fn is_end_stream(&self) -> bool {
        // Not known without reading
        false
    }
}

/// The request body of a request stream: the tunnel's outgoing bytes
struct H3ClientSend {
    stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    finished: bool,
}

impl H3ClientSend {
    fn new(stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>) -> Self {
        Self {
            stream,
            finished: false,
        }
    }
}

#[async_trait::async_trait]
impl SendHalf for H3ClientSend {
    async fn send_informational(&mut self, _: Response<()>) -> Result<()> {
        Err(anyhow!("a client stream sends no responses"))
    }

    async fn send_response(&mut self, _: Response<()>, _: bool) -> Result<()> {
        Err(anyhow!("a client stream sends no responses"))
    }

    async fn send_some(&mut self, data: &mut Bytes) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let chunk = data.split_to(data.len().min(MAX_SEND_CHUNK));
        let len = chunk.len();
        self.stream.send_data(chunk).await?;
        Ok(len)
    }

    async fn finish(&mut self, trailers: Option<HeaderMap>) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(trailers) = trailers {
            self.stream.send_trailers(trailers).await?;
        }
        Ok(self.stream.finish().await?)
    }

    fn reset(&mut self) {
        if !self.finished {
            self.finished = true;
            self.stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    }
}

//! HTTP/2 listener side.
//!
//! One HTTP/2 connection is served by hyper. Every request stream becomes its own
//! [`Context`], so rules, connectors, statistics and access logs work per request:
//!
//! - `CONNECT` streams answer 200 once the connector has connected, then the stream is
//!   upgraded to a byte stream and copied with `copy_bidi` like any tunnel.
//! - Other requests are sent to the next hop with hyper's HTTP/1.1 client over the
//!   connection the connector set up, and the response is streamed back.

use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, anyhow};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::sync::{Mutex, mpsc::Sender, oneshot};
use tracing::{debug, warn};

use crate::common::auth::AuthData;
use crate::common::http_proxy::decode_basic_auth;
use crate::context::{
    Context, ContextCallback, ContextManager, ContextRef, ContextRefOps, ContextStatistics,
    Feature, IOBufStream, IOStream, make_buffered_stream,
};
use crate::io::SyncIo;
use crate::protocols::http::common::{extract_target_from_request, get_proxy_identifier};
use crate::protocols::http::context_ext::HttpContextExt;
use crate::protocols::http::{HttpMessage, HttpMethod, HttpRequest, HttpVersion};

/// The client connection preface that starts every HTTP/2 connection (RFC 9113 section 3.4)
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = BoxBody<Bytes, BoxError>;
/// The response for the client, or the status to answer with when there is none
type ResponseResult = std::result::Result<Response<ProxyBody>, StatusCode>;

/// Read the start of a cleartext connection to tell HTTP/2 prior knowledge (h2c) from
/// HTTP/1.1. Reads at most the preface and stops at the first byte that does not match.
/// The returned stream still yields every byte read here.
pub async fn sniff_preface(mut stream: Box<dyn IOStream>) -> std::io::Result<(bool, IOBufStream)> {
    use tokio::io::AsyncReadExt;
    let mut seen = Vec::with_capacity(PREFACE.len());
    let mut chunk = [0u8; PREFACE.len()];
    while seen.len() < PREFACE.len() {
        let n = stream
            .read(&mut chunk[..PREFACE.len() - seen.len()])
            .await?;
        if n == 0 {
            break;
        }
        seen.extend_from_slice(&chunk[..n]);
        if !PREFACE.starts_with(&seen) {
            break;
        }
    }
    let is_h2 = seen == PREFACE;
    Ok((
        is_h2,
        crate::io::BufferedStream::with_leftover(stream, Bytes::from(seen)),
    ))
}

/// HTTP/2 settings applied to served connections
#[derive(Debug, Clone, Default)]
pub struct ServerSettings {
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
}

/// Everything a request on this connection needs
struct ConnectionShared {
    contexts: Arc<ContextManager>,
    queue: Sender<ContextRef>,
    listener_name: String,
    source: SocketAddr,
    auth: Option<AuthData>,
    /// Bounds waiting for the next hop (upgrade hand-off, response headers); zero disables
    request_timeout: Duration,
}

/// Serve one HTTP/2 connection until the client closes it.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection<S>(
    stream: S,
    contexts: Arc<ContextManager>,
    queue: Sender<ContextRef>,
    listener_name: String,
    source: SocketAddr,
    auth: Option<AuthData>,
    settings: &ServerSettings,
    request_timeout: Duration,
) -> Result<()>
where
    S: IOStream + 'static,
{
    let shared = Arc::new(ConnectionShared {
        contexts,
        queue,
        listener_name,
        source,
        auth,
        request_timeout,
    });

    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        // Detect dead peers on idle connections
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    if let Some(n) = settings.max_concurrent_streams {
        builder.max_concurrent_streams(n);
    }
    if let Some(n) = settings.initial_window_size {
        builder.initial_stream_window_size(n);
    }

    // Set by the first request. Until then nothing bounds the connection: hyper's
    // keepalive pings start only after the HTTP/2 handshake, so a client that withholds
    // the preface or its SETTINGS would hold the connection forever.
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let service = {
        let started = started.clone();
        hyper::service::service_fn(move |req| {
            started.store(true, std::sync::atomic::Ordering::Relaxed);
            let shared = shared.clone();
            async move { Ok::<_, Infallible>(handle_request(shared, req).await) }
        })
    };
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    let first_request_deadline = async {
        if request_timeout.is_zero() {
            return std::future::pending().await;
        }
        tokio::time::sleep(request_timeout).await;
        if started.load(std::sync::atomic::Ordering::Relaxed) {
            // Requests have arrived; established connections are kept alive by pings
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        result = connection => {
            result.map_err(|e| anyhow!("HTTP/2 connection from {}: {}", source, e))
        }
        _ = first_request_deadline => Err(anyhow!(
            "HTTP/2 connection from {}: no request within {:?}",
            source,
            request_timeout
        )),
    }
}

async fn handle_request(
    shared: Arc<ConnectionShared>,
    mut req: Request<Incoming>,
) -> Response<ProxyBody> {
    if let Some(auth) = &shared.auth {
        let credentials = req
            .headers()
            .get(header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(decode_basic_auth);
        if !auth.check(&credentials).await {
            warn!(
                "HTTP/2: Client authentication failed from {}",
                shared.source
            );
            let mut resp = status_response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            resp.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"redproxy\""),
            );
            return resp;
        }
    }

    let request = match to_proxy_request(&req) {
        Ok(request) => request,
        Err(e) => {
            debug!("HTTP/2: Rejecting request from {}: {}", shared.source, e);
            return status_response(StatusCode::BAD_REQUEST);
        }
    };
    let target = match extract_target_from_request(&request) {
        Ok(target) => target,
        Err(e) => {
            debug!("HTTP/2: Bad target from {}: {}", shared.source, e);
            return status_response(StatusCode::BAD_REQUEST);
        }
    };

    let ctx = shared
        .contexts
        .create_context(shared.listener_name.clone(), shared.source)
        .await;

    if req.method() == Method::CONNECT {
        let on_upgrade = hyper::upgrade::on(&mut req);
        let (connected_tx, connected_rx) = oneshot::channel();
        let (stream_tx, stream_rx) = oneshot::channel();
        {
            let mut c = ctx.write().await;
            c.set_http_request(request)
                .set_http_protocol("h2")
                .set_target(target)
                .set_feature(Feature::TcpForward)
                .set_callback(ConnectCallback {
                    connected: Mutex::new(Some(connected_tx)),
                    stream: Mutex::new(Some(stream_rx)),
                    handoff_timeout: shared.request_timeout,
                });
        }
        if let Err(e) = ctx.enqueue(&shared.queue).await {
            warn!("HTTP/2: Failed to enqueue CONNECT: {}", e);
            return status_response(StatusCode::SERVICE_UNAVAILABLE);
        }
        match connected_rx.await {
            Ok(Ok(())) => {
                // The upgrade completes once hyper has sent this 200 response
                tokio::spawn(async move {
                    match on_upgrade.await {
                        Ok(upgraded) => {
                            let tunnel = TunnelIo::new(TokioIo::new(upgraded));
                            let stream = make_buffered_stream(SyncIo::new(tunnel));
                            let _ = stream_tx.send(stream);
                        }
                        Err(e) => debug!("HTTP/2: CONNECT upgrade failed: {}", e),
                    }
                });
                status_response(StatusCode::OK)
            }
            Ok(Err(status)) => status_response(status),
            Err(_) => status_response(StatusCode::BAD_GATEWAY),
        }
    } else {
        let (response_tx, response_rx) = oneshot::channel();
        {
            let mut c = ctx.write().await;
            c.set_http_request(request)
                .set_http_protocol("h2")
                .set_target(target)
                .set_feature(Feature::TcpForward)
                .set_callback(ForwardCallback {
                    request: Mutex::new(Some(req)),
                    response: Mutex::new(Some(response_tx)),
                    idle_timeout: shared.request_timeout,
                });
        }
        if let Err(e) = ctx.enqueue(&shared.queue).await {
            warn!("HTTP/2: Failed to enqueue request: {}", e);
            return status_response(StatusCode::SERVICE_UNAVAILABLE);
        }
        match response_rx.await {
            Ok(Ok(response)) => response,
            Ok(Err(status)) => status_response(status),
            Err(_) => status_response(StatusCode::BAD_GATEWAY),
        }
    }
}

/// The byte stream of an HTTP/2 CONNECT tunnel.
///
/// Clients commonly close their HTTP/2 connection when they are done, without ending the
/// tunnel stream first. hyper then reports a broken pipe on read, and the next flush or
/// stream end fails because the connection is gone. For a tunnel this is the same as a
/// TCP peer closing its connection, so:
/// - a broken pipe on read is EOF, and
/// - once the client has closed, failures to flush or end the stream are ignored, since
///   there is nobody left to deliver to.
///
/// Failed writes of new data are still errors: the transfer did not complete.
struct TunnelIo<T> {
    inner: T,
    client_closed: bool,
}

impl<T> TunnelIo<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            client_closed: false,
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for TunnelIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                self.client_closed = true;
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TunnelIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let closed = self.client_closed;
        match std::pin::Pin::new(&mut self.inner).poll_flush(cx) {
            std::task::Poll::Ready(Err(e)) if closed => {
                debug!("HTTP/2: tunnel flush after client closed: {}", e);
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let closed = self.client_closed;
        match std::pin::Pin::new(&mut self.inner).poll_shutdown(cx) {
            std::task::Poll::Ready(Err(e)) if closed => {
                debug!("HTTP/2: tunnel end after client closed: {}", e);
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// Status for a request that failed before the next hop produced a response
fn failure_status(error: &anyhow::Error) -> StatusCode {
    if error.to_string().contains("timed out") {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

/// CONNECT: report the connector result, then hand the upgraded stream to the context
struct ConnectCallback {
    connected: Mutex<Option<oneshot::Sender<std::result::Result<(), StatusCode>>>>,
    stream: Mutex<Option<oneshot::Receiver<IOBufStream>>>,
    handoff_timeout: Duration,
}

#[async_trait::async_trait]
impl ContextCallback for ConnectCallback {
    async fn on_connect(&self, ctx: &mut Context) {
        if let Some(tx) = self.connected.lock().await.take() {
            let _ = tx.send(Ok(()));
        }
        let Some(rx) = self.stream.lock().await.take() else {
            return;
        };
        let handoff_timeout = self.handoff_timeout;
        // Wait for the upgraded stream outside on_connect, which runs with the context
        // locked, then copy it like any tunnel
        ctx.set_io_task(Box::new(move |ctx, params| {
            Box::pin(async move {
                let stream = if handoff_timeout.is_zero() {
                    rx.await.ok()
                } else {
                    tokio::time::timeout(handoff_timeout, rx)
                        .await
                        .ok()
                        .and_then(Result::ok)
                };
                let stream =
                    stream.ok_or_else(|| anyhow!("HTTP/2 CONNECT stream was not upgraded"))?;
                ctx.write().await.set_client_stream(stream);
                crate::copy::copy_bidi(ctx, &params).await
            })
        }));
    }

    async fn on_error(&self, _ctx: &mut Context, error: anyhow::Error) {
        if let Some(tx) = self.connected.lock().await.take() {
            let _ = tx.send(Err(failure_status(&error)));
        }
    }
}

/// Other methods: send the request to the next hop with hyper's HTTP/1.1 client
struct ForwardCallback {
    request: Mutex<Option<Request<Incoming>>>,
    response: Mutex<Option<oneshot::Sender<ResponseResult>>>,
    /// Ends the exchange when neither direction moves data for this long; zero disables
    idle_timeout: Duration,
}

impl ForwardCallback {
    async fn fail(&self, status: StatusCode) {
        if let Some(tx) = self.response.lock().await.take() {
            let _ = tx.send(Err(status));
        }
    }
}

#[async_trait::async_trait]
impl ContextCallback for ForwardCallback {
    async fn on_connect(&self, ctx: &mut Context) {
        let (Some(request), Some(server)) =
            (self.request.lock().await.take(), ctx.take_server_stream())
        else {
            self.fail(StatusCode::BAD_GATEWAY).await;
            return;
        };

        let to_proxy = ctx.http_forward_proxy();
        let upstream_auth = ctx.http_proxy_auth().map(str::to_string);
        let client_ip = ctx.props().source.ip();
        let client_stat = ctx.props().client_stat.clone();
        let server_stat = ctx.props().server_stat.clone();
        let idle = self.idle_timeout;
        let upload = ByteCounter {
            stat: client_stat.clone(),
            #[cfg(feature = "metrics")]
            metric: crate::copy::io_metrics()
                .client_bytes
                .with_label_values(&[ctx.props().listener.as_str()]),
        };
        let download = ByteCounter {
            stat: server_stat.clone(),
            #[cfg(feature = "metrics")]
            metric: crate::copy::io_metrics()
                .server_bytes
                .with_label_values(&[ctx.props().connector.as_deref().unwrap_or("")]),
        };
        let request = upstream_request(
            request,
            to_proxy,
            upstream_auth.as_deref(),
            client_ip,
            upload,
        );

        let Some(response_tx) = self.response.lock().await.take() else {
            return;
        };

        // Everything that waits on the network runs in the io task, after on_connect has
        // returned and released the context lock: otherwise a long upload would keep the
        // context locked and forced shutdown could not cancel it.
        ctx.set_io_task(Box::new(move |_ctx, _params| {
            Box::pin(async move {
                let (mut sender, connection) =
                    match hyper::client::conn::http1::handshake(TokioIo::new(server)).await {
                        Ok(parts) => parts,
                        Err(e) => {
                            let _ = response_tx.send(Err(StatusCode::BAD_GATEWAY));
                            return Err(anyhow!("HTTP/1.1 handshake: {}", e));
                        }
                    };
                // Drives the upstream connection until the response body has been
                // forwarded. Aborted when dropped, so cancelling the context (which drops
                // this task) also stops the upstream transfer.
                let driver = AbortOnDrop(tokio::spawn(connection));

                // The idle clock starts now; uploading the request body or receiving the
                // response keeps the exchange alive, so long transfers are not cut off
                // while data flows.
                client_stat.mark_active();
                server_stat.mark_active();
                let result = tokio::select! {
                    _ = idle_expired(client_stat.clone(), server_stat.clone(), idle) => {
                        Err(anyhow!("timed out waiting for the response"))
                    }
                    result = sender.send_request(request) => result.map_err(anyhow::Error::from),
                };
                drop(sender);

                let response = match result {
                    Ok(response) => response,
                    Err(e) => {
                        let _ = response_tx.send(Err(failure_status(&e)));
                        return Err(e);
                    }
                };
                let _ = response_tx.send(Ok(downstream_response(response, download)));

                tokio::select! {
                    result = driver => match result {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => Err(anyhow!("upstream connection: {}", e)),
                        Err(e) => Err(anyhow!("upstream connection task: {}", e)),
                    },
                    _ = idle_expired(client_stat, server_stat, idle) => {
                        Err(anyhow!("idle timeout while forwarding the response"))
                    }
                }
            })
        }));
    }

    async fn on_error(&self, _ctx: &mut Context, error: anyhow::Error) {
        self.fail(failure_status(&error)).await;
    }
}

/// Aborts the task when dropped, tying its lifetime to the owner
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> std::future::Future for AbortOnDrop<T> {
    type Output = std::result::Result<T, tokio::task::JoinError>;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

/// Resolves once neither direction has moved data for `idle`; never when `idle` is zero
async fn idle_expired(
    client: Arc<ContextStatistics>,
    server: Arc<ContextStatistics>,
    idle: Duration,
) {
    if idle.is_zero() {
        return std::future::pending().await;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        if client.is_timeout(idle) && server.is_timeout(idle) {
            return;
        }
    }
}

/// Where forwarded body bytes are counted: the context statistics (which also track
/// activity for the idle timeout) and the Prometheus byte counters
struct ByteCounter {
    stat: Arc<ContextStatistics>,
    #[cfg(feature = "metrics")]
    metric: prometheus::IntCounter,
}

impl ByteCounter {
    fn record(&self, bytes: usize) {
        self.stat.incr_sent_bytes(bytes);
        #[cfg(feature = "metrics")]
        self.metric.inc_by(bytes as u64);
    }
}

/// Hop-by-hop and HTTP/1.1 connection headers that must not cross between versions
const CONNECTION_HEADERS: &[header::HeaderName] = &[
    header::CONNECTION,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::TE,
    header::TRAILER,
    header::PROXY_AUTHORIZATION,
    header::PROXY_AUTHENTICATE,
];

fn strip_connection_headers(headers: &mut HeaderMap) {
    // Headers named in Connection are hop-by-hop too
    let named: Vec<header::HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| header::HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named.iter().chain(CONNECTION_HEADERS) {
        headers.remove(name);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

/// Build the HTTP/1.1 request for the next hop from the HTTP/2 request
fn upstream_request(
    request: Request<Incoming>,
    to_proxy: bool,
    upstream_auth: Option<&str>,
    client_ip: std::net::IpAddr,
    upload: ByteCounter,
) -> Request<ProxyBody> {
    let (mut parts, body) = request.into_parts();
    strip_connection_headers(&mut parts.headers);

    // HTTP/2 may split cookies over several fields; HTTP/1.1 needs one field joined with
    // "; " (RFC 9113 section 8.2.3)
    let cookies: Vec<String> = parts
        .headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    if cookies.len() > 1
        && let Ok(joined) = HeaderValue::from_str(&cookies.join("; "))
    {
        parts.headers.insert(header::COOKIE, joined);
    }

    // The body is sent as soon as the client provides it, so the next hop must not wait
    // to send 100 Continue. (hyper cannot send 1xx responses on the HTTP/2 side, so a
    // client expecting 100 proceeds after its own wait, as RFC 9110 section 10.1.1 allows.)
    parts.headers.remove(header::EXPECT);

    if let Some(authority) = parts.uri.authority().map(|a| a.to_string())
        && let Ok(host) = HeaderValue::from_str(&authority)
    {
        parts.headers.insert(header::HOST, host);
    }
    if to_proxy {
        // An upstream proxy needs the absolute URI, and our credentials
        if let Some((user, pass)) = upstream_auth.and_then(|c| c.split_once(':')) {
            use base64::Engine;
            let token =
                base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass));
            if let Ok(value) = HeaderValue::from_str(&format!("Basic {}", token)) {
                parts.headers.insert(header::PROXY_AUTHORIZATION, value);
            }
        }
    } else if let Some(path) = parts.uri.path_and_query().cloned() {
        // The origin gets origin-form (RFC 9112 section 3.2.1)
        parts.uri = path
            .as_str()
            .parse()
            .unwrap_or_else(|_| http::Uri::from_static("/"));
    }

    append_header(
        &mut parts.headers,
        header::VIA,
        &format!("2.0 {}", get_proxy_identifier()),
    );
    append_header(
        &mut parts.headers,
        header::HeaderName::from_static("x-forwarded-for"),
        &client_ip.to_string(),
    );
    parts.version = http::Version::HTTP_11;
    Request::from_parts(parts, counted(body, upload))
}

/// Build the HTTP/2 response for the client from the next hop's response
fn downstream_response(response: Response<Incoming>, download: ByteCounter) -> Response<ProxyBody> {
    let (mut parts, body) = response.into_parts();
    strip_connection_headers(&mut parts.headers);
    parts.version = http::Version::HTTP_2;
    Response::from_parts(parts, counted(body, download))
}

/// Add a value to a comma-separated header, keeping earlier entries
fn append_header(headers: &mut HeaderMap, name: header::HeaderName, value: &str) {
    let combined = match headers.get(&name).and_then(|v| v.to_str().ok()) {
        Some(existing) => format!("{}, {}", existing, value),
        None => value.to_string(),
    };
    if let Ok(v) = HeaderValue::from_str(&combined) {
        headers.insert(name, v);
    }
}

/// Count forwarded body bytes as they pass
fn counted(body: Incoming, counter: ByteCounter) -> ProxyBody {
    body.map_frame(move |frame| {
        if let Some(data) = frame.data_ref() {
            counter.record(data.len());
        }
        frame
    })
    .map_err(|e| Box::new(e) as BoxError)
    .boxed()
}

fn status_response(status: StatusCode) -> Response<ProxyBody> {
    let mut response = Response::new(
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    response
}

/// Describe the HTTP/2 request in the form rules, logs and target parsing use
fn to_proxy_request(req: &Request<Incoming>) -> Result<HttpRequest> {
    let method = match *req.method() {
        Method::CONNECT => HttpMethod::Connect,
        Method::GET => HttpMethod::Get,
        Method::POST => HttpMethod::Post,
        Method::PUT => HttpMethod::Put,
        Method::DELETE => HttpMethod::Delete,
        Method::HEAD => HttpMethod::Head,
        Method::OPTIONS => HttpMethod::Options,
        Method::PATCH => HttpMethod::Patch,
        Method::TRACE => HttpMethod::Trace,
        ref other => HttpMethod::Other(other.to_string()),
    };
    let authority = req
        .uri()
        .authority()
        .ok_or_else(|| anyhow!("request has no :authority"))?
        .to_string();
    let uri = if method == HttpMethod::Connect {
        authority.clone()
    } else {
        match req.uri().scheme_str() {
            Some("http") => req.uri().to_string(),
            Some(other) => return Err(anyhow!("unsupported scheme '{}' for forwarding", other)),
            None => return Err(anyhow!("request has no :scheme")),
        }
    };

    let mut request = HttpRequest::new(method, uri, HttpVersion::Http2);
    request.add_header("Host".to_string(), authority);
    for (name, value) in req.headers() {
        if name == header::HOST {
            continue;
        }
        if let Ok(value) = value.to_str() {
            request.add_header(name.as_str().to_string(), value.to_string());
        }
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    /// Stream whose reads and flushes fail with the given errors
    struct Failing {
        read: Option<std::io::ErrorKind>,
        flush: Option<std::io::ErrorKind>,
        write: Option<std::io::ErrorKind>,
    }

    impl AsyncRead for Failing {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(match self.read {
                Some(kind) => Err(kind.into()),
                None => Ok(()),
            })
        }
    }

    impl AsyncWrite for Failing {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(match self.write {
                Some(kind) => Err(kind.into()),
                None => Ok(buf.len()),
            })
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(match self.flush {
                Some(kind) => Err(kind.into()),
                None => Ok(()),
            })
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, Other};

    #[tokio::test]
    async fn abort_on_drop_stops_the_task() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let guard = AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(());
        }));
        drop(guard);
        // The sender is dropped without sending once the task is aborted
        assert!(rx.await.is_err());
    }

    #[tokio::test]
    async fn broken_pipe_on_read_is_eof_and_later_flush_errors_are_ignored() {
        let mut io = TunnelIo::new(Failing {
            read: Some(BrokenPipe),
            flush: Some(Other),
            write: None,
        });
        let mut buf = [0u8; 8];
        assert_eq!(io.read(&mut buf).await.unwrap(), 0);
        io.flush().await.unwrap();
        io.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn flush_errors_before_the_client_closed_are_reported() {
        let mut io = TunnelIo::new(Failing {
            read: None,
            flush: Some(Other),
            write: None,
        });
        assert!(io.flush().await.is_err());
        assert!(io.shutdown().await.is_err());
    }

    #[tokio::test]
    async fn other_read_errors_and_write_errors_are_reported() {
        let mut io = TunnelIo::new(Failing {
            read: Some(ConnectionReset),
            flush: None,
            write: Some(BrokenPipe),
        });
        let mut buf = [0u8; 8];
        assert!(io.read(&mut buf).await.is_err());
        assert!(io.write(b"x").await.is_err());
    }
}

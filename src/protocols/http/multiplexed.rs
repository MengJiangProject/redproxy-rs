//! Request lifecycle for multiplexed HTTP listeners (HTTP/2 and HTTP/3).
//!
//! Every request stream becomes its own [`Context`], so rules, connectors, statistics
//! and access logs work per request. The protocol adapters only provide the stream
//! halves ([`RecvHalf`], [`SendHalf`]); everything here is shared:
//!
//! - `CONNECT` answers 200 once the connector has connected, then the stream becomes a
//!   byte stream copied with `copy_bidi`.
//! - Other requests are sent to the next hop as HTTP/1.1 over the connection the
//!   connector set up, with hyper's HTTP/1.1 client; 1xx responses (100 Continue) are
//!   relayed, and the response is streamed back.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, anyhow};
use http::{HeaderValue, Method, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::sync::{Mutex, mpsc::Sender};
use tracing::{debug, warn};

use crate::common::auth::AuthData;
use crate::common::http_proxy::decode_basic_auth;
use crate::context::{
    Context, ContextCallback, ContextManager, ContextRef, ContextRefOps, ContextStatistics,
    Feature, IOBufStream, make_buffered_stream,
};
use crate::io::SyncIo;
use crate::protocols::http::common::LoopDetectConfig;
use crate::protocols::http::common::extract_target_from_request;
use crate::protocols::http::context_ext::HttpContextExt;
use crate::protocols::http::forward::{
    Hop, NextHop, WireOptions, check_via_loop, prepare_request, prepare_response,
};
use crate::protocols::http::stream::{RecvBody, RecvHalf, SendHalf, StreamIo, send_status};
use crate::protocols::http::{HttpMessage, HttpMethod, HttpRequest, HttpVersion};

/// What every request on one connection needs
pub struct ListenerShared {
    pub contexts: Arc<ContextManager>,
    pub queue: Sender<ContextRef>,
    pub listener_name: String,
    pub source: SocketAddr,
    pub auth: Option<AuthData>,
    pub loop_detect: LoopDetectConfig,
    /// Ends an exchange when neither direction moves data for this long; zero disables
    pub idle_timeout: Duration,
    /// HTTP/2 or HTTP/3
    pub version: HttpVersion,
}

impl ListenerShared {
    fn protocol_id(&self) -> &'static str {
        match self.version {
            HttpVersion::Http3 => "h3",
            _ => "h2",
        }
    }

    /// Version token for Via (RFC 9110 section 7.6.3)
    fn via_version(&self) -> &'static str {
        match self.version {
            HttpVersion::Http3 => "3",
            _ => "2",
        }
    }
}

fn status_head(status: StatusCode) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    response
}

/// Status for a request that failed before the next hop produced a response
fn failure_status(error: &anyhow::Error) -> StatusCode {
    if error.to_string().contains("timed out") {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    }
}

/// Handle one request stream: check it, create its context and queue it for the rules.
/// Returns once the request is queued; the context's callbacks take it from there.
pub async fn handle_stream<R: RecvHalf, S: SendHalf>(
    shared: Arc<ListenerShared>,
    head: http::request::Parts,
    recv: R,
    mut send: S,
) {
    if let Some(auth) = &shared.auth {
        let credentials = head
            .headers
            .get(header::PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(decode_basic_auth);
        if !auth.check(&credentials).await {
            warn!(
                "{}: Client authentication failed from {}",
                shared.protocol_id(),
                shared.source
            );
            let mut response = status_head(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            response.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"redproxy\""),
            );
            let _ = send_status(&mut send, response).await;
            return;
        }
    }

    if let Err(e) = check_via_loop(&head, &shared.loop_detect) {
        warn!(
            "{}: Rejecting request from {}: {}",
            shared.protocol_id(),
            shared.source,
            e
        );
        let _ = send_status(&mut send, status_head(StatusCode::LOOP_DETECTED)).await;
        return;
    }

    let request = match to_proxy_request(&head, shared.version) {
        Ok(request) => request,
        Err(e) => {
            debug!(
                "{}: Rejecting request from {}: {}",
                shared.protocol_id(),
                shared.source,
                e
            );
            let _ = send_status(&mut send, status_head(StatusCode::BAD_REQUEST)).await;
            return;
        }
    };
    let target = match extract_target_from_request(&request) {
        Ok(target) => target,
        Err(e) => {
            debug!(
                "{}: Bad target from {}: {}",
                shared.protocol_id(),
                shared.source,
                e
            );
            let _ = send_status(&mut send, status_head(StatusCode::BAD_REQUEST)).await;
            return;
        }
    };

    let ctx = shared
        .contexts
        .create_context(shared.listener_name.clone(), shared.source)
        .await;
    {
        let mut c = ctx.write().await;
        c.set_http_request(request)
            .set_http_protocol(shared.protocol_id())
            .set_target(target)
            .set_feature(Feature::TcpForward)
            .set_callback(StreamCallback {
                stream: Mutex::new(Some((head, recv, send))),
                idle_timeout: shared.idle_timeout,
                via_version: shared.via_version(),
            });
    }
    if let Err(e) = ctx.enqueue(&shared.queue).await {
        // Dropping the context drops the stream halves, which resets the stream
        warn!("{}: Failed to enqueue request: {}", shared.protocol_id(), e);
    }
}

/// Holds the stream halves until the connector has connected or failed.
/// If neither happens, dropping the halves resets the stream.
struct StreamCallback<R, S> {
    stream: Mutex<Option<(http::request::Parts, R, S)>>,
    idle_timeout: Duration,
    via_version: &'static str,
}

#[async_trait::async_trait]
impl<R: RecvHalf, S: SendHalf> ContextCallback for StreamCallback<R, S> {
    async fn on_connect(&self, ctx: &mut Context) {
        let Some((head, recv, send)) = self.stream.lock().await.take() else {
            return;
        };
        // on_connect runs with the context locked: everything that waits on the network
        // happens in the io task, after the lock is released.
        if head.method == Method::CONNECT {
            ctx.set_io_task(Box::new(move |ctx, params| {
                Box::pin(async move {
                    let mut send = send;
                    send.send_response(status_head(StatusCode::OK), false)
                        .await?;
                    let tunnel = StreamIo::new(recv, send);
                    ctx.write()
                        .await
                        .set_client_stream(make_buffered_stream(SyncIo::new(tunnel)));
                    crate::copy::copy_bidi(ctx, &params).await
                })
            }));
            return;
        }

        let Some(server) = ctx.take_server_stream() else {
            let mut send = send;
            tokio::spawn(async move {
                let _ = send_status(&mut send, status_head(StatusCode::BAD_GATEWAY)).await;
            });
            return;
        };
        let exchange = Exchange {
            next: if ctx.http_forward_proxy() {
                Next::Proxy(ctx.http_proxy_auth().map(str::to_string))
            } else {
                Next::Origin
            },
            client_ip: ctx.props().source.ip(),
            via_version: self.via_version,
            idle_timeout: self.idle_timeout,
            upload: ByteCounter::client(ctx),
            download: ByteCounter::server(ctx),
        };
        ctx.set_io_task(Box::new(move |_ctx, _params| {
            Box::pin(exchange.run(head, recv, send, server))
        }));
    }

    async fn on_error(&self, _ctx: &mut Context, error: anyhow::Error) {
        if let Some((_, _, mut send)) = self.stream.lock().await.take() {
            let status = failure_status(&error);
            // Do not hold the context lock while sending
            tokio::spawn(async move {
                let _ = send_status(&mut send, status_head(status)).await;
            });
        }
    }
}

enum Next {
    Origin,
    Proxy(Option<String>),
}

/// One request forwarded to the next hop as HTTP/1.1
struct Exchange {
    next: Next,
    client_ip: std::net::IpAddr,
    via_version: &'static str,
    idle_timeout: Duration,
    upload: ByteCounter,
    download: ByteCounter,
}

impl Exchange {
    async fn run<R: RecvHalf, S: SendHalf>(
        self,
        mut head: http::request::Parts,
        recv: R,
        mut send: S,
        server: IOBufStream,
    ) -> Result<()> {
        let next = match &self.next {
            Next::Origin => NextHop::Origin,
            Next::Proxy(credentials) => NextHop::Proxy {
                credentials: credentials.as_deref(),
            },
        };
        let hop = Hop {
            next,
            client_ip: self.client_ip,
            received_version: self.via_version,
        };
        prepare_request(&mut head, &hop, WireOptions::REFRAMED);
        head.version = http::Version::HTTP_11;
        // A body without a known length must be sent chunked. Without this header hyper
        // picks the framing from the method and sends GET, HEAD and CONNECT bodies as
        // empty.
        //
        // Announced trailers can only follow a chunked body, so a known length gives way
        // to chunked framing then.
        if !recv.is_end_stream() && head.headers.contains_key(header::TRAILER) {
            head.headers.remove(header::CONTENT_LENGTH);
        }
        if !recv.is_end_stream() && !head.headers.contains_key(header::CONTENT_LENGTH) {
            head.headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }

        let client_stat = self.upload.stat.clone();
        let server_stat = self.download.stat.clone();
        let upload = self.upload;
        let body = RecvBody::new(recv)
            .map_frame(move |frame| {
                if let Some(data) = frame.data_ref() {
                    upload.record(data.len());
                }
                frame
            })
            .boxed_unsync();
        let mut request = http::Request::from_parts(head, body);

        // Relay 1xx responses (100 Continue) from the next hop to the client
        let (info_tx, mut info_rx) = tokio::sync::mpsc::unbounded_channel();
        hyper::ext::on_informational(&mut request, move |response| {
            let mut head = status_head(response.status());
            *head.headers_mut() = response.headers().clone();
            let _ = info_tx.send(head);
        });

        let (mut sender, connection) =
            match hyper::client::conn::http1::handshake(TokioIo::new(server)).await {
                Ok(parts) => parts,
                Err(e) => {
                    let _ = send_status(&mut send, status_head(StatusCode::BAD_GATEWAY)).await;
                    return Err(anyhow!("HTTP/1.1 handshake: {}", e));
                }
            };
        // Drives the upstream connection. Aborted when dropped, so cancelling the context
        // (which drops this task) also stops the upstream transfer.
        let driver = AbortOnDrop(tokio::spawn(connection));

        // The idle clock starts now; uploading the body or receiving the response keeps
        // the exchange alive, so long transfers are not cut off while data flows.
        client_stat.mark_active();
        server_stat.mark_active();
        let idle = self.idle_timeout;

        let response = {
            let response = sender.send_request(request);
            tokio::pin!(response);
            loop {
                tokio::select! {
                    result = &mut response => break result.map_err(anyhow::Error::from),
                    Some(info) = info_rx.recv() => {
                        if let Err(e) = send.send_informational(info).await {
                            debug!("Could not relay an informational response: {}", e);
                        }
                    }
                    _ = idle_expired(client_stat.clone(), server_stat.clone(), idle) => {
                        break Err(anyhow!("timed out waiting for the response"));
                    }
                }
            }
        };
        drop(sender);
        let response = match response {
            Ok(response) => response,
            Err(e) => {
                let _ = send_status(&mut send, status_head(failure_status(&e))).await;
                return Err(e);
            }
        };

        let (mut parts, mut body) = response.into_parts();
        let status = parts.status.as_u16();
        prepare_response(&mut parts, status, WireOptions::REFRAMED);
        let mut head = Response::new(());
        *head.status_mut() = parts.status;
        *head.headers_mut() = parts.headers;
        let empty = http_body::Body::is_end_stream(&body);
        send.send_response(head, empty).await?;
        if empty {
            return finish_upload(driver, client_stat, server_stat, idle).await;
        }

        loop {
            let frame = tokio::select! {
                frame = body.frame() => frame,
                _ = idle_expired(client_stat.clone(), server_stat.clone(), idle) => {
                    send.reset();
                    return Err(anyhow!("idle timeout while forwarding the response"));
                }
            };
            match frame {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(mut data) => {
                        // Each part the client accepts counts as activity, so a slow but
                        // reading client is not cut off; one that stops reading is.
                        while !data.is_empty() {
                            let sent = tokio::select! {
                                result = send.send_some(&mut data) => Some(result),
                                _ = idle_expired(client_stat.clone(), server_stat.clone(), idle) => None,
                            };
                            match sent {
                                Some(Ok(n)) => self.download.record(n),
                                Some(Err(e)) => {
                                    send.reset();
                                    return Err(e);
                                }
                                None => {
                                    send.reset();
                                    return Err(anyhow!(
                                        "idle timeout: the client stopped reading"
                                    ));
                                }
                            }
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            send.finish(Some(trailers)).await?;
                            return finish_upload(driver, client_stat, server_stat, idle).await;
                        }
                    }
                },
                Some(Err(e)) => {
                    send.reset();
                    return Err(anyhow!("upstream response body: {}", e));
                }
                None => {
                    send.finish(None).await?;
                    return finish_upload(driver, client_stat, server_stat, idle).await;
                }
            }
        }
    }
}

/// After the response is complete, keep driving the upstream connection until it is done,
/// which includes the rest of the request body: a server may answer before it has read
/// the whole upload. Bounded by the idle timeout (and by cancellation, which drops this).
async fn finish_upload(
    driver: AbortOnDrop<std::result::Result<(), hyper::Error>>,
    client_stat: Arc<ContextStatistics>,
    server_stat: Arc<ContextStatistics>,
    idle: Duration,
) -> Result<()> {
    tokio::select! {
        result = driver => {
            // The client already has the complete response; a failure now only affects
            // the rest of the upload
            if let Ok(Err(e)) = result {
                debug!("upstream connection after the response: {}", e);
            }
        }
        _ = idle_expired(client_stat, server_stat, idle) => {
            debug!("upstream connection idle after the response; closing it");
        }
    }
    Ok(())
}

/// Aborts the task when dropped, tying its lifetime to the owner
pub(crate) struct AbortOnDrop<T>(pub tokio::task::JoinHandle<T>);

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
#[derive(Clone)]
struct ByteCounter {
    stat: Arc<ContextStatistics>,
    #[cfg(feature = "metrics")]
    metric: prometheus::IntCounter,
}

impl ByteCounter {
    /// Bytes from the client, labelled by listener like the HTTP/1.1 path
    fn client(ctx: &Context) -> Self {
        Self {
            stat: ctx.props().client_stat.clone(),
            #[cfg(feature = "metrics")]
            metric: crate::copy::io_metrics()
                .client_bytes
                .with_label_values(&[ctx.props().listener.as_str()]),
        }
    }

    /// Bytes from the server, labelled by connector
    fn server(ctx: &Context) -> Self {
        Self {
            stat: ctx.props().server_stat.clone(),
            #[cfg(feature = "metrics")]
            metric: crate::copy::io_metrics()
                .server_bytes
                .with_label_values(&[ctx.props().connector.as_deref().unwrap_or("")]),
        }
    }

    fn record(&self, bytes: usize) {
        self.stat.incr_sent_bytes(bytes);
        #[cfg(feature = "metrics")]
        self.metric.inc_by(bytes as u64);
    }
}

/// Describe the request in the form rules, logs and target parsing use
fn to_proxy_request(head: &http::request::Parts, version: HttpVersion) -> Result<HttpRequest> {
    let method = match head.method {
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
    let authority = head
        .uri
        .authority()
        .ok_or_else(|| anyhow!("request has no :authority"))?
        .to_string();
    let uri = if method == HttpMethod::Connect {
        authority.clone()
    } else {
        match head.uri.scheme_str() {
            Some("http") => head.uri.to_string(),
            Some(other) => return Err(anyhow!("unsupported scheme '{}' for forwarding", other)),
            None => return Err(anyhow!("request has no :scheme")),
        }
    };

    let mut request = HttpRequest::new(method, uri, version);
    request.add_header("Host".to_string(), authority);
    for (name, value) in &head.headers {
        if name == header::HOST {
            continue;
        }
        if let Ok(value) = value.to_str() {
            request.add_header(name.as_str().to_string(), value.to_string());
        }
    }
    Ok(request)
}

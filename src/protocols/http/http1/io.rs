use super::handler::{
    expects_100_continue, prepare_client_response, read_response, send_response, should_keep_alive,
};
#[cfg(feature = "metrics")]
use crate::copy::io_metrics;
use crate::{
    config::IoParams,
    context::{ContextRef, ContextState, ContextStatistics, IOBufStream},
    protocols::http::{HttpMessage, HttpMethod, HttpRequest, HttpResponse, HttpVersion},
};
use anyhow::{Result, anyhow, bail};
use bytes::BytesMut;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// Pair of streams for HTTP body forwarding  
pub type StreamPair = (IOBufStream, IOBufStream);

/// Statistics and metrics context for HTTP operations
#[derive(Clone)]
pub struct StatsContext {
    pub stat: Arc<ContextStatistics>,
    #[cfg(feature = "metrics")]
    pub counter: prometheus::core::GenericCounter<prometheus::core::AtomicU64>,
}

impl Default for StatsContext {
    fn default() -> Self {
        Self {
            stat: Arc::new(ContextStatistics::default()),
            #[cfg(feature = "metrics")]
            counter: prometheus::core::GenericCounter::new("dummy", "dummy").unwrap(),
        }
    }
}

impl StatsContext {
    pub fn new(
        stat: Arc<ContextStatistics>,
        #[cfg(feature = "metrics")] counter: prometheus::core::GenericCounter<
            prometheus::core::AtomicU64,
        >,
    ) -> Self {
        Self {
            stat,
            #[cfg(feature = "metrics")]
            counter,
        }
    }

    pub fn record_bytes(&self, bytes: usize) {
        self.stat.incr_sent_bytes(bytes);
        #[cfg(feature = "metrics")]
        self.counter.inc_by(bytes as u64);
    }
}

/// Forward HTTP body using BufferedStream API
async fn forward_http_body(
    streams: StreamPair,
    http_message: &impl HttpMessage,
    params: &IoParams,
    stats: &StatsContext,
    idle_timeout: Duration,
    cancellation_token: &tokio_util::sync::CancellationToken,
) -> Result<StreamPair> {
    if let Some(content_length_str) = http_message.get_header("Content-Length") {
        let content_length: usize = content_length_str
            .parse()
            .map_err(|e| anyhow!("Invalid Content-Length '{}': {}", content_length_str, e))?;

        if content_length > 0 {
            debug!(
                "HTTP/1.1: Forwarding body with Content-Length: {}",
                content_length
            );
            forward_content_length_body(
                streams,
                content_length,
                params,
                stats,
                idle_timeout,
                cancellation_token,
            )
            .await
        } else {
            // No body to forward
            debug!("HTTP/1.1: Content-Length is 0, no body to forward");
            Ok(streams)
        }
    } else if let Some(transfer_encoding) = http_message.combined_header("Transfer-Encoding") {
        debug!(
            "HTTP/1.1: Forwarding body with Transfer-Encoding: {}",
            transfer_encoding
        );
        if transfer_encoding.to_lowercase().contains("chunked") {
            // Chunked: requires parsing - use manual approach
            forward_chunked_body(streams, params, stats, idle_timeout, cancellation_token).await
        } else {
            // Unknown transfer encoding
            Ok(streams)
        }
    } else {
        // No body transfer needed
        debug!("HTTP/1.1: No Content-Length or Transfer-Encoding, no body to forward");
        Ok(streams)
    }
}

/// Forward body with known Content-Length using BufferedStream copy operation
async fn forward_content_length_body(
    streams: StreamPair,
    content_length: usize,
    params: &IoParams,
    stats: &StatsContext,
    idle_timeout: Duration,
    cancellation_token: &tokio_util::sync::CancellationToken,
) -> Result<StreamPair> {
    debug!(
        "HTTP/1.1: Forwarding Content-Length body: {} bytes",
        content_length
    );
    let stats = stats.clone();
    // Use BufferedStream copy operation with size limit and real-time stats
    let (src_stream, dst_stream) = streams;
    let (bytes_copied, src_stream, dst_stream) = src_stream
        .copy_to(dst_stream)
        .max_bytes(content_length)
        .with_io_params(params)
        .idle_timeout(idle_timeout)
        .cancellation_token(cancellation_token.clone())
        .with_stats({
            move |bytes| {
                stats.record_bytes(bytes);
            }
        })
        .execute()
        .await?;

    if bytes_copied != content_length as u64 {
        bail!(
            "HTTP/1.1: Content-Length mismatch: expected {}, copied {}",
            content_length,
            bytes_copied
        );
    }

    debug!(
        "HTTP/1.1: Successfully forwarded Content-Length body: {} bytes",
        bytes_copied
    );

    Ok((src_stream, dst_stream))
}

/// Run a write or flush to the destination, bounded by the idle timeout and cancellation.
/// A peer that stops reading would otherwise block the forwarding task forever.
async fn write_bounded<F>(
    op: F,
    idle_timeout: Duration,
    cancellation_token: &CancellationToken,
) -> Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    let op = async {
        if idle_timeout.is_zero() {
            op.await.map_err(anyhow::Error::from)
        } else {
            match tokio::time::timeout(idle_timeout, op).await {
                Ok(result) => result.map_err(anyhow::Error::from),
                Err(_) => Err(anyhow!("Idle timeout while writing chunked body")),
            }
        }
    };
    tokio::select! {
        biased;
        _ = cancellation_token.cancelled() => bail!("Operation cancelled during chunked transfer"),
        result = op => result,
    }
}

/// Longest chunk-size or trailer line accepted
const MAX_CHUNK_LINE: usize = 8 * 1024;

/// Read one line (including its `\n`), checking the idle timeout and cancellation while waiting.
///
/// `read_until` appends whatever it has read to `line` before it is cancelled by `select!`,
/// and `line` lives across the periodic timeout checks, so a line that arrives in several
/// packets is never lost.
async fn read_line_bounded(
    src: &mut IOBufStream,
    interval: &mut tokio::time::Interval,
    stats: &StatsContext,
    idle_timeout: Duration,
    cancellation_token: &CancellationToken,
) -> Result<String> {
    let mut line = Vec::new();
    loop {
        // Read at most one byte past the limit, so an over-long line is detected as it
        // arrives instead of after it has been buffered in full.
        let mut limited = (&mut *src).take((MAX_CHUNK_LINE + 1 - line.len()) as u64);
        tokio::select! {
            biased;
            _ = cancellation_token.cancelled() => {
                bail!("Operation cancelled during chunked transfer");
            }
            result = limited.read_until(b'\n', &mut line) => {
                if result? == 0 {
                    bail!("Unexpected end of stream in chunked body");
                }
                if line.len() > MAX_CHUNK_LINE {
                    bail!("Chunk line longer than {} bytes", MAX_CHUNK_LINE);
                }
                if line.ends_with(b"\n") {
                    break;
                }
            }
            _ = interval.tick(), if !idle_timeout.is_zero() => {
                if stats.stat.is_timeout(idle_timeout) {
                    bail!("Idle timeout during chunked transfer");
                }
            }
        }
    }
    String::from_utf8(line).map_err(|_| anyhow!("Chunk line is not valid UTF-8"))
}

/// Forward chunked transfer encoding body (requires manual parsing)
/// Returns an error that should cause connection termination
async fn forward_chunked_body(
    streams: StreamPair,
    params: &IoParams,
    stats: &StatsContext,
    idle_timeout: Duration,
    cancellation_token: &tokio_util::sync::CancellationToken,
) -> Result<StreamPair> {
    let (mut src_stream, mut dst_stream) = streams;
    let mut buffer = BytesMut::with_capacity(params.buffer_size);
    buffer.resize(params.buffer_size, 0);
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    // The body starts now. Without this, time spent in the other direction (for example a
    // long upload before this response) would count as inactivity of this direction.
    stats.stat.mark_active();

    loop {
        let chunk_size_line = read_line_bounded(
            &mut src_stream,
            &mut interval,
            stats,
            idle_timeout,
            cancellation_token,
        )
        .await?;

        let chunk_size_str = chunk_size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();

        let chunk_size = usize::from_str_radix(chunk_size_str, 16).map_err(|e| {
            anyhow!(
                "HTTP/1.1: Failed to parse chunk size '{}': {}",
                chunk_size_str,
                e
            )
        })?;
        // The chunk data is followed by CRLF; reject sizes where that does not fit
        let chunk_with_crlf = chunk_size
            .checked_add(2)
            .ok_or_else(|| anyhow!("HTTP/1.1: Chunk size '{}' is too large", chunk_size_str))?;

        // Forward the size line only after it has been validated
        write_bounded(
            dst_stream.write_all(chunk_size_line.as_bytes()),
            idle_timeout,
            cancellation_token,
        )
        .await?;
        stats.record_bytes(chunk_size_line.len());

        if chunk_size == 0 {
            // Read trailing headers
            loop {
                let trailer_line = read_line_bounded(
                    &mut src_stream,
                    &mut interval,
                    stats,
                    idle_timeout,
                    cancellation_token,
                )
                .await?;
                write_bounded(
                    dst_stream.write_all(trailer_line.as_bytes()),
                    idle_timeout,
                    cancellation_token,
                )
                .await?;

                // Update stats for trailer
                stats.record_bytes(trailer_line.len());

                if trailer_line.trim().is_empty() {
                    break;
                }
            }
            break;
        }

        // Forward chunk data + CRLF with real-time stats
        let mut remaining = chunk_with_crlf;

        while remaining > 0 {
            let to_read = buffer.len().min(remaining);
            let bytes_read = tokio::select! {
                biased;
                _ = cancellation_token.cancelled() => {
                    bail!("Operation cancelled during chunk transfer");
                }
                result = src_stream.read(&mut buffer[..to_read]) => result?,
                _ = interval.tick(), if !idle_timeout.is_zero() => {
                    if stats.stat.is_timeout(idle_timeout) {
                        bail!("Idle timeout during chunk transfer");
                    }
                    continue;
                }
            };

            if bytes_read == 0 {
                bail!("Unexpected end of stream while reading chunk");
            }

            write_bounded(
                dst_stream.write_all(&buffer[..bytes_read]),
                idle_timeout,
                cancellation_token,
            )
            .await?;
            remaining -= bytes_read;

            // Update statistics in real-time
            stats.record_bytes(bytes_read);
        }

        // Deliver each chunk as soon as it is complete. Without this, small chunks
        // (e.g. server-sent events) sit in the write buffer until the body ends.
        write_bounded(dst_stream.flush(), idle_timeout, cancellation_token).await?;
    }

    write_bounded(dst_stream.flush(), idle_timeout, cancellation_token).await?;

    debug!("HTTP/1.1: Forwarded body with chunked encoding");

    Ok((src_stream, dst_stream))
}

/// How the body of a response is delimited (RFC 9112 section 6.3)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseBodyFraming {
    /// The response has no body (HEAD, 1xx, 204, 304, or Content-Length: 0)
    None,
    /// The body is exactly this many bytes
    Length(usize),
    /// The body uses chunked transfer coding
    Chunked,
    /// The body ends when the server closes the connection
    UntilClose,
}

/// Decide how the response body is delimited, based on the request method and
/// the response status and headers.
pub fn response_body_framing(
    request: &HttpRequest,
    response: &HttpResponse,
) -> Result<ResponseBodyFraming> {
    let status = response.status_code;
    if request.method == HttpMethod::Head
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(ResponseBodyFraming::None);
    }

    // Transfer-Encoding overrides Content-Length
    if let Some(te) = response.combined_header("Transfer-Encoding") {
        let last = te.rsplit(',').next().unwrap_or("").trim();
        return Ok(if last.eq_ignore_ascii_case("chunked") {
            ResponseBodyFraming::Chunked
        } else {
            ResponseBodyFraming::UntilClose
        });
    }

    if let Some(cl) = response.get_header("Content-Length") {
        let len: usize = cl
            .trim()
            .parse()
            .map_err(|e| anyhow!("Invalid Content-Length '{}': {}", cl, e))?;
        return Ok(if len == 0 {
            ResponseBodyFraming::None
        } else {
            ResponseBodyFraming::Length(len)
        });
    }

    Ok(ResponseBodyFraming::UntilClose)
}

/// Whether the upstream connection can carry another request after this exchange:
/// the response is delimited without closing, the server did not ask to close, and the
/// exchange was not a protocol upgrade or tunnel.
fn server_connection_reusable(
    request: &HttpRequest,
    response: &HttpResponse,
    framing: ResponseBodyFraming,
) -> bool {
    if request.is_connect()
        || response.status_code == 101
        || framing == ResponseBodyFraming::UntilClose
    {
        return false;
    }
    let has_token = |token: &str| {
        response
            .combined_header("Connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    };
    if has_token("close") {
        return false;
    }
    // HTTP/1.0 responses close unless they say otherwise
    response.version != HttpVersion::Http1_0 || has_token("keep-alive")
}

/// Whether the request declares a body
fn request_has_body(request: &HttpRequest) -> bool {
    request.get_header("Transfer-Encoding").is_some()
        || request
            .get_header("Content-Length")
            .is_some_and(|cl| cl.trim() != "0")
}

/// Forward a response body according to its framing
async fn forward_response_body(
    streams: StreamPair,
    framing: ResponseBodyFraming,
    params: &IoParams,
    stats: &StatsContext,
    idle_timeout: Duration,
    cancellation_token: &CancellationToken,
) -> Result<StreamPair> {
    match framing {
        ResponseBodyFraming::None => Ok(streams),
        ResponseBodyFraming::Length(len) => {
            forward_content_length_body(
                streams,
                len,
                params,
                stats,
                idle_timeout,
                cancellation_token,
            )
            .await
        }
        ResponseBodyFraming::Chunked => {
            forward_chunked_body(streams, params, stats, idle_timeout, cancellation_token).await
        }
        ResponseBodyFraming::UntilClose => {
            debug!("HTTP/1.1: Forwarding close-delimited response body until EOF");
            let stats = stats.clone();
            let (src, dst) = streams;
            let (bytes, src, mut dst) = src
                .copy_to(dst)
                .with_io_params(params)
                .idle_timeout(idle_timeout)
                .cancellation_token(cancellation_token.clone())
                .with_stats(move |bytes| stats.record_bytes(bytes))
                .execute()
                .await?;
            dst.flush().await?;
            debug!(
                "HTTP/1.1: Forwarded {} bytes of close-delimited body",
                bytes
            );
            Ok((src, dst))
        }
    }
}

/// Error raised while waiting for response headers from the server
enum ResponseReadError {
    TimedOut,
    Cancelled,
    Failed(anyhow::Error),
}

/// Read response headers, bounded by the idle timeout and the context's cancellation token
async fn read_response_bounded(
    server_stream: &mut IOBufStream,
    idle_timeout: Duration,
    cancellation_token: &CancellationToken,
) -> std::result::Result<HttpResponse, ResponseReadError> {
    let read = async {
        if idle_timeout.is_zero() {
            read_response(server_stream)
                .await
                .map_err(ResponseReadError::Failed)
        } else {
            match tokio::time::timeout(idle_timeout, read_response(server_stream)).await {
                Ok(result) => result.map_err(ResponseReadError::Failed),
                Err(_) => Err(ResponseReadError::TimedOut),
            }
        }
    };
    tokio::select! {
        biased;
        _ = cancellation_token.cancelled() => Err(ResponseReadError::Cancelled),
        result = read => result,
    }
}

/// Read responses from the server until a final (non-1xx) response or a 101 arrives.
///
/// Informational responses are forwarded to the client (except to HTTP/1.0 clients,
/// which cannot handle them). When the client sent `Expect: 100-continue`, the
/// request body is forwarded after the server's 100 Continue.
///
/// The returned flag is true when the client was told to wait for 100 Continue but the
/// server answered with a final response first, so the request body was never read.
async fn read_final_response(
    request: &HttpRequest,
    streams: StreamPair,
    params: &IoParams,
    client_stats: &StatsContext,
    idle_timeout: Duration,
    cancellation_token: &CancellationToken,
) -> Result<(HttpResponse, StreamPair, bool)> {
    let (mut client_stream, mut server_stream) = streams;
    let mut body_pending = expects_100_continue(request);

    loop {
        let response =
            match read_response_bounded(&mut server_stream, idle_timeout, cancellation_token).await
            {
                Ok(resp) => resp,
                Err(err) => {
                    let (code, reason, detail) = match err {
                        ResponseReadError::TimedOut => (
                            504,
                            "Gateway Timeout",
                            "timed out waiting for server response".to_string(),
                        ),
                        ResponseReadError::Cancelled => {
                            (503, "Service Unavailable", "request cancelled".to_string())
                        }
                        ResponseReadError::Failed(e) => (
                            502,
                            "Bad Gateway",
                            format!("failed to read server response: {}", e),
                        ),
                    };
                    let _ =
                        send_error_response_and_close(&mut client_stream, code, reason, &detail)
                            .await;
                    bail!("HTTP/1.1: {}", detail);
                }
            };

        let status = response.status_code;
        if status == 101 || !(100..200).contains(&status) {
            debug!(
                "HTTP/1.1: Received final response: {} {}",
                status, response.reason_phrase
            );
            return Ok((response, (client_stream, server_stream), body_pending));
        }

        // Informational response
        if request.version != HttpVersion::Http1_0 {
            debug!("HTTP/1.1: Forwarding informational response {}", status);
            send_response(&mut client_stream, &response)
                .await
                .map_err(|e| anyhow!("Failed to forward {} response: {}", status, e))?;
        }

        if status == 100 && body_pending {
            debug!("HTTP/1.1: Forwarding request body after 100 Continue");
            body_pending = false;
            (client_stream, server_stream) = forward_http_body(
                (client_stream, server_stream),
                request,
                params,
                client_stats,
                idle_timeout,
                cancellation_token,
            )
            .await
            .map_err(|e| anyhow!("Request body forwarding failed after 100 Continue: {}", e))?;
        }
    }
}

/// HTTP-specific IO loop that handles ONE request/response cycle
#[allow(unused_assignments)]
pub fn http_io_loop(
    ctx: ContextRef,
    params: &IoParams,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
    let params = params.clone();

    Box::pin(async move {
        use crate::protocols::http::http1::handler::send_response;

        // Setup (same pattern as copy_bidi)
        let mut ctx_lock = ctx.write().await;
        let (mut client_stream, mut server_stream) = match ctx_lock.take_streams() {
            Some(streams) => streams,
            None => {
                bail!("No streams available for HTTP IO loop");
            }
        };
        let client_stat = ctx_lock.props().client_stat.clone();
        let server_stat = ctx_lock.props().server_stat.clone();
        let request = ctx_lock
            .http_request()
            .ok_or_else(|| anyhow!("No HTTP request in context"))?;
        let idle_timeout = ctx_lock.idle_timeout();
        let cancellation_token = ctx_lock.cancellation_token().clone();

        #[cfg(feature = "metrics")]
        let client_label = ctx_lock.props().listener.clone();
        #[cfg(feature = "metrics")]
        let server_label = ctx_lock
            .props()
            .connector
            .as_ref()
            .ok_or_else(|| anyhow!("No connector information available"))?
            .clone();
        drop(ctx_lock);

        let client_stats = StatsContext::new(
            client_stat.clone(),
            #[cfg(feature = "metrics")]
            io_metrics()
                .client_bytes
                .with_label_values(&[client_label.as_str()]),
        );

        // Forward request body (headers were already sent by callback)
        // Skip body forwarding if client expects 100 Continue (body will be sent after server confirms)
        (client_stream, server_stream) = if expects_100_continue(&request) {
            debug!("HTTP/1.1: Skipping initial body forwarding - client expects 100 Continue");
            (client_stream, server_stream)
        } else {
            debug!("HTTP/1.1: Forwarding request body if present");
            forward_http_body(
                (client_stream, server_stream),
                request.as_ref(),
                &params,
                &client_stats,
                idle_timeout,
                &cancellation_token,
            )
            .await?
        };

        // Read the final server response, forwarding any 1xx responses
        let (mut response, streams, request_body_unread) = read_final_response(
            request.as_ref(),
            (client_stream, server_stream),
            &params,
            &client_stats,
            idle_timeout,
            &cancellation_token,
        )
        .await?;
        (client_stream, server_stream) = streams;

        let framing = response_body_framing(request.as_ref(), &response)?;
        // Close the client connection when the response body is close-delimited, or when
        // the client may still be sending a request body that was never read.
        let upstream_reusable = server_connection_reusable(&request, &response, framing)
            && !(request_body_unread && request_has_body(request.as_ref()));
        let keep_alive = should_keep_alive(&request, &response)
            && framing != ResponseBodyFraming::UntilClose
            && !(request_body_unread && request_has_body(request.as_ref()));
        prepare_client_response(&mut response, keep_alive);

        // Send response to client
        send_response(&mut client_stream, &response)
            .await
            .map_err(|e| anyhow!("Failed to send response: {}", e))?;
        debug!(
            "HTTP/1.1: Sent response to client: {} {}",
            response.status_code, response.reason_phrase
        );

        // Check if this is a protocol upgrade (WebSocket 101 Switching Protocols)
        if request.is_websocket_upgrade() && response.status_code == 101 {
            debug!("HTTP/1.1: WebSocket upgrade successful, switching to tunnel mode");

            // Put streams back and switch to copy_bidi for transparent tunneling
            ctx.write().await.set_client_stream(client_stream);
            ctx.write().await.set_server_stream(server_stream);

            // Use copy_bidi for the rest of the connection (WebSocket frames)
            return crate::copy::copy_bidi(ctx, &params).await;
        }

        // Forward response body
        debug!("HTTP/1.1: Forwarding response body if present");
        let server_stats = StatsContext::new(
            server_stat.clone(),
            #[cfg(feature = "metrics")]
            io_metrics()
                .server_bytes
                .with_label_values(&[server_label.as_str()]),
        );
        (server_stream, client_stream) = forward_response_body(
            (server_stream, client_stream),
            framing,
            &params,
            &server_stats,
            idle_timeout,
            &cancellation_token,
        )
        .await?;

        // Hand the upstream connection back (to the connector's pool) when it can serve
        // another request. Anything left in its buffers means the framing was not what
        // it seemed, so the connection is dropped instead.
        if upstream_reusable
            && server_stream.is_safe_to_unwrap()
            && let Some(recycler) = ctx.write().await.take_server_recycler()
        {
            debug!("HTTP/1.1: Returning upstream connection for reuse");
            recycler(server_stream).await;
        }

        // For keep-alive connections, put client stream back so on_finish can return it
        debug!("HTTP/1.1: Connection keep-alive: {}", keep_alive);
        if keep_alive {
            ctx.write().await.set_client_stream(client_stream);
        }

        // Set completion state
        ctx.write().await.set_state(ContextState::ClientShutdown);

        debug!("HTTP/1.1: Request/response cycle completed");
        Ok(())
    })
}

/// Send error response to client and close connection on parsing failures
async fn send_error_response_and_close(
    client_stream: &mut IOBufStream,
    status_code: u16,
    reason: &str,
    error_detail: &str,
) -> Result<()> {
    use crate::protocols::http::http1::handler::send_response;
    use crate::protocols::http::{HttpResponse, HttpVersion};

    warn!(
        "HTTP/1.1: Sending error response {}: {}",
        status_code, error_detail
    );

    let mut error_response =
        HttpResponse::new(HttpVersion::Http1_1, status_code, reason.to_string());

    // Add standard error headers
    error_response.add_header("Connection".to_string(), "close".to_string());
    error_response.add_header("Content-Length".to_string(), "0".to_string());
    error_response.add_header("Cache-Control".to_string(), "no-cache".to_string());

    send_response(client_stream, &error_response).await?;

    Ok(())
}

#[cfg(test)]
#[path = "io_test.rs"]
mod test;

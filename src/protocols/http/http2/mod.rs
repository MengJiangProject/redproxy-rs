//! HTTP/2 listener side, on the `h2` crate.
//!
//! This module drives HTTP/2 connections (handshake, keepalive pings, idle shutdown)
//! and adapts `h2` streams to [`RecvHalf`] / [`SendHalf`]. Request handling is shared
//! with HTTP/3 in [`multiplexed`](crate::protocols::http::multiplexed).

use std::{net::SocketAddr, sync::Arc, task::Poll, time::Duration};

use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream, server::SendResponse};
use http::{HeaderMap, Response};
use tokio::sync::mpsc::Sender;
use tracing::debug;

use crate::common::auth::AuthData;
use crate::context::{ContextManager, ContextRef, IOBufStream, IOStream};
use crate::protocols::http::HttpVersion;
use crate::protocols::http::common::LoopDetectConfig;
use crate::protocols::http::multiplexed::{AbortOnDrop, ListenerShared, handle_stream};
use crate::protocols::http::stream::{RecvError, RecvHalf, SendHalf};

pub mod client;

/// The client connection preface that starts every HTTP/2 connection (RFC 9113 section 3.4)
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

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

const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(20);

/// Serve one HTTP/2 connection until the client closes it.
///
/// `request_timeout` (zero disables it) bounds the handshake, and closes the connection
/// (GOAWAY) after it has had no open streams for that long, like the keep-alive timeout
/// of HTTP/1.1. Keepalive pings detect dead peers.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection<S>(
    stream: S,
    contexts: Arc<ContextManager>,
    queue: Sender<ContextRef>,
    listener_name: String,
    source: SocketAddr,
    auth: Option<AuthData>,
    loop_detect: LoopDetectConfig,
    settings: &ServerSettings,
    request_timeout: Duration,
) -> Result<()>
where
    S: IOStream + 'static,
{
    let shared = Arc::new(ListenerShared {
        contexts,
        queue,
        listener_name,
        source,
        auth,
        loop_detect,
        idle_timeout: request_timeout,
        version: HttpVersion::Http2,
    });

    let mut builder = h2::server::Builder::new();
    if let Some(n) = settings.max_concurrent_streams {
        builder.max_concurrent_streams(n);
    }
    if let Some(n) = settings.initial_window_size {
        builder.initial_window_size(n);
    }
    let handshake = builder.handshake::<_, Bytes>(stream);
    let mut connection = if request_timeout.is_zero() {
        handshake.await
    } else {
        tokio::time::timeout(request_timeout, handshake)
            .await
            .map_err(|_| anyhow!("HTTP/2 handshake from {} timed out", source))?
    }
    .map_err(|e| anyhow!("HTTP/2 handshake from {}: {}", source, e))?;

    // Keepalive: a peer that stops answering pings is gone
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
    let mut closing = false;
    loop {
        // accept() also drives the connection, so the streams make progress while it
        // runs; it can be cancelled by the other branches without losing anything.
        tokio::select! {
            accepted = connection.accept() => match accepted {
                Some(Ok((request, respond))) => {
                    let (head, recv) = request.into_parts();
                    let shared = shared.clone();
                    tokio::spawn(handle_stream(shared, head, H2Recv(recv), H2Send::Response(respond)));
                }
                Some(Err(e)) => {
                    return Err(anyhow!("HTTP/2 connection from {}: {}", source, e));
                }
                None => return Ok(()),
            },
            _ = tick.tick() => {
                if connection.has_streams() {
                    idle_since = tokio::time::Instant::now();
                } else if closing {
                    // GOAWAY had its chance to be flushed; do not wait on the peer
                    return Ok(());
                } else if !request_timeout.is_zero() && idle_since.elapsed() >= request_timeout {
                    // No streams are open, so nothing is cut short. A graceful shutdown
                    // would wait for the peer to acknowledge a ping, which an idle or
                    // stalled client never does.
                    debug!("HTTP/2: closing idle connection from {}", source);
                    connection.abrupt_shutdown(Reason::NO_ERROR);
                    closing = true;
                }
            }
            _ = &mut dead_rx, if !closing => {
                connection.abrupt_shutdown(Reason::NO_ERROR);
                return Err(anyhow!("HTTP/2 connection from {}: keepalive ping timed out", source));
            }
        }
    }
}

/// The request body of an `h2` stream
struct H2Recv(RecvStream);

fn recv_error(error: h2::Error) -> RecvError {
    // The client went away: the connection dropped, it sent GOAWAY, or it cancelled the
    // stream. Anything else (a protocol error) is a real failure.
    let peer_closed = error.is_io()
        || error.is_go_away()
        || matches!(error.reason(), Some(Reason::NO_ERROR | Reason::CANCEL));
    RecvError {
        peer_closed,
        error: anyhow!("HTTP/2 stream: {}", error),
    }
}

impl RecvHalf for H2Recv {
    fn poll_data(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Bytes, RecvError>>> {
        match self.0.poll_data(cx) {
            Poll::Ready(Some(Ok(data))) => {
                // The data is handed on now; let the client send more
                let _ = self.0.flow_control().release_capacity(data.len());
                Poll::Ready(Some(Ok(data)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(recv_error(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_trailers(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, RecvError>> {
        self.0.poll_trailers(cx).map_err(recv_error)
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
}

/// The response side of an `h2` stream
enum H2Send {
    /// No final response sent yet
    Response(SendResponse<Bytes>),
    /// Sending the body
    Body(SendStream<Bytes>),
    Done,
}

#[async_trait::async_trait]
impl SendHalf for H2Send {
    async fn send_informational(&mut self, head: Response<()>) -> Result<()> {
        match self {
            H2Send::Response(respond) => Ok(respond.send_informational(head)?),
            _ => Err(anyhow!("informational response after the final response")),
        }
    }

    async fn send_response(&mut self, head: Response<()>, end_of_stream: bool) -> Result<()> {
        match std::mem::replace(self, H2Send::Done) {
            H2Send::Response(mut respond) => {
                let stream = respond.send_response(head, end_of_stream)?;
                if !end_of_stream {
                    *self = H2Send::Body(stream);
                }
                Ok(())
            }
            _ => Err(anyhow!("response already sent")),
        }
    }

    async fn send_some(&mut self, data: &mut Bytes) -> Result<usize> {
        let H2Send::Body(stream) = self else {
            return Err(anyhow!("no response body to send to"));
        };
        if data.is_empty() {
            return Ok(0);
        }
        // Wait until the client's flow-control window has room
        stream.reserve_capacity(data.len());
        loop {
            match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(n)) => {
                    let chunk = data.split_to(n.min(data.len()));
                    let len = chunk.len();
                    stream.send_data(chunk, false)?;
                    return Ok(len);
                }
                Some(Err(e)) => return Err(anyhow!("HTTP/2 stream: {}", e)),
                None => return Err(anyhow!("HTTP/2 stream closed by the client")),
            }
        }
    }

    async fn finish(&mut self, trailers: Option<HeaderMap>) -> Result<()> {
        match std::mem::replace(self, H2Send::Done) {
            H2Send::Body(mut stream) => {
                match trailers {
                    Some(trailers) => stream.send_trailers(trailers)?,
                    None => stream.send_data(Bytes::new(), true)?,
                }
                Ok(())
            }
            H2Send::Done => Ok(()),
            H2Send::Response(_) => Err(anyhow!("finished before sending a response")),
        }
    }

    fn reset(&mut self) {
        match std::mem::replace(self, H2Send::Done) {
            H2Send::Response(mut respond) => respond.send_reset(Reason::INTERNAL_ERROR),
            H2Send::Body(mut stream) => stream.send_reset(Reason::INTERNAL_ERROR),
            H2Send::Done => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn stream_errors_from_the_client_leaving_are_peer_closed() {
        let cancel: h2::Error = Reason::CANCEL.into();
        assert!(recv_error(cancel).peer_closed);
        let protocol: h2::Error = Reason::PROTOCOL_ERROR.into();
        assert!(!recv_error(protocol).peer_closed);
    }
}

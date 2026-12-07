//! HTTP/3 listener side, on the `h3` and `h3-quinn` crates.
//!
//! This module accepts QUIC connections, drives HTTP/3 on them and adapts `h3` request
//! streams to [`RecvHalf`] / [`SendHalf`]. Request handling is shared with HTTP/2 in
//! [`multiplexed`](crate::protocols::http::multiplexed).

use std::{sync::Arc, task::Poll, time::Duration};

use anyhow::{Context as _, Result, anyhow};
use bytes::{Buf, Bytes};
use h3::error::{Code, ConnectionError, StreamError};
use h3::server::RequestStream;
use http::{HeaderMap, Response};
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::common::auth::AuthData;
use crate::common::tls::TlsServerConfig;
use crate::context::{ContextManager, ContextRef};
use crate::protocols::http::HttpVersion;
use crate::protocols::http::common::LoopDetectConfig;
use crate::protocols::http::multiplexed::{ListenerShared, handle_stream};
use crate::protocols::http::stream::{RecvError, RecvHalf, SendHalf};

pub mod client;

/// HTTP/3 settings applied to served connections
#[derive(Debug, Clone, Default)]
pub struct ServerSettings {
    pub max_concurrent_streams: Option<u32>,
    /// QUIC idle timeout; defaults to the listener's idle timeout
    pub max_idle_timeout: Option<Duration>,
}

/// Largest piece sent at once, so a slow client's progress is visible to idle timeouts
const MAX_SEND_CHUNK: usize = 16 * 1024;

/// Build the QUIC server configuration for HTTP/3 from the listener's TLS settings.
/// The TLS configuration (certificates, client authentication, SNI) is the one the TCP
/// side uses, with the ALPN replaced by `h3`.
pub fn server_config(
    tls: &TlsServerConfig,
    settings: &ServerSettings,
    idle_timeout: Duration,
) -> Result<quinn::ServerConfig> {
    let mut crypto = (*tls.server_config()?).clone();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    // QUIC requires TLS 1.3; the conversion fails with a clear error otherwise
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .context("TLS configuration cannot be used for QUIC (HTTP/3 needs TLS 1.3)")?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));

    let mut transport = quinn::TransportConfig::default();
    if let Some(n) = settings.max_concurrent_streams {
        transport.max_concurrent_bidi_streams(n.into());
    }
    let idle = settings.max_idle_timeout.unwrap_or(idle_timeout);
    // Zero disables the timeout, as it does elsewhere; quinn would keep its default
    transport.max_idle_timeout(if idle.is_zero() {
        None
    } else {
        Some(
            idle.try_into()
                .map_err(|_| anyhow!("HTTP/3 idle timeout {:?} is too large", idle))?,
        )
    });
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Accept QUIC connections on `endpoint` and serve HTTP/3 on each until the endpoint closes
/// or `shutdown` is cancelled. On shutdown the endpoint stops taking new connections and
/// the ones already established keep running.
#[allow(clippy::too_many_arguments)]
pub async fn serve_endpoint(
    endpoint: quinn::Endpoint,
    contexts: Arc<ContextManager>,
    queue: Sender<ContextRef>,
    listener_name: String,
    auth: Option<AuthData>,
    loop_detect: LoopDetectConfig,
    request_timeout: Duration,
    shutdown: CancellationToken,
) {
    loop {
        let incoming = tokio::select! {
            _ = shutdown.cancelled() => {
                endpoint.set_server_config(None);
                debug!("{}: HTTP/3 endpoint stopped accepting", listener_name);
                return;
            }
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => return,
            },
        };
        let contexts = contexts.clone();
        let queue = queue.clone();
        let listener_name = listener_name.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            let source = crate::common::try_map_v4_addr(incoming.remote_address());
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(e) => {
                    debug!(
                        "{}: QUIC connection from {} refused: {}",
                        listener_name, source, e
                    );
                    return;
                }
            };
            // The QUIC and TLS handshake is bounded like the TCP listener's
            let connection = if request_timeout.is_zero() {
                connecting.await.map_err(anyhow::Error::from)
            } else {
                match tokio::time::timeout(request_timeout, connecting).await {
                    Ok(result) => result.map_err(anyhow::Error::from),
                    Err(_) => Err(anyhow!("QUIC handshake timed out")),
                }
            };
            let connection = match connection {
                Ok(connection) => connection,
                Err(e) => {
                    warn!(
                        "{}: QUIC handshake with {} failed: {}",
                        listener_name, source, e
                    );
                    return;
                }
            };
            let shared = Arc::new(ListenerShared {
                contexts,
                queue,
                listener_name: listener_name.clone(),
                source,
                auth,
                loop_detect,
                idle_timeout: request_timeout,
                version: HttpVersion::Http3,
            });
            if let Err(e) = serve_connection(connection, shared).await {
                debug!(
                    "{}: HTTP/3 connection from {}: {}",
                    listener_name, source, e
                );
            }
        });
    }
}

/// Serve HTTP/3 on one QUIC connection until the client closes it
async fn serve_connection(
    connection: quinn::Connection,
    shared: Arc<ListenerShared>,
) -> Result<()> {
    let mut h3 = h3::server::builder()
        .build::<_, Bytes>(h3_quinn::Connection::new(connection))
        .await
        .map_err(|e| anyhow!("HTTP/3 setup: {}", e))?;
    loop {
        match h3.accept().await {
            Ok(Some(resolver)) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let (request, stream) = match resolver.resolve_request().await {
                        Ok(parts) => parts,
                        Err(e) => {
                            debug!("HTTP/3: bad request from {}: {}", shared.source, e);
                            return;
                        }
                    };
                    let (head, ()) = request.into_parts();
                    let (send, recv) = stream.split();
                    let mut recv = H3Recv::new(recv);
                    // See whether the body has already ended, so a body-less request is
                    // not framed as chunked for HTTP/1.1. This never waits: a client may
                    // send its body only after a response (CONNECT, Expect, duplex
                    // streams), so anything not yet known counts as a body.
                    recv.probe();
                    handle_stream(shared, head, recv, H3Send::new(send)).await;
                });
            }
            Ok(None) => return Ok(()),
            Err(e) if is_normal_close(&e) => return Ok(()),
            Err(e) => return Err(anyhow!("{}", e)),
        }
    }
}

fn is_normal_close(error: &ConnectionError) -> bool {
    error.is_h3_no_error() || matches!(error, ConnectionError::Timeout { .. })
}

type QuicRecv = RequestStream<h3_quinn::RecvStream, Bytes>;
type QuicSend = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// What is known about the trailers once the body data has ended
enum Trailers {
    Unknown,
    None,
    Peeked(HeaderMap),
}

/// The request body of an `h3` stream.
///
/// `h3` cannot tell whether the request has ended without reading, so
/// [`probe`](Self::probe) checks without waiting; whatever it reads is returned first.
struct H3Recv {
    stream: QuicRecv,
    peeked: Option<Bytes>,
    data_ended: bool,
    trailers: Trailers,
}

impl H3Recv {
    fn new(stream: QuicRecv) -> Self {
        Self {
            stream,
            peeked: None,
            data_ended: false,
            trailers: Trailers::Unknown,
        }
    }

    /// Look at what has already arrived, without waiting for more
    fn probe(&mut self) {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match self.stream.poll_recv_data(&mut cx) {
            Poll::Ready(Ok(Some(mut data))) => {
                self.peeked = Some(data.copy_to_bytes(data.remaining()));
                return;
            }
            Poll::Ready(Ok(None)) => self.data_ended = true,
            // Errors and data still on its way are left to the normal reads
            Poll::Ready(Err(_)) | Poll::Pending => return,
        }
        // The data has ended; trailers may still follow
        match self.stream.poll_recv_trailers(&mut cx) {
            Poll::Ready(Ok(Some(trailers))) => self.trailers = Trailers::Peeked(trailers),
            Poll::Ready(Ok(None)) => self.trailers = Trailers::None,
            Poll::Ready(Err(_)) | Poll::Pending => {}
        }
    }
}

fn recv_error(error: StreamError) -> RecvError {
    // The client went away: it closed the connection, cancelled the stream or closed
    // it without an error. Anything else is a real failure.
    let peer_closed = error.is_h3_no_error()
        || matches!(
            &error,
            StreamError::RemoteClosing { .. }
                | StreamError::ConnectionError { .. }
                | StreamError::RemoteTerminate { .. }
        );
    RecvError {
        peer_closed,
        error: anyhow!("HTTP/3 stream: {}", error),
    }
}

impl RecvHalf for H3Recv {
    fn poll_data(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Bytes, RecvError>>> {
        if let Some(data) = self.peeked.take() {
            return Poll::Ready(Some(Ok(data)));
        }
        if self.data_ended {
            return Poll::Ready(None);
        }
        match self.stream.poll_recv_data(cx) {
            Poll::Ready(Ok(Some(mut data))) => {
                Poll::Ready(Some(Ok(data.copy_to_bytes(data.remaining()))))
            }
            Poll::Ready(Ok(None)) => {
                self.data_ended = true;
                Poll::Ready(None)
            }
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(recv_error(e)))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_trailers(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, RecvError>> {
        match std::mem::replace(&mut self.trailers, Trailers::None) {
            Trailers::Peeked(trailers) => Poll::Ready(Ok(Some(trailers))),
            Trailers::None => Poll::Ready(Ok(None)),
            Trailers::Unknown => {
                let result = self.stream.poll_recv_trailers(cx).map_err(recv_error);
                if result.is_pending() {
                    self.trailers = Trailers::Unknown;
                }
                result
            }
        }
    }

    /// Ended only when both the data and the absence of trailers are known
    fn is_end_stream(&self) -> bool {
        self.data_ended && self.peeked.is_none() && matches!(self.trailers, Trailers::None)
    }
}

/// The response side of an `h3` stream
struct H3Send {
    stream: QuicSend,
    finished: bool,
}

impl H3Send {
    fn new(stream: QuicSend) -> Self {
        Self {
            stream,
            finished: false,
        }
    }
}

#[async_trait::async_trait]
impl SendHalf for H3Send {
    async fn send_informational(&mut self, head: Response<()>) -> Result<()> {
        Ok(self.stream.send_response(head).await?)
    }

    async fn send_response(&mut self, head: Response<()>, end_of_stream: bool) -> Result<()> {
        self.stream.send_response(head).await?;
        if end_of_stream {
            self.finish(None).await?;
        }
        Ok(())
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
            self.stream.stop_stream(Code::H3_INTERNAL_ERROR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_idle_timeout_disables_the_quic_idle_timeout() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, certified.cert.pem()).unwrap();
        std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
        let mut tls: TlsServerConfig = serde_yaml_ng::from_str(&format!(
            "cert: {}\nkey: {}\n",
            cert.display(),
            key.display()
        ))
        .unwrap();
        tls.init().unwrap();

        let unlimited = server_config(&tls, &ServerSettings::default(), Duration::ZERO).unwrap();
        assert!(format!("{:?}", unlimited.transport).contains("max_idle_timeout: None"));

        let bounded =
            server_config(&tls, &ServerSettings::default(), Duration::from_secs(30)).unwrap();
        assert!(!format!("{:?}", bounded.transport).contains("max_idle_timeout: None"));
    }
}

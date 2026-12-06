//! One request stream of a multiplexed HTTP connection (HTTP/2 or HTTP/3), server side.
//!
//! A stream is split into a receiving half (the request body) and a sending half (the
//! response). Each protocol implements [`RecvHalf`] and [`SendHalf`]; everything above
//! them (forwarding, tunnels, lifecycle) is written once against these traits.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::Result;
use bytes::Bytes;
use http::{HeaderMap, Response};
use http_body::{Body, Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Error while receiving from the client
#[derive(Debug)]
pub struct RecvError {
    /// The client went away (closed the stream or the connection) rather than failing.
    /// For a tunnel this is the same as a TCP peer closing its connection.
    pub peer_closed: bool,
    pub error: anyhow::Error,
}

impl std::fmt::Display for RecvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for RecvError {}

/// The receiving half: the request body and trailers
pub trait RecvHalf: Send + Unpin + 'static {
    /// Next chunk of body data, `None` at the end of the body. Flow control for the
    /// returned data is released to the client.
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, RecvError>>>;
    /// Trailers, after the body has ended
    fn poll_trailers(&mut self, cx: &mut Context<'_>)
    -> Poll<Result<Option<HeaderMap>, RecvError>>;
    /// Whether the client has already ended the body
    fn is_end_stream(&self) -> bool;
}

/// The sending half: informational responses, the response head, body and trailers
#[async_trait::async_trait]
pub trait SendHalf: Send + 'static {
    async fn send_informational(&mut self, head: Response<()>) -> Result<()>;
    /// Send the response head; `end_of_stream` when there is no body
    async fn send_response(&mut self, head: Response<()>, end_of_stream: bool) -> Result<()>;
    /// Send a prefix of `data`, removing it from `data`, and return its length.
    /// Waits until the client's flow control allows sending something; returns 0 only
    /// for empty `data`. Sending in parts lets the caller see progress (for idle
    /// timeouts) while a slow client reads a large chunk.
    async fn send_some(&mut self, data: &mut Bytes) -> Result<usize>;
    /// End the response, optionally with trailers
    async fn finish(&mut self, trailers: Option<HeaderMap>) -> Result<()>;
    /// Abort the stream
    fn reset(&mut self);
}

/// Send a response with no body
pub async fn send_status<S: SendHalf>(send: &mut S, response: Response<()>) -> Result<()> {
    send.send_response(response, true).await
}

/// The request body as an [`http_body::Body`]
pub struct RecvBody<R> {
    recv: R,
    data_done: bool,
    trailers_done: bool,
}

impl<R: RecvHalf> RecvBody<R> {
    pub fn new(recv: R) -> Self {
        let done = recv.is_end_stream();
        Self {
            recv,
            data_done: done,
            trailers_done: done,
        }
    }
}

impl<R: RecvHalf> Body for RecvBody<R> {
    type Data = Bytes;
    type Error = RecvError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RecvError>>> {
        let this = &mut *self;
        if !this.data_done {
            match ready!(this.recv.poll_data(cx)) {
                Some(Ok(data)) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                None => this.data_done = true,
            }
        }
        if !this.trailers_done {
            this.trailers_done = true;
            return match ready!(this.recv.poll_trailers(cx)) {
                Ok(Some(trailers)) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
                Ok(None) => Poll::Ready(None),
                Err(e) => Poll::Ready(Some(Err(e))),
            };
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data_done && self.trailers_done
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// A send in progress; resolves with the half and, for data, the bytes it sent
type SendFuture<S> = Pin<Box<dyn Future<Output = (S, Result<Option<usize>>)> + Send>>;

enum WriteState<S> {
    Idle(S),
    Busy(SendFuture<S>),
    /// The sending half failed or was consumed
    Gone,
}

/// A stream used as a byte stream, for `CONNECT` tunnels.
///
/// Reads return the request body. A write completes once its data has been handed to
/// the stream (after waiting for flow control), so a slow client applies backpressure
/// and nothing waits for a flush. Shutting down ends the response.
///
/// Clients commonly close their connection when they are done, without ending the
/// tunnel stream first. A read error from the client going away is EOF, and after
/// that, failures to flush or end the stream are ignored: there is nobody left to
/// deliver to. Failed writes of new data are still errors.
pub struct StreamIo<R, S> {
    recv: R,
    leftover: Bytes,
    read_done: bool,
    client_closed: bool,
    write: WriteState<S>,
}

// The sending half is only moved in and out of the state, never pinned in place
impl<R: Unpin, S> Unpin for StreamIo<R, S> {}

impl<R: RecvHalf, S: SendHalf> StreamIo<R, S> {
    pub fn new(recv: R, send: S) -> Self {
        Self {
            read_done: recv.is_end_stream(),
            recv,
            leftover: Bytes::new(),
            client_closed: false,
            write: WriteState::Idle(send),
        }
    }

    /// Wait for the operation in progress; returns the byte count of a finished write
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<Option<usize>>> {
        if let WriteState::Busy(fut) = &mut self.write {
            let (send, result) = ready!(fut.as_mut().poll(cx));
            return match result {
                Ok(written) => {
                    self.write = WriteState::Idle(send);
                    Poll::Ready(Ok(written))
                }
                Err(e) => {
                    self.write = WriteState::Gone;
                    Poll::Ready(Err(std::io::Error::other(e)))
                }
            };
        }
        Poll::Ready(Ok(None))
    }

    fn start<F>(&mut self, op: F) -> std::io::Result<()>
    where
        F: FnOnce(S) -> SendFuture<S>,
    {
        match std::mem::replace(&mut self.write, WriteState::Gone) {
            WriteState::Idle(send) => {
                self.write = WriteState::Busy(op(send));
                Ok(())
            }
            _ => Err(std::io::ErrorKind::BrokenPipe.into()),
        }
    }

    /// After the client closed, a failed flush or stream end is not an error
    fn tolerate(&self, result: Poll<std::io::Result<()>>) -> Poll<std::io::Result<()>> {
        match result {
            Poll::Ready(Err(e)) if self.client_closed => {
                tracing::debug!("tunnel write after the client closed: {}", e);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<R: RecvHalf, S: SendHalf> AsyncRead for StreamIo<R, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.leftover.is_empty() {
            if this.read_done {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.recv.poll_data(cx)) {
                // An empty DATA frame is not the end of the stream; keep reading
                Some(Ok(data)) if data.is_empty() => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Some(Ok(data)) => this.leftover = data,
                None => {
                    this.read_done = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Err(e)) if e.peer_closed => {
                    this.read_done = true;
                    this.client_closed = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            }
        }
        let n = this.leftover.len().min(buf.remaining());
        buf.put_slice(&this.leftover.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<R: RecvHalf, S: SendHalf> AsyncWrite for StreamIo<R, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        // A write that returned Pending earlier completes first; callers retry with the
        // same data, so report what that write sent
        if let Some(written) = ready!(this.poll_pending(cx))? {
            return Poll::Ready(Ok(written));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut data = Bytes::copy_from_slice(buf);
        this.start(|mut send| {
            Box::pin(async move {
                let result = send.send_some(&mut data).await.map(Some);
                (send, result)
            })
        })?;
        match ready!(this.poll_pending(cx))? {
            Some(written) => Poll::Ready(Ok(written)),
            None => Poll::Ready(Ok(0)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = self.poll_pending(cx).map_ok(|_| ());
        self.tolerate(result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let pending = this.poll_pending(cx).map_ok(|_| ());
        ready!(this.tolerate(pending))?;
        if matches!(this.write, WriteState::Idle(_)) {
            this.start(|mut send| {
                Box::pin(async move {
                    let result = send.finish(None).await.map(|()| None);
                    (send, result)
                })
            })?;
        }
        if matches!(this.write, WriteState::Gone) {
            return Poll::Ready(Ok(()));
        }
        let result = this.poll_pending(cx).map_ok(|_| ());
        // The stream is ended; later shutdowns have nothing to do
        if result.is_ready() {
            this.write = WriteState::Gone;
        }
        this.tolerate(result)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Receiving half that yields scripted results
    pub(crate) struct FakeRecv(pub VecDeque<Result<Bytes, RecvError>>);

    impl RecvHalf for FakeRecv {
        fn poll_data(&mut self, _: &mut Context<'_>) -> Poll<Option<Result<Bytes, RecvError>>> {
            Poll::Ready(self.0.pop_front())
        }
        fn poll_trailers(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<HeaderMap>, RecvError>> {
            Poll::Ready(Ok(None))
        }
        fn is_end_stream(&self) -> bool {
            false
        }
    }

    /// Sending half that records what was sent and can be made to fail
    #[derive(Clone, Default)]
    pub(crate) struct FakeSend {
        pub sent: Arc<Mutex<Vec<String>>>,
        pub fail_data: bool,
        pub fail_finish: bool,
    }

    #[async_trait::async_trait]
    impl SendHalf for FakeSend {
        async fn send_informational(&mut self, head: Response<()>) -> Result<()> {
            self.sent
                .lock()
                .unwrap()
                .push(format!("info {}", head.status().as_u16()));
            Ok(())
        }
        async fn send_response(&mut self, head: Response<()>, end: bool) -> Result<()> {
            self.sent.lock().unwrap().push(format!(
                "response {} end={}",
                head.status().as_u16(),
                end
            ));
            Ok(())
        }
        async fn send_some(&mut self, data: &mut Bytes) -> Result<usize> {
            if self.fail_data {
                anyhow::bail!("send failed");
            }
            let data = data.split_to(data.len());
            self.sent
                .lock()
                .unwrap()
                .push(format!("data {}", String::from_utf8_lossy(&data)));
            Ok(data.len())
        }
        async fn finish(&mut self, _: Option<HeaderMap>) -> Result<()> {
            if self.fail_finish {
                anyhow::bail!("connection gone");
            }
            self.sent.lock().unwrap().push("finish".to_string());
            Ok(())
        }
        fn reset(&mut self) {
            self.sent.lock().unwrap().push("reset".to_string());
        }
    }

    fn peer_gone() -> RecvError {
        RecvError {
            peer_closed: true,
            error: anyhow::anyhow!("connection closed"),
        }
    }

    #[tokio::test]
    async fn reads_body_and_writes_data_then_finishes() {
        let send = FakeSend::default();
        let mut io = StreamIo::new(
            FakeRecv(VecDeque::from([
                Ok(Bytes::from_static(b"hello")),
                Ok(Bytes::from_static(b" world")),
            ])),
            send.clone(),
        );
        let mut out = String::new();
        io.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
        io.write_all(b"pong").await.unwrap();
        io.shutdown().await.unwrap();
        assert_eq!(*send.sent.lock().unwrap(), ["data pong", "finish"]);
    }

    #[tokio::test]
    async fn empty_data_frames_are_not_eof() {
        let mut io = StreamIo::new(
            FakeRecv(VecDeque::from([
                Ok(Bytes::new()),
                Ok(Bytes::from_static(b"after")),
            ])),
            FakeSend::default(),
        );
        let mut out = String::new();
        io.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "after");
    }

    #[tokio::test]
    async fn client_going_away_is_eof_and_later_finish_errors_are_ignored() {
        let send = FakeSend {
            fail_finish: true,
            ..Default::default()
        };
        let mut io = StreamIo::new(FakeRecv(VecDeque::from([Err(peer_gone())])), send);
        let mut buf = [0u8; 8];
        assert_eq!(io.read(&mut buf).await.unwrap(), 0);
        io.flush().await.unwrap();
        io.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn finish_errors_before_the_client_closed_are_reported() {
        let send = FakeSend {
            fail_finish: true,
            ..Default::default()
        };
        let mut io = StreamIo::new(FakeRecv(VecDeque::new()), send);
        assert!(io.shutdown().await.is_err());
    }

    #[tokio::test]
    async fn other_read_errors_and_failed_writes_are_reported() {
        let send = FakeSend {
            fail_data: true,
            ..Default::default()
        };
        let failure = RecvError {
            peer_closed: false,
            error: anyhow::anyhow!("protocol error"),
        };
        let mut io = StreamIo::new(FakeRecv(VecDeque::from([Err(failure)])), send);
        let mut buf = [0u8; 8];
        assert!(io.read(&mut buf).await.is_err());
        assert!(io.write_all(b"x").await.is_err());
    }

    #[tokio::test]
    async fn recv_body_yields_data_then_ends() {
        use http_body_util::BodyExt;
        let body = RecvBody::new(FakeRecv(VecDeque::from([
            Ok(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"c")),
        ])));
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"abc");
    }
}

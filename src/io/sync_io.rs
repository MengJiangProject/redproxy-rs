//! Adapter that makes a `Send`-only async stream usable as an [`IOStream`](super::IOStream).

use std::pin::Pin;
use std::task::{Context, Poll};
use sync_wrapper::SyncWrapper;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wraps a stream that is `Send` but not `Sync` (such as an HTTP/2 tunnel, whose pending
/// send is a `Send`-only future).
///
/// `IOStream` requires `Sync` because a `Context` is shared between tasks. A stream is
/// only ever used through `&mut` (the poll methods get `Pin<&mut Self>`), so it is never
/// accessed from two threads at once; `SyncWrapper` states exactly that, without a lock.
pub struct SyncIo<T>(SyncWrapper<T>);

impl<T> SyncIo<T> {
    pub fn new(inner: T) -> Self {
        Self(SyncWrapper::new(inner))
    }

    fn inner(self: Pin<&mut Self>) -> Pin<&mut T>
    where
        T: Unpin,
    {
        Pin::new(self.get_mut().0.get_mut())
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for SyncIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner().poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SyncIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner().poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.inner().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        // SyncWrapper gives no shared access to the stream; report the default
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A stream that is Send but not Sync
    struct SendOnly {
        inner: tokio::io::DuplexStream,
        _not_sync: std::cell::Cell<()>,
    }

    impl AsyncRead for SendOnly {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SendOnly {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn wraps_a_send_only_stream_as_an_iostream() {
        let (ours, mut peer) = tokio::io::duplex(64);
        let stream = SyncIo::new(SendOnly {
            inner: ours,
            _not_sync: std::cell::Cell::new(()),
        });
        // Compiles only because SyncIo is Sync
        let mut stream: Box<dyn crate::io::IOStream> = Box::new(stream);
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        peer.write_all(b"pong").await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }
}

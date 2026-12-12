use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use futures::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Closes a [`Closable`] stream from outside the task that owns it.
#[derive(Default)]
pub(super) struct Closer {
    closed: AtomicBool,
    waker: AtomicWaker,
}

impl Closer {
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.waker.wake();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// Closes its [`Closer`] when dropped, unless disarmed.
pub(super) struct CloseGuard(Option<Arc<Closer>>);

impl CloseGuard {
    pub(super) fn new(closer: Arc<Closer>) -> Self {
        Self(Some(closer))
    }

    pub(super) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        if let Some(closer) = self.0.take() {
            closer.close();
        }
    }
}

/// A stream whose reads and writes fail once its [`Closer`] is closed, waking
/// a pending reader. russh spawns the session task, which owns the stream,
/// before the handshake finishes; this lets a handshake timeout end it.
pub(super) struct Closable<S> {
    inner: S,
    closer: Arc<Closer>,
}

impl<S> Closable<S> {
    pub(super) fn new(inner: S, closer: Arc<Closer>) -> Self {
        Self { inner, closer }
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "ssh handshake timed out")
}

impl<S: AsyncRead + Unpin> AsyncRead for Closable<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.closer.waker.register(cx.waker());
        if this.closer.is_closed() {
            return Poll::Ready(Err(closed_error()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Closable<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closer.is_closed() {
            return Poll::Ready(Err(closed_error()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closer.is_closed() {
            return Poll::Ready(Err(closed_error()));
        }
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn close_fails_a_pending_read() {
        let (stream, _peer) = tokio::io::duplex(64);
        let closer = Arc::new(Closer::default());
        let mut s = Closable::new(stream, closer.clone());

        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            let res = s.read(&mut buf).await;
            (res, s)
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!reader.is_finished());

        closer.close();
        let (res, mut s) = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(s.write_all(b"x").await.is_err());
    }

    #[tokio::test]
    async fn dropped_guard_closes_a_pending_read_unless_disarmed() {
        let (stream, _peer) = tokio::io::duplex(64);
        let closer = Arc::new(Closer::default());
        let mut s = Closable::new(stream, closer.clone());
        let guard = CloseGuard::new(closer);
        // Stands for the setup future: dropping it drops the guard.
        let setup = async move {
            let _guard = guard;
            std::future::pending::<()>().await
        };
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            s.read(&mut buf).await
        });
        let _ = tokio::time::timeout(Duration::from_millis(20), setup).await;
        let res = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::TimedOut);

        let (stream, mut peer) = tokio::io::duplex(64);
        let closer = Arc::new(Closer::default());
        let mut s = Closable::new(stream, closer.clone());
        CloseGuard::new(closer).disarm();
        peer.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).await.unwrap();
    }

    #[tokio::test]
    async fn passes_data_until_closed() {
        let (stream, mut peer) = tokio::io::duplex(64);
        let mut s = Closable::new(stream, Arc::new(Closer::default()));
        peer.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        s.write_all(b"yo").await.unwrap();
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"yo");
    }
}

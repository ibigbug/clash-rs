//! Byte streams over message channels: `AsyncRead` comes from
//! [`StreamReader`], `AsyncWrite` from [`MessageIo`]'s sink writer.

use std::{
    fmt::Debug,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{Sink, Stream, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::StreamReader;

/// Largest message a single `poll_write` produces.
pub const MAX_WRITE: usize = 64 * 1024;

/// `AsyncRead + AsyncWrite` over a duplex `T` of byte messages.
///
/// Unlike `tokio_util::io::SinkWriter`, an empty write sends nothing (an
/// empty message would read as EOF on some peers) and one write is capped at
/// [`MAX_WRITE`].
pub struct MessageIo<T> {
    inner: StreamReader<T, Bytes>,
}

impl<T: Stream<Item = io::Result<Bytes>>> MessageIo<T> {
    pub fn wrap(inner: T) -> Self {
        Self {
            inner: StreamReader::new(inner),
        }
    }
}

impl<T: Debug> Debug for MessageIo<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MessageIo")
            .field(self.inner.get_ref())
            .finish()
    }
}

impl<T> AsyncRead for MessageIo<T>
where
    T: Stream<Item = io::Result<Bytes>> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T> AsyncWrite for MessageIo<T>
where
    T: Stream<Item = io::Result<Bytes>> + Sink<Bytes, Error = io::Error> + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let sink = Pin::new(self.inner.get_mut());
        ready!(sink.poll_ready(cx))?;
        let n = buf.len().min(MAX_WRITE);
        Pin::new(self.inner.get_mut())
            .start_send(Bytes::copy_from_slice(&buf[..n]))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_close(cx)
    }
}

impl<T> crate::proxy::ProxyStream for MessageIo<T> where
    T: Stream<Item = io::Result<Bytes>>
        + Sink<Bytes, Error = io::Error>
        + Send
        + Unpin
{
}

/// A read half and a write half joined into one `Stream + Sink`.
#[derive(Debug)]
pub struct Duplex<R, W> {
    pub read: R,
    pub write: W,
}

impl<R: Stream + Unpin, W: Unpin> Stream for Duplex<R, W> {
    type Item = R::Item;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.read).poll_next(cx)
    }
}

impl<R: Unpin, W: Sink<Bytes> + Unpin> Sink<Bytes> for Duplex<R, W> {
    type Error = W::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.write).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        Pin::new(&mut self.write).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.write).poll_close(cx)
    }
}

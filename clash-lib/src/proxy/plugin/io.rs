//! Bridges between tokio I/O and component-model byte streams.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::SinkExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::PollSender;
use wasmtime::{
    AsContextMut, StoreContextMut,
    component::{Destination, Source, StreamConsumer, StreamProducer, StreamResult},
};

const MAX_READ: usize = 64 * 1024;
const WRITE_QUEUE: usize = 4;

/// Feeds a guest-readable stream from an `AsyncRead`.
pub struct ReadProducer<R> {
    reader: Option<R>,
}

impl<R> ReadProducer<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: Some(reader),
        }
    }
}

impl<D, R> StreamProducer<D> for ReadProducer<R>
where
    R: AsyncRead + Send + Unpin + 'static,
{
    type Buffer = Option<u8>;
    type Item = u8;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let Some(reader) = self.reader.as_mut() else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        if dst.remaining(store.as_context_mut())? == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut dst = dst.as_direct(store, MAX_READ);
        let mut buf = ReadBuf::new(dst.remaining()?);
        match Pin::new(reader).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len();
                if n == 0 {
                    self.reader = None;
                    return Poll::Ready(Ok(StreamResult::Dropped));
                }
                dst.mark_written(n);
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Poll::Ready(Err(_)) => {
                self.reader = None;
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Drains a guest-written stream into an `AsyncWrite`.
///
/// Writes go through a task so that flushes (e.g. TLS records) happen even
/// when the guest stops writing, and the writer is shut down once the guest
/// closes the stream.
pub struct WriteConsumer {
    tx: PollSender<Bytes>,
}

impl WriteConsumer {
    pub fn new<W>(mut writer: W) -> Self
    where
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(WRITE_QUEUE);
        tokio::spawn(async move {
            while let Some(buf) = rx.recv().await {
                if writer.write_all(&buf).await.is_err() {
                    return;
                }
                if rx.is_empty() && writer.flush().await.is_err() {
                    return;
                }
            }
            let _ = writer.shutdown().await;
        });
        Self {
            tx: PollSender::new(tx),
        }
    }
}

impl<D> StreamConsumer<D> for WriteConsumer {
    type Item = u8;

    fn poll_consume(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        src: Source<Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        match self.tx.poll_ready_unpin(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => return Poll::Ready(Ok(StreamResult::Dropped)),
            Poll::Pending if finish => {
                return Poll::Ready(Ok(StreamResult::Cancelled));
            }
            Poll::Pending => return Poll::Pending,
        }
        let mut src = src.as_direct(store);
        let data = src.remaining()?;
        if data.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let n = data.len();
        let buf = Bytes::copy_from_slice(data);
        if self.tx.start_send_unpin(buf).is_err() {
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        src.mark_read(n);
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

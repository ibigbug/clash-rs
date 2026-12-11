//! Bridges between tokio I/O and component-model byte streams.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{SinkExt, Stream, StreamExt};

use crate::proxy::datagram::UdpPacket;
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
        // Bound each copy so queued bytes stay within WRITE_QUEUE chunks.
        let n = data.len().min(MAX_READ);
        let buf = Bytes::copy_from_slice(&data[..n]);
        if self.tx.start_send_unpin(buf).is_err() {
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        src.mark_read(n);
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

/// Feeds a guest-readable packet stream from a `Stream`.
pub struct PacketProducer<S, T> {
    source: Option<S>,
    map: fn(UdpPacket) -> T,
    _live: Option<tokio::sync::mpsc::Sender<()>>,
}

impl<S, T> PacketProducer<S, T> {
    pub fn new(
        source: S,
        map: fn(UdpPacket) -> T,
        live: Option<tokio::sync::mpsc::Sender<()>>,
    ) -> Self {
        Self {
            source: Some(source),
            map,
            _live: live,
        }
    }
}

impl<D, S, T> StreamProducer<D> for PacketProducer<S, T>
where
    S: Stream<Item = UdpPacket> + Send + Unpin + 'static,
    T: Send + Sync + 'static,
{
    type Buffer = Option<T>;
    type Item = T;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _store: StoreContextMut<'a, D>,
        mut dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let map = self.map;
        let Some(source) = self.source.as_mut() else {
            return Poll::Ready(Ok(StreamResult::Dropped));
        };
        match source.poll_next_unpin(cx) {
            Poll::Ready(Some(pkt)) => {
                dst.set_buffer(Some(map(pkt)));
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Poll::Ready(None) => {
                self.source = None;
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Poll::Pending if finish => Poll::Ready(Ok(StreamResult::Cancelled)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Drains a guest-written packet stream into a channel.
pub struct PacketConsumer<T> {
    tx: PollSender<UdpPacket>,
    map: fn(T) -> UdpPacket,
    _live: Option<tokio::sync::mpsc::Sender<()>>,
}

impl<T> PacketConsumer<T> {
    pub fn new(
        tx: tokio::sync::mpsc::Sender<UdpPacket>,
        map: fn(T) -> UdpPacket,
        live: Option<tokio::sync::mpsc::Sender<()>>,
    ) -> Self {
        Self {
            tx: PollSender::new(tx),
            map,
            _live: live,
        }
    }
}

impl<D, T> StreamConsumer<D> for PacketConsumer<T>
where
    T: wasmtime::component::Lift + Send + Sync + 'static,
{
    type Item = T;

    fn poll_consume(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        mut src: Source<Self::Item>,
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
        let mut item = None;
        src.read(store, &mut item)?;
        if let Some(item) = item {
            let pkt = (self.map)(item);
            if self.tx.start_send_unpin(pkt).is_err() {
                return Poll::Ready(Ok(StreamResult::Dropped));
            }
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{Sink, Stream, ready};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{
        Notify,
        mpsc::{Receiver, Sender},
    },
};
use tokio_util::sync::PollSender;

use crate::proxy::transport::message_io::{Duplex, MessageIo};

/// A TCP connection on the WireGuard stack, as seen by the proxy side.
///
/// Data goes through channels to the device task, which is kicked whenever
/// it has something new to do: data to send, a FIN, or room to deliver more.
#[derive(Debug)]
pub struct SocketPair {
    io: MessageIo<Duplex<FromDevice, ToDevice>>,
    tunnel: Option<KeepAlive>,
}

impl SocketPair {
    pub fn new(
        read: Receiver<Bytes>,
        write: Sender<Bytes>,
        kick: Arc<Notify>,
    ) -> Self {
        Self {
            io: MessageIo::wrap(Duplex {
                read: FromDevice {
                    rx: read,
                    kick: kick.clone(),
                },
                write: ToDevice {
                    tx: PollSender::new(write),
                    kick,
                },
            }),
            tunnel: None,
        }
    }

    /// Keeps `tunnel` alive for as long as this socket.
    pub fn keep_alive(&mut self, tunnel: KeepAlive) {
        self.tunnel = Some(tunnel);
    }
}

/// What a socket keeps alive: the tunnel that carries it.
pub type KeepAlive = std::sync::Arc<dyn std::any::Any + Send + Sync>;

#[derive(Debug)]
pub struct FromDevice {
    rx: Receiver<Bytes>,
    kick: Arc<Notify>,
}

impl Stream for FromDevice {
    type Item = io::Result<Bytes>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let data = ready!(self.rx.poll_recv(cx));
        // The device stops reading the socket while the channel is full; the
        // check follows the receive so a fill racing with it is not missed.
        if data.is_some() && self.rx.capacity() <= 1 {
            self.kick.notify_one();
        }
        Poll::Ready(data.map(Ok))
    }
}

impl Drop for FromDevice {
    fn drop(&mut self) {
        self.rx.close();
        self.kick.notify_one();
    }
}

#[derive(Debug)]
pub struct ToDevice {
    tx: PollSender<Bytes>,
    kick: Arc<Notify>,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "wireguard tcp socket closed")
}

impl Sink<Bytes> for ToDevice {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.tx.poll_reserve(cx).map_err(|_| closed())
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> io::Result<()> {
        self.tx.send_item(item).map_err(|_| closed())?;
        self.kick.notify_one();
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // The device sends a FIN once the channel is closed and drained.
        if !self.tx.is_closed() {
            self.tx.close();
            self.kick.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for ToDevice {
    fn drop(&mut self) {
        if !self.tx.is_closed() {
            self.tx.close();
            self.kick.notify_one();
        }
    }
}

impl AsyncRead for SocketPair {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for SocketPair {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl crate::proxy::ProxyStream for SocketPair {}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn pair(
        cap: usize,
    ) -> (SocketPair, Sender<Bytes>, Receiver<Bytes>, Arc<Notify>) {
        let (to_local, read) = tokio::sync::mpsc::channel(cap);
        let (write, from_local) = tokio::sync::mpsc::channel(cap);
        let kick = Arc::new(Notify::new());
        (
            SocketPair::new(read, write, kick.clone()),
            to_local,
            from_local,
            kick,
        )
    }

    #[tokio::test]
    async fn full_write_channel_wakes_when_drained() {
        let (mut socket, _to_local, mut from_local, kick) = pair(1);
        socket.write_all(b"one").await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .expect("a write kicks the device");

        let second = tokio::spawn(async move {
            socket.write_all(b"two").await.unwrap();
            socket
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "channel is full");
        assert_eq!(from_local.recv().await.unwrap(), &b"one"[..]);
        let _socket = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("draining the channel wakes the writer")
            .unwrap();
        assert_eq!(from_local.recv().await.unwrap(), &b"two"[..]);
    }

    #[tokio::test]
    async fn closed_device_is_an_error() {
        let (mut socket, _to_local, from_local, _kick) = pair(1);
        drop(from_local);
        let err = socket.write_all(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn shutdown_closes_the_write_channel() {
        let (mut socket, _to_local, mut from_local, kick) = pair(4);
        socket.write_all(b"tail").await.unwrap();
        kick.notified().await;
        socket.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .expect("shutdown kicks the device");
        assert_eq!(from_local.recv().await.unwrap(), &b"tail"[..]);
        assert!(from_local.recv().await.is_none(), "the device sees the FIN");
    }

    #[tokio::test]
    async fn reading_from_a_full_channel_kicks_the_device() {
        let (mut socket, to_local, _from_local, kick) = pair(1);
        to_local.send(Bytes::from_static(b"ab")).await.unwrap();
        let mut buf = [0u8; 1];
        socket.read_exact(&mut buf).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .expect("room in the channel kicks the device");
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"b");

        drop(to_local);
        assert_eq!(socket.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn dropping_the_socket_kicks_the_device() {
        let (socket, to_local, mut from_local, kick) = pair(1);
        drop(socket);
        tokio::time::timeout(Duration::from_secs(1), kick.notified())
            .await
            .expect("a dropped socket kicks the device");
        assert!(to_local.is_closed());
        assert!(from_local.recv().await.is_none());
    }
}

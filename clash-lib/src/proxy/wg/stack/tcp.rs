use std::fmt::Debug;

use bytes::{Bytes, BytesMut};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc::{Receiver, Sender},
};
use tracing::trace;

#[derive(Debug)]
pub struct SocketPair {
    pub read: Receiver<Bytes>,
    pub write: Sender<Bytes>,

    read_buf: BytesMut,
    tunnel: Option<KeepAlive>,
}

impl SocketPair {
    pub fn new(read: Receiver<Bytes>, write: Sender<Bytes>) -> Self {
        Self {
            read,
            write,
            read_buf: BytesMut::new(),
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

impl AsyncRead for SocketPair {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.read_buf.is_empty() {
            let len = std::cmp::min(self.read_buf.len(), buf.remaining());
            buf.put_slice(&self.read_buf.split_to(len));
            trace!(
                "reusing cached data sent {}, left {}",
                len,
                self.read_buf.len()
            );
            return std::task::Poll::Ready(Ok(()));
        }

        match self.read.poll_recv(cx) {
            std::task::Poll::Ready(Some(data)) => {
                let len = std::cmp::min(data.len(), buf.remaining());
                buf.put_slice(&data[..len]);
                self.read_buf.extend_from_slice(&data[len..]);
                trace!(
                    "socket got {} data, sent {}, left {}",
                    data.len(),
                    len,
                    self.read_buf.len()
                );
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for SocketPair {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        match self.write.try_send(buf.to_owned().into()) {
            Ok(_) => std::task::Poll::Ready(Ok(buf.len())),
            // The device side is gone (e.g. the connection was dropped
            // before it was set up); report it instead of pending forever.
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "wireguard tcp socket closed",
                )))
            }
            // TODO: a full channel returns Pending without registering a
            // waker; switching to PollSender fixes that.
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                std::task::Poll::Pending
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl crate::proxy::ProxyStream for SocketPair {}

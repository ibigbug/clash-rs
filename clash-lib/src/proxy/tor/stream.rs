use std::{
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};

use arti_client::DataStream;
use tokio::io::{AsyncRead, AsyncWrite};

// The Mutex only makes DataStream Sync; polling takes `&mut self`, so it is
// accessed with `get_mut` and never contended.
#[derive(Debug)]
pub(super) struct StreamWrapper(Mutex<DataStream>);

impl StreamWrapper {
    pub(super) fn new(stream: DataStream) -> Self {
        Self(Mutex::new(stream))
    }

    fn stream(self: Pin<&mut Self>) -> Pin<&mut DataStream> {
        let stream = self
            .get_mut()
            .0
            .get_mut()
            .unwrap_or_else(|e| e.into_inner());
        Pin::new(stream)
    }
}

impl AsyncRead for StreamWrapper {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.stream().poll_read(cx, buf)
    }
}

impl AsyncWrite for StreamWrapper {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.stream().poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.stream().poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.stream().poll_shutdown(cx)
    }
}

impl crate::proxy::ProxyStream for StreamWrapper {}

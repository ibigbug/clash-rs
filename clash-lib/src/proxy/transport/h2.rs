use async_trait::async_trait;
use bytes::Bytes;
use futures::{Sink, Stream, ready};
use h2::{RecvStream, SendStream};
use http::Request;
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tracing::error;

use super::{
    Transport,
    message_io::{Duplex, MAX_WRITE, MessageIo},
};
use crate::{common::errors::map_io_error, proxy::AnyStream};

pub struct Client {
    pub hosts: Vec<String>,
    pub headers: HashMap<String, String>,
    pub method: http::Method,
    pub path: http::uri::PathAndQuery,
}

impl Client {
    pub fn new(
        hosts: Vec<String>,
        headers: HashMap<String, String>,
        method: http::Method,
        path: http::uri::PathAndQuery,
    ) -> Self {
        Self {
            hosts,
            headers,
            method,
            path,
        }
    }

    fn req(&self) -> std::io::Result<Request<()>> {
        let uri_idx = rand::random_range(0..self.hosts.len());
        let uri = {
            http::Uri::builder()
                .scheme("https")
                .authority(self.hosts[uri_idx].as_str())
                .path_and_query(self.path.clone())
                .build()
                .map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                })?
        };
        let mut request = Request::builder()
            .uri(uri)
            .method(self.method.clone())
            .version(http::Version::HTTP_2);
        for (k, v) in self.headers.iter() {
            if k != "Host" {
                request = request.header(k, v);
            }
        }

        Ok(request.body(()).expect("build req"))
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        let (mut client, h2) =
            h2::client::handshake(stream).await.map_err(map_io_error)?;
        let req = self.req()?;
        let (resp, send_stream) =
            client.send_request(req, false).map_err(map_io_error)?;
        tokio::spawn(async move {
            if let Err(e) = h2.await {
                error!("h2 error: {}", e);
            }
        });

        let recv_stream = resp.await.map_err(map_io_error)?.into_body();

        Ok(Box::new(Http2Stream::new(recv_stream, send_stream)))
    }
}

pub type Http2Stream = MessageIo<Duplex<H2Recv, H2Sink>>;

impl Http2Stream {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        MessageIo::wrap(Duplex {
            read: H2Recv(recv),
            write: H2Sink::new(send),
        })
    }
}

/// DATA frames of an h2 body as a stream; a reset is an error, not EOF.
#[derive(Debug)]
pub struct H2Recv(pub RecvStream);

impl Stream for H2Recv {
    type Item = io::Result<Bytes>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let recv = &mut self.0;
        Poll::Ready(match ready!(recv.poll_data(cx)) {
            Some(Ok(data)) => {
                // Released on receipt so a slow reader doesn't stall the
                // window.
                Some(
                    recv.flow_control()
                        .release_capacity(data.len())
                        .map(|_| data)
                        .map_err(|e| {
                            io::Error::new(io::ErrorKind::ConnectionReset, e)
                        }),
                )
            }
            Some(Err(e)) => {
                Some(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)))
            }
            None => None,
        })
    }
}

/// Sends messages on an h2 stream, at most one message ahead of the peer's
/// flow-control window; closing sends END_STREAM.
#[derive(Debug)]
pub struct H2Sink {
    send: SendStream<Bytes>,
    closed: bool,
}

impl H2Sink {
    pub fn new(send: SendStream<Bytes>) -> Self {
        Self {
            send,
            closed: false,
        }
    }
}

fn broken_pipe(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e)
}

impl Sink<Bytes> for H2Sink {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(broken_pipe("h2 stream already closed")));
        }
        // `capacity()` excludes data h2 still buffers, so a positive value
        // means everything sent so far fits the window.
        loop {
            self.send.reserve_capacity(MAX_WRITE);
            if self.send.capacity() > 0 {
                return Poll::Ready(Ok(()));
            }
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(broken_pipe(e))),
                None => return Poll::Ready(Err(broken_pipe("h2 stream closed"))),
            }
        }
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> io::Result<()> {
        if item.is_empty() {
            return Ok(());
        }
        // h2 splits it into DATA frames as the window allows.
        self.send.send_data(item, false).map_err(broken_pipe)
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
        // An empty END_STREAM frame needs no window.
        if !self.closed {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(broken_pipe)?;
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A client `Http2Stream` talking to an in-memory h2 server. Returns the
    /// client stream and the server's request body and response sender.
    async fn pair() -> (Http2Stream, RecvStream, SendStream<Bytes>) {
        pair_with_window(65_535).await
    }

    async fn pair_with_window(
        window: u32,
    ) -> (Http2Stream, RecvStream, SendStream<Bytes>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(window)
                .handshake(server_io)
                .await
                .unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            (req.into_body(), send)
        });

        let (mut client, conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(conn);
        let req = Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (resp, send) = client.send_request(req, false).unwrap();
        let (server_body, server_send) = server.await.unwrap();
        let recv = resp.await.unwrap().into_body();
        (Http2Stream::new(recv, send), server_body, server_send)
    }

    #[tokio::test]
    async fn shutdown_sends_end_stream() {
        let (mut stream, mut server_body, _server_send) = pair().await;
        let got = tokio::time::timeout(Duration::from_secs(1), async {
            stream.write_all(b"hello").await.unwrap();
            stream.shutdown().await.unwrap();
            // Shutting down twice is harmless.
            stream.shutdown().await.unwrap();

            // The peer only sees the end of the body if END_STREAM was sent.
            let mut got = Vec::new();
            while let Some(chunk) = server_body.data().await {
                let chunk = chunk.unwrap();
                server_body
                    .flow_control()
                    .release_capacity(chunk.len())
                    .unwrap();
                got.extend_from_slice(&chunk);
            }
            got
        })
        .await
        .expect("shutdown and END_STREAM must not hang");
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn empty_data_frames_are_not_eof() {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_data(Bytes::new(), false).unwrap();
        server_send
            .send_data(Bytes::from_static(b"x"), false)
            .unwrap();
        server_send.send_data(Bytes::new(), true).unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"x");
    }

    #[tokio::test]
    async fn reset_is_an_error_not_eof() {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_reset(h2::Reason::INTERNAL_ERROR);

        let mut got = Vec::new();
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            stream.read_to_end(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    /// Writes run at most one message ahead of the peer's window, and all of
    /// it arrives once the peer reads.
    #[tokio::test]
    async fn large_write_follows_flow_control() {
        let (mut stream, mut server_body, _server_send) =
            pair_with_window(1024).await;
        let data: Vec<u8> = (0..1024 * 1024).map(|i| i as u8).collect();

        // Without a reader, writes stall after one message past the window.
        let mut off = 0;
        while let Ok(n) = tokio::time::timeout(
            Duration::from_millis(200),
            stream.write(&data[off..]),
        )
        .await
        {
            off += n.unwrap();
            assert!(off <= 1024 + MAX_WRITE, "wrote {off} bytes past the window");
        }
        assert!(off > 0);

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(chunk) = server_body.data().await {
                let chunk = chunk.unwrap();
                server_body
                    .flow_control()
                    .release_capacity(chunk.len())
                    .unwrap();
                got.extend_from_slice(&chunk);
            }
            got
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&data[off..]).await.unwrap();
            stream.shutdown().await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(reader.await.unwrap(), data);
    }

    #[tokio::test]
    async fn write_after_reset_is_an_error() {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_reset(h2::Reason::CANCEL);
        let err = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Err(e) = stream.write_all(b"x").await {
                    return e;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn shutdown_after_reset_keeps_failing() {
        let (mut stream, _server_body, mut server_send) = pair().await;
        server_send.send_reset(h2::Reason::CANCEL);
        tokio::time::timeout(Duration::from_secs(1), async {
            while stream.write_all(b"x").await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the reset reaches the client");
        assert!(stream.shutdown().await.is_err());
        assert!(stream.shutdown().await.is_err(), "a retry is no success");
    }
}

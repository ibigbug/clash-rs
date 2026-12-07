use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures::ready;
use h2::{RecvStream, SendStream};
use http::Request;
use std::{
    collections::HashMap,
    fmt::Debug,
    io,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::error;

use super::Transport;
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

pub struct Http2Stream {
    recv: RecvStream,
    send: SendStream<Bytes>,
    buffer: BytesMut,
    write_closed: bool,
}

impl Debug for Http2Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2Stream")
            .field("recv", &self.recv)
            .field("send", &self.send)
            .field("buffer", &self.buffer)
            .finish()
    }
}

impl Http2Stream {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            buffer: BytesMut::with_capacity(1024 * 4),
            write_closed: false,
        }
    }
}

/// Wait until `send` may carry data, asking for `want` bytes of window.
///
/// Returns how many bytes can be sent now (at least one).
pub(super) fn poll_send_capacity(
    send: &mut SendStream<Bytes>,
    cx: &mut Context<'_>,
    want: usize,
) -> Poll<io::Result<usize>> {
    loop {
        send.reserve_capacity(want);
        let cap = send.capacity();
        if cap > 0 {
            return Poll::Ready(Ok(cap.min(want)));
        }
        // `poll_capacity` only reports increases, so re-check `capacity()`
        // after each one instead of trusting the value it returns.
        match ready!(send.poll_capacity(cx)) {
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    e,
                )));
            }
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2 stream closed",
                )));
            }
        }
    }
}

impl AsyncRead for Http2Stream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.buffer.is_empty() {
            let to_read = std::cmp::min(self.buffer.len(), buf.remaining());
            let data = self.buffer.split_to(to_read);
            buf.put_slice(&data);
            return Poll::Ready(Ok(()));
        }
        loop {
            let data = match ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => data,
                // A reset is not a clean end of stream.
                Some(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        e,
                    )));
                }
                None => return Poll::Ready(Ok(())),
            };
            // Release capacity for the entire received frame, including
            // bytes saved to self.buffer.  This keeps the H2 flow-control
            // window open so the remote end can send the next frame
            // immediately rather than stalling until the application reads
            // the buffered bytes.
            self.recv
                .flow_control()
                .release_capacity(data.len())
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e))?;
            // An empty DATA frame carries nothing; returning it would read
            // as EOF.
            if data.is_empty() {
                continue;
            }
            let to_read = std::cmp::min(data.len(), buf.remaining());
            buf.put_slice(&data[..to_read]);
            if to_read < data.len() {
                self.buffer.extend_from_slice(&data[to_read..]);
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for Http2Stream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = ready!(poll_send_capacity(&mut self.send, cx, buf.len()))?;
        self.send
            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        // An empty DATA frame with END_STREAM needs no flow-control window.
        // Waiting on `poll_capacity` for it never completed.
        if !self.write_closed {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl crate::proxy::ProxyStream for Http2Stream {}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A client `Http2Stream` talking to an in-memory h2 server. Returns the
    /// client stream and the server's request body and response sender.
    async fn pair() -> (Http2Stream, RecvStream, SendStream<Bytes>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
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
}

use std::{fmt::Debug, pin::Pin, task::Poll};

use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream, ready};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use crate::{
    common::errors::{map_io_error, new_io_error},
    proxy::AnyStream,
};

pub struct WebsocketConn {
    inner: WebSocketStream<AnyStream>,
    read_buffer: BytesMut,
    /// The peer sent Close; its reply must be flushed before reporting EOF.
    closing: bool,
}

/// Keep socket errors (e.g. `ConnectionReset`) intact; only protocol
/// errors need wrapping.
fn ws_io_error(e: tokio_tungstenite::tungstenite::Error) -> std::io::Error {
    match e {
        tokio_tungstenite::tungstenite::Error::Io(e) => e,
        e => map_io_error(e),
    }
}

impl Debug for WebsocketConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebsocketConn")
            .field("read_buffer", &self.read_buffer)
            .finish()
    }
}

impl WebsocketConn {
    pub fn from_websocket(stream: WebSocketStream<AnyStream>) -> Self {
        Self {
            inner: stream,
            read_buffer: BytesMut::new(),
            closing: false,
        }
    }
}

impl AsyncRead for WebsocketConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.read_buffer.is_empty() {
            let to_read = std::cmp::min(buf.remaining(), self.read_buffer.len());
            let for_read = self.read_buffer.split_to(to_read);
            buf.put_slice(&for_read);
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.closing {
                // Send tungstenite's queued Close reply so the peer isn't
                // left waiting. Errors saying the handshake already finished
                // are still a clean EOF; real I/O failures are reported.
                use tokio_tungstenite::tungstenite::Error as WsError;
                return Poll::Ready(
                    match ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
                        Ok(())
                        | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                            Ok(())
                        }
                        Err(e) => Err(ws_io_error(e)),
                    },
                );
            }
            let msg = match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(msg)) => msg,
                Some(Err(e)) => return Poll::Ready(Err(ws_io_error(e))),
                // The connection is closed: EOF.
                None => return Poll::Ready(Ok(())),
            };
            match msg {
                // Returning an empty read would look like EOF, so skip
                // empty frames.
                Message::Binary(data) if data.is_empty() => {}
                Message::Binary(data) => {
                    let to_read = std::cmp::min(buf.remaining(), data.len());
                    buf.put_slice(&data[..to_read]);
                    if to_read < data.len() {
                        self.read_buffer.extend_from_slice(&data[to_read..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Message::Close(_) => self.closing = true,
                // Control frames are handled by tungstenite (it queues the
                // Pong reply itself); they carry no stream data.
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                Message::Text(_) => {
                    return Poll::Ready(Err(new_io_error(
                        "ws invalid message type",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for WebsocketConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        // poll_ready flushes any previously queued frame before accepting a
        // new one.  Once it returns Ready the sink is empty and we can safely
        // queue the next frame with start_send.
        //
        // We intentionally do NOT call poll_flush here.  Per the AsyncWrite
        // contract poll_write should only buffer data; the caller is
        // responsible for calling poll_flush when it needs the data on the
        // wire.  Flushing inside poll_write caused a data-duplication bug:
        // if poll_flush returned Poll::Pending, poll_write returned Pending
        // without updating the caller's position counter, so the next
        // poll_write call would re-queue the same frame and send it twice.
        // An empty Binary frame would read as EOF on the other side.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(ws_io_error)?;
        let message = Message::Binary(Bytes::copy_from_slice(buf));
        Pin::new(&mut self.inner)
            .start_send(message)
            .map_err(ws_io_error)?;
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let Self { inner, .. } = self.get_mut();
        Pin::new(inner).poll_flush(cx).map_err(ws_io_error)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        // `poll_close` sends the Close frame itself, once, and then waits
        // for it to be flushed.
        let Self { inner, .. } = self.get_mut();
        Pin::new(inner).poll_close(cx).map_err(ws_io_error)
    }
}

impl crate::proxy::ProxyStream for WebsocketConn {}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn pair() -> (WebsocketConn, WebSocketStream<AnyStream>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            tokio_tungstenite::accept_async(Box::new(server_io) as AnyStream)
                .await
                .unwrap()
        });
        let (client, _) = tokio_tungstenite::client_async(
            "ws://example.com/",
            Box::new(client_io) as AnyStream,
        )
        .await
        .unwrap();
        (WebsocketConn::from_websocket(client), server.await.unwrap())
    }

    /// Ping/Pong and empty Binary frames carry no stream data and must not
    /// end the stream.
    #[tokio::test]
    async fn control_and_empty_frames_are_skipped() {
        let (mut conn, mut server) = pair().await;
        server.send(Message::Ping(Bytes::new())).await.unwrap();
        server.send(Message::Binary(Bytes::new())).await.unwrap();
        server.send(Message::Pong(Bytes::new())).await.unwrap();
        server
            .send(Message::Binary(Bytes::from_static(b"hi")))
            .await
            .unwrap();
        server.close(None).await.unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), conn.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hi");
    }

    /// When the peer closes, the reader replies before reporting EOF, so the
    /// peer's close handshake completes even if we never write again.
    #[tokio::test]
    async fn peer_close_gets_a_reply() {
        let (mut conn, mut server) = pair().await;
        server.send(Message::Ping(Bytes::new())).await.unwrap();
        server.close(None).await.unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), conn.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(got.is_empty());

        // `conn` stays alive and idle: the server only finishes if the
        // reply was flushed during the read.
        let rest = tokio::time::timeout(Duration::from_secs(1), async {
            let mut msgs = Vec::new();
            while let Some(Ok(msg)) = server.next().await {
                msgs.push(msg);
            }
            msgs
        })
        .await
        .expect("close reply must be sent");
        assert!(rest.iter().any(|m| matches!(m, Message::Close(_))));
        drop(conn);
    }

    #[tokio::test]
    async fn empty_write_sends_nothing() {
        let (mut conn, mut server) = pair().await;
        assert_eq!(conn.write(b"").await.unwrap(), 0);
        conn.write_all(b"data").await.unwrap();
        conn.flush().await.unwrap();
        let msg = server.next().await.unwrap().unwrap();
        assert_eq!(msg, Message::Binary(Bytes::from_static(b"data")));
    }
}

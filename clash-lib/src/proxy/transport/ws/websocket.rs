use std::{
    fmt::Debug,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{Sink, Stream, ready};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error as WsError, Message},
};

use crate::{
    common::errors::{map_io_error, new_io_error},
    proxy::{AnyStream, transport::message_io::MessageIo},
};

pub type WebsocketConn = MessageIo<WsMessages>;

impl WebsocketConn {
    pub fn from_websocket(stream: WebSocketStream<AnyStream>) -> Self {
        MessageIo::wrap(WsMessages {
            inner: stream,
            closing: false,
        })
    }
}

/// Binary messages of a WebSocket as `Stream + Sink` of bytes.
pub struct WsMessages {
    inner: WebSocketStream<AnyStream>,
    /// The peer sent Close; its reply must be flushed before reporting EOF.
    closing: bool,
}

impl Debug for WsMessages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsMessages")
            .field("closing", &self.closing)
            .finish()
    }
}

/// Keep socket errors (e.g. `ConnectionReset`) intact; only protocol
/// errors need wrapping.
fn ws_io_error(e: WsError) -> io::Error {
    match e {
        WsError::Io(e) => e,
        e => map_io_error(e),
    }
}

impl Stream for WsMessages {
    type Item = io::Result<Bytes>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        loop {
            if self.closing {
                // Send tungstenite's queued Close reply so the peer isn't
                // left waiting; "already closed" errors are still a clean EOF.
                return Poll::Ready(
                    match ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
                        Ok(())
                        | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                            None
                        }
                        Err(e) => Some(Err(ws_io_error(e))),
                    },
                );
            }
            let msg = match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(msg)) => msg,
                Some(Err(e)) => return Poll::Ready(Some(Err(ws_io_error(e)))),
                None => return Poll::Ready(None),
            };
            match msg {
                Message::Binary(data) => return Poll::Ready(Some(Ok(data))),
                Message::Close(_) => self.closing = true,
                // tungstenite answers Pings itself; control frames carry no
                // data.
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                Message::Text(_) => {
                    return Poll::Ready(Some(Err(new_io_error(
                        "ws invalid message type",
                    ))));
                }
            }
        }
    }
}

impl Sink<Bytes> for WsMessages {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_ready(cx)
            .map_err(ws_io_error)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> io::Result<()> {
        // An empty Binary frame would read as EOF on some peers.
        if item.is_empty() {
            return Ok(());
        }
        Pin::new(&mut self.inner)
            .start_send(Message::Binary(item))
            .map_err(ws_io_error)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(ws_io_error)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // Sends the Close frame once, then waits for it to be flushed.
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map_err(ws_io_error)
    }
}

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

    #[tokio::test]
    async fn large_write_and_shutdown_send_data_then_close() {
        let (mut conn, mut server) = pair().await;
        let data: Vec<u8> = (0..300 * 1024).map(|i| i as u8).collect();
        let writer = async {
            conn.write_all(&data).await.unwrap();
            conn.shutdown().await.unwrap();
        };
        let reader = async {
            let mut got = Vec::new();
            let mut closed = false;
            while let Some(msg) = server.next().await {
                match msg.unwrap() {
                    Message::Binary(b) => got.extend_from_slice(&b),
                    Message::Close(_) => closed = true,
                    m => panic!("unexpected {m:?}"),
                }
            }
            (got, closed)
        };
        let (_, (got, closed)) =
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(writer, reader)
            })
            .await
            .unwrap();
        assert_eq!(got, data);
        assert!(closed);
    }
}

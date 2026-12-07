use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::ready;
use h2::{RecvStream, SendStream};
use http::{Request, Uri, Version};
use prost::encoding::{decode_varint, encode_varint};
use std::{
    fmt::Debug,
    io,
    io::{Error, ErrorKind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, mpsc},
};
use tracing::warn;

use super::Transport;
use crate::{common::errors::map_io_error, proxy::AnyStream};

#[derive(Clone)]
pub struct Client {
    pub host: String,
    pub path: http::uri::PathAndQuery,
}

impl Client {
    pub fn new(host: String, path: http::uri::PathAndQuery) -> Self {
        Self { host, path }
    }

    fn req(&self) -> io::Result<Request<()>> {
        let uri: Uri = {
            Uri::builder()
                .scheme("https")
                .authority(self.host.as_str())
                .path_and_query(format!("{}/Tun", self.path.as_str()))
                .build()
                .map_err(map_io_error)?
        };
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .version(Version::HTTP_2)
            .header("content-type", "application/grpc")
            .header("user-agent", "tonic/0.10");
        Ok(request.body(()).unwrap())
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        let (client, h2) = h2::client::Builder::new()
            .initial_connection_window_size(0x7FFFFFFF)
            .initial_window_size(0x7FFFFFFF)
            .initial_max_send_streams(1024)
            .enable_push(false)
            .handshake(stream)
            .await
            .map_err(map_io_error)?;
        let mut client = client.ready().await.map_err(map_io_error)?;

        let req = self.req()?;
        let (resp, send_stream) =
            client.send_request(req, false).map_err(map_io_error)?;
        tokio::spawn(async move {
            if let Err(e) = h2.await {
                // TODO: collect this somewhere?
                warn!("http2 got err:{:?}", e);
            }
        });

        let (init_sender, init_ready) = mpsc::channel(1);
        let recv_stream = Arc::new(Mutex::new(None));

        {
            let recv_stream = recv_stream.clone();
            tokio::spawn(async move {
                match resp.await {
                    Ok(resp) => {
                        match resp.status() {
                            http::StatusCode::OK => {}
                            _ => {
                                warn!(
                                    "grpc handshake resp err: {:?}",
                                    resp.into_body().data().await
                                );
                                return;
                            }
                        }
                        let stream = resp.into_body();
                        recv_stream.lock().await.replace(stream);
                    }
                    Err(e) => {
                        warn!("grpc resp err: {:?}", e);
                    }
                }
                let _ = init_sender.send(()).await;
            });
        }

        Ok(Box::new(GrpcStream::new(
            init_ready,
            recv_stream,
            send_stream,
        )))
    }
}

pub struct GrpcStream {
    init_ready: mpsc::Receiver<()>,
    recv: Arc<Mutex<Option<RecvStream>>>,
    send: SendStream<Bytes>,
    buffer: BytesMut,
    payload_len: usize,
}

impl Debug for GrpcStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcStream")
            .field("send", &self.send)
            .field("buffer", &self.buffer)
            .field("payload_len", &self.payload_len)
            .finish()
    }
}

impl GrpcStream {
    pub fn new(
        init_ready: mpsc::Receiver<()>,
        recv: Arc<Mutex<Option<RecvStream>>>,
        send: SendStream<Bytes>,
    ) -> Self {
        Self {
            init_ready,
            recv,
            send,
            buffer: BytesMut::with_capacity(1024 * 4),
            payload_len: 0,
        }
    }

    // encode data to grpc + protobuf format
    fn encode_buf(data: &[u8]) -> Bytes {
        let mut protobuf_header = BytesMut::with_capacity(10 + 1);
        protobuf_header.put_u8(0x0a);
        encode_varint(data.len() as u64, &mut protobuf_header);
        let mut grpc_header = [0u8; 5];
        let grpc_payload_len = (protobuf_header.len() + data.len()) as u32;
        grpc_header[1..5].copy_from_slice(&grpc_payload_len.to_be_bytes());

        let mut buf = BytesMut::with_capacity(
            grpc_header.len() + protobuf_header.len() + data.len(),
        );
        buf.put_slice(&grpc_header[..]);
        buf.put_slice(&protobuf_header.freeze()[..]);
        buf.put_slice(data);
        buf.freeze()
    }
}

/// Move buffered gRPC payload into `buf`, parsing message headers as
/// needed.
///
/// Stops when `buf` is full or `buffer` no longer holds a complete header.
/// Empty messages are skipped so that data queued behind them is still
/// delivered.
fn drain_grpc_buffer(
    buffer: &mut BytesMut,
    payload_len: &mut usize,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> io::Result<()> {
    loop {
        if *payload_len == 0 {
            if buffer.len() <= 6 {
                return Ok(());
            }
            // A DATA frame can end inside the length varint; wait for the
            // rest instead of failing to decode it.
            let varint = &buffer[6..buffer.len().min(6 + 10)];
            if !varint.iter().any(|b| b & 0x80 == 0) {
                if varint.len() < 10 {
                    return Ok(());
                }
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid grpc varint",
                ));
            }
            buffer.advance(6);
            *payload_len = decode_varint(buffer).map_err(map_io_error)? as usize;
            continue;
        }

        let to_read = (*payload_len).min(buf.remaining()).min(buffer.len());
        if to_read == 0 {
            return Ok(());
        }
        buf.put_slice(&buffer.split_to(to_read));
        *payload_len -= to_read;
    }
}

impl AsyncRead for GrpcStream {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        ready!(self.init_ready.poll_recv(cx));

        let recv = self.recv.clone();

        // The init task fills `recv` before signalling `init_ready` and drops
        // its guard right away, so the lock is never contended here.
        let Ok(mut recv) = recv.try_lock() else {
            return Poll::Ready(Err(Error::other("grpc recv stream is busy")));
        };
        let Some(recv) = recv.as_mut() else {
            warn!("grpc initialization error");
            return Poll::Ready(Err(Error::new(
                ErrorKind::ConnectionReset,
                "initialization error",
            )));
        };

        let filled_before = buf.filled().len();
        {
            let this = &mut *self;
            drain_grpc_buffer(&mut this.buffer, &mut this.payload_len, buf)?;
        }
        if buf.filled().len() > filled_before {
            return Poll::Ready(Ok(()));
        }

        // Keep pulling DATA frames until we hand the caller at least one
        // byte. Returning Ready(Ok) with nothing filled reads as EOF, which
        // happens when a frame carries only a header, a few header bytes or
        // an empty message.
        loop {
            match ready!(Pin::new(&mut *recv).poll_data(cx)) {
                Some(Ok(b)) => {
                    self.buffer.extend_from_slice(&b[..]);
                    recv.flow_control()
                        .release_capacity(b.len())
                        .map_err(|e| Error::new(ErrorKind::ConnectionReset, e))?;

                    {
                        let this = &mut *self;
                        drain_grpc_buffer(
                            &mut this.buffer,
                            &mut this.payload_len,
                            buf,
                        )?;
                    }
                    if buf.filled().len() > filled_before {
                        return Poll::Ready(Ok(()));
                    }
                }
                Some(Err(e)) => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::ConnectionReset,
                        e,
                    )));
                }
                None => {
                    // The peer ended the stream. That is a clean EOF only on
                    // a message boundary; anything buffered or still owed
                    // means the message was cut short.
                    return Poll::Ready(
                        if self.payload_len == 0 && self.buffer.is_empty() {
                            Ok(())
                        } else {
                            Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "grpc stream ended mid-message",
                            ))
                        },
                    );
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let encoded_buf = Self::encode_buf(buf);

        self.send.reserve_capacity(encoded_buf.len());

        Poll::Ready(match ready!(self.send.poll_capacity(cx)) {
            Some(Ok(_)) => self.send.send_data(encoded_buf, false).map_or_else(
                |e| {
                    warn!("grpc write error: {}", e);
                    Err(Error::new(ErrorKind::BrokenPipe, e))
                },
                |_| Ok(buf.len()),
            ),
            Some(Err(e)) => {
                warn!("grpc poll_capacity error: {}", e);
                Err(Error::new(ErrorKind::BrokenPipe, e))
            }
            _ => Err(Error::new(ErrorKind::BrokenPipe, "broken pipe")),
        })
    }

    #[inline]
    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.send.send_reset(h2::Reason::NO_ERROR);
        self.send
            .poll_reset(cx)
            .map_err(map_io_error)
            .map(|_| Ok(()))
    }
}

impl crate::proxy::ProxyStream for GrpcStream {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_skips_empty_messages_and_waits_for_full_header() {
        // An empty message followed by "hello", as two encoded messages.
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&GrpcStream::encode_buf(&[]));
        buffer.extend_from_slice(&GrpcStream::encode_buf(b"hello"));
        let mut payload_len = 0;
        let mut storage = [0u8; 16];
        let mut buf = tokio::io::ReadBuf::new(&mut storage);

        drain_grpc_buffer(&mut buffer, &mut payload_len, &mut buf).unwrap();
        assert_eq!(buf.filled(), b"hello");
        assert!(buffer.is_empty());
        assert_eq!(payload_len, 0);

        // A partial header is left alone until more bytes arrive.
        let mut partial = BytesMut::from(&GrpcStream::encode_buf(b"x")[..4]);
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(&mut partial, &mut payload_len, &mut buf).unwrap();
        assert!(buf.filled().is_empty());
        assert_eq!(partial.len(), 4);
    }

    #[test]
    fn drain_waits_for_split_varint() {
        // "ab", then a 200-byte message whose 2-byte varint is cut after
        // its first byte.
        let big = vec![7u8; 200];
        let first = GrpcStream::encode_buf(b"ab");
        let second = GrpcStream::encode_buf(&big);
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&first);
        buffer.extend_from_slice(&second[..7]);
        let mut payload_len = 0;
        let mut storage = [0u8; 256];

        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(&mut buffer, &mut payload_len, &mut buf).unwrap();
        assert_eq!(buf.filled(), b"ab");

        buffer.extend_from_slice(&second[7..]);
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(&mut buffer, &mut payload_len, &mut buf).unwrap();
        assert_eq!(buf.filled(), &big[..]);
    }
}

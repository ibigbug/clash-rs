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

use super::{Transport, h2::poll_send_capacity};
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
    msg: MessageState,
    write_closed: bool,
}

/// Where the reader is inside the current gRPC message.
#[derive(Debug, Default)]
struct MessageState {
    /// Payload bytes of the current message not yet handed to the caller.
    payload: usize,
    /// Bytes after the payload that belong to the message but aren't the
    /// `data` field (other protobuf fields); discarded.
    skip: usize,
}

impl Debug for GrpcStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcStream")
            .field("send", &self.send)
            .field("buffer", &self.buffer)
            .field("msg", &self.msg)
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
            msg: MessageState::default(),
            write_closed: false,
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

/// Upper bound on the bytes `encode_buf` adds around the payload: the
/// 5-byte gRPC prefix, the protobuf tag and a varint length.
const MAX_ENCODE_OVERHEAD: usize = 5 + 1 + 10;

/// A parsed message header at the start of the buffer.
#[derive(Debug, PartialEq, Eq)]
struct MessageHeader {
    /// Bytes to consume: gRPC prefix, plus the tag and varint if present.
    header_len: usize,
    payload: usize,
    skip: usize,
}

/// Parse the gRPC message header (5-byte prefix, then the `bytes data = 1`
/// tag and its varint length) at the start of `buf`.
///
/// Returns `Ok(None)` until the whole header is buffered: a DATA frame can
/// end anywhere, including in the middle of the varint.
fn parse_message_header(buf: &[u8]) -> io::Result<Option<MessageHeader>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    if buf[0] != 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "compressed grpc messages are not supported",
        ));
    }
    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if msg_len == 0 {
        return Ok(Some(MessageHeader {
            header_len: 5,
            payload: 0,
            skip: 0,
        }));
    }
    let Some(&tag) = buf.get(5) else {
        return Ok(None);
    };
    if tag != 0x0a {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("unexpected grpc message field tag: {tag:#x}"),
        ));
    }
    // The varint can't extend past the message body (which starts at 5
    // and includes the tag) or past 10 bytes.
    let varint_max = (msg_len - 1).min(10);
    let varint = &buf[6..buf.len().min(6 + varint_max)];
    let Some(varint_len) = varint.iter().position(|b| b & 0x80 == 0).map(|i| i + 1)
    else {
        if varint.len() < varint_max {
            return Ok(None);
        }
        return Err(Error::new(ErrorKind::InvalidData, "invalid grpc varint"));
    };
    let payload = decode_varint(&mut &varint[..varint_len]).map_err(map_io_error)?;
    // Body space left after the tag and varint; compare before converting so
    // a huge varint can't overflow or wrap.
    let room = msg_len - 1 - varint_len;
    if payload > room as u64 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "grpc payload is longer than its message",
        ));
    }
    let payload = payload as usize;
    Ok(Some(MessageHeader {
        header_len: 6 + varint_len,
        payload,
        skip: room - payload,
    }))
}

/// Move buffered gRPC payload into `buf`, parsing message headers as
/// needed.
///
/// Stops when `buf` is full or `buffer` no longer holds a complete header.
/// Empty messages are skipped so that data queued behind them is still
/// delivered. Once any payload is copied it stops before the next header,
/// so a malformed later message can't make the caller drop bytes already
/// in `buf`; the error surfaces on the next call.
fn drain_grpc_buffer(
    buffer: &mut BytesMut,
    msg: &mut MessageState,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> io::Result<()> {
    let filled_before = buf.filled().len();
    loop {
        if msg.payload > 0 {
            let to_read = msg.payload.min(buf.remaining()).min(buffer.len());
            if to_read == 0 {
                return Ok(());
            }
            buf.put_slice(&buffer.split_to(to_read));
            msg.payload -= to_read;
            continue;
        }
        if msg.skip > 0 {
            let n = msg.skip.min(buffer.len());
            if n == 0 {
                return Ok(());
            }
            buffer.advance(n);
            msg.skip -= n;
            continue;
        }
        if buf.filled().len() > filled_before {
            return Ok(());
        }
        let Some(header) = parse_message_header(buffer)? else {
            return Ok(());
        };
        buffer.advance(header.header_len);
        msg.payload = header.payload;
        msg.skip = header.skip;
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
            drain_grpc_buffer(&mut this.buffer, &mut this.msg, buf)?;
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
                        drain_grpc_buffer(&mut this.buffer, &mut this.msg, buf)?;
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
                        if self.msg.payload == 0
                            && self.msg.skip == 0
                            && self.buffer.is_empty()
                        {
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
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let cap = ready!(poll_send_capacity(
            &mut self.send,
            cx,
            buf.len() + MAX_ENCODE_OVERHEAD
        ))?;
        // Send only what the window allows, so a fast writer can't queue
        // unbounded data inside h2. A tiny window may be overshot by the
        // header bytes; h2 holds those until the window opens.
        let n = buf
            .len()
            .min(cap.saturating_sub(MAX_ENCODE_OVERHEAD).max(1));
        self.send
            .send_data(Self::encode_buf(&buf[..n]), false)
            .map_err(|e| {
                warn!("grpc write error: {}", e);
                Error::new(ErrorKind::BrokenPipe, e)
            })?;
        Poll::Ready(Ok(n))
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
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // Half-close with END_STREAM. A RST_STREAM would also abort the
        // download direction and could drop the tail of the upload.
        if !self.write_closed {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(|e| Error::new(ErrorKind::BrokenPipe, e))?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl crate::proxy::ProxyStream for GrpcStream {}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(buffer: &mut BytesMut, msg: &mut MessageState) -> Vec<u8> {
        let mut storage = [0u8; 64];
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(buffer, msg, &mut buf).unwrap();
        buf.filled().to_vec()
    }

    #[test]
    fn drain_skips_empty_messages_and_waits_for_full_header() {
        // An empty message followed by "hello", as two encoded messages.
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&GrpcStream::encode_buf(&[]));
        buffer.extend_from_slice(&GrpcStream::encode_buf(b"hello"));
        let mut msg = MessageState::default();

        assert_eq!(drain(&mut buffer, &mut msg), b"hello");
        assert!(buffer.is_empty());
        assert_eq!(msg.payload, 0);

        // A partial header is left alone until more bytes arrive.
        let mut partial = BytesMut::from(&GrpcStream::encode_buf(b"x")[..4]);
        assert!(drain(&mut partial, &mut msg).is_empty());
        assert_eq!(partial.len(), 4);
    }

    /// Feed an encoded stream one byte at a time: every split point,
    /// including inside the 2-byte varint of a 200-byte message, must work.
    #[test]
    fn drain_handles_headers_split_across_frames() {
        let big = vec![7u8; 200];
        let mut wire = Vec::new();
        wire.extend_from_slice(&GrpcStream::encode_buf(b"ab"));
        wire.extend_from_slice(&GrpcStream::encode_buf(&big));
        wire.extend_from_slice(&GrpcStream::encode_buf(b"z"));

        let mut buffer = BytesMut::new();
        let mut msg = MessageState::default();
        let mut out = Vec::new();
        for b in wire {
            buffer.extend_from_slice(&[b]);
            out.extend(drain(&mut buffer, &mut msg));
        }
        let mut want = b"ab".to_vec();
        want.extend(&big);
        want.extend(b"z");
        assert_eq!(out, want);
        assert!(buffer.is_empty());
    }

    /// The gRPC length prefix is authoritative: extra protobuf fields after
    /// `data` are skipped instead of being read as the next header.
    #[test]
    fn drain_skips_unknown_trailing_fields() {
        let mut buffer = BytesMut::new();
        // msg_len = 1 tag + 1 varint + 3 data + 2 extra field bytes.
        buffer.extend_from_slice(&[0, 0, 0, 0, 7, 0x0a, 3, b'a', b'b', b'c']);
        buffer.extend_from_slice(&[0x10, 0x01]);
        buffer.extend_from_slice(&GrpcStream::encode_buf(b"next"));
        let mut msg = MessageState::default();
        assert_eq!(drain(&mut buffer, &mut msg), b"abc");
        assert_eq!(drain(&mut buffer, &mut msg), b"next");
    }

    /// Payload already copied is returned before a later malformed message
    /// is reported.
    #[test]
    fn drain_returns_payload_before_a_bad_header() {
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&GrpcStream::encode_buf(b"hello"));
        buffer.extend_from_slice(&[0, 0, 0, 0, 2, 0x12, 0]);
        let mut msg = MessageState::default();
        assert_eq!(drain(&mut buffer, &mut msg), b"hello");
        let mut storage = [0u8; 8];
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        assert!(drain_grpc_buffer(&mut buffer, &mut msg, &mut buf).is_err());
    }

    #[test]
    fn parse_rejects_malformed_headers() {
        // Compressed flag.
        assert!(parse_message_header(&[1, 0, 0, 0, 2, 0x0a, 0]).is_err());
        // Wrong field tag.
        assert!(parse_message_header(&[0, 0, 0, 0, 2, 0x12, 0]).is_err());
        // Payload longer than the message.
        assert!(parse_message_header(&[0, 0, 0, 0, 2, 0x0a, 5]).is_err());
        // A huge varint must not overflow the length check.
        let mut huge = vec![0, 0, 0, 0, 12, 0x0a];
        huge.extend([0xff; 9]);
        huge.push(0x01);
        assert!(parse_message_header(&huge).is_err());
        // The body ends right after the tag: no room for a varint.
        assert!(parse_message_header(&[0, 0, 0, 0, 1, 0x0a]).is_err());
        // Varint that never ends.
        let mut bad = vec![0, 0, 0, 0, 20, 0x0a];
        bad.extend([0xff; 10]);
        assert!(parse_message_header(&bad).is_err());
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
        let mut msg = MessageState::default();
        let mut storage = [0u8; 256];

        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(&mut buffer, &mut msg, &mut buf).unwrap();
        assert_eq!(buf.filled(), b"ab");

        // Still incomplete: nothing more, and no error.
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(&mut buffer, &mut msg, &mut buf).unwrap();
        assert!(buf.filled().is_empty());

        buffer.extend_from_slice(&second[7..]);
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        drain_grpc_buffer(&mut buffer, &mut msg, &mut buf).unwrap();
        assert_eq!(buf.filled(), &big[..]);
    }
}

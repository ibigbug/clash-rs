use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{Sink, Stream, ready};
use h2::{RecvStream, SendStream, client::ResponseFuture};
use http::{Request, Uri, Version};
use prost::encoding::{decode_varint, encode_varint};
use std::{
    future::Future,
    io,
    io::{Error, ErrorKind},
    pin::Pin,
    task::{Context, Poll},
};
use tracing::warn;

use super::{
    Transport,
    h2::H2Sink,
    message_io::{Duplex, MessageIo},
};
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

        Ok(Box::new(GrpcStream::new(resp, send_stream)))
    }
}

pub type GrpcStream = MessageIo<Duplex<GrpcRecv, GrpcSink>>;

impl GrpcStream {
    pub fn new(resp: ResponseFuture, send: SendStream<Bytes>) -> Self {
        MessageIo::wrap(Duplex {
            read: GrpcRecv {
                state: RecvState::Waiting(resp),
                buffer: BytesMut::with_capacity(1024 * 4),
                msg: MessageState::default(),
            },
            write: GrpcSink(H2Sink::new(send)),
        })
    }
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

#[derive(Debug)]
enum RecvState {
    Waiting(ResponseFuture),
    Open(RecvStream),
    Failed,
}

/// Payload of the gRPC messages in the response body.
#[derive(Debug)]
pub struct GrpcRecv {
    state: RecvState,
    buffer: BytesMut,
    msg: MessageState,
}

impl GrpcRecv {
    fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<&mut RecvStream>> {
        if let RecvState::Waiting(resp) = &mut self.state {
            let res = ready!(Pin::new(resp).poll(cx));
            self.state = RecvState::Failed;
            let resp = res.map_err(|e| Error::new(ErrorKind::ConnectionReset, e))?;
            if resp.status() != http::StatusCode::OK {
                return Poll::Ready(Err(Error::new(
                    ErrorKind::ConnectionRefused,
                    format!("grpc handshake failed: {}", resp.status()),
                )));
            }
            self.state = RecvState::Open(resp.into_body());
        }
        match &mut self.state {
            RecvState::Open(recv) => Poll::Ready(Ok(recv)),
            _ => Poll::Ready(Err(Error::new(
                ErrorKind::ConnectionReset,
                "grpc stream failed",
            ))),
        }
    }
}

impl Stream for GrpcRecv {
    type Item = io::Result<Bytes>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if let Some(chunk) =
                next_payload(&mut this.buffer, &mut this.msg).transpose()
            {
                return Poll::Ready(Some(chunk));
            }
            let recv = match ready!(this.poll_body(cx)) {
                Ok(recv) => recv,
                Err(e) => return Poll::Ready(Some(Err(e))),
            };
            match ready!(recv.poll_data(cx)) {
                Some(Ok(b)) => {
                    if let Err(e) = recv.flow_control().release_capacity(b.len()) {
                        return Poll::Ready(Some(Err(Error::new(
                            ErrorKind::ConnectionReset,
                            e,
                        ))));
                    }
                    this.buffer.extend_from_slice(&b);
                }
                Some(Err(e)) => {
                    return Poll::Ready(Some(Err(Error::new(
                        ErrorKind::ConnectionReset,
                        e,
                    ))));
                }
                // A clean EOF only on a message boundary.
                None if this.msg.payload == 0
                    && this.msg.skip == 0
                    && this.buffer.is_empty() =>
                {
                    return Poll::Ready(None);
                }
                None => {
                    return Poll::Ready(Some(Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "grpc stream ended mid-message",
                    ))));
                }
            }
        }
    }
}

/// Wraps each message in a gRPC frame and a protobuf `bytes data = 1` field.
#[derive(Debug)]
pub struct GrpcSink(H2Sink);

impl Sink<Bytes> for GrpcSink {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> io::Result<()> {
        if item.is_empty() {
            return Ok(());
        }
        Pin::new(&mut self.0).start_send(encode_buf(&item))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        // END_STREAM half-closes; a RST_STREAM would also abort the download.
        Pin::new(&mut self.0).poll_close(cx)
    }
}

/// Encode data to grpc + protobuf format.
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
    buf.put_slice(&protobuf_header);
    buf.put_slice(data);
    buf.freeze()
}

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

/// Take the next run of payload from `buffer`, parsing message headers as
/// needed. `None` until more bytes arrive; empty messages are skipped.
fn next_payload(
    buffer: &mut BytesMut,
    msg: &mut MessageState,
) -> io::Result<Option<Bytes>> {
    loop {
        if msg.payload > 0 {
            let n = msg.payload.min(buffer.len());
            if n == 0 {
                return Ok(None);
            }
            msg.payload -= n;
            return Ok(Some(buffer.split_to(n).freeze()));
        }
        if msg.skip > 0 {
            let n = msg.skip.min(buffer.len());
            if n == 0 {
                return Ok(None);
            }
            buffer.advance(n);
            msg.skip -= n;
            continue;
        }
        let Some(header) = parse_message_header(buffer)? else {
            return Ok(None);
        };
        buffer.advance(header.header_len);
        msg.payload = header.payload;
        msg.skip = header.skip;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn drain(buffer: &mut BytesMut, msg: &mut MessageState) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(chunk) = next_payload(buffer, msg).unwrap() {
            out.extend_from_slice(&chunk);
        }
        out
    }

    #[test]
    fn drain_skips_empty_messages_and_waits_for_full_header() {
        // An empty message followed by "hello", as two encoded messages.
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&encode_buf(&[]));
        buffer.extend_from_slice(&encode_buf(b"hello"));
        let mut msg = MessageState::default();

        assert_eq!(drain(&mut buffer, &mut msg), b"hello");
        assert!(buffer.is_empty());
        assert_eq!(msg.payload, 0);

        // A partial header is left alone until more bytes arrive.
        let mut partial = BytesMut::from(&encode_buf(b"x")[..4]);
        assert!(drain(&mut partial, &mut msg).is_empty());
        assert_eq!(partial.len(), 4);
    }

    /// Feed an encoded stream one byte at a time: every split point,
    /// including inside the 2-byte varint of a 200-byte message, must work.
    #[test]
    fn drain_handles_headers_split_across_frames() {
        let big = vec![7u8; 200];
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_buf(b"ab"));
        wire.extend_from_slice(&encode_buf(&big));
        wire.extend_from_slice(&encode_buf(b"z"));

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
        buffer.extend_from_slice(&encode_buf(b"next"));
        let mut msg = MessageState::default();
        assert_eq!(drain(&mut buffer, &mut msg), b"abcnext");
    }

    /// Payload already copied is returned before a later malformed message
    /// is reported.
    #[test]
    fn drain_returns_payload_before_a_bad_header() {
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&encode_buf(b"hello"));
        buffer.extend_from_slice(&[0, 0, 0, 0, 2, 0x12, 0]);
        let mut msg = MessageState::default();
        assert_eq!(
            next_payload(&mut buffer, &mut msg).unwrap().unwrap(),
            &b"hello"[..]
        );
        assert!(next_payload(&mut buffer, &mut msg).is_err());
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
        let first = encode_buf(b"ab");
        let second = encode_buf(&big);
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&first);
        buffer.extend_from_slice(&second[..7]);
        let mut msg = MessageState::default();

        assert_eq!(drain(&mut buffer, &mut msg), b"ab");
        // Still incomplete: nothing more, and no error.
        assert!(drain(&mut buffer, &mut msg).is_empty());

        buffer.extend_from_slice(&second[7..]);
        assert_eq!(drain(&mut buffer, &mut msg), &big[..]);
    }

    /// A client gRPC stream talking to an in-memory h2 server. Returns the
    /// stream and the server's request body and response sender.
    async fn pair() -> (AnyStream, RecvStream, SendStream<Bytes>) {
        pair_with_status(http::StatusCode::OK).await
    }

    async fn pair_with_status(
        status: http::StatusCode,
    ) -> (AnyStream, RecvStream, SendStream<Bytes>) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut response = http::Response::new(());
            *response.status_mut() = status;
            let send = respond.send_response(response, false).unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            (req.into_body(), send)
        });
        let stream = Client::new("example.com".into(), "/x".parse().unwrap())
            .proxy_stream(Box::new(client_io))
            .await
            .unwrap();
        let (body, send) = server.await.unwrap();
        (stream, body, send)
    }

    async fn read_body(body: &mut RecvStream) -> Vec<u8> {
        let mut got = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            got.extend_from_slice(&chunk);
        }
        got
    }

    #[tokio::test]
    async fn round_trip_and_half_close() {
        let (mut stream, mut body, mut send) = pair().await;
        let up = vec![3u8; 200 * 1024];
        let down = tokio::spawn(async move {
            let mut wire = BytesMut::new();
            wire.extend_from_slice(&encode_buf(b"he"));
            wire.extend_from_slice(&encode_buf(b""));
            wire.extend_from_slice(&encode_buf(b"llo"));
            // Split mid-header to exercise reassembly.
            let tail = wire.split_off(3);
            send.send_data(wire.freeze(), false).unwrap();
            let got = read_body(&mut body).await;
            // The download goes on after the client's half-close.
            send.send_data(tail.freeze(), true).unwrap();
            (got, send)
        });

        let (mut r, mut w) = tokio::io::split(&mut stream);
        let (_, read) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    w.write_all(&up).await.unwrap();
                    w.shutdown().await.unwrap();
                },
                async {
                    let mut got = Vec::new();
                    r.read_to_end(&mut got).await.unwrap();
                    got
                }
            )
        })
        .await
        .unwrap();
        assert_eq!(read, b"hello");

        let (wire, _send) = down.await.unwrap();
        let mut wire = BytesMut::from(&wire[..]);
        let mut msg = MessageState::default();
        assert_eq!(drain(&mut wire, &mut msg), up);
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn non_ok_status_is_an_error() {
        let (mut stream, _body, _send) =
            pair_with_status(http::StatusCode::NOT_FOUND).await;
        let mut buf = [0u8; 1];
        let err =
            tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn end_mid_message_is_an_error() {
        let (mut stream, _body, mut send) = pair().await;
        send.send_data(encode_buf(b"hello").slice(..8), true)
            .unwrap();
        let mut got = Vec::new();
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            stream.read_to_end(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn reset_is_an_error_not_eof() {
        let (mut stream, _body, mut send) = pair().await;
        send.send_reset(h2::Reason::INTERNAL_ERROR);
        let mut got = Vec::new();
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            stream.read_to_end(&mut got),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }
}

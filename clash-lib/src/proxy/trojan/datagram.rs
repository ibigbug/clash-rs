use std::{io, pin::Pin, task::Poll};

use bytes::{Buf, BufMut, BytesMut};
use futures::{Sink, Stream, ready};
use tracing::{debug, trace};

use crate::{
    proxy::{
        AnyStream,
        datagram::{StreamSendState, UdpPacket},
    },
    session::{SocksAddr, SocksAddrType},
};

pub struct OutboundDatagramTrojan {
    inner: AnyStream,
    remote_addr: SocksAddr,

    /// Bytes read from the stream that don't yet make up a whole frame.
    read_buf: BytesMut,

    send: StreamSendState,
}

impl OutboundDatagramTrojan {
    pub fn new(inner: AnyStream, remote_addr: SocksAddr) -> Self {
        Self {
            inner,
            remote_addr,

            read_buf: BytesMut::new(),

            send: StreamSendState::Idle,
        }
    }
}

impl Sink<UdpPacket> for OutboundDatagramTrojan {
    type Error = std::io::Error;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_send(Pin::new(&mut this.inner), cx)
    }

    fn start_send(
        self: std::pin::Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        // The length field is a u16; a bigger payload would be framed with a
        // wrapped length and desync the stream for every later packet.
        let Ok(data_len) = u16::try_from(item.data.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("trojan udp payload too large: {}", item.data.len()),
            ));
        };
        // Trojan UDP frame: addr | u16 len | CRLF | payload
        let mut payload = BytesMut::new();
        item.dst_addr.write_buf(&mut payload);
        payload.put_u16(data_len);
        payload.put_slice(b"\r\n");
        payload.put_slice(&item.data);
        trace!(
            "queued trojan udp packet, frame len {}, data len {}",
            payload.len(),
            item.data.len()
        );
        self.get_mut().send.start(payload)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_send(Pin::new(&mut this.inner), cx)
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        // The sink owns the stream: shut it down so the server sees the
        // association end instead of an idle connection.
        let this = self.get_mut();
        this.send.poll_close(Pin::new(&mut this.inner), cx)
    }
}

/// A complete frame header at the start of `buf`.
struct FrameHeader {
    addr: SocksAddr,
    /// Bytes before the payload: addr | u16 len | CRLF.
    header_len: usize,
    data_len: usize,
}

/// Parse the frame at the start of `buf`.
///
/// Returns `Ok(None)` until the whole frame, payload included, is buffered,
/// and an error if the bytes can't be a valid frame.
fn parse_frame(buf: &[u8]) -> io::Result<Option<FrameHeader>> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    let addr_len = match atyp {
        SocksAddrType::V4 => 1 + 4 + 2,
        SocksAddrType::V6 => 1 + 16 + 2,
        SocksAddrType::DOMAIN => {
            let Some(&domain_len) = buf.get(1) else {
                return Ok(None);
            };
            1 + 1 + domain_len as usize + 2
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid trojan udp address type: {atyp}"),
            ));
        }
    };
    let header_len = addr_len + 2 + 2;
    if buf.len() < header_len {
        return Ok(None);
    }

    let addr = SocksAddr::peek_read(&buf[..addr_len])?;
    let data_len = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    if &buf[addr_len + 2..header_len] != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid trojan udp frame: missing CRLF",
        ));
    }
    if buf.len() < header_len + data_len {
        return Ok(None);
    }

    Ok(Some(FrameHeader {
        addr,
        header_len,
        data_len,
    }))
}

impl Stream for OutboundDatagramTrojan {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        // Bytes are buffered across polls, so a frame split over several
        // reads (or interrupted by Pending) is reassembled, not lost.
        loop {
            match parse_frame(&this.read_buf) {
                Ok(Some(frame)) => {
                    this.read_buf.advance(frame.header_len);
                    let data = this.read_buf.split_to(frame.data_len);
                    return Poll::Ready(Some(UdpPacket {
                        data: data.to_vec(),
                        src_addr: this.remote_addr.clone(),
                        dst_addr: frame.addr,
                        inbound_user: None,
                    }));
                }
                Ok(None) => {}
                Err(err) => {
                    // The stream is out of sync; nothing after this can be
                    // trusted.
                    debug!("invalid trojan udp frame: {}", err);
                    return Poll::Ready(None);
                }
            }

            this.read_buf.reserve(4096);
            match ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut this.read_buf
            )) {
                Ok(0) => {
                    if !this.read_buf.is_empty() {
                        debug!(
                            "trojan udp stream ended mid-frame, {} bytes left",
                            this.read_buf.len()
                        );
                    }
                    return Poll::Ready(None);
                }
                Ok(_) => {}
                Err(err) => {
                    debug!("failed to read from trojan udp stream: {}", err);
                    return Poll::Ready(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use futures::{SinkExt, StreamExt};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;
    use std::io;

    struct ChunkedStream {
        buf: Vec<u8>,
        chunk_size: usize,
    }

    impl AsyncWrite for ChunkedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let to_write = std::cmp::min(buf.len(), self.chunk_size);
            self.buf.extend_from_slice(&buf[..to_write]);
            Poll::Ready(Ok(to_write))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for ChunkedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl crate::proxy::ProxyStream for ChunkedStream {}

    #[tokio::test]
    async fn test_trojan_datagram_sink_partial_writes() {
        let stream: AnyStream = Box::new(ChunkedStream {
            buf: Vec::new(),
            chunk_size: 3,
        });
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let mut sink = OutboundDatagramTrojan::new(stream, remote_addr.clone());

        let dst_addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let payload = b"hello trojan udp payload with enough length";
        let packet = UdpPacket {
            data: payload.to_vec(),
            src_addr: remote_addr.clone(),
            dst_addr: dst_addr.clone(),
            inbound_user: None,
        };

        sink.send(packet).await.expect("send must succeed");
    }

    /// Feeds a fixed byte string in tiny pieces, returning `Pending` (and
    /// waking itself) between pieces, like a slow TCP stream.
    struct TrickleStream {
        data: Vec<u8>,
        pos: usize,
        pending: bool,
    }

    impl AsyncRead for TrickleStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pending {
                self.pending = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.pending = true;
            let end = (self.pos + 1).min(self.data.len());
            buf.put_slice(&self.data[self.pos..end]);
            self.pos = end;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for TrickleStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl crate::proxy::ProxyStream for TrickleStream {}

    fn frame(addr: &SocksAddr, data: &[u8]) -> Vec<u8> {
        let mut buf = BytesMut::new();
        addr.write_buf(&mut buf);
        buf.put_u16(data.len() as u16);
        buf.put_slice(b"\r\n");
        buf.put_slice(data);
        buf.to_vec()
    }

    /// Frames that arrive one byte at a time, with `Pending` in between,
    /// must still decode. The old reader re-created its read futures on
    /// every poll and lost the bytes it had already consumed.
    #[tokio::test]
    async fn test_trojan_datagram_reassembles_trickled_frames() {
        let domain = SocksAddr::try_from(("example.com".to_owned(), 53)).unwrap();
        let v6: SocksAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut data = frame(&domain, b"first");
        data.extend(frame(&v6, b""));
        data.extend(frame(&domain, b"third packet"));

        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let mut stream = OutboundDatagramTrojan::new(
            Box::new(TrickleStream {
                data,
                pos: 0,
                pending: false,
            }),
            remote_addr,
        );

        let p = stream.next().await.unwrap();
        assert_eq!((p.dst_addr, p.data), (domain.clone(), b"first".to_vec()));
        let p = stream.next().await.unwrap();
        assert_eq!((p.dst_addr, p.data), (v6, Vec::new()));
        let p = stream.next().await.unwrap();
        assert_eq!((p.dst_addr, p.data), (domain, b"third packet".to_vec()));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn test_trojan_datagram_rejects_oversized_payload() {
        let (client_io, _server_io) = tokio::io::duplex(4096);
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let mut client =
            OutboundDatagramTrojan::new(Box::new(client_io), remote_addr.clone());
        let err = client
            .send(UdpPacket {
                data: vec![0; u16::MAX as usize + 1],
                src_addr: remote_addr,
                dst_addr: "8.8.8.8:53".parse().unwrap(),
                inbound_user: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_trojan_parse_frame_rejects_bad_crlf() {
        let addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let mut data = frame(&addr, b"x");
        let crlf = addr.size() + 2;
        data[crlf] = b'X';
        assert!(parse_frame(&data).is_err());
        // A prefix of a valid frame is just incomplete.
        let ok = frame(&addr, b"xyz");
        for end in 0..ok.len() {
            assert!(parse_frame(&ok[..end]).unwrap().is_none(), "prefix {end}");
        }
        assert!(parse_frame(&ok).unwrap().is_some());
    }

    #[tokio::test]
    async fn test_trojan_datagram_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let mut client =
            OutboundDatagramTrojan::new(Box::new(client_io), remote_addr.clone());
        let mut server =
            OutboundDatagramTrojan::new(Box::new(server_io), remote_addr.clone());

        let dst_addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let test_payload = b"roundtrip trojan udp packet data";
        let packet = UdpPacket {
            data: test_payload.to_vec(),
            src_addr: remote_addr.clone(),
            dst_addr: dst_addr.clone(),
            inbound_user: None,
        };

        client.send(packet).await.expect("send should succeed");

        let received = server.next().await.expect("should receive packet");
        assert_eq!(received.data, test_payload);
        assert_eq!(received.dst_addr, dst_addr);
        assert_eq!(received.src_addr, remote_addr);
    }

    /// Closing the sink must shut the stream down, so the server sees the
    /// association end rather than an idle connection.
    #[tokio::test]
    async fn test_trojan_datagram_close_shuts_stream_down() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let mut client =
            OutboundDatagramTrojan::new(Box::new(client_io), remote_addr.clone());
        let mut server =
            OutboundDatagramTrojan::new(Box::new(server_io), remote_addr.clone());

        let dst_addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        client
            .send(UdpPacket {
                data: b"last".to_vec(),
                src_addr: remote_addr.clone(),
                dst_addr,
                inbound_user: None,
            })
            .await
            .unwrap();
        client.close().await.expect("close must succeed");

        let first = server.next().await.expect("packet sent before close");
        assert_eq!(first.data, b"last");
        let end =
            tokio::time::timeout(std::time::Duration::from_secs(1), server.next())
                .await
                .expect("server must see EOF after the client closed the sink");
        assert!(end.is_none());
    }
}

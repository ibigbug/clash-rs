use std::io;

use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};
use tracing::debug;

use crate::{
    proxy::datagram::UdpPacket,
    session::{SocksAddr, SocksAddrType},
};

/// Trojan UDP frame: `addr | u16 len | CRLF | payload`.
pub(crate) struct TrojanUdpCodec {
    remote_addr: SocksAddr,
}

impl TrojanUdpCodec {
    pub(crate) fn new(remote_addr: SocksAddr) -> Self {
        Self { remote_addr }
    }
}

impl Encoder<UdpPacket> for TrojanUdpCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        let Ok(data_len) = u16::try_from(item.data.len()) else {
            debug!(
                "dropping oversized trojan udp packet: {} bytes",
                item.data.len()
            );
            return Ok(());
        };
        dst.reserve(item.dst_addr.size() + 4 + item.data.len());
        item.dst_addr.write_buf(dst);
        dst.put_u16(data_len);
        dst.put_slice(b"\r\n");
        dst.put_slice(&item.data);
        Ok(())
    }
}

impl Decoder for TrojanUdpCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        match parse_frame(src) {
            Ok(Some(frame)) => {
                let frame_len = frame.header_len + frame.data_len;
                if src.len() < frame_len {
                    src.reserve(frame_len - src.len());
                    return Ok(None);
                }
                src.advance(frame.header_len);
                let data = src[..frame.data_len].to_vec();
                src.advance(frame.data_len);
                Ok(Some(UdpPacket {
                    data,
                    src_addr: self.remote_addr.clone(),
                    dst_addr: frame.addr,
                    inbound_user: None,
                }))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                // The stream is out of sync; drop what's buffered so it can't
                // be re-decoded.
                src.clear();
                Err(e)
            }
        }
    }
}

/// A complete frame header at the start of `buf`.
struct FrameHeader {
    addr: SocksAddr,
    /// Bytes before the payload: addr | u16 len | CRLF.
    header_len: usize,
    data_len: usize,
}

/// Parse the frame header at the start of `buf`; the payload may be partial.
///
/// Returns `Ok(None)` until the header is buffered, and an error if the bytes
/// can't be a valid frame.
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

    Ok(Some(FrameHeader {
        addr,
        header_len,
        data_len,
    }))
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
    use crate::proxy::{
        AnyStream,
        framed_datagram::{FramedDatagram, tests::SplitStream},
    };
    use std::io;
    use tokio::io::AsyncReadExt;

    fn new_datagram(
        io: AnyStream,
        remote_addr: SocksAddr,
    ) -> FramedDatagram<TrojanUdpCodec> {
        FramedDatagram::new(io, TrojanUdpCodec::new(remote_addr), "trojan")
    }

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
        let mut sink = new_datagram(stream, remote_addr.clone());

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
        let mut stream = new_datagram(
            Box::new(SplitStream::new(
                &data,
                &(1..data.len()).collect::<Vec<_>>(),
            )),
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
    async fn test_trojan_datagram_drops_oversized_payload() {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 17);
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let dst: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let mut client = new_datagram(Box::new(client_io), remote_addr.clone());
        client
            .send(UdpPacket::new(
                vec![0; u16::MAX as usize + 1],
                remote_addr.clone(),
                dst.clone(),
            ))
            .await
            .expect("oversized packet is dropped, not an error");
        client
            .send(UdpPacket::new(b"next".to_vec(), remote_addr, dst.clone()))
            .await
            .unwrap();
        client.close().await.unwrap();
        let mut out = Vec::new();
        server_io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, frame(&dst, b"next"));
    }

    #[tokio::test]
    async fn test_trojan_datagram_split_at_every_offset() {
        let domain = SocksAddr::try_from(("example.com".to_owned(), 53)).unwrap();
        let mut data = frame(&domain, b"first");
        data.extend(frame(&domain, b"second"));
        for split in 0..=data.len() {
            let mut d = new_datagram(
                Box::new(SplitStream::new(&data, &[split])),
                "1.1.1.1:443".parse().unwrap(),
            );
            assert_eq!(d.next().await.unwrap().data, b"first", "split {split}");
            assert_eq!(d.next().await.unwrap().data, b"second", "split {split}");
            assert!(d.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn test_trojan_decode_error_ends_stream_without_spinning() {
        let addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let mut data = frame(&addr, b"ok");
        data.push(0xff); // invalid address type
        data.extend(frame(&addr, b"never"));
        let mut d = new_datagram(
            Box::new(SplitStream::new(&data, &[])),
            "1.1.1.1:443".parse().unwrap(),
        );
        assert_eq!(d.next().await.unwrap().data, b"ok");
        for _ in 0..3 {
            let next =
                tokio::time::timeout(std::time::Duration::from_secs(1), d.next())
                    .await
                    .expect("must not hang");
            assert!(next.is_none());
        }

        let mut codec = TrojanUdpCodec::new(addr);
        let mut buf = BytesMut::from(&[0xffu8, 1, 2, 3][..]);
        assert!(codec.decode(&mut buf).is_err());
        assert!(buf.is_empty(), "bad bytes must be discarded");
    }

    #[test]
    fn test_trojan_parse_frame_rejects_bad_crlf() {
        let addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let mut data = frame(&addr, b"x");
        let crlf = addr.size() + 2;
        data[crlf] = b'X';
        assert!(parse_frame(&data).is_err());
        // A prefix of a valid header is just incomplete.
        let ok = frame(&addr, b"xyz");
        let header_len = addr.size() + 4;
        for end in 0..header_len {
            assert!(parse_frame(&ok[..end]).unwrap().is_none(), "prefix {end}");
        }
        assert!(parse_frame(&ok[..header_len]).unwrap().is_some());
    }

    #[test]
    fn test_trojan_decode_reserves_rest_of_frame() {
        let addr: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let full = frame(&addr, &vec![5u8; u16::MAX as usize]);
        let mut codec = TrojanUdpCodec::new(addr);
        let mut buf = BytesMut::with_capacity(8192);
        buf.extend_from_slice(&full[..8192]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
        assert!(buf.capacity() >= full.len());
        buf.extend_from_slice(&full[8192..]);
        let p = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(p.data.len(), u16::MAX as usize);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn test_trojan_datagram_u16_max_roundtrip_in_two_reads() {
        let (client_io, server_io) = tokio::io::duplex(1 << 17);
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let dst: SocksAddr = "8.8.8.8:53".parse().unwrap();
        let mut client = new_datagram(Box::new(client_io), remote_addr.clone());
        let max = vec![6u8; u16::MAX as usize];
        client
            .send(UdpPacket::new(
                max.clone(),
                remote_addr.clone(),
                dst.clone(),
            ))
            .await
            .unwrap();
        client.close().await.unwrap();
        let mut server_io = server_io;
        let mut wire = Vec::new();
        server_io.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, frame(&dst, &max));

        let io = SplitStream::new(&wire, &[]);
        let reads = io.reads.clone();
        let mut server = new_datagram(Box::new(io), remote_addr);
        let p = server.next().await.unwrap();
        assert_eq!((p.dst_addr, p.data), (dst, max));
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn test_trojan_datagram_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let remote_addr: SocksAddr = "1.1.1.1:443".parse().unwrap();
        let mut client = new_datagram(Box::new(client_io), remote_addr.clone());
        let mut server = new_datagram(Box::new(server_io), remote_addr.clone());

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
        let mut client = new_datagram(Box::new(client_io), remote_addr.clone());
        let mut server = new_datagram(Box::new(server_io), remote_addr.clone());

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

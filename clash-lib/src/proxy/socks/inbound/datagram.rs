use crate::{proxy::datagram::UdpPacket, session::SocksAddr};
use bytes::{BufMut, Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio_util::{
    codec::{Decoder, Encoder},
    udp::UdpFramed,
};
use tracing::{debug, trace};

// +----+------+------+----------+----------+----------+
// |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
// +----+------+------+----------+----------+----------+
// | 2  |  1   |  1   | Variable |    2     | Variable |
// +----+------+------+----------+----------+----------+
//
// The fields in the UDP request header are:
//
// o  RSV  Reserved X'0000'
// o  FRAG    Current fragment number
// o  ATYP    address type of following addresses:
// o  IP V4 address: X'01'
// o  DOMAINNAME: X'03'
// o  IP V6 address: X'04'
// o  DST.ADDR       desired destination address
// o  DST.PORT       desired destination port
// o  DATA     user data
pub struct Socks5UDPCodec;

impl Encoder<(Bytes, SocksAddr)> for Socks5UDPCodec {
    type Error = std::io::Error;

    fn encode(
        &mut self,
        item: (Bytes, SocksAddr),
        dst: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        dst.reserve(3 + item.1.size() + item.0.len());
        dst.put_slice(&[0x0, 0x0, 0x0]);
        item.1.write_buf(dst);
        dst.put_slice(item.0.as_ref());

        Ok(())
    }
}

impl Decoder for Socks5UDPCodec {
    type Error = std::io::Error;
    type Item = (SocksAddr, Vec<u8>);

    // Each call sees one whole datagram. `src` is cleared on every return so a
    // malformed datagram is not decoded again by `UdpFramed`.
    fn decode(
        &mut self,
        src: &mut BytesMut,
    ) -> Result<Option<Self::Item>, Self::Error> {
        if src.is_empty() {
            return Ok(None);
        }
        let res = decode_datagram(src);
        src.clear();
        res.map(Some)
    }
}

fn decode_datagram(src: &[u8]) -> std::io::Result<(SocksAddr, Vec<u8>)> {
    if src.len() < 3 {
        return Err(std::io::Error::other("short SOCKS5 UDP header"));
    }
    if src[2] != 0 {
        return Err(std::io::Error::other("unsupported FRAG"));
    }
    let addr = SocksAddr::peek_read(&src[3..])?;
    let packet = src[3 + addr.size()..].to_vec();
    Ok((addr, packet))
}

pub struct InboundUdp<I> {
    inner: I,
    client_ip: IpAddr,
    client_port: Option<u16>,
}

impl<I> InboundUdp<I>
where
    I: Stream + Unpin,
    I: Sink<((Bytes, SocksAddr), SocketAddr)>,
{
    /// Only datagrams from `client_ip` (and `client_port`, if given) are
    /// accepted, per RFC 1928.
    pub fn new(inner: I, client_ip: IpAddr, client_port: Option<u16>) -> Self {
        Self {
            inner,
            client_ip: client_ip.to_canonical(),
            client_port,
        }
    }

    fn is_from_client(&self, src: SocketAddr) -> bool {
        src.ip().to_canonical() == self.client_ip
            && self.client_port.is_none_or(|p| p == src.port())
    }
}

impl std::fmt::Debug for InboundUdp<UdpFramed<Socks5UDPCodec>> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundUdp").finish()
    }
}

impl Stream for InboundUdp<UdpFramed<Socks5UDPCodec>> {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let pin = self.get_mut();

        loop {
            match std::task::ready!(pin.inner.poll_next_unpin(cx)) {
                None => return Poll::Ready(None),
                Some(Ok(((dst, pkt), src))) => {
                    if !pin.is_from_client(src) {
                        trace!(
                            "dropping SOCKS5 UDP packet from {src}: not the client"
                        );
                        continue;
                    }
                    return Poll::Ready(Some(UdpPacket {
                        data: pkt,
                        src_addr: SocksAddr::Ip(src),
                        dst_addr: dst,
                        inbound_user: None,
                    }));
                }
                Some(Err(e)) => {
                    debug!("dropping malformed SOCKS5 UDP packet: {e}");
                }
            }
        }
    }
}

impl Sink<UdpPacket> for InboundUdp<UdpFramed<Socks5UDPCodec>> {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_ready_unpin(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let pin = self.get_mut();
        pin.inner.start_send_unpin((
            (item.data.into(), item.src_addr),
            item.dst_addr.must_into_socket_addr(),
        ))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_flush_unpin(cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_close_unpin(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    fn v4_packet(payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8, 0, 0, 0x01, 1, 2, 3, 4, 0, 53];
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn decode_error_clears_buffer() {
        for bad in [
            &[0u8, 0][..],
            &[0, 0, 1, 1, 1, 2, 3, 4, 0, 53],
            &[0, 0, 0, 9],
        ] {
            let mut src = BytesMut::from(bad);
            assert!(Socks5UDPCodec.decode_eof(&mut src).is_err());
            assert!(src.is_empty());
            assert!(Socks5UDPCodec.decode_eof(&mut src).unwrap().is_none());
        }
    }

    #[test]
    fn decode_copies_only_payload() {
        let mut src = BytesMut::with_capacity(64 * 1024);
        src.extend_from_slice(&v4_packet(b"hello"));
        let (addr, data) = Socks5UDPCodec.decode(&mut src).unwrap().unwrap();
        assert_eq!(addr, SocksAddr::Ip("1.2.3.4:53".parse().unwrap()));
        assert_eq!(data, b"hello");
        assert_eq!(data.capacity(), data.len());
        assert!(src.is_empty());
    }

    #[tokio::test]
    async fn inbound_skips_bad_and_foreign_packets() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let mut inbound = InboundUdp::new(
            UdpFramed::new(server, Socks5UDPCodec),
            client_addr.ip(),
            Some(client_addr.port()),
        );

        other
            .send_to(&v4_packet(b"foreign"), server_addr)
            .await
            .unwrap();
        client.send_to(&[0, 0, 1, 0x01], server_addr).await.unwrap();
        client
            .send_to(&v4_packet(b"ok"), server_addr)
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(5), inbound.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.data, b"ok");
        assert_eq!(pkt.src_addr, SocksAddr::Ip(client_addr));
    }
}

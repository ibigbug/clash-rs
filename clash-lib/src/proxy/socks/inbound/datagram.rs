use crate::{proxy::datagram::UdpPacket, session::SocksAddr};
use bytes::{BufMut, Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::{
    fmt, io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio_util::{
    codec::{Decoder, Encoder},
    udp::UdpFramed,
};
use tracing::{debug, trace, warn};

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

/// Error from receiving a SOCKS5 UDP datagram.
#[derive(Debug)]
pub enum Socks5UdpError {
    /// The socket failed.
    Io(io::Error),
    /// The datagram is not a valid SOCKS5 UDP request.
    Malformed(io::Error),
}

impl From<io::Error> for Socks5UdpError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl fmt::Display for Socks5UdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Malformed(e) => write!(f, "malformed datagram: {e}"),
        }
    }
}

impl std::error::Error for Socks5UdpError {}

const MAX_CONSECUTIVE_RESETS: u8 = 8;

/// Whether a SOCKS5 UDP stream should keep reading after `err`. Malformed
/// datagrams are skipped, and so are a few consecutive ICMP-triggered resets
/// (Windows); any other socket error ends the stream.
pub(crate) fn skip_recv_error(err: &Socks5UdpError, resets: &mut u8) -> bool {
    match err {
        Socks5UdpError::Malformed(_) => {
            debug!("dropping SOCKS5 UDP packet: {err}");
            true
        }
        Socks5UdpError::Io(e)
            if e.kind() == io::ErrorKind::ConnectionReset
                && *resets < MAX_CONSECUTIVE_RESETS =>
        {
            *resets += 1;
            debug!("ignoring SOCKS5 UDP {err}");
            true
        }
        Socks5UdpError::Io(_) => {
            warn!("SOCKS5 UDP {err}, closing");
            false
        }
    }
}

impl Decoder for Socks5UDPCodec {
    type Error = Socks5UdpError;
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
        res.map(Some).map_err(Socks5UdpError::Malformed)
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
    resets: u8,
}

impl<I> InboundUdp<I>
where
    I: Stream + Unpin,
    I: Sink<((Bytes, SocksAddr), SocketAddr)>,
{
    /// Only datagrams from `client_ip` are accepted (RFC 1928). The port is
    /// not checked: clients often put the target, or a pre-NAT port, in the
    /// UDP ASSOCIATE request.
    pub fn new(inner: I, client_ip: IpAddr) -> Self {
        Self {
            inner,
            client_ip: client_ip.to_canonical(),
            resets: 0,
        }
    }

    fn is_from_client(&self, src: SocketAddr) -> bool {
        src.ip().to_canonical() == self.client_ip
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
                    pin.resets = 0;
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
                    if !skip_recv_error(&e, &mut pin.resets) {
                        return Poll::Ready(None);
                    }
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
    async fn inbound_skips_bad_packets_and_accepts_any_client_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut inbound = InboundUdp::new(
            UdpFramed::new(server, Socks5UDPCodec),
            client.local_addr().unwrap().ip(),
        );

        client.send_to(&[0, 0, 1, 0x01], server_addr).await.unwrap();
        other_port
            .send_to(&v4_packet(b"ok"), server_addr)
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(5), inbound.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.data, b"ok");
        assert_eq!(
            pkt.src_addr,
            SocksAddr::Ip(other_port.local_addr().unwrap())
        );
    }

    #[tokio::test]
    async fn inbound_accepts_only_the_client_ip() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let inbound = InboundUdp::new(
            UdpFramed::new(server, Socks5UDPCodec),
            "10.0.0.1".parse().unwrap(),
        );
        assert!(inbound.is_from_client("10.0.0.1:1234".parse().unwrap()));
        assert!(inbound.is_from_client("[::ffff:10.0.0.1]:1".parse().unwrap()));
        assert!(!inbound.is_from_client("10.0.0.2:1234".parse().unwrap()));
    }

    #[test]
    fn only_malformed_packets_and_few_resets_are_skipped() {
        let mut resets = 0;
        let malformed = Socks5UdpError::Malformed(io::Error::other("bad"));
        assert!(skip_recv_error(&malformed, &mut resets));

        let reset = Socks5UdpError::Io(io::ErrorKind::ConnectionReset.into());
        for _ in 0..MAX_CONSECUTIVE_RESETS {
            assert!(skip_recv_error(&reset, &mut resets));
        }
        assert!(!skip_recv_error(&reset, &mut resets));

        let fatal = Socks5UdpError::Io(io::Error::other("EBADF"));
        assert!(!skip_recv_error(&fatal, &mut 0));
    }
}

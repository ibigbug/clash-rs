use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio::net::UdpSocket;
use tokio_util::udp::UdpFramed;
use tracing::trace;

use crate::{
    proxy::{
        AnyStream,
        datagram::UdpPacket,
        socks::inbound::{Socks5UDPCodec, skip_recv_error},
    },
    session::SocksAddr,
};

pub(crate) struct Socks5Datagram {
    // hold the socket to keep it alive and drop it when this is dropped
    _socket: AnyStream,
    remote: SocketAddr,
    // None: the server returned an unspecified BND.ADDR, so only the port is
    // checked.
    relay_ip: Option<IpAddr>,
    inner: UdpFramed<Socks5UDPCodec>,
    resets: u8,
}

impl Socks5Datagram {
    pub(crate) fn new(
        socket: AnyStream,
        remote: SocketAddr,
        relay_ip: Option<IpAddr>,
        udp_socket: UdpSocket,
    ) -> Self {
        let framed = UdpFramed::new(udp_socket, Socks5UDPCodec);

        Self {
            _socket: socket,
            remote,
            relay_ip: relay_ip.map(|ip| ip.to_canonical()),
            inner: framed,
            resets: 0,
        }
    }

    fn is_from_relay(&self, src: SocketAddr) -> bool {
        src.port() == self.remote.port()
            && self.relay_ip.is_none_or(|ip| ip == src.ip().to_canonical())
    }
}

impl Drop for Socks5Datagram {
    fn drop(&mut self) {
        // this should drop the inner socket too.
        // https://datatracker.ietf.org/doc/html/rfc1928
        // A UDP association terminates when the TCP connection that the UDP
        // ASSOCIATE request arrived on terminates.
        // ideally we should be able to shutdown the UDP association
        // when the TCP connection is closed, but we don't have a way to do that
        // as there is no close() method on UdpSocket.
        trace!("UDP relay to {} closed, closing socket", self.remote);
    }
}

impl Sink<UdpPacket> for Socks5Datagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        pin.inner.poll_ready_unpin(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let remote = self.remote;
        trace!(
            "sending UDP packet to {}, item dst: {}",
            remote, item.dst_addr
        );
        let pin = self.get_mut();
        pin.inner
            .start_send_unpin(((item.data.into(), item.dst_addr), remote))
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

impl Stream for Socks5Datagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let pin = self.get_mut();
        loop {
            match std::task::ready!(pin.inner.poll_next_unpin(cx)) {
                None => return Poll::Ready(None),
                Some(Ok(((src, data), dst))) => {
                    pin.resets = 0;
                    if !pin.is_from_relay(dst) {
                        trace!("dropping UDP packet from {dst}: not the relay");
                        continue;
                    }
                    trace!("received UDP packet from {} to {}", src, dst,);
                    return Poll::Ready(Some(UdpPacket {
                        src_addr: src,
                        dst_addr: SocksAddr::Ip(dst),
                        data,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn skips_bad_and_non_relay_packets() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();

        let relay_addr = relay.local_addr().unwrap();
        let mut d = Socks5Datagram::new(
            Box::new(tokio::io::duplex(1).0),
            relay_addr,
            Some(relay_addr.ip()),
            local,
        );

        let good = [0u8, 0, 0, 0x01, 1, 2, 3, 4, 0, 53, b'o', b'k'];
        other.send_to(&good, local_addr).await.unwrap();
        relay.send_to(&[0, 0, 1], local_addr).await.unwrap();
        relay.send_to(&good, local_addr).await.unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(5), d.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.data, b"ok");
        assert_eq!(pkt.src_addr, SocksAddr::Ip("1.2.3.4:53".parse().unwrap()));
    }

    #[tokio::test]
    async fn relay_check_ignores_scope_and_unspecified_ip() {
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let d = Socks5Datagram::new(
            Box::new(tokio::io::duplex(1).0),
            "[fe80::1]:1080".parse().unwrap(),
            Some("fe80::1".parse().unwrap()),
            local,
        );
        assert!(d.is_from_relay("[fe80::1%3]:1080".parse().unwrap()));
        assert!(!d.is_from_relay("[fe80::1%3]:1081".parse().unwrap()));
        assert!(!d.is_from_relay("[fe80::2]:1080".parse().unwrap()));

        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let d = Socks5Datagram::new(
            Box::new(tokio::io::duplex(1).0),
            "1.2.3.4:1080".parse().unwrap(),
            None,
            local,
        );
        assert!(d.is_from_relay("5.6.7.8:1080".parse().unwrap()));
        assert!(!d.is_from_relay("1.2.3.4:1081".parse().unwrap()));
    }
}

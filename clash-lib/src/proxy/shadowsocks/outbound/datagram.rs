use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};

use futures::{Sink, SinkExt, Stream, StreamExt, ready};
use shadowsocks::{
    ProxySocket,
    relay::udprelay::{
        DatagramReceive, DatagramSend, options::UdpSocketControlData,
        proxy_socket::ProxySocketError,
    },
};
use tokio::io::ReadBuf;
use tracing::{debug, error, trace};

use crate::{
    common::errors::new_io_error,
    proxy::{
        AnyOutboundDatagram,
        datagram::{UdpPacket, sink_closed},
    },
    session::SocksAddr,
};

/// OutboundDatagram wrapper for shadowsocks socket, that takes ShadowsocksUdpIo
/// as underlying I/O
pub struct OutboundDatagramShadowsocks<S> {
    inner: ProxySocket<S>,
    /// The SS server addr
    remote_addr: SocketAddr,

    // for Sink
    pkt: Option<UdpPacket>,

    // for Stream
    buf: Vec<u8>,

    ss_control: UdpSocketControlData,
    /// Packet ids are used up: every later send must fail rather than
    /// repeat the last (session_id, packet_id) nonce.
    exhausted: bool,
}

impl<S> OutboundDatagramShadowsocks<S> {
    pub fn new(inner: ProxySocket<S>, remote_addr: SocketAddr) -> Self {
        let mut ss_control = UdpSocketControlData::default();
        ss_control.client_session_id = rand::random::<u64>();

        Self {
            inner,
            pkt: None,
            remote_addr,
            buf: vec![0u8; 65535],

            ss_control,
            exhausted: false,
        }
    }
}

impl<S> Sink<UdpPacket> for OutboundDatagramShadowsocks<S>
where
    S: DatagramSend + Unpin,
{
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.exhausted {
            return Poll::Ready(Err(packet_id_closed()));
        }
        if self.pkt.is_some() {
            match self.poll_flush(cx)? {
                Poll::Ready(()) => {}
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let pin = self.get_mut();
        if pin.exhausted {
            return Err(packet_id_closed());
        }
        pin.pkt = Some(item);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.exhausted {
            self.pkt = None;
            return Poll::Ready(Err(packet_id_closed()));
        }
        if self.pkt.is_none() {
            return Poll::Ready(Ok(()));
        }

        let Self {
            ref mut inner,
            ref mut pkt,
            ref remote_addr,

            ref mut ss_control,
            ref mut exhausted,
            ..
        } = *self;

        let pkt_container = pkt;

        if let Some(pkt) = pkt_container {
            let data = pkt.data.as_ref();
            let addr: shadowsocks::relay::Address =
                (pkt.dst_addr.host(), pkt.dst_addr.port()).into();

            let n = match ready!(inner.poll_send_to_with_ctrl(
                *remote_addr,
                &addr,
                ss_control,
                data,
                cx
            )) {
                Ok(n) => n,
                Err(e) => {
                    // The transport may have sent some or all of it before
                    // failing; never reuse its packet_id, or the peer's
                    // replay filter drops the next packet. Gaps are fine.
                    // Drop the packet so the next poll_ready doesn't retry
                    // it and wedge the session on the same failure.
                    *pkt_container = None;
                    if !advance_packet_id(ss_control) {
                        *exhausted = true;
                        return Poll::Ready(Err(packet_id_exhausted()));
                    }
                    return Poll::Ready(Err(e.into()));
                }
            };

            trace!(
                "send udp packet to remote ss server, len: {}, remote_addr: {}, \
                 dst_addr: {}",
                n, remote_addr, addr
            );

            if !advance_packet_id(ss_control) {
                *exhausted = true;
                *pkt_container = None;
                return Poll::Ready(Err(packet_id_exhausted()));
            }

            let wrote_all = n == data.len();
            *pkt_container = None;

            let res = if wrote_all {
                Ok(())
            } else {
                Err(new_io_error(format!(
                    "failed to write entire datagram, written: {n}"
                )))
            };
            Poll::Ready(res)
        } else {
            debug!("no udp packet to send");
            Poll::Ready(Err(io::Error::other("no packet to send")))
        }
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

impl<S> Stream for OutboundDatagramShadowsocks<S>
where
    S: DatagramReceive + Unpin,
{
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let &mut Self {
            ref mut buf,
            ref inner,
            ..
        } = self.get_mut();

        loop {
            let mut buf = ReadBuf::new(buf);

            match ready!(inner.poll_recv(cx, &mut buf)) {
                Ok((n, src, ..)) => {
                    return Poll::Ready(Some(UdpPacket {
                        data: buf.filled()[..n].to_vec(),
                        src_addr: match src {
                            shadowsocks::relay::Address::SocketAddress(a) => {
                                a.into()
                            }
                            shadowsocks::relay::Address::DomainNameAddress(
                                host,
                                port,
                            ) => SocksAddr::try_from((host, port))
                                .unwrap_or_else(|_| SocksAddr::any_ipv4()),
                        },
                        dst_addr: SocksAddr::any_ipv4(),
                        inbound_user: None,
                    }));
                }
                Err(ProxySocketError::IoError(e))
                    if e.kind() == io::ErrorKind::Interrupted => {}
                // The underlying transport is gone: end the stream.
                Err(ProxySocketError::IoError(e)) => {
                    debug!("shadowsocks udp session closed: {e}");
                    return Poll::Ready(None);
                }
                // A datagram we can't decrypt or parse. Anyone who can reach
                // our socket can send one, so skip it instead of tearing the
                // session down.
                Err(e) => {
                    debug!("dropping invalid shadowsocks udp packet: {e}");
                }
            }
        }
    }
}

/// Move to the next packet id; `false` once the ids are used up. Reusing one
/// would repeat a (session_id, packet_id) nonce, so the session must end.
fn advance_packet_id(ctrl: &mut UdpSocketControlData) -> bool {
    match ctrl.packet_id.checked_add(1) {
        Some(id) => {
            ctrl.packet_id = id;
            true
        }
        None => false,
    }
}

fn packet_id_exhausted() -> io::Error {
    error!("packet_id overflow, closing socket");
    packet_id_closed()
}

fn packet_id_closed() -> io::Error {
    sink_closed(io::ErrorKind::Other, "packet_id overflow")
}

/// Shadowsocks UDP I/O that ProxySocket required
///
/// `ProxySocket` drives this through `&self`, so the datagram sits behind a
/// mutex. The dispatcher already serialises access to the outer datagram, so
/// the lock is uncontended and only held within one poll call. The datagram
/// is not `split()`: `SplitSink` buffers a packet in its own slot and only
/// polls the inner sink's readiness on flush, which hides errors and can
/// resend a packet we already gave up on.
pub(crate) struct ShadowsocksUdpIo {
    inner: Mutex<UdpIoInner>,
}

struct UdpIoInner {
    datagram: AnyOutboundDatagram,
    /// A packet was handed to the datagram but its flush returned `Pending`.
    ///
    /// `ProxySocket::poll_send_to_with_ctrl` re-encrypts the payload and
    /// calls `poll_send_to` again after `Pending`. Without this flag the
    /// retry would queue a second copy of the same datagram.
    flush_pending: bool,
}

impl ShadowsocksUdpIo {
    pub fn new(datagram: AnyOutboundDatagram) -> Self {
        Self {
            inner: Mutex::new(UdpIoInner {
                datagram,
                flush_pending: false,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, UdpIoInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl DatagramSend for ShadowsocksUdpIo {
    fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(new_io_error("not supported for shadowsocks udp io")))
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: std::net::SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut g = self.lock();
        let w = &mut *g;

        if !w.flush_pending {
            ready!(w.datagram.poll_ready_unpin(cx))?;
            w.datagram.start_send_unpin(UdpPacket {
                data: buf.to_vec(),
                src_addr: SocksAddr::any_ipv4(),
                dst_addr: target.into(),
                inbound_user: None,
            })?;
            w.flush_pending = true;
        }

        let res = ready!(w.datagram.poll_flush_unpin(cx));
        w.flush_pending = false;
        Poll::Ready(res.map(|_| buf.len()))
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.lock();
        let w = &mut *g;
        // Not ready while a previous datagram is still being flushed.
        if w.flush_pending {
            let res = ready!(w.datagram.poll_flush_unpin(cx));
            w.flush_pending = false;
            res?;
        }
        w.datagram.poll_ready_unpin(cx)
    }
}

impl DatagramReceive for ShadowsocksUdpIo {
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match ready!(self.lock().datagram.poll_next_unpin(cx)) {
            Some(pkt) => {
                // One datagram per call. If it doesn't fit, the tail is
                // dropped, like a UDP socket truncates; handing it back later
                // as a separate datagram would only fail to decrypt.
                let n = buf.remaining().min(pkt.data.len());
                buf.put_slice(&pkt.data[..n]);
                Poll::Ready(Ok(()))
            }
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shadowsocks udp transport closed",
            ))),
        }
    }

    fn poll_recv_from(
        &self,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<std::net::SocketAddr>> {
        Poll::Ready(Err(new_io_error("not supported for shadowsocks udp io")))
    }

    fn poll_recv_ready(&self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A datagram whose first flush returns Pending, recording what it sends.
    struct SlowFlushDatagram {
        sent: Arc<Mutex<Vec<UdpPacket>>>,
        staged: Option<UdpPacket>,
        pending_once: bool,
    }

    impl SlowFlushDatagram {
        fn push_staged(&mut self) {
            if let Some(p) = self.staged.take() {
                self.sent.lock().unwrap().push(p);
            }
        }
    }

    impl Sink<UdpPacket> for SlowFlushDatagram {
        type Error = io::Error;

        fn poll_ready(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.push_staged();
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
            self.staged = Some(item);
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pending_once {
                self.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.push_staged();
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    impl Stream for SlowFlushDatagram {
        type Item = UdpPacket;

        fn poll_next(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<UdpPacket>> {
            Poll::Pending
        }
    }

    /// ProxySocket retries `poll_send_to` after `Pending`. The retry must
    /// finish the pending flush, not queue the datagram a second time.
    #[test]
    fn send_retry_after_pending_flush_sends_once() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let io = ShadowsocksUdpIo::new(Box::new(SlowFlushDatagram {
            sent: sent.clone(),
            staged: None,
            pending_once: true,
        }));
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let target: SocketAddr = "1.2.3.4:8388".parse().unwrap();

        assert!(io.poll_send_to(&mut cx, b"payload", target).is_pending());
        // The retry carries a freshly encrypted copy of the same datagram.
        match io.poll_send_to(&mut cx, b"payload-reencrypted", target) {
            Poll::Ready(Ok(_)) => {}
            other => panic!("unexpected {other:?}"),
        }

        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].data, b"payload");
    }
    /// Once packet ids are used up the sink stays closed: a caller that
    /// retries after the error must not get the last id sent again.
    #[tokio::test]
    async fn sink_stays_closed_after_packet_id_overflow() {
        use futures::SinkExt;
        use shadowsocks::{
            config::{ServerConfig, ServerType},
            context::Context as SsContext,
            crypto::CipherKind,
            relay::udprelay::proxy_socket::UdpSocketType,
        };

        let sent = Arc::new(Mutex::new(Vec::new()));
        let io = ShadowsocksUdpIo::new(Box::new(SlowFlushDatagram {
            sent: sent.clone(),
            staged: None,
            pending_once: false,
        }));
        let server: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let cfg =
            ServerConfig::new(server, "password", CipherKind::AES_256_GCM).unwrap();
        let socket = ProxySocket::from_socket(
            UdpSocketType::Client,
            SsContext::new_shared(ServerType::Local),
            &cfg,
            io,
        );
        let mut datagram = OutboundDatagramShadowsocks::new(socket, server);
        datagram.ss_control.packet_id = u64::MAX;

        let pkt = || UdpPacket {
            data: b"x".to_vec(),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: "1.2.3.4:53".parse::<SocketAddr>().unwrap().into(),
            inbound_user: None,
        };
        // The packet carrying the last id goes out, then the sink closes.
        let err = datagram.send(pkt()).await.unwrap_err();
        assert!(crate::proxy::datagram::is_sink_closed(&err));
        // Later sends fail before anything is encrypted or sent.
        let err = datagram.send(pkt()).await.unwrap_err();
        assert!(crate::proxy::datagram::is_sink_closed(&err));
        assert_eq!(datagram.ss_control.packet_id, u64::MAX);
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn packet_id_never_repeats_after_overflow() {
        let mut ctrl = UdpSocketControlData::default();
        ctrl.packet_id = u64::MAX - 1;
        assert!(advance_packet_id(&mut ctrl));
        assert_eq!(ctrl.packet_id, u64::MAX);
        assert!(!advance_packet_id(&mut ctrl));
        assert!(crate::proxy::datagram::is_sink_closed(
            &packet_id_exhausted()
        ));
    }
}

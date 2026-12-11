//! `Sink + Stream` of [`UdpPacket`]s over a packet socket.

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use futures::{Sink, Stream};
use tracing::{debug, warn};

use super::datagram::UdpPacket;

/// A packet socket driven by [`PacketDatagram`].
///
/// The implementor encodes, decodes and maps addresses; the adapter owns the
/// one-packet send slot and decides which errors end the stream.
pub(crate) trait PacketIo: Unpin {
    /// A packet accepted by `start_send`, ready to go out.
    type Outgoing: Unpin;

    /// Validate and map a packet for sending. An error rejects it.
    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Self::Outgoing>;

    /// Send `pkt`. Polled again with the same packet after `Pending`; once
    /// `Ready`, the packet is gone whatever the result.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        pkt: &mut Self::Outgoing,
    ) -> Poll<io::Result<()>>;

    /// Receive one packet. An empty socket must register the waker and
    /// return `Pending`, never `Ready(Err(WouldBlock))`.
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>>;

    /// A permanent send error, once this socket can never send again.
    fn check_open(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Skipped receive errors per `poll_next` before yielding to the executor.
const MAX_SKIPS_PER_POLL: usize = 32;
/// Back-to-back receive errors, with the socket never empty or delivering in
/// between, after which the error is taken as persistent and the stream ends.
const MAX_CONSECUTIVE_RECV_ERRORS: usize = 1024;

/// Whether a receive error means the transport is gone. Anything else (an
/// ICMP error surfacing as a reset, a packet that fails to decode) is
/// treated as per-packet and skipped.
pub(crate) fn is_fatal_recv_error(e: &io::Error) -> bool {
    if matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::InvalidInput
    ) {
        return true;
    }
    // Uncategorized errors that persist on a dead socket.
    #[cfg(unix)]
    const DEAD_SOCKET: &[i32] =
        &[libc::EBADF, libc::ENOTSOCK, libc::EFAULT, libc::ESHUTDOWN];
    // WSAENOTSOCK, WSAESHUTDOWN, WSANOTINITIALISED
    #[cfg(windows)]
    const DEAD_SOCKET: &[i32] = &[10038, 10058, 10093];
    #[cfg(not(any(unix, windows)))]
    const DEAD_SOCKET: &[i32] = &[];
    e.raw_os_error().is_some_and(|c| DEAD_SOCKET.contains(&c))
}

/// Error for a datagram that went out short.
pub(crate) fn check_sent(n: usize, len: usize) -> io::Result<()> {
    if n == len {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "failed to send entire datagram, sent {n} of {len} bytes"
        )))
    }
}

/// Single-slot `Sink<UdpPacket> + Stream<Item = UdpPacket>` over a
/// [`PacketIo`].
///
/// A failed send drops its packet: it never stays in the slot to be retried
/// ahead of later packets. Non-fatal receive errors skip the packet, unless
/// they keep coming without the socket ever draining.
pub(crate) struct PacketDatagram<P: PacketIo> {
    pub(crate) io: P,
    slot: Option<P::Outgoing>,
    recv_errors: usize,
}

impl<P: PacketIo> PacketDatagram<P> {
    pub(crate) fn new(io: P) -> Self {
        Self {
            io,
            slot: None,
            recv_errors: 0,
        }
    }
}

impl<P: PacketIo + fmt::Debug> fmt::Debug for PacketDatagram<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketDatagram")
            .field("io", &self.io)
            .field("sending", &self.slot.is_some())
            .finish()
    }
}

impl<P: PacketIo> Sink<UdpPacket> for PacketDatagram<P> {
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> io::Result<()> {
        let this = self.get_mut();
        if this.slot.is_some() {
            return Err(io::Error::other("start_send without poll_ready"));
        }
        this.slot = Some(this.io.prepare(item)?);
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(pkt) = this.slot.as_mut() else {
            return Poll::Ready(this.io.check_open());
        };
        let res = ready!(this.io.poll_send(cx, pkt));
        this.slot = None;
        if let Err(e) = &res {
            debug!("dropping udp packet after send error: {e}");
        }
        Poll::Ready(res)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl<P: PacketIo> Stream for PacketDatagram<P> {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<UdpPacket>> {
        let this = self.get_mut();
        for _ in 0..MAX_SKIPS_PER_POLL {
            let res = match this.io.poll_recv(cx) {
                Poll::Ready(res) => res,
                Poll::Pending => {
                    this.recv_errors = 0;
                    return Poll::Pending;
                }
            };
            match res {
                Ok(pkt) => {
                    this.recv_errors = 0;
                    return Poll::Ready(Some(pkt));
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    debug!("udp transport closed: {e}");
                    return Poll::Ready(None);
                }
                Err(e) if is_fatal_recv_error(&e) => {
                    warn!("udp receive failed, closing: {e}");
                    return Poll::Ready(None);
                }
                // A packet that failed to decode was consumed; not a socket
                // fault.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    debug!("skipping undecodable udp packet: {e}");
                }
                Err(e) => {
                    this.recv_errors += 1;
                    if this.recv_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                        warn!("udp receive keeps failing, closing: {e}");
                        return Poll::Ready(None);
                    }
                    // Poll again so an empty socket registers the waker.
                    debug!("skipping udp packet after receive error: {e}");
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SocksAddr;
    use futures::{SinkExt, StreamExt, task::noop_waker};
    use std::{
        collections::VecDeque,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    #[derive(Default)]
    struct MockIo {
        /// Results for successive send attempts; empty means success.
        send_results: VecDeque<Poll<io::Result<()>>>,
        sent: Vec<Vec<u8>>,
        attempts: usize,
        recv: VecDeque<Poll<io::Result<UdpPacket>>>,
        recv_waker: Option<Waker>,
    }

    impl PacketIo for MockIo {
        type Outgoing = Vec<u8>;

        fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Vec<u8>> {
            if pkt.data == b"reject" {
                return Err(io::Error::other("rejected"));
            }
            Ok(pkt.data)
        }

        fn poll_send(
            &mut self,
            _: &mut Context<'_>,
            pkt: &mut Vec<u8>,
        ) -> Poll<io::Result<()>> {
            self.attempts += 1;
            let res = self.send_results.pop_front().unwrap_or(Poll::Ready(Ok(())));
            if let Poll::Ready(Ok(())) = res {
                self.sent.push(pkt.clone());
            }
            res
        }

        fn poll_recv(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<UdpPacket>> {
            match self.recv.pop_front() {
                Some(Poll::Pending) | None => {
                    self.recv_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                Some(r) => r,
            }
        }
    }

    fn pkt(data: &[u8]) -> UdpPacket {
        UdpPacket::new(data.to_vec(), SocksAddr::any_ipv4(), SocksAddr::any_ipv4())
    }

    #[tokio::test]
    async fn send_error_drops_packet_and_next_goes_through() {
        let mut io = MockIo::default();
        io.send_results
            .push_back(Poll::Ready(Err(io::Error::other("boom"))));
        let mut d = PacketDatagram::new(io);

        assert!(d.send(pkt(b"bad")).await.is_err());
        d.send(pkt(b"good")).await.unwrap();

        assert_eq!(d.io.sent, vec![b"good".to_vec()]);
        assert_eq!(d.io.attempts, 2, "the failed packet is not retried");
    }

    #[test]
    fn pending_send_keeps_packet_until_sent() {
        let mut io = MockIo::default();
        io.send_results.push_back(Poll::Pending);
        let mut d = PacketDatagram::new(io);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(d.poll_ready_unpin(&mut cx).is_ready());
        d.start_send_unpin(pkt(b"x")).unwrap();
        assert!(d.poll_flush_unpin(&mut cx).is_pending());
        // poll_ready finishes the queued packet instead of taking a new one.
        assert!(matches!(d.poll_ready_unpin(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(d.io.sent, vec![b"x".to_vec()]);
        assert!(matches!(d.poll_flush_unpin(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(d.io.attempts, 2);
    }

    #[tokio::test]
    async fn recv_errors_are_skipped() {
        let mut io = MockIo::default();
        io.recv
            .push_back(Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())));
        io.recv.push_back(Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad packet",
        ))));
        io.recv.push_back(Poll::Ready(Ok(pkt(b"ok"))));
        let mut d = PacketDatagram::new(io);

        assert_eq!(d.next().await.unwrap().data, b"ok");
    }

    #[tokio::test]
    async fn fatal_recv_error_ends_stream() {
        let mut io = MockIo::default();
        io.recv
            .push_back(Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())));
        let mut d = PacketDatagram::new(io);

        assert!(d.next().await.is_none());
    }

    #[test]
    fn persistent_socket_error_ends_stream() {
        let errors = [
            io::Error::from(io::ErrorKind::InvalidInput),
            io::Error::from(io::ErrorKind::ConnectionAborted),
            #[cfg(unix)]
            io::Error::from_raw_os_error(libc::EBADF),
            #[cfg(windows)]
            io::Error::from_raw_os_error(10038),
        ];
        for e in errors {
            let mut io = MockIo::default();
            io.recv.push_back(Poll::Ready(Err(e)));
            let mut d = PacketDatagram::new(io);
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);

            assert!(matches!(d.poll_next_unpin(&mut cx), Poll::Ready(None)));
        }
    }

    struct CountWake(AtomicUsize);

    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn pending_recv_after_skipped_error_registers_waker() {
        let mut io = MockIo::default();
        io.recv
            .push_back(Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())));
        let mut d = PacketDatagram::new(io);
        let count = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);

        assert!(d.poll_next_unpin(&mut cx).is_pending());
        d.io.recv_waker.take().expect("waker registered").wake();
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rejected_packet_leaves_slot_empty() {
        let mut d = PacketDatagram::new(MockIo::default());

        assert!(d.send(pkt(b"reject")).await.is_err());
        d.send(pkt(b"good")).await.unwrap();

        assert_eq!(d.io.sent, vec![b"good".to_vec()]);
    }

    #[test]
    fn start_send_on_busy_slot_is_refused() {
        let mut io = MockIo::default();
        io.send_results.push_back(Poll::Pending);
        let mut d = PacketDatagram::new(io);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        d.start_send_unpin(pkt(b"first")).unwrap();
        assert!(d.poll_flush_unpin(&mut cx).is_pending());
        assert!(d.start_send_unpin(pkt(b"second")).is_err());
        assert!(matches!(d.poll_flush_unpin(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(d.io.sent, vec![b"first".to_vec()]);
    }

    #[test]
    fn error_flood_yields_instead_of_spinning() {
        let mut io = MockIo::default();
        for _ in 0..MAX_SKIPS_PER_POLL + 1 {
            io.recv
                .push_back(Poll::Ready(Err(io::Error::other("transient"))));
        }
        io.recv.push_back(Poll::Ready(Ok(pkt(b"ok"))));
        let mut d = PacketDatagram::new(io);
        let count = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);

        assert!(d.poll_next_unpin(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::SeqCst), 1, "woken to poll again");
        assert!(d.io.recv_waker.is_none());
        match d.poll_next_unpin(&mut cx) {
            Poll::Ready(Some(p)) => assert_eq!(p.data, b"ok"),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Stands in for a socket that fails every recv with the same error.
    struct FailingIo(io::ErrorKind);

    impl PacketIo for FailingIo {
        type Outgoing = ();

        fn prepare(&mut self, _: UdpPacket) -> io::Result<()> {
            Ok(())
        }

        fn poll_send(
            &mut self,
            _: &mut Context<'_>,
            _: &mut (),
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
            Poll::Ready(Err(self.0.into()))
        }
    }

    #[test]
    fn persistent_non_fatal_error_ends_stream() {
        let mut d = PacketDatagram::new(FailingIo(io::ErrorKind::Other));
        let count = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut polls = 0;
        while d.poll_next_unpin(&mut cx).is_pending() {
            polls += 1;
            assert!(polls <= MAX_CONSECUTIVE_RECV_ERRORS, "stream never ended");
        }
        assert_eq!(polls, MAX_CONSECUTIVE_RECV_ERRORS / MAX_SKIPS_PER_POLL - 1);
        // Each yield rescheduled the task rather than parking it.
        assert_eq!(count.0.load(Ordering::SeqCst), polls);
        assert!(matches!(d.poll_next_unpin(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn undecodable_packets_never_end_stream() {
        let mut d = PacketDatagram::new(FailingIo(io::ErrorKind::InvalidData));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        for _ in 0..MAX_CONSECUTIVE_RECV_ERRORS {
            assert!(d.poll_next_unpin(&mut cx).is_pending());
        }
    }

    #[test]
    fn drained_socket_resets_error_count() {
        let mut io = MockIo::default();
        for round in 0..3 {
            for _ in 0..MAX_CONSECUTIVE_RECV_ERRORS - 1 {
                io.recv.push_back(Poll::Ready(Err(
                    io::ErrorKind::ConnectionReset.into()
                )));
            }
            if round < 2 {
                io.recv.push_back(Poll::Pending);
            }
        }
        io.recv.push_back(Poll::Ready(Ok(pkt(b"ok"))));
        let mut d = PacketDatagram::new(io);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        loop {
            match d.poll_next_unpin(&mut cx) {
                Poll::Pending => {}
                Poll::Ready(Some(p)) => break assert_eq!(p.data, b"ok"),
                Poll::Ready(None) => panic!("ended on transient errors"),
            }
        }
    }
}

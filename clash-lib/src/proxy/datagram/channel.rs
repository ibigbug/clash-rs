use super::UdpPacket;
use futures::{Sink, Stream};
use std::{
    any::Any,
    fmt, io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

type Encode<T> = Box<dyn Fn(UdpPacket) -> io::Result<T> + Send + Sync>;
type Decode<R> = Box<dyn Fn(R) -> Option<UdpPacket> + Send + Sync>;

/// Datagram backed by a pair of channels to a task that owns the
/// actual transport. `T` is sent to the task, `R` is received from it.
pub struct ChannelDatagram<T = UdpPacket, R = UdpPacket> {
    tx: PollSender<T>,
    rx: mpsc::Receiver<R>,
    reserved: bool,
    encode: Encode<T>,
    decode: Decode<R>,
    _guard: Option<Box<dyn Any + Send + Sync>>,
}

impl ChannelDatagram {
    /// Connect a dispatcher datagram to the inbound's request sender and reply
    /// receiver.
    #[cfg(any(
        feature = "tun",
        feature = "plugin",
        all(feature = "tproxy", any(target_os = "linux", target_os = "android"))
    ))]
    pub fn channel(
        capacity: usize,
    ) -> (Self, mpsc::Sender<UdpPacket>, mpsc::Receiver<UdpPacket>) {
        let (requests, incoming) = mpsc::channel(capacity);
        let (outgoing, replies) = mpsc::channel(capacity);
        (Self::new(outgoing, incoming), requests, replies)
    }

    pub fn new(tx: mpsc::Sender<UdpPacket>, rx: mpsc::Receiver<UdpPacket>) -> Self {
        Self::with_codec(tx, rx, Ok, Some)
    }
}

impl<T: Send + 'static, R: Send + 'static> ChannelDatagram<T, R> {
    /// `encode` maps an outgoing packet (an error rejects it); `decode` maps an
    /// incoming item (`None` drops it).
    pub fn with_codec(
        tx: mpsc::Sender<T>,
        rx: mpsc::Receiver<R>,
        encode: impl Fn(UdpPacket) -> io::Result<T> + Send + Sync + 'static,
        decode: impl Fn(R) -> Option<UdpPacket> + Send + Sync + 'static,
    ) -> Self {
        Self {
            tx: PollSender::new(tx),
            rx,
            reserved: false,
            encode: Box::new(encode),
            decode: Box::new(decode),
            _guard: None,
        }
    }

    /// Keeps `guard` alive until this datagram is dropped.
    #[cfg_attr(
        not(any(feature = "naive", feature = "tailscale", feature = "wireguard")),
        allow(dead_code)
    )]
    pub fn with_guard(mut self, guard: impl Any + Send + Sync) -> Self {
        self._guard = Some(Box::new(guard));
        self
    }
}

impl<T, R> fmt::Debug for ChannelDatagram<T, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelDatagram")
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

impl<T, R> Stream for ChannelDatagram<T, R> {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        loop {
            let Some(item) = ready!(self.rx.poll_recv(cx)) else {
                return Poll::Ready(None);
            };
            if let Some(packet) = (self.decode)(item) {
                return Poll::Ready(Some(packet));
            }
        }
    }
}

impl<T: Send + 'static, R> Sink<UdpPacket> for ChannelDatagram<T, R> {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        // A permit held from an earlier poll_ready outlives the receiver.
        if self.tx.get_ref().is_some_and(mpsc::Sender::is_closed) {
            self.reserved = false;
            self.tx.abort_send();
            self.tx.close();
            return Poll::Ready(Err(broken_pipe()));
        }
        ready!(self.tx.poll_reserve(cx)).map_err(|_| broken_pipe())?;
        self.reserved = true;
        Poll::Ready(Ok(()))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: UdpPacket,
    ) -> Result<(), Self::Error> {
        if !std::mem::take(&mut self.reserved) {
            return Err(io::Error::other("start_send called before poll_ready"));
        }
        // Reject a close we can already observe. If the receiver drops after
        // this check, send_item can still return Ok using the reserved permit.
        if self.tx.get_ref().is_some_and(mpsc::Sender::is_closed) {
            self.tx.abort_send();
            self.tx.close();
            return Err(broken_pipe());
        }
        let item = match (self.encode)(item) {
            Ok(item) => item,
            Err(err) => {
                self.tx.abort_send();
                return Err(err);
            }
        };
        self.tx.send_item(item).map_err(|_| broken_pipe())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.reserved = false;
        self.tx.abort_send();
        self.tx.close();
        Poll::Ready(Ok(()))
    }
}

fn broken_pipe() -> io::Error {
    super::sink_closed(io::ErrorKind::BrokenPipe, "udp channel closed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::datagram::is_sink_closed;
    use futures::{SinkExt, StreamExt};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio_test::{assert_pending, assert_ready, task};

    fn full_queue() -> (ChannelDatagram, mpsc::Receiver<UdpPacket>) {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(UdpPacket::default()).unwrap();
        (ChannelDatagram::new(tx, mpsc::channel(1).1), rx)
    }

    #[test]
    fn send_resumes_when_capacity_returns() {
        let (mut sink, mut rx) = full_queue();
        let packet = UdpPacket {
            data: vec![42],
            ..Default::default()
        };
        let mut send = task::spawn(sink.send(packet));
        assert_pending!(send.poll());
        assert!(rx.try_recv().unwrap().data.is_empty());
        assert!(send.is_woken());
        assert_ready!(send.poll()).unwrap();
        assert_eq!(rx.try_recv().unwrap().data, [42]);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn closing_receiver_wakes_blocked_send_with_error() {
        let (mut sink, rx) = full_queue();
        let mut send = task::spawn(sink.send(UdpPacket::default()));
        assert_pending!(send.poll());
        drop(rx);
        assert!(send.is_woken());
        assert_eq!(
            assert_ready!(send.poll()).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn closed_receiver_is_an_error() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let mut sink = ChannelDatagram::new(tx, mpsc::channel(1).1);
        let mut send = task::spawn(sink.send(UdpPacket::default()));
        let err = assert_ready!(send.poll()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(is_sink_closed(&err), "a closed channel is final");
    }

    #[test]
    fn held_permit_does_not_hide_a_closed_receiver() {
        let (tx, rx) = mpsc::channel(1);
        let mut sink = ChannelDatagram::new(tx, mpsc::channel(1).1);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_ready!(sink.poll_ready_unpin(&mut cx)).unwrap();
        drop(rx);
        let err = assert_ready!(sink.poll_ready_unpin(&mut cx)).unwrap_err();
        assert!(is_sink_closed(&err));
    }

    #[test]
    fn close_releases_permit_and_ends_the_channel() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut sink = ChannelDatagram::new(tx, mpsc::channel(1).1);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_ready!(sink.poll_ready_unpin(&mut cx)).unwrap();
        assert_ready!(sink.poll_close_unpin(&mut cx)).unwrap();
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(assert_ready!(sink.poll_ready_unpin(&mut cx)).is_err());
    }

    #[test]
    fn receiver_closing_after_reservation_rejects_packet() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut sink = ChannelDatagram::new(tx, mpsc::channel(1).1);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_ready!(sink.poll_ready_unpin(&mut cx)).unwrap();
        rx.close();
        let err = sink.start_send_unpin(UdpPacket::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn start_send_without_poll_ready_is_an_error() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut sink = ChannelDatagram::new(tx, mpsc::channel(1).1);
        assert!(sink.start_send_unpin(UdpPacket::default()).is_err());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rejected_packet_releases_permit() {
        let (tx, mut rx) = mpsc::channel(1);
        let probe = tx.clone();
        let mut sink = ChannelDatagram::with_codec(
            tx,
            mpsc::channel::<()>(1).1,
            |p: UdpPacket| {
                if p.data.is_empty() {
                    Err(io::ErrorKind::InvalidInput.into())
                } else {
                    Ok(p.data)
                }
            },
            |_| None,
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_ready!(sink.poll_ready_unpin(&mut cx)).unwrap();
        assert_eq!(probe.capacity(), 0, "permit is reserved");
        let err = sink.start_send_unpin(UdpPacket::default()).unwrap_err();
        assert!(!is_sink_closed(&err), "a rejected packet is not final");
        assert_eq!(probe.capacity(), 1, "rejected packet releases the permit");
        assert_ready!(sink.poll_ready_unpin(&mut cx)).unwrap();
        sink.start_send_unpin(UdpPacket {
            data: vec![1],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rx.try_recv().unwrap(), [1]);
    }

    #[test]
    fn stream_maps_skips_and_ends_when_sender_drops() {
        let (tx, rx) = mpsc::channel(4);
        let mut stream = ChannelDatagram::with_codec(
            mpsc::channel::<()>(1).0,
            rx,
            |_| Ok(()),
            |n: u8| {
                (n != 0).then(|| UdpPacket {
                    data: vec![n],
                    ..Default::default()
                })
            },
        );
        let mut next = task::spawn(stream.next());
        assert_pending!(next.poll());
        tx.try_send(0).unwrap();
        assert!(next.is_woken());
        assert_pending!(next.poll());
        tx.try_send(7).unwrap();
        assert!(next.is_woken());
        assert_eq!(assert_ready!(next.poll()).unwrap().data, [7]);
        drop(next);
        drop(tx);
        let mut next = task::spawn(stream.next());
        assert!(assert_ready!(next.poll()).is_none());
    }

    #[test]
    fn guard_lives_until_drop() {
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let datagram = ChannelDatagram::new(mpsc::channel(1).0, mpsc::channel(1).1)
            .with_guard(Flag(dropped.clone()));
        assert!(!dropped.load(Ordering::SeqCst));
        drop(datagram);
        assert!(dropped.load(Ordering::SeqCst));
    }
}

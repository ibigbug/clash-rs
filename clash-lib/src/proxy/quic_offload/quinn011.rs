//! Offload for quinn 0.11 (Hysteria2).

use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};

use super::sender::{Queued, Sender};

super::crypto::deferred_crypto!(quinn_proto, &ConnectionId);

struct Meta {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    src_ip: Option<IpAddr>,
}

fn transmit(queued: &Queued<Meta>) -> Transmit<'_> {
    Transmit {
        destination: queued.meta.destination,
        ecn: queued.meta.ecn,
        contents: &queued.contents,
        segment_size: queued.segment_size,
        src_ip: queued.meta.src_ip,
    }
}

/// A socket whose sends, and the 1-RTT protection deferred into its
/// [`Deferral`], run on a dedicated thread. Pair it with a
/// [`DeferredClientConfig`] sharing the same `Deferral`.
pub struct OffloadSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    sender: Sender<Meta>,
}

impl OffloadSocket {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        deferral: Arc<Deferral>,
    ) -> io::Result<Self> {
        let socket = inner.clone();
        let mut poller = inner.clone().create_io_poller();
        let sender = Sender::spawn(deferral, move |queued, cx| {
            loop {
                match socket.try_send(&transmit(queued)) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        ready!(poller.as_mut().poll_writable(cx))?
                    }
                    result => return Poll::Ready(result),
                }
            }
        })?;
        Ok(Self { inner, sender })
    }
}

impl fmt::Debug for OffloadSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffloadSocket")
            .field("inner", &self.inner)
            .finish()
    }
}

struct OffloadPoller {
    socket: Arc<OffloadSocket>,
}

impl fmt::Debug for OffloadPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OffloadPoller")
    }
}

impl UdpPoller for OffloadPoller {
    fn poll_writable(
        self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<io::Result<()>> {
        self.socket.sender.poll_ready(cx)
    }
}

impl AsyncUdpSocket for OffloadSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(OffloadPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.sender.try_send(
            transmit.contents,
            transmit.segment_size,
            Meta {
                destination: transmit.destination,
                ecn: transmit.ecn,
                src_ip: transmit.src_ip,
            },
        )
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

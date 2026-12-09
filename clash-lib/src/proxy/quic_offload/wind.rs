//! Offload for the quinn 0.12 fork that Wind uses (TUIC).
//!
//! Wind reuses one endpoint for the connection and its reconnects, so a
//! [`Deferral`] serves every connection on the endpoint; jobs carry the
//! packet's destination connection ID, which keeps them apart.

use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
};

use wind_quinn::{
    AsyncUdpSocket, UdpSender,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};

use super::sender::{Queued, Sender};

super::crypto::deferred_crypto!(wind_quinn_proto, ConnectionId);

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
    inner: Box<dyn AsyncUdpSocket>,
    sender: Arc<Sender<Meta>>,
    max_transmit_segments: Arc<AtomicUsize>,
}

impl OffloadSocket {
    pub fn new(
        inner: Box<dyn AsyncUdpSocket>,
        deferral: Arc<Deferral>,
    ) -> io::Result<Self> {
        let mut udp = inner.create_sender();
        // quinn-udp lowers its GSO limit to 1 when the kernel rejects a
        // segmented send; mirror the live value so quinn stops batching.
        let max_transmit_segments =
            Arc::new(AtomicUsize::new(udp.max_transmit_segments()));
        let limit = max_transmit_segments.clone();
        let sender = Sender::spawn(deferral, move |queued, cx| {
            let result = udp.as_mut().poll_send(&transmit(queued), cx);
            limit.store(udp.max_transmit_segments(), Ordering::Relaxed);
            result
        })?;
        Ok(Self {
            inner,
            sender: Arc::new(sender),
            max_transmit_segments,
        })
    }
}

impl fmt::Debug for OffloadSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffloadSocket")
            .field("inner", &self.inner)
            .finish()
    }
}

impl AsyncUdpSocket for OffloadSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(OffloadSender {
            sender: self.sender.clone(),
            max_transmit_segments: self.max_transmit_segments.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

struct OffloadSender {
    sender: Arc<Sender<Meta>>,
    max_transmit_segments: Arc<AtomicUsize>,
}

impl fmt::Debug for OffloadSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OffloadSender")
    }
}

impl UdpSender for OffloadSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.sender.try_send(
                transmit.contents,
                transmit.segment_size,
                Meta {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    src_ip: transmit.src_ip,
                },
            ) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.sender.poll_ready(cx))?
                }
                result => return Poll::Ready(result),
            }
        }
    }

    fn max_transmit_segments(&self) -> usize {
        self.max_transmit_segments.load(Ordering::Relaxed)
    }
}

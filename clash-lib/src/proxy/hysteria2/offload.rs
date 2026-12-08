//! Moves UDP sends off quinn's connection driver.
//!
//! quinn drives each connection from a single task that builds packets,
//! encrypts them and calls `sendmsg`. With one bulk stream that task is
//! CPU-bound, and the syscall is a large share of it. quic-go splits the same
//! work across two goroutines (packing and sending), which is why it reaches
//! roughly twice the single-connection throughput on the same hardware.
//!
//! [`OffloadSocket`] restores that split: `try_send` copies the transmit into
//! a bounded queue and returns, and a dedicated thread performs the actual
//! send on the wrapped socket. When the queue is full `try_send` reports
//! `WouldBlock`, and the poller wakes the driver once the sender drains it.
//! The sender thread also applies the 1-RTT packet protection that
//! [`super::deferred_crypto`] defers, so the driver does not encrypt either.
//!
//! The socket serves a single connection: Hysteria2 creates one endpoint per
//! connection, and the deferral queue belongs to that connection's keys.

use std::{
    fmt,
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures::task::AtomicWaker;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};
use tokio::sync::mpsc;

use super::deferred_crypto::{Deferral, Job};

/// Queued transmits; each carries up to `max_transmit_segments` datagrams.
const QUEUE_DEPTH: usize = 64;

struct OwnedTransmit {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    contents: Vec<u8>,
    segment_size: Option<usize>,
    src_ip: Option<IpAddr>,
    /// Deferred packet protection, as (offset in `contents`, job).
    jobs: Vec<(usize, Job)>,
}

impl OwnedTransmit {
    fn as_transmit(&self) -> Transmit<'_> {
        Transmit {
            destination: self.destination,
            ecn: self.ecn,
            contents: &self.contents,
            segment_size: self.segment_size,
            src_ip: self.src_ip,
        }
    }
}

struct Shared {
    /// Woken by the sender thread whenever it frees queue space.
    space: AtomicWaker,
    /// Sent buffers handed back for reuse, so a transmit costs a copy but no
    /// allocation.
    pool: Mutex<Vec<Vec<u8>>>,
}

pub struct OffloadSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    tx: mpsc::Sender<OwnedTransmit>,
    shared: Arc<Shared>,
    deferral: Arc<Deferral>,
}

impl OffloadSocket {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        deferral: Arc<Deferral>,
    ) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let shared = Arc::new(Shared {
            space: AtomicWaker::new(),
            pool: Mutex::new(Vec::with_capacity(QUEUE_DEPTH)),
        });
        let sender_inner = inner.clone();
        let sender_shared = shared.clone();
        // The inner socket may need a Tokio context on this thread too, e.g.
        // the port-hopping socket binds new sockets when it hops.
        let runtime = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("quic-send".into())
            .spawn(move || {
                let _runtime = runtime.enter();
                futures::executor::block_on(send_loop(
                    sender_inner,
                    rx,
                    sender_shared,
                ))
            })?;
        Ok(Self {
            inner,
            tx,
            shared,
            deferral,
        })
    }
}

async fn send_loop(
    inner: Arc<dyn AsyncUdpSocket>,
    mut rx: mpsc::Receiver<OwnedTransmit>,
    shared: Arc<Shared>,
) {
    let mut poller = inner.clone().create_io_poller();
    while let Some(mut t) = rx.recv().await {
        shared.space.wake();
        for (offset, job) in t.jobs.drain(..) {
            job.apply(&mut t.contents[offset..offset + job.len]);
        }
        loop {
            match inner.try_send(&t.as_transmit()) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(e) =
                        poll_fn(|cx| poller.as_mut().poll_writable(cx)).await
                    {
                        tracing::debug!("offloaded UDP send poll failed: {e}");
                        break;
                    }
                }
                Err(e) => {
                    // UDP is lossy anyway; QUIC recovers the packet.
                    tracing::debug!("offloaded UDP send failed: {e}");
                    break;
                }
            }
        }
        let mut pool = shared.pool.lock().unwrap();
        if pool.len() < QUEUE_DEPTH {
            t.contents.clear();
            pool.push(std::mem::take(&mut t.contents));
        }
    }
    // Wake a driver that might still wait for space so it observes the close.
    shared.space.wake();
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
        let socket = &self.socket;
        if socket.tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP sender thread exited",
            )));
        }
        if socket.tx.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        socket.shared.space.register(cx.waker());
        // Re-check after registering so a wake between the two is not lost.
        if socket.tx.capacity() > 0 || socket.tx.is_closed() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncUdpSocket for OffloadSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(OffloadPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match self.tx.try_reserve() {
            Ok(permit) => {
                let Some(jobs) =
                    self.deferral.take(transmit.contents, transmit.segment_size)
                else {
                    // A short-header datagram without its deferred
                    // protection: never put it on the wire.
                    tracing::warn!(
                        "dropping QUIC transmit with unmatched 1-RTT packet"
                    );
                    return Ok(());
                };
                let mut contents =
                    self.shared.pool.lock().unwrap().pop().unwrap_or_default();
                contents.extend_from_slice(transmit.contents);
                permit.send(OwnedTransmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents,
                    segment_size: transmit.segment_size,
                    src_ip: transmit.src_ip,
                    jobs,
                });
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                Err(io::ErrorKind::WouldBlock.into())
            }
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP sender thread exited",
            )),
        }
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

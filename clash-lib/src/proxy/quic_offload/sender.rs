//! The sender thread shared by the per-quinn-version offload sockets.
//!
//! quinn drives each connection from a single task that builds packets,
//! encrypts them and calls `sendmsg`. With one bulk stream that task is
//! CPU-bound, and the syscall is a large share of it. quic-go splits the same
//! work across two goroutines (packing and sending), which is why it reaches
//! roughly twice the single-connection throughput on the same hardware.
//!
//! [`Sender`] restores that split: [`Sender::try_send`] copies the transmit
//! into a bounded queue and returns, and a dedicated thread applies the
//! deferred 1-RTT protection ([`super::deferral`]) and performs the actual
//! send. When the queue is full `try_send` reports `WouldBlock`, and
//! [`Sender::poll_ready`] wakes the waiting drivers once the thread drains it.

use std::{
    future::poll_fn,
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use tokio::sync::mpsc;

use super::deferral::{Deferral, Job};

/// Queued transmits; each carries up to `max_transmit_segments` datagrams.
const QUEUE_DEPTH: usize = 64;

/// A transmit owned by the queue. `M` is the quinn version's addressing
/// (destination, ECN, source IP).
pub struct Queued<M> {
    pub meta: M,
    pub contents: Vec<u8>,
    pub segment_size: Option<usize>,
    /// Deferred packet protection, as (offset in `contents`, job).
    jobs: Vec<(usize, Job)>,
}

struct Shared {
    /// Drivers waiting for queue space, woken by the sender thread whenever
    /// it frees some.
    waiting: Mutex<Vec<Waker>>,
    /// Sent buffers handed back for reuse, so a transmit costs a copy but no
    /// allocation.
    pool: Mutex<Vec<Vec<u8>>>,
}

impl Shared {
    fn wake(&self) {
        for waker in self.waiting.lock().unwrap().drain(..) {
            waker.wake();
        }
    }
}

pub struct Sender<M> {
    tx: mpsc::Sender<Queued<M>>,
    shared: Arc<Shared>,
    deferral: Arc<Deferral>,
}

impl<M: Send + 'static> Sender<M> {
    /// Spawn the sender thread. `send` performs one transmit on the real
    /// socket, waiting for writability itself; it runs inside the caller's
    /// Tokio runtime (the inner socket may need it, e.g. to bind sockets).
    pub fn spawn<S>(deferral: Arc<Deferral>, send: S) -> io::Result<Self>
    where
        S: FnMut(&Queued<M>, &mut Context) -> Poll<io::Result<()>> + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let shared = Arc::new(Shared {
            waiting: Mutex::new(Vec::new()),
            pool: Mutex::new(Vec::with_capacity(QUEUE_DEPTH)),
        });
        let runtime = tokio::runtime::Handle::current();
        let sender_shared = shared.clone();
        std::thread::Builder::new()
            .name("quic-send".into())
            .spawn(move || {
                let _runtime = runtime.enter();
                futures::executor::block_on(send_loop(rx, sender_shared, send))
            })?;
        Ok(Self {
            tx,
            shared,
            deferral,
        })
    }

    /// Ready when the queue has space, or with an error once the thread is
    /// gone.
    pub fn poll_ready(&self, cx: &mut Context) -> Poll<io::Result<()>> {
        if self.tx.is_closed() {
            return Poll::Ready(Err(closed()));
        }
        if self.tx.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        {
            let mut waiting = self.shared.waiting.lock().unwrap();
            if !waiting.iter().any(|w| w.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
        }
        // Re-check after registering so a wake between the two is not lost.
        if self.tx.capacity() > 0 || self.tx.is_closed() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    /// Queue a copy of `contents` with its deferred protection, or report
    /// `WouldBlock` if the queue is full.
    pub fn try_send(
        &self,
        contents: &[u8],
        segment_size: Option<usize>,
        meta: M,
    ) -> io::Result<()> {
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Err(mpsc::error::TrySendError::Closed(())) => return Err(closed()),
        };
        let Some(jobs) = self.deferral.take(contents, segment_size) else {
            // A short-header datagram without its deferred protection:
            // never put it on the wire.
            tracing::warn!("dropping QUIC transmit with unmatched 1-RTT packet");
            return Ok(());
        };
        let mut buf = self.shared.pool.lock().unwrap().pop().unwrap_or_default();
        buf.extend_from_slice(contents);
        permit.send(Queued {
            meta,
            contents: buf,
            segment_size,
            jobs,
        });
        Ok(())
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "UDP sender thread exited")
}

async fn send_loop<M, S>(
    mut rx: mpsc::Receiver<Queued<M>>,
    shared: Arc<Shared>,
    mut send: S,
) where
    S: FnMut(&Queued<M>, &mut Context) -> Poll<io::Result<()>>,
{
    while let Some(mut queued) = rx.recv().await {
        shared.wake();
        for (offset, job) in std::mem::take(&mut queued.jobs) {
            job.apply(&mut queued.contents[offset..offset + job.len]);
        }
        if let Err(e) = poll_fn(|cx| send(&queued, cx)).await {
            // UDP is lossy anyway; QUIC recovers the packet.
            tracing::debug!("offloaded UDP send failed: {e}");
        }
        let mut pool = shared.pool.lock().unwrap();
        if pool.len() < QUEUE_DEPTH {
            queued.contents.clear();
            pool.push(queued.contents);
        }
    }
    // Wake drivers that might still wait for space so they observe the close.
    shared.wake();
}

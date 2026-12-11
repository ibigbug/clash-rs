//! Bidirectional copy driver shared by the buffered and splice paths.
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

use super::CopyBidirectionalError;

/// Number of bytes one direction moves before it cooperatively yields back to
/// the tokio runtime.
///
/// Without this, a CPU-bound proxy stream (e.g. Shadowsocks AES-GCM on a
/// 78 BogoMIPS ARMv7 dual-core router) can keep a worker thread busy for
/// tens of milliseconds per `poll_write` call. With 16 concurrent SS flows
/// (32 directions) on only 2 worker threads, that starves short control
/// tasks (DNS resolution, API polling, SSH keepalive) which share the same
/// runtime, manifesting as "speedtest crashes the router / DNS times out".
///
/// Yielding every 256 KiB lets the runtime interleave ~60 DNS-sized tasks
/// per second per flow at 67 Mbit/s while costing only one extra schedule
/// per ~3 ms of cipher work. The threshold is deliberately a multiple of
/// the typical 64 KiB tcp-buffer so a single buffer-fill/write cycle is
/// not interrupted; we yield between cycles, not mid-write.
const YIELD_EVERY_BYTES: u64 = 256 * 1024;

/// Application-layer idle safety net; liveness is handled by TCP keepalive.
pub(super) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(1800);

/// Upper bound on a forced close after the idle timer expired.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// `a` is the left (local) side, `b` the right (remote) side.
#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}

impl Side {
    fn err(self, e: io::Error) -> CopyBidirectionalError {
        match self {
            Side::Left => CopyBidirectionalError::LeftClosed(e),
            Side::Right => CopyBidirectionalError::RightClosed(e),
        }
    }
}

/// Moves bytes for one direction; the only part that differs between paths.
pub(super) trait Transfer<R: ?Sized, W: ?Sized> {
    /// Refills the empty buffer from `r`; `Ok(0)` means EOF.
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        r: Pin<&mut R>,
    ) -> Poll<io::Result<usize>>;

    /// Writes at most `max` buffered bytes to `w`.
    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        w: Pin<&mut W>,
        max: usize,
    ) -> Poll<io::Result<usize>>;

    fn buffered(&self) -> usize;
}

#[derive(Debug)]
pub(super) struct CopyBuffer {
    pos: usize,
    cap: usize,
    buf: Box<[u8]>,
}

impl CopyBuffer {
    pub(super) fn new_with_capacity(size: usize) -> io::Result<Self> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(size)
            .map_err(|e| io::Error::other(format!("new buffer failed: {e}")))?;
        buf.resize(size, 0);
        Ok(Self {
            pos: 0,
            cap: 0,
            buf: buf.into_boxed_slice(),
        })
    }
}

impl<R, W> Transfer<R, W> for CopyBuffer
where
    R: AsyncRead + ?Sized,
    W: AsyncWrite + ?Sized,
{
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        r: Pin<&mut R>,
    ) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(&mut self.buf);
        ready!(r.poll_read(cx, &mut buf))?;
        let n = buf.filled().len();
        self.pos = 0;
        self.cap = n;
        Poll::Ready(Ok(n))
    }

    fn poll_drain(
        &mut self,
        cx: &mut Context<'_>,
        w: Pin<&mut W>,
        max: usize,
    ) -> Poll<io::Result<usize>> {
        let end = self.cap.min(self.pos.saturating_add(max));
        let n = ready!(w.poll_write(cx, &self.buf[self.pos..end]))?;
        debug_assert!(
            n <= end - self.pos,
            "writer returned length larger than input slice"
        );
        self.pos = self.pos.saturating_add(n).min(end);
        Poll::Ready(Ok(n))
    }

    fn buffered(&self) -> usize {
        self.cap - self.pos
    }
}

/// Per-direction state; `Some` marks a forced close with its deadline, `None`
/// a close after EOF, bounded by the idle timeout.
#[derive(Clone, Copy)]
enum Dir {
    Reading,
    Writing,
    Flushing(Option<Instant>),
    ShuttingDown(Option<Instant>),
    Done,
}

struct Half<T> {
    dir: Dir,
    xfer: T,
    amt: u64,
    need_flush: bool,
    since_yield: u64,
    reader: Side,
    writer: Side,
}

impl<T> Half<T> {
    fn new(xfer: T, reader: Side, writer: Side) -> Self {
        Self {
            dir: Dir::Reading,
            xfer,
            amt: 0,
            need_flush: false,
            since_yield: 0,
            reader,
            writer,
        }
    }

    fn is_done(&self) -> bool {
        matches!(self.dir, Dir::Done)
    }

    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut r: Pin<&mut R>,
        mut w: Pin<&mut W>,
        idle: &mut Idle,
    ) -> Poll<Result<(), CopyBidirectionalError>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
        T: Transfer<R, W>,
    {
        let ws = self.writer;
        loop {
            match self.dir {
                Dir::Reading => match self.xfer.poll_fill(cx, r.as_mut()) {
                    Poll::Ready(Ok(0)) => self.dir = Dir::Flushing(None),
                    Poll::Ready(Ok(_)) => {
                        idle.progress = true;
                        self.dir = Dir::Writing;
                    }
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(self.reader.err(e)));
                    }
                    Poll::Pending => {
                        // flush while the reader is idle, in case it waits on
                        // us
                        if self.need_flush {
                            ready!(w.as_mut().poll_flush(cx))
                                .map_err(|e| ws.err(e))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                },
                Dir::Writing => {
                    // only split a buffer that alone exceeds the yield budget
                    let max = if self.xfer.buffered() > YIELD_EVERY_BYTES as usize {
                        (YIELD_EVERY_BYTES - self.since_yield) as usize
                    } else {
                        usize::MAX
                    };
                    let n = ready!(self.xfer.poll_drain(cx, w.as_mut(), max))
                        .map_err(|e| ws.err(e))?;
                    if n == 0 {
                        return Poll::Ready(Err(ws.err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        ))));
                    }
                    self.amt += n as u64;
                    self.since_yield += n as u64;
                    self.need_flush = true;
                    idle.progress = true;
                    if self.xfer.buffered() == 0 {
                        self.dir = Dir::Reading;
                    }
                    if self.since_yield >= YIELD_EVERY_BYTES {
                        self.since_yield = 0;
                        ready!(w.as_mut().poll_flush(cx)).map_err(|e| ws.err(e))?;
                        self.need_flush = false;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                Dir::Flushing(deadline) => {
                    ready!(w.as_mut().poll_flush(cx)).map_err(|e| ws.err(e))?;
                    self.need_flush = false;
                    self.dir = Dir::ShuttingDown(deadline);
                }
                Dir::ShuttingDown(_) => {
                    ready!(w.as_mut().poll_shutdown(cx)).map_err(|e| ws.err(e))?;
                    self.dir = Dir::Done;
                    idle.progress = true;
                    return Poll::Ready(Ok(()));
                }
                Dir::Done => return Poll::Ready(Ok(())),
            }
        }
    }

    /// `limit` is the idle limit while reading; `close` while closing.
    fn deadline(
        &self,
        last: Instant,
        limit: Duration,
        close: Duration,
    ) -> Option<Instant> {
        match self.dir {
            Dir::Reading | Dir::Writing => Some(last + limit),
            Dir::Flushing(None) | Dir::ShuttingDown(None) => Some(last + close),
            Dir::Flushing(Some(d)) | Dir::ShuttingDown(Some(d)) => Some(d),
            Dir::Done => None,
        }
    }

    /// Applies an expired deadline; returns whether the state changed.
    fn expire(
        &mut self,
        now: Instant,
        last: Instant,
        limit: Duration,
        close: Duration,
    ) -> Result<bool, CopyBidirectionalError> {
        match self.dir {
            Dir::Reading | Dir::Writing if last + limit <= now => {}
            Dir::Flushing(None) | Dir::ShuttingDown(None) if last + close <= now => {
            }
            Dir::Flushing(Some(d)) | Dir::ShuttingDown(Some(d)) if d <= now => {
                return Err(self.writer.err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out closing the write half",
                )));
            }
            _ => return Ok(false),
        }
        self.dir = Dir::ShuttingDown(Some(now + CLOSE_TIMEOUT));
        Ok(true)
    }
}

/// One timer for both directions: activity only bumps `last`, and the sleep
/// is re-armed lazily when it fires or when a deadline moves earlier.
struct Idle {
    sleep: Pin<Box<Sleep>>,
    armed: Instant,
    last: Instant,
    /// set by halves on progress; folded into `last` once per poll
    progress: bool,
    timeout: Duration,
}

pub(super) struct CopyBidirectional<'a, A: ?Sized, B: ?Sized, TA, TB> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: Half<TA>,
    b_to_a: Half<TB>,
    a_to_b_grace: Duration,
    b_to_a_grace: Duration,
    idle: Idle,
}

impl<'a, A: ?Sized, B: ?Sized, TA, TB> CopyBidirectional<'a, A, B, TA, TB> {
    pub(super) fn new(
        a: &'a mut A,
        b: &'a mut B,
        a_to_b: TA,
        b_to_a: TB,
        a_to_b_grace: Duration,
        b_to_a_grace: Duration,
        idle_timeout: Duration,
    ) -> Self {
        let now = Instant::now();
        let armed = now + idle_timeout;
        Self {
            a,
            b,
            a_to_b: Half::new(a_to_b, Side::Left, Side::Right),
            b_to_a: Half::new(b_to_a, Side::Right, Side::Left),
            a_to_b_grace,
            b_to_a_grace,
            idle: Idle {
                sleep: Box::pin(tokio::time::sleep_until(armed)),
                armed,
                last: now,
                progress: false,
                timeout: idle_timeout,
            },
        }
    }

    /// Idle limit per direction; a half-closed connection uses the grace.
    fn limits(&self) -> (Duration, Duration) {
        let t = self.idle.timeout;
        let ab = if self.b_to_a.is_done() {
            self.a_to_b_grace.min(t)
        } else {
            t
        };
        let ba = if self.a_to_b.is_done() {
            self.b_to_a_grace.min(t)
        } else {
            t
        };
        (ab, ba)
    }

    fn next_deadline(&self) -> Option<Instant> {
        let (ab, ba) = self.limits();
        let last = self.idle.last;
        let t = self.idle.timeout;
        match (
            self.a_to_b.deadline(last, ab, t),
            self.b_to_a.deadline(last, ba, t),
        ) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        }
    }

    fn expire(&mut self, now: Instant) -> Result<bool, CopyBidirectionalError> {
        let (ab, ba) = self.limits();
        let (last, t) = (self.idle.last, self.idle.timeout);
        Ok(self.a_to_b.expire(now, last, ab, t)?
            | self.b_to_a.expire(now, last, ba, t)?)
    }

    fn rearm(&mut self, deadline: Instant) {
        self.idle.armed = deadline;
        self.idle.sleep.as_mut().reset(deadline);
    }

    pub(super) fn amounts(&self) -> (u64, u64) {
        (self.a_to_b.amt, self.b_to_a.amt)
    }
}

impl<A, B, TA, TB> Future for CopyBidirectional<'_, A, B, TA, TB>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    TA: Transfer<A, B> + Unpin,
    TB: Transfer<B, A> + Unpin,
{
    type Output = Result<(u64, u64), CopyBidirectionalError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            if let Poll::Ready(Err(e)) = this.a_to_b.poll(
                cx,
                Pin::new(&mut *this.a),
                Pin::new(&mut *this.b),
                &mut this.idle,
            ) {
                return Poll::Ready(Err(e));
            }
            if let Poll::Ready(Err(e)) = this.b_to_a.poll(
                cx,
                Pin::new(&mut *this.b),
                Pin::new(&mut *this.a),
                &mut this.idle,
            ) {
                return Poll::Ready(Err(e));
            }

            if std::mem::take(&mut this.idle.progress) {
                this.idle.last = Instant::now();
            }
            let Some(next) = this.next_deadline() else {
                return Poll::Ready(Ok(this.amounts()));
            };
            if next < this.idle.armed {
                this.rearm(next);
            }

            loop {
                ready!(this.idle.sleep.as_mut().poll(cx));
                let changed = this.expire(Instant::now())?;
                match this.next_deadline() {
                    Some(next) => this.rearm(next),
                    None => return Poll::Ready(Ok(this.amounts())),
                }
                if changed {
                    break;
                }
            }
        }
    }
}

pub async fn copy_buf_bidirectional_with_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), CopyBidirectionalError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectional::new(
        a,
        b,
        CopyBuffer::new_with_capacity(size)?,
        CopyBuffer::new_with_capacity(size)?,
        a_to_b_timeout_duration,
        b_to_a_timeout_duration,
        DEFAULT_IDLE_TIMEOUT,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    /// Duplex wrapper with injectable faults.
    struct Faulty {
        inner: DuplexStream,
        eof_is_reset: bool,
        write_err: bool,
        stuck_shutdown: bool,
        /// shutdown completes only after this sleep
        slow_shutdown: Option<Pin<Box<Sleep>>>,
        shutdown_err: bool,
    }

    impl Faulty {
        fn new(inner: DuplexStream) -> Self {
            Self {
                inner,
                eof_is_reset: false,
                write_err: false,
                stuck_shutdown: false,
                slow_shutdown: None,
                shutdown_err: false,
            }
        }
    }

    impl AsyncRead for Faulty {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if self.eof_is_reset && buf.filled().len() == before {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Faulty {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.write_err {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stuck_shutdown {
                return Poll::Pending;
            }
            if let Some(sleep) = self.slow_shutdown.as_mut() {
                ready!(sleep.as_mut().poll(cx));
            }
            if self.shutdown_err {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn driver<'a, A, B>(
        a: &'a mut A,
        b: &'a mut B,
    ) -> CopyBidirectional<'a, A, B, CopyBuffer, CopyBuffer> {
        CopyBidirectional::new(
            a,
            b,
            CopyBuffer::new_with_capacity(4096).unwrap(),
            CopyBuffer::new_with_capacity(4096).unwrap(),
            Duration::from_secs(10),
            Duration::from_secs(10),
            DEFAULT_IDLE_TIMEOUT,
        )
    }

    #[tokio::test]
    async fn counts_both_directions_on_error() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.eof_is_reset = true;

        let peers = tokio::spawn(async move {
            client.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 5];
            server.read_exact(&mut buf).await.unwrap();
            server.write_all(b"goodbye").await.unwrap();
            let mut buf = [0u8; 7];
            client.read_exact(&mut buf).await.unwrap();
            drop(server);
            client
        });

        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if e.kind() == io::ErrorKind::ConnectionReset));
        assert_eq!(copy.amounts(), (5, 7));
        peers.await.unwrap();
    }

    #[tokio::test]
    async fn write_error_on_remote_is_right_closed() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, _server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.write_err = true;

        client.write_all(b"hello").await.unwrap();
        let err = driver(&mut a, &mut b).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if e.kind() == io::ErrorKind::BrokenPipe));
    }

    fn is_timed_out(e: &io::Error) -> bool {
        e.kind() == io::ErrorKind::TimedOut
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_shutdown_after_idle_errors() {
        let (_client, mut a) = duplex(16 * 1024);
        let (b, _server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.stuck_shutdown = true;
        let start = Instant::now();

        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if is_timed_out(e)));
        assert_eq!(copy.amounts(), (0, 0));
        assert_eq!(start.elapsed(), DEFAULT_IDLE_TIMEOUT + CLOSE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_shutdown_after_eof_errors() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, _server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.stuck_shutdown = true;
        let start = Instant::now();

        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if is_timed_out(e)));
        assert_eq!(copy.amounts(), (2, 0));
        // a close after EOF is bounded by idle, then the forced close
        assert_eq!(start.elapsed(), DEFAULT_IDLE_TIMEOUT + CLOSE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_shutdown_on_left_is_left_closed() {
        let (a, mut client) = duplex(16 * 1024);
        let mut a = Faulty::new(a);
        a.stuck_shutdown = true;
        let (mut b, mut server) = duplex(16 * 1024);

        server.write_all(b"hi").await.unwrap();
        server.shutdown().await.unwrap();
        let peer = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            client.read_exact(&mut buf).await.unwrap();
            (client, server)
        });
        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::LeftClosed(ref e)
            if is_timed_out(e)));
        assert_eq!(copy.amounts(), (0, 2));
        drop(peer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_close_after_eof_completes() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        let slow = Duration::from_secs(300);
        b.slow_shutdown = Some(Box::pin(tokio::time::sleep(slow)));
        let start = Instant::now();

        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (2, 0));
        assert_eq!(start.elapsed(), slow);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_close_error_is_reported() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        b.slow_shutdown =
            Some(Box::pin(tokio::time::sleep(Duration::from_secs(300))));
        b.shutdown_err = true;

        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        let mut copy = driver(&mut a, &mut b);
        let err = (&mut copy).await.unwrap_err();
        assert!(matches!(err, CopyBidirectionalError::RightClosed(ref e)
            if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(copy.amounts(), (2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn grace_counts_partial_writes_as_progress() {
        let (mut client, mut a) = duplex(64 * 1024);
        // tiny pipe so one 4 KiB buffer drains in 1 KiB steps
        let (b, mut server) = duplex(1024);
        let mut b = Faulty::new(b);

        let peers = tokio::spawn(async move {
            server.shutdown().await.unwrap();
            client.write_all(&[9u8; 16 * 1024]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                // slower than one buffer per 10s grace, faster than 10s per
                // step
                tokio::time::sleep(Duration::from_secs(4)).await;
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got.len()
        });

        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (16 * 1024, 0));
        assert_eq!(peers.await.unwrap(), 16 * 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_rearms_after_late_activity() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);
        let start = Instant::now();

        let peers = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1000)).await;
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.unwrap();
            (client, server)
        });

        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (4, 0));
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(1000) + DEFAULT_IDLE_TIMEOUT
        );
        drop(peers.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn grace_resets_on_progress() {
        let (mut client, mut a) = duplex(16 * 1024);
        let (b, mut server) = duplex(16 * 1024);
        let mut b = Faulty::new(b);

        let peers = tokio::spawn(async move {
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0u8; 1]).await.unwrap(), 0);
            // keep streaming well past the 10s grace, one chunk per 5s
            for _ in 0..12 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                server.write_all(b"x").await.unwrap();
            }
            server.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let res = driver(&mut a, &mut b).await.unwrap();
        assert_eq!(res, (0, 12));
        assert_eq!(peers.await.unwrap(), vec![b'x'; 12]);
    }

    #[tokio::test]
    async fn test_copy_buf_bidirectional_small_buffer() {
        let (mut client_io, mut server_io) = duplex(64 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(64 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                2 * 1024,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
        });

        let client_msg = b"hello world";
        client_io.write_all(client_msg).await.unwrap();
        client_io.shutdown().await.unwrap();

        let mut buf = vec![0u8; client_msg.len()];
        proxy_server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, client_msg);
        proxy_server.shutdown().await.unwrap();

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, client_msg.len() as u64);
        assert_eq!(b_to_a, 0);
    }

    #[tokio::test]
    async fn test_copy_buf_bidirectional_oversized_buffer() {
        // Test buffer larger than YIELD_EVERY_BYTES (256 KiB), e.g. 512 KiB
        let (mut client_io, mut server_io) = duplex(1024 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(1024 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                512 * 1024,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
        });

        let data = vec![42u8; 600 * 1024]; // 600 KiB > 256 KiB
        let data_clone = data.clone();

        let client_task = tokio::spawn(async move {
            client_io.write_all(&data_clone).await.unwrap();
            client_io.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        proxy_server.read_to_end(&mut received).await.unwrap();
        proxy_server.shutdown().await.unwrap();

        client_task.await.unwrap();
        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, data.len() as u64);
        assert_eq!(b_to_a, 0);
        assert_eq!(received, data);
    }

    #[tokio::test(start_paused = true)]
    async fn test_copy_buf_bidirectional_survives_multi_minute_idle_pause() {
        let (mut client_io, mut server_io) = duplex(16 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(16 * 1024);

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                4 * 1024,
                Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .await
        });

        client_io.write_all(b"POST /stream").await.unwrap();
        let mut req = [0u8; 12];
        proxy_server.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"POST /stream");

        // Simulate a 3-minute quiet pause (e.g. LLM prefill/thinking or SSH
        // idle) well beyond the old 60-second cutoff.
        tokio::time::advance(Duration::from_secs(180)).await;
        tokio::task::yield_now().await;

        proxy_server.write_all(b"data: ok\n").await.unwrap();
        let mut resp = [0u8; 9];
        client_io.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"data: ok\n");

        client_io.shutdown().await.unwrap();
        proxy_server.shutdown().await.unwrap();

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!(a_to_b, 12);
        assert_eq!(b_to_a, 9);
    }

    #[tokio::test(start_paused = true)]
    async fn test_copy_buf_bidirectional_closes_after_idle_timeout() {
        let (mut client_io, mut server_io) = duplex(16 * 1024);
        let (mut proxy_client, mut proxy_server) = duplex(16 * 1024);
        let start = tokio::time::Instant::now();

        let copy_task = tokio::spawn(async move {
            copy_buf_bidirectional_with_timeout(
                &mut server_io,
                &mut proxy_client,
                4 * 1024,
                Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .await
        });

        // Poll once so the spawned copy registers its idle timer at t = 0.
        tokio::task::yield_now().await;
        assert!(!copy_task.is_finished());

        tokio::time::advance(DEFAULT_IDLE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!copy_task.is_finished());

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(copy_task.is_finished());

        let (a_to_b, b_to_a) = copy_task.await.unwrap().unwrap();
        assert_eq!((a_to_b, b_to_a), (0, 0));

        let mut buf = [0u8; 16];
        assert_eq!(client_io.read(&mut buf).await.unwrap(), 0);
        assert_eq!(proxy_server.read(&mut buf).await.unwrap(), 0);
        assert_eq!(
            start.elapsed(),
            DEFAULT_IDLE_TIMEOUT + Duration::from_secs(1)
        );
    }
}

//! A stream that carries its payload in frames (length-prefixed chunks or
//! record-like frames). Codecs only describe the framing; [`ChunkedStream`]
//! owns the buffering and the `AsyncRead`/`AsyncWrite` state machine.

use std::{
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What a decoded frame yields to the reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Payload at this range of the frame; may be empty.
    Data(Range<usize>),
    /// End-of-stream marker: every later read returns EOF.
    Eof,
    /// Last framed payload: after it the stream carries unframed bytes.
    Last(Range<usize>),
}

/// Read half of a chunk codec.
pub trait ChunkDecoder {
    /// Bytes needed before the body length is known; must be non-zero.
    fn header_len(&self) -> usize;
    /// Body length announced by `header`. Called once per frame.
    fn body_len(&mut self, header: &[u8]) -> io::Result<usize>;
    /// Decode one complete frame (header and body) in place.
    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame>;
    /// Frames are messages: a read never returns more than one.
    fn frame_per_read(&self) -> bool {
        false
    }
    /// Spare room made in the read buffer before each inner read.
    fn read_reserve(&self) -> usize {
        16 * 1024
    }
    /// Whether inner EOF at the current frame boundary is a clean EOF.
    fn eof_ok(&self) -> bool {
        true
    }
}

/// Write half of a chunk codec.
pub trait ChunkEncoder {
    /// Largest payload one chunk may carry.
    fn max_payload(&self) -> usize;
    /// Append one chunk carrying all of `payload` to `dst`.
    fn encode(&mut self, payload: &[u8], dst: &mut BytesMut) -> io::Result<()>;
}

pub struct ChunkedStream<S, C> {
    inner: S,
    codec: C,

    /// Raw bytes from `inner`; while `plain > 0` its front holds decoded
    /// payload followed by `skip` bytes that end the frame.
    rbuf: BytesMut,
    /// Body length of the frame whose header is at the front of `rbuf`.
    body_len: Option<usize>,
    plain: usize,
    skip: usize,
    /// Framing ended; `rbuf` holds raw payload, then `inner` is read directly.
    passthrough: bool,
    eof: bool,
    inner_eof: bool,
    /// Error deferred because the failing read had already returned data.
    read_err: Option<io::Error>,

    /// Encoded chunks accepted from the caller but not yet written.
    wbuf: BytesMut,
    /// Write error deferred because the failing write had accepted data.
    write_err: Option<io::Error>,
    /// A write, flush or shutdown returned Pending and drives `wbuf` itself.
    write_parked: bool,
}

impl<S, C> ChunkedStream<S, C> {
    pub fn new(inner: S, codec: C) -> Self {
        Self::with_read_buf(inner, codec, BytesMut::new())
    }

    /// `rbuf` holds bytes already read from `inner`.
    pub fn with_read_buf(inner: S, codec: C, rbuf: BytesMut) -> Self {
        Self {
            inner,
            codec,
            rbuf,
            body_len: None,
            plain: 0,
            skip: 0,
            passthrough: false,
            eof: false,
            inner_eof: false,
            read_err: None,
            wbuf: BytesMut::new(),
            write_err: None,
            write_parked: false,
        }
    }

    pub fn codec(&self) -> &C {
        &self.codec
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Stop decoding: buffered and future bytes are returned as they are.
    pub fn set_passthrough(&mut self) {
        self.passthrough = true;
    }

    /// The inner stream and any raw bytes read from it but not decoded.
    /// Decoded payload not yet read and pending output are dropped.
    pub fn into_parts(mut self) -> (S, BytesMut) {
        if self.plain > 0 {
            self.rbuf.advance(self.plain + self.skip);
        }
        (self.inner, self.rbuf)
    }
}

impl<S: AsyncRead + Unpin, C: ChunkDecoder> ChunkedStream<S, C> {
    /// Decode the frame at the front of `rbuf` if it is complete. `false`
    /// means more bytes are needed.
    fn try_decode(&mut self) -> io::Result<bool> {
        let hl = self.codec.header_len();
        let body_len = match self.body_len {
            Some(n) => n,
            None => {
                if self.rbuf.len() < hl {
                    return Ok(false);
                }
                let n = self.codec.body_len(&self.rbuf[..hl])?;
                self.body_len = Some(n);
                n
            }
        };
        let total = hl + body_len;
        if self.rbuf.len() < total {
            return Ok(false);
        }
        self.body_len = None;
        let range = match self.codec.decode(&mut self.rbuf[..total])? {
            Frame::Data(r) => r,
            Frame::Last(r) => {
                self.passthrough = true;
                r
            }
            Frame::Eof => {
                self.rbuf.advance(total);
                self.eof = true;
                return Ok(true);
            }
        };
        if range.end > total || range.start > range.end {
            return Err(io::Error::other("chunk codec returned a bad range"));
        }
        if range.is_empty() {
            self.rbuf.advance(total);
        } else {
            self.rbuf.advance(range.start);
            self.plain = range.len();
            self.skip = total - range.end;
        }
        Ok(true)
    }

    fn fail_read(&mut self, produced: bool, e: io::Error) -> Poll<io::Result<()>> {
        if produced {
            self.read_err = Some(e);
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(e))
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, C: ChunkDecoder + Unpin> AsyncRead
    for ChunkedStream<S, C>
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.read_err.take() {
            return Poll::Ready(Err(e));
        }
        // Push out a write the caller didn't flush, e.g. a request before
        // reading its reply. A parked writer drives it on its own waker.
        if !this.wbuf.is_empty()
            && !this.write_parked
            && this.write_err.is_none()
            && let Poll::Ready(Err(e)) = this.poll_drain(cx)
        {
            this.write_err = Some(e);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();

        loop {
            if this.plain > 0 {
                let n = this.plain.min(buf.remaining());
                buf.put_slice(&this.rbuf[..n]);
                this.rbuf.advance(n);
                this.plain -= n;
                if this.plain > 0 {
                    return Poll::Ready(Ok(()));
                }
                this.rbuf.advance(this.skip);
                this.skip = 0;
                if this.codec.frame_per_read() || buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            let produced = buf.filled().len() > start;

            if this.passthrough {
                if !this.rbuf.is_empty() {
                    let n = this.rbuf.len().min(buf.remaining());
                    buf.put_slice(&this.rbuf[..n]);
                    this.rbuf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                if produced {
                    return Poll::Ready(Ok(()));
                }
                if this.rbuf.capacity() > 0 {
                    this.rbuf = BytesMut::new();
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match this.try_decode() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return this.fail_read(produced, e),
            }

            if this.inner_eof {
                if produced || (this.rbuf.is_empty() && this.codec.eof_ok()) {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof in the middle of a frame",
                )));
            }

            this.rbuf.reserve(this.codec.read_reserve());
            match tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut this.rbuf,
            ) {
                Poll::Pending if produced => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => this.inner_eof = true,
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return this.fail_read(produced, e),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin, C> ChunkedStream<S, C> {
    fn park<T>(&mut self, p: Poll<T>) -> Poll<T> {
        self.write_parked = p.is_pending();
        p
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.write_err.take() {
            return Poll::Ready(Err(e));
        }
        while !self.wbuf.is_empty() {
            let n = ready!(tokio_util::io::poll_write_buf(
                Pin::new(&mut self.inner),
                cx,
                &mut self.wbuf
            ))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin, C: ChunkEncoder + Unpin> AsyncWrite
    for ChunkedStream<S, C>
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Nothing of `buf` is taken until earlier output is out, so Pending
        // here is honest; an empty write must not emit an (EOF) chunk.
        let drained = this.poll_drain(cx);
        ready!(this.park(drained))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // From here the encoded chunk is owned by `wbuf` and reported as
        // written; whatever the inner stream doesn't take yet is drained by
        // the next read, write, flush or shutdown.
        let n = buf.len().min(this.codec.max_payload());
        if let Err(e) = this.codec.encode(&buf[..n], &mut this.wbuf) {
            this.wbuf.clear();
            return Poll::Ready(Err(e));
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            this.write_err = Some(e);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let drained = this.poll_drain(cx);
        ready!(this.park(drained))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let drained = this.poll_drain(cx);
        ready!(this.park(drained))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S, C> crate::proxy::ProxyStream for ChunkedStream<S, C>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: ChunkDecoder + ChunkEncoder + Unpin + Send,
{
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;

    use bytes::BufMut;
    use futures::task::noop_waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    pub(crate) enum Step {
        Data(Vec<u8>),
        Pending,
    }

    /// Replays scripted reads (EOF once exhausted) and records writes,
    /// accepting at most `write_limit` bytes per write and going Pending
    /// once every `pending_every` writes.
    pub(crate) struct Scripted {
        pub steps: VecDeque<Step>,
        pub written: Vec<u8>,
        pub write_limit: usize,
        pub pending_every: usize,
        pub writes: usize,
        pub flushed: usize,
        pub shutdown: bool,
    }

    impl Scripted {
        pub fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: steps.into(),
                written: Vec::new(),
                write_limit: usize::MAX,
                pending_every: 0,
                writes: 0,
                flushed: 0,
                shutdown: false,
            }
        }

        pub fn pieces(data: &[u8], piece: usize) -> Self {
            Self::new(
                data.chunks(piece)
                    .flat_map(|c| [Step::Data(c.to_vec()), Step::Pending])
                    .collect(),
            )
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.steps.pop_front() {
                None => Poll::Ready(Ok(())),
                Some(Step::Pending) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Some(Step::Data(mut d)) => {
                    let n = d.len().min(buf.remaining());
                    buf.put_slice(&d[..n]);
                    if n < d.len() {
                        self.steps.push_front(Step::Data(d.split_off(n)));
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            if self.pending_every > 0
                && self.writes.is_multiple_of(self.pending_every)
            {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = buf.len().min(self.write_limit);
            self.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.flushed = self.written.len();
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.shutdown = true;
            Poll::Ready(Ok(()))
        }
    }

    impl crate::proxy::ProxyStream for Scripted {}

    /// `[len: u8][payload]`; a zero length frame is EOF, `0xff` ends
    /// framing, and payloads starting with `!` are dropped.
    #[derive(Default)]
    struct Toy {
        max: usize,
        messages: bool,
    }

    impl ChunkDecoder for Toy {
        fn header_len(&self) -> usize {
            1
        }

        fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
            Ok(match header[0] {
                0xff => 0,
                0xfe => return Err(io::ErrorKind::InvalidData.into()),
                n => n as usize,
            })
        }

        fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
            Ok(match frame[0] {
                0 => Frame::Eof,
                0xff => Frame::Last(1..1),
                _ if frame[1] == b'!' => Frame::Data(0..0),
                _ => Frame::Data(1..frame.len()),
            })
        }

        fn frame_per_read(&self) -> bool {
            self.messages
        }
    }

    impl ChunkEncoder for Toy {
        fn max_payload(&self) -> usize {
            self.max
        }

        fn encode(&mut self, payload: &[u8], dst: &mut BytesMut) -> io::Result<()> {
            dst.put_u8(payload.len() as u8);
            dst.put_slice(payload);
            Ok(())
        }
    }

    fn toy() -> Toy {
        Toy {
            max: 100,
            messages: false,
        }
    }

    fn wire(chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in chunks {
            out.push(c.len() as u8);
            out.extend_from_slice(c);
        }
        out
    }

    fn poll_once<C: ChunkDecoder + Unpin>(
        s: &mut ChunkedStream<Scripted, C>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        Pin::new(s).poll_read(&mut cx, buf)
    }

    #[tokio::test]
    async fn reads_split_at_every_offset() {
        let w = wire(&[b"hello", b"!skip", b"world", b"x"]);
        // an empty read is EOF, so cut strictly inside
        for cut in 1..w.len() {
            let (a, b) = w.split_at(cut);
            let inner = Scripted::new(vec![
                Step::Data(a.to_vec()),
                Step::Pending,
                Step::Data(b.to_vec()),
            ]);
            let mut s = ChunkedStream::new(inner, toy());
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"helloworldx", "cut at {cut}");
        }
        for piece in 1..4 {
            let mut s = ChunkedStream::new(Scripted::pieces(&w, piece), toy());
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"helloworldx");
        }
    }

    #[tokio::test]
    async fn many_frames_in_one_read() {
        let w = wire(&[b"ab", b"cd", b"ef"]);
        let mut s = ChunkedStream::new(Scripted::new(vec![Step::Data(w)]), toy());
        let mut mem = [0u8; 64];
        let mut buf = ReadBuf::new(&mut mem);
        assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"abcdef");

        // a message codec returns one frame per read
        let w = wire(&[b"ab", b"cd"]);
        let mut s = ChunkedStream::new(
            Scripted::new(vec![Step::Data(w)]),
            Toy {
                max: 100,
                messages: true,
            },
        );
        for want in [b"ab", b"cd"] {
            let mut buf = ReadBuf::new(&mut mem);
            assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
            assert_eq!(buf.filled(), want);
        }
    }

    #[tokio::test]
    async fn small_caller_buffer() {
        let w = wire(&[b"hello world", b"again"]);
        let mut s = ChunkedStream::new(Scripted::new(vec![Step::Data(w)]), toy());
        let mut out = Vec::new();
        let mut small = [0u8; 3];
        loop {
            let n = s.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&small[..n]);
        }
        assert_eq!(out, b"hello worldagain");
    }

    #[tokio::test]
    async fn eof_at_boundary_and_mid_frame() {
        // inner EOF at a frame boundary is a clean EOF
        let mut s = ChunkedStream::new(Scripted::new(vec![]), toy());
        assert_eq!(s.read(&mut [0u8; 8]).await.unwrap(), 0);
        let w = wire(&[b"abc"]);
        let mut s = ChunkedStream::new(Scripted::new(vec![Step::Data(w)]), toy());
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abc");

        // inner EOF inside a header or body is an error
        let w = wire(&[b"abc", b"def"]);
        for cut in [1usize, 2, 3] {
            let mut s = ChunkedStream::new(
                Scripted::new(vec![Step::Data(w[..w.len() - cut].to_vec())]),
                toy(),
            );
            let mut mem = [0u8; 8];
            assert_eq!(s.read(&mut mem).await.unwrap(), 3);
            let err = s.read(&mut mem).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }

        // the EOF marker ends the stream even if more bytes follow
        let w = wire(&[b"abc", b"", b"ignored"]);
        let mut s = ChunkedStream::new(Scripted::new(vec![Step::Data(w)]), toy());
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abc");
    }

    #[tokio::test]
    async fn errors_are_deferred_after_data() {
        let mut w = wire(&[b"good"]);
        w.push(0xfe);
        let mut s = ChunkedStream::new(Scripted::new(vec![Step::Data(w)]), toy());
        let mut mem = [0u8; 16];
        assert_eq!(s.read(&mut mem).await.unwrap(), 4);
        let err = s.read(&mut mem).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn returns_data_when_inner_pending() {
        let w = wire(&[b"hello", b"world"]);
        let (a, b) = w.split_at(w.len() - 2);
        let mut s = ChunkedStream::new(
            Scripted::new(vec![
                Step::Data(a.to_vec()),
                Step::Pending,
                Step::Data(b.to_vec()),
            ]),
            toy(),
        );
        let mut mem = [0u8; 64];
        let mut buf = ReadBuf::new(&mut mem);
        assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"hello");
        let mut buf = ReadBuf::new(&mut mem);
        assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"world");
    }

    #[tokio::test]
    async fn passthrough_after_last_frame() {
        let mut w = wire(&[b"framed"]);
        w.push(0xff);
        w.extend_from_slice(b"raw1");
        let mut s = ChunkedStream::new(
            Scripted::new(vec![
                Step::Data(w),
                Step::Pending,
                Step::Data(b"raw2".to_vec()),
            ]),
            toy(),
        );
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"framedraw1raw2");
        // the drained frame buffer is released
        assert_eq!(s.rbuf.capacity(), 0);
    }

    #[tokio::test]
    async fn large_write_is_split_into_chunks() {
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut s = ChunkedStream::new(Scripted::new(vec![]), toy());
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let chunks: Vec<&[u8]> = data.chunks(100).collect();
        assert_eq!(s.get_mut().written, wire(&chunks));

        // one chunk per call
        let mut s = ChunkedStream::new(Scripted::new(vec![]), toy());
        assert_eq!(s.write(&data).await.unwrap(), 100);
    }

    #[tokio::test]
    async fn write_error_after_accepting_is_deferred() {
        struct Broken;
        impl AsyncWrite for Broken {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut s = ChunkedStream::new(Broken, toy());
        assert_eq!(s.write(b"abc").await.unwrap(), 3);
        let err = s.flush().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn read_drains_unflushed_write() {
        let mut inner = Scripted::new(vec![Step::Pending]);
        inner.pending_every = 1;
        let mut s = ChunkedStream::new(inner, toy());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"abc"),
            Poll::Ready(Ok(3))
        ));
        assert!(s.get_mut().written.is_empty());
        s.get_mut().pending_every = 0;
        let mut mem = [0u8; 8];
        assert!(poll_once(&mut s, &mut ReadBuf::new(&mut mem)).is_pending());
        assert_eq!(s.get_mut().written, wire(&[b"abc"]));
    }

    #[tokio::test]
    async fn write_then_read_without_flush() {
        // the peer answers only after the whole request arrives
        let (client, mut server) = tokio::io::duplex(4);
        let peer = tokio::spawn(async move {
            let mut req = vec![0u8; 1 + 64];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(req, wire(&[&[9u8; 64]]));
            server.write_all(&wire(&[b"ok"])).await.unwrap();
        });
        let mut s = ChunkedStream::new(client, toy());
        s.write_all(&[9u8; 64]).await.unwrap();
        let mut resp = [0u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            s.read_exact(&mut resp),
        )
        .await
        .expect("request stuck in the write buffer")
        .unwrap();
        assert_eq!(&resp, b"ok");
        peer.await.unwrap();
    }

    #[test]
    fn read_leaves_a_parked_writer_alone() {
        let mut inner = Scripted::new(vec![Step::Pending]);
        inner.pending_every = 1;
        let mut s = ChunkedStream::new(inner, toy());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            Pin::new(&mut s).poll_write(&mut cx, b"abc"),
            Poll::Ready(Ok(3))
        ));
        assert!(Pin::new(&mut s).poll_flush(&mut cx).is_pending());
        // a write from the reader would replace the writer's waker
        let writes = s.get_mut().writes;
        let mut mem = [0u8; 8];
        assert!(poll_once(&mut s, &mut ReadBuf::new(&mut mem)).is_pending());
        assert_eq!(s.get_mut().writes, writes);
    }

    #[tokio::test]
    async fn failed_encode_leaves_nothing_to_send() {
        struct Failing;
        impl ChunkEncoder for Failing {
            fn max_payload(&self) -> usize {
                100
            }

            fn encode(
                &mut self,
                payload: &[u8],
                dst: &mut BytesMut,
            ) -> io::Result<()> {
                dst.put_slice(payload);
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        let mut s = ChunkedStream::new(Scripted::new(vec![]), Failing);
        let err = s.write(b"secret").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        s.flush().await.unwrap();
        assert!(s.get_mut().written.is_empty());
    }

    #[tokio::test]
    async fn zero_length_write_emits_nothing() {
        let mut s = ChunkedStream::new(Scripted::new(vec![]), toy());
        assert_eq!(s.write(&[]).await.unwrap(), 0);
        s.flush().await.unwrap();
        assert!(s.get_mut().written.is_empty());
    }

    #[tokio::test]
    async fn flush_and_shutdown_drain_pending_output() {
        let data = vec![7u8; 250];
        for shutdown in [false, true] {
            let mut inner = Scripted::new(vec![]);
            inner.write_limit = 7;
            inner.pending_every = 2;
            let mut s = ChunkedStream::new(inner, toy());
            let mut sent = 0;
            while sent < data.len() {
                sent += s.write(&data[sent..]).await.unwrap();
            }
            if shutdown {
                s.shutdown().await.unwrap();
                assert!(s.get_mut().shutdown);
            } else {
                s.flush().await.unwrap();
                let inner = s.get_mut();
                assert_eq!(inner.flushed, inner.written.len());
            }
            let chunks: Vec<&[u8]> = data.chunks(100).collect();
            assert_eq!(s.get_mut().written, wire(&chunks));
        }
    }

    #[tokio::test]
    async fn into_parts_keeps_undecoded_bytes() {
        let w = wire(&[b"ab", b"cd"]);
        let mut s = ChunkedStream::new(
            Scripted::new(vec![Step::Data(w)]),
            Toy {
                max: 100,
                messages: true,
            },
        );
        let mut mem = [0u8; 1];
        assert_eq!(s.read(&mut mem).await.unwrap(), 1);
        let (_, rest) = s.into_parts();
        assert_eq!(&rest[..], &wire(&[b"cd"])[..]);
    }
}

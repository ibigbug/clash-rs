//! UDP-over-stream datagrams: a codec frames `UdpPacket`s onto a byte stream.

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream, StreamExt};
use tokio_util::codec::{Decoder, Encoder, FramedRead, LengthDelimitedCodec};
use tracing::debug;

use crate::{
    proxy::{
        AnyStream,
        datagram::{StreamSendState, UdpPacket},
    },
    session::SocksAddr,
};

/// A `Sink`/`Stream` of `UdpPacket`s over a byte stream, framed by `C`.
///
/// Reads go through `FramedRead`, so a frame split across reads is
/// reassembled. Writes go through `StreamSendState` for its sticky-error
/// semantics. An encoder drops a packet by writing nothing. Any read or
/// decode error ends the stream for good.
pub(crate) struct FramedDatagram<C> {
    framed: FramedRead<AnyStream, C>,
    send: StreamSendState,
    read_done: bool,
    name: &'static str,
}

impl<C> FramedDatagram<C> {
    pub(crate) fn new(inner: AnyStream, codec: C, name: &'static str) -> Self {
        Self {
            framed: FramedRead::new(inner, codec),
            send: StreamSendState::Idle,
            read_done: false,
            name,
        }
    }
}

impl<C> fmt::Debug for FramedDatagram<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedDatagram")
            .field("name", &self.name)
            .finish()
    }
}

impl<C> Sink<UdpPacket> for FramedDatagram<C>
where
    C: Encoder<UdpPacket, Error = io::Error> + Unpin,
{
    type Error = io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_send(Pin::new(this.framed.get_mut()), cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let this = self.get_mut();
        let mut frame = BytesMut::new();
        this.framed.decoder_mut().encode(item, &mut frame)?;
        if frame.is_empty() {
            return Ok(());
        }
        this.send.start(frame)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_send(Pin::new(this.framed.get_mut()), cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        this.send.poll_close(Pin::new(this.framed.get_mut()), cx)
    }
}

impl<C> Stream for FramedDatagram<C>
where
    C: Decoder<Item = UdpPacket, Error = io::Error> + Unpin,
{
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.read_done {
            return Poll::Ready(None);
        }
        match ready!(this.framed.poll_next_unpin(cx)) {
            Some(Ok(pkt)) => Poll::Ready(Some(pkt)),
            Some(Err(e)) => {
                debug!("{} udp stream read failed: {}", this.name, e);
                this.read_done = true;
                Poll::Ready(None)
            }
            None => {
                this.read_done = true;
                Poll::Ready(None)
            }
        }
    }
}

/// What a [`LengthPacketCodec`] does with zero-length packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EmptyPacket {
    /// Neither sent nor delivered (Xray VLESS).
    Skip,
    /// A valid empty datagram (sing-box UoT v2 connect mode, AnyTLS).
    Deliver,
}

/// `u16 BE length | payload` framing; every packet is to/from `peer`.
pub(crate) struct LengthPacketCodec {
    inner: LengthDelimitedCodec,
    peer: SocksAddr,
    empty: EmptyPacket,
}

impl LengthPacketCodec {
    pub(crate) const MAX_PAYLOAD: usize = u16::MAX as usize;

    pub(crate) fn new(peer: SocksAddr, empty: EmptyPacket) -> Self {
        Self {
            inner: LengthDelimitedCodec::builder()
                .length_field_type::<u16>()
                .max_frame_length(Self::MAX_PAYLOAD)
                .new_codec(),
            peer,
            empty,
        }
    }
}

impl Decoder for LengthPacketCodec {
    type Error = io::Error;
    type Item = UdpPacket;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<UdpPacket>> {
        while let Some(frame) = self.inner.decode(src)? {
            if frame.is_empty() && self.empty == EmptyPacket::Skip {
                continue;
            }
            return Ok(Some(UdpPacket {
                data: frame.to_vec(),
                src_addr: self.peer.clone(),
                dst_addr: self.peer.clone(),
                inbound_user: None,
            }));
        }
        Ok(None)
    }
}

impl Encoder<UdpPacket> for LengthPacketCodec {
    type Error = io::Error;

    fn encode(&mut self, item: UdpPacket, dst: &mut BytesMut) -> io::Result<()> {
        if item.data.is_empty() && self.empty == EmptyPacket::Skip {
            return Ok(());
        }
        if item.data.len() > Self::MAX_PAYLOAD {
            debug!("dropping oversized udp packet: {} bytes", item.data.len());
            return Ok(());
        }
        self.inner.encode(Bytes::from(item.data), dst)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use futures::{SinkExt, StreamExt};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::*;

    /// Serves `data` split at `splits`, returning Pending (and waking) before
    /// each piece, like a slow TCP stream.
    pub(crate) struct SplitStream {
        pieces: std::collections::VecDeque<Vec<u8>>,
        pending: bool,
    }

    impl SplitStream {
        pub(crate) fn new(data: &[u8], splits: &[usize]) -> Self {
            let mut pieces = std::collections::VecDeque::new();
            let mut start = 0;
            // An empty piece would read as EOF.
            for &s in splits.iter().chain([&data.len()]) {
                if s > start {
                    pieces.push_back(data[start..s].to_vec());
                    start = s;
                }
            }
            Self {
                pieces,
                pending: true,
            }
        }
    }

    impl AsyncRead for SplitStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pending {
                self.pending = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.pending = true;
            let Some(mut piece) = self.pieces.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            let n = piece.len().min(buf.remaining());
            buf.put_slice(&piece[..n]);
            if n < piece.len() {
                piece.drain(..n);
                self.pieces.push_front(piece);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for SplitStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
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

    impl crate::proxy::ProxyStream for SplitStream {}

    fn peer() -> SocksAddr {
        "1.1.1.1:53".parse().unwrap()
    }

    fn packet(data: Vec<u8>) -> UdpPacket {
        UdpPacket::new(data, peer(), peer())
    }

    fn wire(payload: &[u8]) -> Vec<u8> {
        let mut v = (payload.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(payload);
        v
    }

    fn datagram(
        io: impl crate::proxy::ProxyStream + Sync + 'static,
        empty: EmptyPacket,
    ) -> FramedDatagram<LengthPacketCodec> {
        FramedDatagram::new(
            Box::new(io),
            LengthPacketCodec::new(peer(), empty),
            "test",
        )
    }

    async fn collect(mut d: FramedDatagram<LengthPacketCodec>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(p) = tokio::time::timeout(Duration::from_secs(5), d.next())
            .await
            .expect("stream must not hang")
        {
            assert_eq!(p.src_addr, peer());
            assert_eq!(p.dst_addr, peer());
            out.push(p.data);
        }
        out
    }

    #[tokio::test]
    async fn split_at_every_offset_decodes() {
        let big: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
        let mut data = wire(b"first");
        data.extend(wire(b""));
        data.extend(wire(&big));
        for split in 0..=data.len() {
            let d =
                datagram(SplitStream::new(&data, &[split]), EmptyPacket::Deliver);
            assert_eq!(
                collect(d).await,
                vec![b"first".to_vec(), Vec::new(), big.clone()],
                "split at {split}"
            );
        }
        // One byte per read.
        let splits: Vec<usize> = (1..data.len()).collect();
        let d = datagram(SplitStream::new(&data, &splits), EmptyPacket::Skip);
        assert_eq!(collect(d).await, vec![b"first".to_vec(), big]);
    }

    #[tokio::test]
    async fn receives_frames_up_to_u16_max() {
        let (mut peer_io, io) = tokio::io::duplex(1 << 16);
        let max = vec![7u8; LengthPacketCodec::MAX_PAYLOAD];
        let mid = vec![9u8; 9000];
        let writer = tokio::spawn(async move {
            peer_io.write_all(&wire(&max)).await.unwrap();
            peer_io.write_all(&wire(&mid)).await.unwrap();
        });
        let got = collect(datagram(io, EmptyPacket::Skip)).await;
        writer.await.unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].len(), LengthPacketCodec::MAX_PAYLOAD);
        assert_eq!(got[1].len(), 9000);
    }

    #[tokio::test]
    async fn oversized_packet_is_dropped_not_truncated() {
        let (mut peer_io, io) = tokio::io::duplex(1 << 17);
        let mut d = datagram(io, EmptyPacket::Skip);
        d.send(packet(vec![1; LengthPacketCodec::MAX_PAYLOAD + 1]))
            .await
            .expect("oversized packet is dropped, not an error");
        let big = vec![2u8; 9000];
        d.send(packet(big.clone())).await.unwrap();
        d.close().await.unwrap();
        let mut out = Vec::new();
        peer_io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, wire(&big));
    }

    #[tokio::test]
    async fn empty_packets_follow_policy() {
        for (empty, expect) in [
            (EmptyPacket::Skip, wire(b"x")),
            (EmptyPacket::Deliver, [wire(b""), wire(b"x")].concat()),
        ] {
            let (mut peer_io, io) = tokio::io::duplex(1024);
            let mut d = datagram(io, empty);
            d.send(packet(Vec::new())).await.unwrap();
            d.send(packet(b"x".to_vec())).await.unwrap();
            d.close().await.unwrap();
            let mut out = Vec::new();
            peer_io.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, expect, "{empty:?}");
        }
    }

    #[tokio::test]
    async fn truncated_frame_ends_stream_once() {
        let mut data = wire(b"ok");
        data.extend(&wire(b"truncated")[..5]);
        let mut d = datagram(SplitStream::new(&data, &[]), EmptyPacket::Skip);
        assert_eq!(d.next().await.unwrap().data, b"ok");
        assert!(d.next().await.is_none());
        assert!(d.next().await.is_none());
    }
}

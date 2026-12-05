//! Bridge Clash's port-hopping and Salamander sockets to the Wind Quinn
//! runtime. Plain connections use the native socket directly.
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

#[derive(Debug)]
struct Socket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    metadata: Vec<quinn::udp::RecvMeta>,
}

pub(super) fn adapt(
    inner: Arc<dyn quinn::AsyncUdpSocket>,
) -> Box<dyn wind_quinn::AsyncUdpSocket> {
    Box::new(Socket {
        inner,
        metadata: Vec::new(),
    })
}

impl wind_quinn::AsyncUdpSocket for Socket {
    fn create_sender(&self) -> Pin<Box<dyn wind_quinn::UdpSender>> {
        Box::pin(Sender {
            socket: self.inner.clone(),
            poller: self.inner.clone().create_io_poller(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [wind_quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.metadata
            .resize(meta.len(), quinn::udp::RecvMeta::default());
        let count = ready!(self.inner.poll_recv(cx, bufs, &mut self.metadata))?;
        for (out, src) in meta.iter_mut().zip(&self.metadata).take(count) {
            *out = wind_quinn::udp::RecvMeta::default();
            out.addr = src.addr;
            out.len = src.len;
            out.stride = src.stride;
            out.dst_ip = src.dst_ip;
            out.ecn = src
                .ecn
                .and_then(|e| wind_quinn::udp::EcnCodepoint::from_bits(e as u8));
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[derive(Debug)]
struct Sender {
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    poller: Pin<Box<dyn quinn::UdpPoller>>,
}

impl wind_quinn::UdpSender for Sender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &wind_quinn::udp::Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let packet = quinn::udp::Transmit {
            destination: transmit.destination,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
            ecn: transmit
                .ecn
                .and_then(|e| quinn::udp::EcnCodepoint::from_bits(e as u8)),
        };
        loop {
            ready!(self.poller.as_mut().poll_writable(cx))?;
            match self.socket.try_send(&packet) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }
}

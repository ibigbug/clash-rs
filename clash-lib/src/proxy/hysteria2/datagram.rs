use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::{Sink, SinkExt, Stream};
use tokio::sync::mpsc;
use tokio_util::{sync::PollSender, task::AbortOnDropHandle};
use wind_core::udp::{UdpPacket as WindPacket, UdpStream};
use wind_hysteria2::Hysteria2Session;

use crate::{
    proxy::datagram::UdpPacket,
    session::{Session, SocksAddr},
};

#[derive(Debug)]
pub(super) struct HysteriaDatagramOutbound {
    tx: PollSender<WindPacket>,
    rx: mpsc::Receiver<WindPacket>,
    local_addr: SocksAddr,
    _task: AbortOnDropHandle<()>,
}

impl HysteriaDatagramOutbound {
    pub(super) fn new(
        session: Arc<Hysteria2Session>,
        sess: &Session,
        datagram_limit: usize,
    ) -> Self {
        let (tx, send_rx) = mpsc::channel(32);
        let (recv_tx, rx) = mpsc::channel(32);
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let udp = UdpStream {
                tx: recv_tx,
                rx: send_rx,
            };
            if let Err(err) = session.relay_udp(udp, datagram_limit).await {
                tracing::debug!("Hysteria 2 UDP association closed: {err}");
            }
        }));
        Self {
            tx: PollSender::new(tx),
            rx,
            local_addr: sess.source.into(),
            _task: task,
        }
    }
}

impl Sink<UdpPacket> for HysteriaDatagramOutbound {
    type Error = io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.tx.poll_ready_unpin(cx).map_err(io::Error::other)
    }

    fn start_send(mut self: Pin<&mut Self>, packet: UdpPacket) -> io::Result<()> {
        if packet.data.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria 2 UDP payload exceeds 65535 bytes",
            ));
        }
        self.tx
            .start_send_unpin(packet.into())
            .map_err(io::Error::other)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.tx.poll_flush_unpin(cx).map_err(io::Error::other)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.tx.poll_close_unpin(cx).map_err(io::Error::other)
    }
}

impl Stream for HysteriaDatagramOutbound {
    type Item = UdpPacket;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<UdpPacket>> {
        self.rx.poll_recv(cx).map(|packet| {
            packet.map(|packet| {
                super::super::wind::udp_reply(packet, self.local_addr.clone())
            })
        })
    }
}

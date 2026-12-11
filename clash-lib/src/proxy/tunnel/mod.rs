use crate::{
    app::{dispatcher::Dispatcher, net::SocketMark},
    common::errors::new_io_error,
    proxy::utils::{ToCanonical, try_create_dualstack_tcplistener},
    session::{Network, Session, SocksAddr, Type},
};
use async_trait::async_trait;
use std::{
    io,
    net::SocketAddr,
    str::FromStr,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{io::ReadBuf, net::UdpSocket};
use tracing::{info, warn};

use super::{
    datagram::UdpPacket,
    inbound::InboundHandlerTrait,
    packet_datagram::{PacketDatagram, PacketIo, check_sent},
    utils::apply_tcp_options,
};

#[derive(Clone)]
pub struct TunnelInbound {
    listen: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    network: Vec<String>,
    target: SocksAddr,
    fw_mark: Option<SocketMark>,
    proxy: Option<String>,
}

impl Drop for TunnelInbound {
    fn drop(&mut self) {
        warn!("Tunnel inbound listener on {} stopped", self.listen);
    }
}

impl TunnelInbound {
    pub fn new(
        addr: SocketAddr,
        dispatcher: Arc<Dispatcher>,
        network: Vec<String>,
        target: String,
        fw_mark: Option<SocketMark>,
    ) -> crate::Result<Self> {
        Ok(Self {
            listen: addr,
            dispatcher,
            network,
            target: SocksAddr::from_str(&target)?,
            fw_mark,
            proxy: None,
        })
    }

    pub(crate) fn with_proxy(mut self, proxy: Option<String>) -> Self {
        self.proxy = proxy;
        self
    }
}

#[async_trait]
impl InboundHandlerTrait for TunnelInbound {
    fn handle_tcp(&self) -> bool {
        self.network.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    fn handle_udp(&self) -> bool {
        self.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
    }

    async fn listen_tcp(&self) -> std::io::Result<()> {
        if !self.handle_tcp() {
            return Ok(());
        }
        info!(
            "[Tunnel-TCP] listening on {}, remote: {}",
            self.listen, self.target
        );
        let listener = try_create_dualstack_tcplistener(self.listen)?;

        loop {
            let (socket, src_addr) = match listener.accept().await {
                Ok(s) => s,
                Err(e) => {
                    warn!("tunnel accept failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };

            if let Err(e) = apply_tcp_options(&socket) {
                warn!("tunnel apply_tcp_options failed: {e}");
                continue;
            }

            let dispatcher = self.dispatcher.clone();
            let sess = Session {
                network: Network::Tcp,
                typ: Type::Tunnel,
                source: src_addr.to_canonical(),
                destination: self.target.clone(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            let proxy = self.proxy.clone();
            tokio::spawn(async move {
                dispatcher
                    .dispatch_stream_to(sess, Box::new(socket), proxy.as_deref())
                    .await;
            });
        }
    }

    async fn listen_udp(&self) -> std::io::Result<()> {
        if !self.handle_udp() {
            return Ok(());
        }
        let socket = UdpSocket::bind(self.listen).await?;
        info!(
            "[Tunnel-UDP] listening on {}, remote: {}",
            socket.local_addr().unwrap_or(self.listen),
            self.target
        );
        let sess = Session {
            network: Network::Udp,
            typ: Type::Tunnel,
            destination: self.target.clone(),
            so_mark: self.fw_mark,
            ..Default::default()
        };
        let inbound =
            PacketDatagram::new(TunnelUdpIo::new(socket, self.target.clone()));

        self.dispatcher
            .datagram_session(sess, Box::new(inbound), self.proxy.clone())
            .await;
        Ok(())
    }
}

#[derive(Debug)]
struct TunnelUdpIo {
    socket: UdpSocket,
    dst_addr: SocksAddr,
    read_buf: Vec<u8>,
}

impl TunnelUdpIo {
    fn new(socket: UdpSocket, dst_addr: SocksAddr) -> Self {
        Self {
            socket,
            dst_addr,
            read_buf: vec![0u8; 65535],
        }
    }
}

impl PacketIo for TunnelUdpIo {
    type Outgoing = (Vec<u8>, SocketAddr);

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<Self::Outgoing> {
        match pkt.dst_addr {
            SocksAddr::Ip(dst) => Ok((pkt.data, dst)),
            SocksAddr::Domain(..) => Err(new_io_error(
                "tunnel reply destination must be an IP address",
            )),
        }
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        (data, dst): &mut Self::Outgoing,
    ) -> Poll<io::Result<()>> {
        let n = ready!(self.socket.poll_send_to(cx, data, *dst))?;
        Poll::Ready(check_sent(n, data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        let mut buf = ReadBuf::new(&mut self.read_buf);
        let src = ready!(self.socket.poll_recv_from(cx, &mut buf))?;
        Poll::Ready(Ok(UdpPacket {
            data: buf.filled().to_vec(),
            src_addr: src.into(),
            dst_addr: self.dst_addr.clone(),
            inbound_user: None,
        }))
    }
}

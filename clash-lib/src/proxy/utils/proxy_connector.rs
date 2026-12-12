use crate::app::net::SocketMark;
use async_trait::async_trait;
use std::{
    fmt::Debug,
    net::SocketAddr,
    sync::{Arc, LazyLock},
};
use tracing::trace;

use super::{new_tcp_stream_happy_eyeballs, new_udp_socket};
use crate::{
    app::{
        dispatcher::{
            InstrumentedDatagram, InstrumentedDatagramWrapper, InstrumentedStream,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
        net::OutboundInterface,
    },
    common::errors::new_io_error,
    proxy::{
        AnyOutboundDatagram, AnyOutboundHandler, AnyStream,
        datagram::PacketDatagram, direct::datagram::DirectUdpIo,
    },
    session::{Network, Session, SocksAddr, Type},
};

/// allows a proxy to get a connection to a remote server
#[async_trait]
pub trait RemoteConnector: Send + Sync + Debug {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        packet_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyStream>;

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        packet_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyOutboundDatagram>;
}

#[derive(Debug, Clone, Copy)]
pub struct DirectConnector {
    pub(crate) disable_keep_alive: bool,
}

impl Default for DirectConnector {
    fn default() -> Self {
        Self {
            disable_keep_alive: crate::config::def::DEFAULT_DISABLE_KEEP_ALIVE,
        }
    }
}

impl DirectConnector {
    pub(crate) async fn connect_tcp(
        &self,
        addrs: &[SocketAddr],
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<tokio::net::TcpStream> {
        new_tcp_stream_happy_eyeballs(addrs, iface, so_mark, self.disable_keep_alive)
            .await
    }

    /// Install the instance default before bootstrap or provider health checks.
    /// An explicit dialer replaces this connector once its target is available.
    pub(crate) async fn install(self, handlers: &[AnyOutboundHandler]) {
        let connector = Arc::new(self);
        for handler in handlers {
            // Plugins must fail closed until their configured dialer is ready.
            if matches!(handler.proto(), crate::proxy::OutboundType::Plugin)
                && handler.support_dialer().is_some()
            {
                continue;
            }
            handler.register_connector(connector.clone()).await;
        }
    }
}

pub static GLOBAL_DIRECT_CONNECTOR: LazyLock<Arc<dyn RemoteConnector>> =
    LazyLock::new(global_direct_connector);

fn global_direct_connector() -> Arc<dyn RemoteConnector> {
    Arc::new(DirectConnector::default())
}

#[async_trait]
impl RemoteConnector for DirectConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyStream> {
        let addrs: Vec<SocketAddr> = if let Some(ip) =
            crate::app::dns::parse_ip_literal(address)
        {
            vec![SocketAddr::new(ip, port)]
        } else {
            let ips = resolver
                .resolve_all(address, false)
                .await
                .map_err(|v| new_io_error(format!("can't resolve dns: {v}")))?;
            if ips.is_empty() {
                let ip = resolver
                    .resolve(address, false)
                    .await
                    .map_err(|v| new_io_error(format!("can't resolve dns: {v}")))?
                    .ok_or(new_io_error("no dns result"))?;
                vec![SocketAddr::new(ip, port)]
            } else {
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            }
        };

        self.connect_tcp(&addrs, iface, so_mark)
            .await
            .map(|x| Box::new(x) as _)
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyOutboundDatagram> {
        let dgram = new_udp_socket(
            src,
            iface,
            so_mark,
            destination
                .ip()
                .map(|ip| SocketAddr::new(ip, destination.port())),
        )
        .await
        .map(|x| PacketDatagram::new(DirectUdpIo::new(x, resolver)))?;

        let dgram = InstrumentedDatagramWrapper::new(dgram);
        Ok(Box::new(dgram))
    }
}

pub struct ProxyConnector {
    proxy: AnyOutboundHandler,
    connector: Box<dyn RemoteConnector>,
}

impl ProxyConnector {
    pub fn new(
        proxy: AnyOutboundHandler,
        // TODO: make this Arc
        connector: Box<dyn RemoteConnector>,
    ) -> Self {
        Self { proxy, connector }
    }
}

impl Debug for ProxyConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConnector")
            .field("proxy", &self.proxy.name())
            .finish()
    }
}

#[async_trait]
impl RemoteConnector for ProxyConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyStream> {
        let sess = Session {
            network: Network::Tcp,
            typ: Type::Ignore,
            // `try_from` turns an IP literal into `SocksAddr::Ip`, so the
            // outer proxy sends ATYP=IPv4/IPv6 instead of a domain.
            destination: SocksAddr::try_from((address.to_owned(), port))?,
            iface: iface.cloned(),
            so_mark,
            ..Default::default()
        };

        trace!(
            "proxy connector `{}` connecting to {}:{}",
            self.proxy.name(),
            address,
            port
        );

        let s = self
            .proxy
            .connect_stream_with_connector(&sess, resolver, self.connector.as_ref())
            .await?;

        let stream = InstrumentedStreamWrapper::new(s);
        stream.append_to_chain(self.proxy.name()).await;
        Ok(Box::new(stream))
    }

    async fn connect_datagram(
        &self,
        resolver: ThreadSafeDNSResolver,
        _src: Option<SocketAddr>,
        destination: SocksAddr,
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyOutboundDatagram> {
        let sess = Session {
            network: Network::Udp,
            typ: Type::Ignore,
            iface: iface.cloned(),
            destination: destination.clone(),
            so_mark,
            ..Default::default()
        };
        let s = self
            .proxy
            .connect_datagram_with_connector(
                &sess,
                resolver,
                self.connector.as_ref(),
            )
            .await?;

        let stream = InstrumentedDatagramWrapper::new(s);
        stream.append_to_chain(self.proxy.name()).await;
        Ok(Box::new(stream))
    }
}

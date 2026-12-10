use crate::app::net::SocketMark;
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use crate::{
    app::{
        dispatcher::{BoxedInstrumentedDatagram, BoxedInstrumentedStream},
        dns::{RuleDispatch, ThreadSafeDNSResolver},
        net::{OutboundInterface, get_interface_by_name},
    },
    common::errors::new_io_error,
    proxy::{AnyOutboundHandler, OutboundType, datagram::UdpPacket},
    session::{Network, Session, SocksAddr, Type},
};
use futures::{SinkExt, StreamExt};
use tracing::warn;

use hickory_net::runtime::{
    DnsUdpSocket, RuntimeProvider, TokioHandle, TokioTime,
    iocompat::AsyncIoTokioAsStd,
};

#[derive(Clone)]
pub struct DnsRuntimeProvider {
    handle: TokioHandle,
    outbound: AnyOutboundHandler,
    dns_resolver: ThreadSafeDNSResolver,
    iface: Option<OutboundInterface>,
    so_mark: Option<SocketMark>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
}

impl DnsRuntimeProvider {
    pub fn new(
        outbound: AnyOutboundHandler,
        dns_resolver: ThreadSafeDNSResolver,
        iface: Option<OutboundInterface>,
        so_mark: Option<SocketMark>,
        rule_dispatch: Option<Arc<RuleDispatch>>,
    ) -> Self {
        Self {
            handle: TokioHandle::default(),
            outbound,
            dns_resolver,
            iface,
            so_mark,
            rule_dispatch,
        }
    }

    #[cfg(test)]
    pub fn new_direct(
        iface: Option<OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> Self {
        use crate::{app::dns, config::proxy::PROXY_DIRECT, proxy::direct};
        use std::sync::Arc;

        let proxy = Arc::new(direct::Handler::new(PROXY_DIRECT));
        // SystemResolver::new us trivial,it always return Ok
        let dns_resolver = Arc::new(dns::SystemResolver::new(false).unwrap());
        Self::new(proxy, dns_resolver, iface, so_mark, None)
    }

    /// Pick the outbound handler for an upstream DNS dial. When
    /// `rule_dispatch` is set and both of its `OnceLock`s are populated, this
    /// asks the rule engine which outbound to use for `sess` (whose
    /// destination is always an IP — see `connect_tcp` / `bind_udp` — so
    /// `Router::match_route` never re-enters DNS). Otherwise, falls back to
    /// the static `outbound` (DIRECT or `#proxy=...`).
    async fn pick_outbound(&self, sess: &mut Session) -> AnyOutboundHandler {
        let Some(rd) = &self.rule_dispatch else {
            return self.outbound.clone();
        };
        let (Some(router), Some(mgr)) = (rd.router.get(), rd.outbound_manager.get())
        else {
            return self.outbound.clone();
        };
        let (name, rule) = router.match_route(sess).await;
        if let Some(interface) = rule.and_then(|rule| rule.interface())
            && let Some(iface) = get_interface_by_name(interface)
        {
            sess.iface = Some(iface);
        }
        mgr.get_outbound(name)
            .await
            .unwrap_or_else(|| self.outbound.clone())
    }
}

impl RuntimeProvider for DnsRuntimeProvider {
    type Handle = TokioHandle;
    type Tcp = AsyncIoTokioAsStd<BoxedInstrumentedStream>;
    type Timer = TokioTime;
    type Udp = DnsProxyUdpSocket;

    fn create_handle(&self) -> Self::Handle {
        self.handle.clone()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        // ignored: self.iface is used
        _bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> std::pin::Pin<Box<dyn Send + Future<Output = std::io::Result<Self::Tcp>>>>
    {
        let src: SocketAddr = if server_addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };

        let provider = self.clone();
        let dns = self.dns_resolver.clone();
        let mut sess = Session {
            source: src,
            network: Network::Tcp,
            typ: Type::Ignore,
            destination: server_addr.into(),
            so_mark: self.so_mark,
            iface: self.iface.clone(),
            ..Default::default()
        };
        let connect = async move {
            let outbound = provider.pick_outbound(&mut sess).await;
            let stream = outbound.connect_stream(&sess, dns);
            stream.await.map(AsyncIoTokioAsStd)
        };
        Box::pin(async move {
            // The timeout covers the outbound pick and the (possibly proxied)
            // connect, like hickory's own TCP connect timeout.
            match timeout {
                Some(timeout) => tokio::time::timeout(timeout, connect)
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("dns tcp connect to {server_addr} timed out"),
                        ))
                    }),
                None => connect.await,
            }
        })
    }

    fn bind_udp(
        &self,
        _local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> std::pin::Pin<Box<dyn Send + Future<Output = std::io::Result<Self::Udp>>>>
    {
        let src: SocketAddr = if server_addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };

        let provider = self.clone();
        let dns = self.dns_resolver.clone();
        let mut sess = Session {
            source: src,
            network: Network::Udp,
            typ: Type::Ignore,
            destination: server_addr.into(),
            so_mark: self.so_mark,
            iface: self.iface.clone(),
            ..Default::default()
        };

        Box::pin(async move {
            let outbound = provider.pick_outbound(&mut sess).await;
            // A local server is unreachable through a physical interface;
            // a proxy still needs it to reach its server.
            if server_addr.ip().is_loopback()
                && matches!(outbound.proto(), OutboundType::Direct)
            {
                sess.iface = None;
            }
            outbound
                .connect_datagram(&sess, dns)
                .await
                .map(DnsProxyUdpSocket::new)
        })
    }
}

/// UDP socket for DNS queries sent through a proxy outbound.
///
/// hickory drives this through `&self`, so the datagram sits behind a
/// mutex. It is only ever locked inside a single poll call and never held
/// across an await, so a std mutex is enough and keeps the waker
/// registration of the inner datagram intact.
pub struct DnsProxyUdpSocket(std::sync::Mutex<ProxyDatagramState>);

impl DnsProxyUdpSocket {
    fn new(datagram: BoxedInstrumentedDatagram) -> Self {
        Self(std::sync::Mutex::new(ProxyDatagramState {
            datagram,
            flush_pending: false,
        }))
    }
}

struct ProxyDatagramState {
    datagram: BoxedInstrumentedDatagram,
    /// A packet was handed to the sink but its flush returned `Pending`.
    /// The retry of `poll_send_to` must only finish that flush rather than
    /// queue the same query a second time.
    ///
    /// This relies on the caller retrying the same message after `Pending`,
    /// which hickory's `UdpStream` does (one socket per query, the pending
    /// message is retried until sent). A caller that abandons a send midway
    /// and then sends something else would see its new packet skipped.
    flush_pending: bool,
}

impl DnsUdpSocket for DnsProxyUdpSocket {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let Some(pkt) = ready!(state.datagram.poll_next_unpin(cx)) else {
                return Poll::Ready(Err(new_io_error(
                    "dns proxy outbound is closed",
                )));
            };
            // hickory needs a concrete source address to match the reply.
            // A proxy that reports a domain source is not something we can
            // use, so drop that packet and keep reading.
            let src = match &pkt.src_addr {
                SocksAddr::Ip(addr) => *addr,
                // Some outbounds report an IP literal as a domain.
                SocksAddr::Domain(host, port)
                    if let Ok(ip) = host.parse::<std::net::IpAddr>() =>
                {
                    SocketAddr::new(ip, *port)
                }
                SocksAddr::Domain(..) => {
                    warn!(
                        "dropping dns reply with non-ip source {} from proxy",
                        pkt.src_addr
                    );
                    continue;
                }
            };
            let len = pkt.data.len().min(buf.len());
            buf[..len].copy_from_slice(&pkt.data[..len]);
            return Poll::Ready(Ok((len, src)));
        }
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());

        if !state.flush_pending {
            // `start_send` is only allowed after `poll_ready` returned
            // Ready; channel-backed outbounds (PollSender) panic otherwise.
            ready!(state.datagram.poll_ready_unpin(cx))?;
            let src = if target.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            state.datagram.start_send_unpin(UdpPacket {
                data: buf.to_vec(),
                src_addr: src.into(),
                dst_addr: target.into(),
                inbound_user: None,
            })?;
            state.flush_pending = true;
        }

        let res = ready!(state.datagram.poll_flush_unpin(cx));
        state.flush_pending = false;
        Poll::Ready(res.map(|_| buf.len()))
    }
}

#[cfg(test)]
mod tests {
    use hickory_net::runtime::RuntimeProvider;

    use super::DnsRuntimeProvider;
    use crate::app::net::OutboundInterface;

    #[tokio::test]
    async fn udp_to_a_local_server_is_not_bound_to_the_interface() {
        // Binding to this interface fails on every platform.
        let missing = OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            name: "missing-clashrs-test-interface".into(),
            addr_v4: Some("192.0.2.1".parse().unwrap()),
            addr_v6: None,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            index: 9999,
            mac_addr: None,
        });
        let provider = DnsRuntimeProvider::new_direct(Some(missing), None);
        let any = "0.0.0.0:0".parse().unwrap();
        assert!(
            provider
                .bind_udp(any, "127.0.0.1:53".parse().unwrap())
                .await
                .is_ok()
        );
        // Binding is skipped on Android and FreeBSD.
        #[cfg(not(any(target_os = "android", target_os = "freebsd")))]
        assert!(
            provider
                .bind_udp(any, "192.0.2.53:53".parse().unwrap())
                .await
                .is_err()
        );
    }
}

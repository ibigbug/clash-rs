use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, SocketMark},
    },
    proxy::{
        channel_datagram::ChannelDatagram, datagram::UdpPacket,
        dns_hijack::DnsHijacker,
    },
    session::{Network, Session, Type},
};
use std::sync::Arc;
use tracing::{debug, trace, warn};

pub(crate) async fn handle_inbound_datagram(
    socket: watfaq_netstack::UdpSocket,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    interface: Option<OutboundInterface>,
    so_mark: Option<SocketMark>,
    dns_hijack: bool,
) {
    let (mut reader, mut writer) = socket.split();
    let dns_writer = writer.clone();
    let (udp_stream, requests, mut replies) = ChannelDatagram::channel(32);

    let sess = Session {
        network: Network::Udp,
        typ: Type::Tun,
        iface: interface.inspect(|x| {
            debug!("selecting outbound interface: {:?} for tun UDP traffic", x);
        }),
        so_mark,
        ..Default::default()
    };

    let session = dispatcher.datagram_session(sess, Box::new(udp_stream), None);

    // dispatcher -> tun
    let to_tun = async move {
        while let Some(pkt) = replies.recv().await {
            trace!("tun <- dispatcher: {:?}", pkt);
            if let Err(e) = writer
                .send(
                    (
                        pkt.data,
                        pkt.src_addr.must_into_socket_addr(),
                        pkt.dst_addr.must_into_socket_addr(),
                    )
                        .into(),
                )
                .await
            {
                warn!("failed to send udp packet to netstack: {}", e);
            }
        }
    };

    // tun -> dispatcher
    let from_tun = async move {
        let mut dns = dns_hijack.then(|| DnsHijacker::new(resolver));
        while let Some(watfaq_netstack::UdpPacket {
            data,
            local_addr,
            remote_addr,
        }) = reader.recv().await
        {
            if remote_addr.ip().is_multicast() {
                continue;
            }

            if let Some(dns) = dns.as_mut()
                && remote_addr.port() == 53
            {
                trace!("tun dns hijack: {local_addr} -> {remote_addr}");
                let mut dns_writer = dns_writer.clone();
                dns.spawn(data.data().to_vec(), move |reply| async move {
                    if let Err(e) = dns_writer
                        .send((reply, remote_addr, local_addr).into())
                        .await
                    {
                        warn!("failed to return TUN DNS response: {e}");
                    }
                });
                continue;
            }

            let pkt = UdpPacket {
                data: data.data().into(),
                src_addr: local_addr.into(),
                dst_addr: remote_addr.into(),
                inbound_user: None,
            };

            trace!("tun -> dispatcher: {:?}", pkt);

            if requests.send(pkt).await.is_err() {
                break;
            }
        }
    };

    debug!("tun UDP ready");

    tokio::select! {
        () = session => {}
        () = to_tun => {}
        () = from_tun => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, proxy::utils::test_utils::noop::NoopResolver};

    #[tokio::test]
    async fn dropping_udp_handler_releases_dns_worker_with_netstack_still_open() {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let config = Config::Str("{}".into()).try_parse().unwrap();
        let components =
            crate::create_components(cwd.path().into(), "cache.db", config, None)
                .await
                .unwrap();
        let (_stack, _tcp, udp) = watfaq_netstack::NetStack::new();
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let worker = Arc::downgrade(&resolver);
        let mut handler = Box::pin(handle_inbound_datagram(
            udp,
            components.dispatcher,
            resolver,
            None,
            None,
            true,
        ));
        assert!(futures::poll!(&mut handler).is_pending());
        drop(handler);
        assert!(worker.upgrade().is_none());
    }
}

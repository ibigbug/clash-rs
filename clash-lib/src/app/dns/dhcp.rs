use crate::{
    app::net::SocketMark,
    dns::{
        Client, EnhancedResolver, ThreadSafeDNSClient, dns_client::DNSNetMode,
        helper::make_clients,
    },
    proxy::utils::{direct_only_registry, must_bind_socket_on_interface},
};
use async_trait::async_trait;
use dhcproto::{Decodable, Encodable};
use futures::FutureExt;
use std::{
    fmt::{Debug, Formatter},
    io,
    net::{Ipv4Addr, SocketAddr},
    ops::Add,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::Mutex, task::yield_now};

use super::config::NameServer;
use crate::app::net::{
    OutboundInterface, SharedOutboundInterface, get_interface_by_name,
};
use hickory_proto::op::Message;
use tracing::debug;

const IFACE_TTL: Duration = Duration::from_secs(20);
const DHCP_TTL: Duration = Duration::from_secs(3600);
const DHCP_TIMEOUT: Duration = Duration::from_secs(60);

struct Inner {
    clients: Vec<ThreadSafeDNSClient>,
    /// Bumped by `reset`: servers discovered before it are not kept.
    generation: u64,
    /// Bumped each time discovered servers are stored.
    discoveries: u64,
    iface_expires_at: std::time::Instant,
    dns_expires_at: std::time::Instant,
    iface_addr: ipnet::IpNet,
}

pub struct DhcpClient {
    /// Looked up again on each lease check: its addresses change.
    iface: String,
    /// Interface the nameserver config pins the discovered servers to.
    outbound_interface: Option<OutboundInterface>,
    /// Interface the discovered servers follow when none is pinned.
    default_iface: Option<SharedOutboundInterface>,
    fw_mark: Option<SocketMark>,

    inner: Mutex<Inner>,
    /// Lets one caller probe DHCP at a time.
    probe: Mutex<()>,
}

impl Debug for DhcpClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DhcpClient")
            .field("iface", &self.iface)
            .finish()
    }
}

#[async_trait]
impl Client for DhcpClient {
    fn id(&self) -> String {
        format!("dhcp#{}", self.iface)
    }

    async fn exchange(&self, msg: &Message) -> anyhow::Result<Message> {
        let clients = self.resolve().await?;
        let mut dbg_str = vec![];
        for c in &clients {
            dbg_str.push(format!("{c:?}"));
        }
        debug!("using clients: {:?}", dbg_str);
        tokio::time::timeout(
            DHCP_TIMEOUT,
            EnhancedResolver::batch_exchange(&clients, msg),
        )
        .await?
    }

    /// Forget the discovered servers, so the next exchange asks DHCP again:
    /// the network may have changed.
    async fn reset(&self) {
        let clients = {
            let mut inner = self.inner.lock().await;
            inner.generation += 1;
            std::mem::take(&mut inner.clients)
        };
        futures::future::join_all(clients.iter().map(|c| c.reset())).await;
    }
}

impl DhcpClient {
    pub async fn new(
        iface: &str,
        outbound_interface: Option<OutboundInterface>,
        default_iface: Option<SharedOutboundInterface>,
        fw_mark: Option<SocketMark>,
    ) -> Self {
        Self {
            iface: iface.to_owned(),
            outbound_interface,
            default_iface,
            inner: Mutex::new(Inner {
                clients: vec![],
                generation: 0,
                discoveries: 0,
                iface_expires_at: Instant::now(),
                dns_expires_at: Instant::now(),
                iface_addr: ipnet::IpNet::default(),
            }),
            probe: Mutex::new(()),
            fw_mark,
        }
    }

    async fn resolve(&self) -> io::Result<Vec<ThreadSafeDNSClient>> {
        let (generation, discoveries) = match self.check_lease().await? {
            Lease::Valid(clients) => return Ok(clients),
            Lease::Expired {
                generation,
                discoveries,
            } => (generation, discoveries),
        };
        let _probe = self.probe.lock().await;
        let generation = {
            let inner = self.inner.lock().await;
            if inner.discoveries != discoveries
                && inner.generation == generation
                && !inner.clients.is_empty()
            {
                return Ok(inner.clients.clone());
            }
            // A reset while waiting doesn't affect the probe made from here.
            inner.generation
        };
        {
            let dns = probe_dns_server(&self.interface()?).await?;
            let clients = make_clients(
                dns.into_iter()
                    .map(|s| NameServer {
                        net: DNSNetMode::Udp,
                        host: url::Host::Ipv4(s),
                        port: 53,
                        interface: self.outbound_interface.clone(),
                        proxy: None,
                    })
                    .collect(),
                None,
                direct_only_registry(None),
                None,
                self.fw_mark,
                None,
                self.default_iface.clone(),
            )
            .await;
            // Servers discovered across a reset may belong to the previous
            // network: use them this once, but ask DHCP again next time.
            self.store_discovered(generation, clients.clone()).await;
            Ok(clients)
        }
    }

    /// Keeps `clients` unless a reset happened since `generation`.
    async fn store_discovered(
        &self,
        generation: u64,
        clients: Vec<ThreadSafeDNSClient>,
    ) -> bool {
        let mut inner = self.inner.lock().await;
        let current = inner.generation == generation;
        if current {
            inner.clients = clients;
            inner.discoveries += 1;
        }
        current
    }

    /// The interface as it is now.
    fn interface(&self) -> io::Result<OutboundInterface> {
        get_interface_by_name(&self.iface).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("can not find interface: {}", self.iface),
            )
        })
    }

    /// Check if interface updated or DHCP changed and update if necessary.
    /// The cached servers are taken with the decision, so a reset in between
    /// cannot leave a valid lease without servers.
    async fn check_lease(&self) -> io::Result<Lease> {
        let mut inner = self.inner.lock().await;
        let expired = Lease::Expired {
            generation: inner.generation,
            discoveries: inner.discoveries,
        };
        if inner.clients.is_empty() {
            return Ok(expired);
        }

        if Instant::now() < inner.iface_expires_at {
            return Ok(Lease::Valid(inner.clients.clone()));
        }

        inner.iface_expires_at = Instant::now().add(IFACE_TTL);

        let iface = &self.interface()?;

        let addr = iface.addr_v4.ok_or(io::Error::other(format!(
            "no address on interface: {:?}",
            self.iface
        )))?;

        if Instant::now() < inner.dns_expires_at
            && inner.iface_addr.addr() == addr
            && inner.iface_addr.netmask()
                == iface.netmask_v4.ok_or(io::Error::other(format!(
                    "no netmask on iface: {:?}",
                    self.iface
                )))?
        {
            Ok(Lease::Valid(inner.clients.clone()))
        } else {
            inner.dns_expires_at = Instant::now().add(DHCP_TTL);
            inner.iface_addr = ipnet::IpNet::new(
                addr.into(),
                u32::from(iface.netmask_v4.ok_or(io::Error::other("no netmask"))?)
                    .count_ones() as _,
            )
            .map_err(|_x| {
                io::Error::other(format!(
                    "invalid netmask: {}",
                    iface.netmask_v4.expect("expect netmask parse error")
                ))
            })?;
            Ok(expired)
        }
    }
}

enum Lease {
    /// The servers discovered before, still current.
    Valid(Vec<ThreadSafeDNSClient>),
    /// Ask DHCP again; `generation` is the reset count when this was decided.
    Expired { generation: u64, discoveries: u64 },
}

/// A socket on the DHCP client port of `iface`, shared with the system's own
/// DHCP client.
async fn listen_dhcp_client(iface: &OutboundInterface) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let listen: SocketAddr = if cfg!(any(target_os = "linux", target_os = "android"))
    {
        (Ipv4Addr::BROADCAST, 68).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 68).into()
    };
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    must_bind_socket_on_interface(&socket, iface, Domain::IPV4)?;
    socket.bind(&listen.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

async fn probe_dns_server(iface: &OutboundInterface) -> io::Result<Vec<Ipv4Addr>> {
    debug!("probing NS servers from DHCP");
    let socket = listen_dhcp_client(iface).await?;

    let mac_address = &iface
        .mac_addr
        .as_ref()
        .ok_or(io::Error::other(format!(
            "no MAC address on interface: {iface:?}"
        )))?
        .split(':')
        .map(|x| {
            u8::from_str_radix(x, 16)
                .map_err(|_x| io::Error::other("malformed MAC addr"))
        })
        .collect::<io::Result<Vec<u8>>>()?;

    let mut msg = dhcproto::v4::Message::default();
    msg.set_flags(dhcproto::v4::Flags::default().set_broadcast())
        .set_chaddr(mac_address.as_slice())
        .opts_mut()
        .insert(dhcproto::v4::DhcpOption::MessageType(
            dhcproto::v4::MessageType::Discover,
        ));

    msg.opts_mut()
        .insert(dhcproto::v4::DhcpOption::ParameterRequestList(vec![
            dhcproto::v4::OptionCode::SubnetMask,
            dhcproto::v4::OptionCode::Router,
            dhcproto::v4::OptionCode::DomainNameServer,
            dhcproto::v4::OptionCode::DomainName,
        ]));

    let (mut tx, rx) = tokio::sync::oneshot::channel::<Vec<Ipv4Addr>>();

    let mut rx = rx.fuse();

    let r = Arc::new(socket);
    let s = r.clone();

    let xid = msg.xid();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 576];

        let get_response = async move {
            loop {
                let n_read = match r.recv_from(&mut buf).await {
                    Ok((n, _)) => n,
                    Err(e) => {
                        // e.g. WSAECONNRESET on Windows after an ICMP
                        // unreachable. The caller's 10s timeout bounds the
                        // retries; back off a little so we don't spin.
                        debug!("failed to receive DHCP offer: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };

                // fucking deep if-else hell
                if let Ok(reply) = dhcproto::v4::Message::from_bytes(&buf[..n_read])
                    && let Some(op) =
                        reply.opts().get(dhcproto::v4::OptionCode::MessageType)
                {
                    match op {
                        dhcproto::v4::DhcpOption::MessageType(msg_type) => {
                            if msg_type == &dhcproto::v4::MessageType::Offer {
                                if reply.xid() == xid
                                    && let Some(op) = reply.opts().get(
                                        dhcproto::v4::OptionCode::DomainNameServer,
                                    )
                                {
                                    match op {
                                                dhcproto::v4::DhcpOption::DomainNameServer(dns) => {
                                                    debug!(
                                                        "got NS servers {:?} from DHCP",
                                                        dns
                                                    );
                                                    return dns.clone();
                                                }
                                                _ => yield_now().await,
                                            }
                                }
                                yield_now().await
                            }
                        }
                        _ => yield_now().await,
                    }
                }
            }
        };

        tokio::select! {
            _ = tx.closed() => {debug!("future cancelled, likely other clients won")},
            value = get_response => tx.send(value).map_err(|x| debug!("send error: {:?}", x)).unwrap_or_default(),
        }
    });

    s.send_to(&msg.to_vec().expect("must encode"), "255.255.255.255:67")
        .await?;

    tokio::select! {
        result = &mut rx => {
            result.map_err(|_x| io::Error::other("channel error"))
        },

        _ = tokio::time::sleep(Duration::from_secs(10)) => {
            debug!("DHCP timeout after 10 secs");
            Err(io::Error::other("dhcp timeout"))
        }
    }
}

#[cfg(test)]
mod test {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use async_trait::async_trait;
    use hickory_proto::op::Message;

    use super::DhcpClient;
    use crate::{
        app::net::get_outbound_interface,
        dns::{Client, dhcp::probe_dns_server},
    };

    #[derive(Debug, Default)]
    struct Upstream(AtomicBool);

    #[async_trait]
    impl Client for Upstream {
        fn id(&self) -> String {
            "upstream".into()
        }

        async fn exchange(&self, _: &Message) -> anyhow::Result<Message> {
            unreachable!()
        }

        async fn reset(&self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn a_missing_interface_is_an_error() {
        let client =
            DhcpClient::new("missing-clashrs-test-interface", None, None, None)
                .await;
        let err = client.resolve().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn reset_reaches_discovered_servers_and_forgets_them() {
        use network_interface::NetworkInterfaceConfig;
        let name = network_interface::NetworkInterface::show()
            .unwrap()
            .remove(0)
            .name;
        let client = DhcpClient::new(&name, None, None, None).await;
        let upstream = Arc::new(Upstream::default());
        client.inner.lock().await.clients = vec![upstream.clone()];

        client.reset().await;

        assert!(upstream.0.load(Ordering::Relaxed));
        assert!(client.inner.lock().await.clients.is_empty());
    }

    #[tokio::test]
    async fn a_valid_lease_comes_with_its_servers() {
        use network_interface::NetworkInterfaceConfig;
        let name = network_interface::NetworkInterface::show()
            .unwrap()
            .remove(0)
            .name;
        let client = DhcpClient::new(&name, None, None, None).await;
        {
            let mut inner = client.inner.lock().await;
            inner.clients = vec![Arc::new(Upstream::default())];
            inner.iface_expires_at = std::time::Instant::now() + super::IFACE_TTL;
        }
        // Reset after the decision: the servers taken with it stay usable.
        let lease = client.check_lease().await.unwrap();
        client.reset().await;
        assert!(matches!(lease, super::Lease::Valid(clients) if clients.len() == 1));
        assert!(matches!(
            client.check_lease().await.unwrap(),
            super::Lease::Expired { generation: 1, .. }
        ));
    }

    #[tokio::test]
    async fn waiting_caller_reuses_servers_discovered_meanwhile() {
        use network_interface::NetworkInterfaceConfig;
        let name = network_interface::NetworkInterface::show()
            .unwrap()
            .remove(0)
            .name;
        let client = DhcpClient::new(&name, None, None, None).await;
        let upstream: crate::dns::ThreadSafeDNSClient =
            Arc::new(Upstream::default());

        let probing = client.probe.lock().await;
        let mut resolve = Box::pin(client.resolve());
        assert!(futures::poll!(&mut resolve).is_pending());
        assert!(client.store_discovered(0, vec![upstream]).await);
        drop(probing);
        assert_eq!(resolve.await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn discoveries_from_before_a_reset_are_not_kept() {
        use network_interface::NetworkInterfaceConfig;
        let name = network_interface::NetworkInterface::show()
            .unwrap()
            .remove(0)
            .name;
        let client = DhcpClient::new(&name, None, None, None).await;
        let upstream: crate::dns::ThreadSafeDNSClient =
            Arc::new(Upstream::default());

        let before = client.inner.lock().await.generation;
        client.reset().await;
        assert!(
            !client
                .store_discovered(before, vec![upstream.clone()])
                .await
        );
        assert!(client.inner.lock().await.clients.is_empty());

        let after = client.inner.lock().await.generation;
        assert!(client.store_discovered(after, vec![upstream]).await);
        assert_eq!(client.inner.lock().await.clients.len(), 1);
    }

    #[tokio::test]
    #[ignore = "requires DHCP server on CI"]
    async fn test_probe_ns() {
        let ns = probe_dns_server(
            &get_outbound_interface().expect("cant find outbound interface"),
        )
        .await
        .expect("must prob");
        assert!(!ns.is_empty());
    }
}

use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::{
        datagram::UdpPacket,
        packet_datagram::{PacketIo, check_sent},
        utils::ToCanonical,
    },
    session::SocksAddr,
};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::{io::ReadBuf, net::UdpSocket, task::JoinHandle};

const UDP_DOMAIN_MAP_TTL: Duration = Duration::from_secs(60);

/// A packet accepted for sending.
///
/// ```text
/// start_send(ip) ──────────────────────────────▶ Ready ──sent──▶ (gone)
/// start_send(domain) ──▶ Resolving ──resolved──▶ Ready
///                            └──── dns error ───▶ (dropped)
/// ```
pub(crate) enum DirectOutgoing {
    /// DNS lookup for a domain destination is in flight. A spawned task
    /// (`JoinHandle` is `Send + Sync`) keeps the datagram `Sync`.
    Resolving {
        pkt: UdpPacket,
        task: JoinHandle<io::Result<SocketAddr>>,
    },
    Ready {
        pkt: UdpPacket,
        dst: SocketAddr,
    },
}

impl Drop for DirectOutgoing {
    fn drop(&mut self) {
        if let Self::Resolving { task, .. } = self {
            task.abort();
        }
    }
}

/// Plain UDP socket for the DIRECT outbound.
pub(crate) struct DirectUdpIo {
    socket: UdpSocket,
    resolver: ThreadSafeDNSResolver,
    /// The socket is AF_INET6 (dual-stack): IPv4 destinations need mapping.
    is_ipv6: bool,
    recv_buf: Vec<u8>,
    // real upstream IP → dst_addr of the most recent outgoing packet to that
    // IP; used in poll_recv to translate src_addr back to dst_addr.
    ip_to_logical: HashMap<SocketAddr, (SocksAddr, Instant)>,
    last_sweep: Instant,
    /// Domain → resolved IP, so packets to a domain don't each resolve it.
    resolved: HashMap<String, (IpAddr, Instant)>,
}

impl DirectUdpIo {
    pub fn new(socket: UdpSocket, resolver: ThreadSafeDNSResolver) -> Self {
        let is_ipv6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
        Self {
            socket,
            resolver,
            is_ipv6,
            recv_buf: vec![0u8; 65535],
            ip_to_logical: HashMap::new(),
            last_sweep: Instant::now(),
            resolved: HashMap::new(),
        }
    }

    fn spawn_resolve(
        &self,
        domain: String,
        port: u16,
    ) -> JoinHandle<io::Result<SocketAddr>> {
        let is_ipv6 = self.is_ipv6;
        let resolver = self.resolver.clone();
        tokio::spawn(async move {
            let ip = if is_ipv6 {
                resolver
                    .resolve(&domain, false)
                    .await
                    .map_err(|_| io::Error::other("resolve domain failed"))?
            } else {
                resolver
                    .resolve_v4(&domain, false)
                    .await
                    .map_err(|_| io::Error::other("resolve domain failed"))?
                    .map(IpAddr::V4)
            };
            match ip {
                Some(ip) => Ok(SocketAddr::from((ip, port))),
                None => {
                    Err(io::Error::other(format!("resolve domain failed: {domain}")))
                }
            }
        })
    }
}

impl PacketIo for DirectUdpIo {
    type Outgoing = DirectOutgoing;

    fn prepare(&mut self, pkt: UdpPacket) -> io::Result<DirectOutgoing> {
        Ok(match &pkt.dst_addr {
            SocksAddr::Ip(addr) => DirectOutgoing::Ready { dst: *addr, pkt },
            SocksAddr::Domain(domain, port) => match self.resolved.get(domain) {
                Some((ip, at)) if at.elapsed() < UDP_DOMAIN_MAP_TTL => {
                    DirectOutgoing::Ready {
                        dst: SocketAddr::new(*ip, *port),
                        pkt,
                    }
                }
                _ => DirectOutgoing::Resolving {
                    task: self.spawn_resolve(domain.clone(), *port),
                    pkt,
                },
            },
        })
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut DirectOutgoing,
    ) -> Poll<io::Result<()>> {
        if let DirectOutgoing::Resolving { pkt, task } = out {
            let dst = match ready!(Pin::new(task).poll(cx)) {
                Ok(res) => res?,
                Err(e) => {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "DNS task panicked: {e}"
                    ))));
                }
            };
            if let SocksAddr::Domain(domain, _) = &pkt.dst_addr {
                let now = Instant::now();
                self.resolved
                    .retain(|_, (_, at)| now - *at < UDP_DOMAIN_MAP_TTL);
                self.resolved.insert(domain.clone(), (dst.ip(), now));
            }
            *out = DirectOutgoing::Ready {
                pkt: std::mem::take(pkt),
                dst,
            };
        }
        let DirectOutgoing::Ready { pkt, dst } = out else {
            unreachable!("resolved above");
        };
        let dst = *dst;
        // A dual-stack AF_INET6 socket needs IPv4 destinations as
        // IPv4-mapped addresses, or sendto fails with EINVAL.
        let send_dst =
            match dst {
                SocketAddr::V4(v4) if self.is_ipv6 => SocketAddr::V6(
                    SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
                ),
                _ => dst,
            };
        let n = ready!(self.socket.poll_send_to(cx, &pkt.data, send_dst))?;

        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= UDP_DOMAIN_MAP_TTL {
            self.ip_to_logical
                .retain(|_, (_, ts)| now.duration_since(*ts) < UDP_DOMAIN_MAP_TTL);
            self.last_sweep = now;
        }
        self.ip_to_logical
            .insert(dst, (std::mem::take(&mut pkt.dst_addr), now));
        Poll::Ready(check_sent(n, pkt.data.len()))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<UdpPacket>> {
        let mut buf = ReadBuf::new(&mut self.recv_buf);
        // Dual-stack sockets report IPv4 senders as ::ffff:x.x.x.x;
        // canonicalize so ip_to_logical lookups match.
        let src = ready!(self.socket.poll_recv_from(cx, &mut buf))?.to_canonical();
        let src_addr = self
            .ip_to_logical
            .get(&src)
            // Entries outlive the TTL until the next sweep.
            .filter(|(_, at)| at.elapsed() < UDP_DOMAIN_MAP_TTL)
            .map(|(logical, _)| logical.clone())
            .unwrap_or_else(|| src.into());
        Poll::Ready(Ok(UdpPacket {
            data: buf.filled().to_vec(),
            src_addr,
            dst_addr: SocksAddr::any_ipv4(),
            ..Default::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::dns::MockClashResolver, proxy::packet_datagram::PacketDatagram,
    };
    use futures::{SinkExt, StreamExt};
    use std::{collections::HashSet, net::Ipv4Addr, sync::Arc, time::Duration};
    use tokio::net::UdpSocket;

    /// Spawn a loopback UDP echo server; returns its port.
    async fn spawn_echo_server() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        port
    }

    /// Build a direct datagram backed by a loopback socket with a mock
    /// resolver that maps every domain to `127.0.0.1`.
    async fn make_datagram() -> PacketDatagram<DirectUdpIo> {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)))
    }

    #[tokio::test]
    async fn test_single_dest_domain_src_addr_restored() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: b"hello".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");

        assert_eq!(pkt.src_addr, dst, "src_addr must be restored to the domain");
        assert_eq!(pkt.data, b"hello");
    }

    /// A single outbound socket sends to **two** different domain destinations
    /// (1→N); each response must carry the correct logical src_addr.
    #[tokio::test]
    async fn test_multi_dest_1_to_n_src_addr_restored() {
        let port_a = spawn_echo_server().await;
        let port_b = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        let dst_a = SocksAddr::Domain("echo1.test".to_owned(), port_a);
        let dst_b = SocksAddr::Domain("echo2.test".to_owned(), port_b);

        // One socket, two destinations — 1→N.
        datagram
            .send(UdpPacket {
                data: b"to-a".to_vec(),
                dst_addr: dst_a.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        datagram
            .send(UdpPacket {
                data: b"to-b".to_vec(),
                dst_addr: dst_b.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Responses may arrive in any order.
        let timeout = Duration::from_secs(2);
        let pkt1 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for first response")
            .expect("stream ended");
        let pkt2 = tokio::time::timeout(timeout, datagram.next())
            .await
            .expect("timed out waiting for second response")
            .expect("stream ended");

        let got: HashSet<SocksAddr> =
            [pkt1.src_addr, pkt2.src_addr].into_iter().collect();
        assert!(got.contains(&dst_a), "missing echo1.test src_addr");
        assert!(got.contains(&dst_b), "missing echo2.test src_addr");
    }

    #[tokio::test]
    async fn domain_is_resolved_once_per_ttl() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .times(1)
            .returning(|_, _| Ok(Some(Ipv4Addr::LOCALHOST)));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
        let echo_port = spawn_echo_server().await;
        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);

        for _ in 0..3 {
            datagram
                .send(UdpPacket {
                    data: b"hi".to_vec(),
                    dst_addr: dst.clone(),
                    ..Default::default()
                })
                .await
                .unwrap();
            let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
                .await
                .expect("timed out")
                .expect("stream ended");
            assert_eq!(pkt.src_addr, dst);
        }
    }

    /// A packet whose domain never resolves must be dropped, not retried on
    /// every subsequent `poll_ready`, so later packets still go out.
    #[tokio::test]
    async fn test_unresolvable_domain_does_not_block_sink() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve_v4()
            .returning(|_, _| Err(anyhow::anyhow!("NXDOMAIN")));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));
        let echo_port = spawn_echo_server().await;

        let bad = SocksAddr::Domain("nx.test".to_owned(), echo_port);
        assert!(
            datagram
                .send(UdpPacket {
                    data: b"lost".to_vec(),
                    dst_addr: bad,
                    ..Default::default()
                })
                .await
                .is_err()
        );

        let good = SocksAddr::Ip((Ipv4Addr::LOCALHOST, echo_port).into());
        datagram
            .send(UdpPacket {
                data: b"ok".to_vec(),
                dst_addr: good.clone(),
                ..Default::default()
            })
            .await
            .expect("send to an IP must not be blocked by the failed domain");

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("echo timed out")
            .expect("stream ended");
        assert_eq!(pkt.data, b"ok");
        assert_eq!(pkt.src_addr, good);
    }

    /// When DNS resolution fails, `poll_flush` must return an error and leave
    /// `Resolving` so that a subsequent `send` can start a fresh DNS query
    /// without panicking with "JoinHandle polled after completion".
    #[tokio::test]
    async fn test_dns_failure_does_not_panic_on_retry() {
        let mut resolver = MockClashResolver::new();
        // First call: resolution fails.
        // Second call (after retry): resolution succeeds.
        let mut call_count = 0u8;
        resolver.expect_resolve_v4().returning(move |_, _| {
            call_count += 1;
            if call_count == 1 {
                Err(anyhow::anyhow!("simulated DNS failure"))
            } else {
                Ok(Some(Ipv4Addr::LOCALHOST))
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut datagram =
            PacketDatagram::new(DirectUdpIo::new(udp, Arc::new(resolver)));

        let echo_port = spawn_echo_server().await;
        let dst = SocksAddr::Domain("fail.test".to_owned(), echo_port);

        // First send: DNS fails — must return Err, not panic.
        let result = datagram
            .send(UdpPacket {
                data: b"hello".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await;
        assert!(result.is_err(), "expected error on DNS failure");

        // Second send (same destination): DNS succeeds — must NOT panic.
        datagram
            .send(UdpPacket {
                data: b"hello again".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .expect("second send must succeed after DNS recovers");
    }
    /// inbound packets to the outbound socket and they are forwarded.
    /// The src_addr of an unsolicited packet falls back to the raw IP.
    #[tokio::test]
    async fn test_full_cone_unsolicited_inbound_accepted() {
        let echo_port = spawn_echo_server().await;
        let mut datagram = make_datagram().await;

        // Read the outbound port before moving `datagram` into the stream.
        let outbound_port = {
            let addr = datagram
                .io
                .socket
                .local_addr()
                .expect("local_addr must be available");
            addr.port()
        };

        // Establish a session to the echo server so ip_to_logical is populated.
        let dst = SocksAddr::Domain("echo.test".to_owned(), echo_port);
        datagram
            .send(UdpPacket {
                data: b"establish".to_vec(),
                dst_addr: dst.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(
            pkt.src_addr, dst,
            "echo response must restore domain src_addr"
        );

        // A third-party socket (absent from ip_to_logical) sends unsolicited.
        let third_party = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let third_party_addr = third_party.local_addr().unwrap();
        third_party
            .send_to(b"unsolicited", ("127.0.0.1", outbound_port))
            .await
            .unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out waiting for unsolicited packet")
            .expect("stream ended");

        // Full-cone: the packet is delivered (not dropped).
        assert_eq!(pkt.data, b"unsolicited");
        // src_addr is the raw IP because the sender is not in ip_to_logical.
        assert_eq!(pkt.src_addr, SocksAddr::Ip(third_party_addr));
    }

    #[tokio::test]
    async fn expired_mapping_is_not_used_before_sweep() {
        let mut datagram = make_datagram().await;
        let outbound = datagram.io.socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(stale) =
            Instant::now().checked_sub(UDP_DOMAIN_MAP_TTL + Duration::from_secs(1))
        else {
            return;
        };
        datagram.io.ip_to_logical.insert(
            peer_addr,
            (SocksAddr::Domain("old.test".to_owned(), 53), stale),
        );

        peer.send_to(b"late", outbound).await.unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(2), datagram.next())
            .await
            .expect("timed out")
            .expect("stream ended");
        assert_eq!(pkt.src_addr, SocksAddr::Ip(peer_addr));
    }
}

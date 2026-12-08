use crate::{
    common::errors::new_io_error,
    proxy::{datagram::UdpPacket, utils::ToCanonical},
    session::SocksAddr,
};
use futures::ready;
use shadowsocks::{ProxySocket, relay::udprelay::options::UdpSocketControlData};
use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::ReadBuf;
use tracing::{debug, error};

/// How long a client may stay silent (no requests, no replies sent to it)
/// before its control entry is dropped. Kept well above common client-side
/// UDP association timeouts (~5 min in shadowsocks-rust and sing-box), so an
/// association the client still considers alive doesn't get a new server
/// session under it.
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(900);
/// Minimum interval between sweeps of idle client entries.
const CLIENT_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

struct ClientControl {
    control: UdpSocketControlData,
    last_active: Instant,
}

pub(crate) struct InboundShadowsocksDatagram {
    // Per-client control data keyed by the client's SocketAddr.
    //
    // SS2022 multi-user UDP: the server must encrypt each response with the
    // same uPSK (user key) that was used to authenticate the corresponding
    // request, and must echo the client's session ID.  Because this single
    // socket receives packets from *all* clients, a single shared
    // `UdpSocketControlData` field is insufficient: in a concurrent setting
    // the field would be overwritten by the most-recently-received packet,
    // causing responses for earlier clients to be encrypted with the wrong
    // key (MAC failure on the client side).
    //
    // Every client gets an entry, whatever the cipher: classic AEAD and
    // stream ciphers ignore the control data, but replies are only sent to
    // clients that have one. Each entry has its own server_session_id, so a
    // client whose entry expired and was recreated sees a fresh server session
    // whose packet_id restarting at 0 doesn't trip its replay filter.
    // packet_id is tracked per-client to satisfy the monotonic-ID
    // replay-protection requirement at each individual client.
    //
    // Entries idle for CLIENT_IDLE_TIMEOUT are swept so the map doesn't grow
    // with every client address the listener has ever seen.
    client_controls: HashMap<SocketAddr, ClientControl>,
    last_sweep: Instant,

    socket: ProxySocket<shadowsocks::net::UdpSocket>,

    // for Sink
    pkt: Option<UdpPacket>,

    // for Stream
    buf: bytes::BytesMut,
}

impl std::fmt::Debug for InboundShadowsocksDatagram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundShadowsocksDatagram")
            .field("clients", &self.client_controls.len())
            .field("socket", &self.socket)
            .finish()
    }
}

impl InboundShadowsocksDatagram {
    pub fn new(socket: ProxySocket<shadowsocks::net::UdpSocket>) -> Self {
        Self {
            buf: bytes::BytesMut::with_capacity(65535),
            socket,
            client_controls: HashMap::new(),
            last_sweep: Instant::now(),
            pkt: None,
        }
    }
}

impl futures::Stream for InboundShadowsocksDatagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let Self {
            ref mut buf,
            ref socket,
            ref mut client_controls,
            ref mut last_sweep,
            ..
        } = *self.get_mut();

        loop {
            buf.resize(buf.capacity(), 0);
            let mut read_buf = ReadBuf::new(buf);

            let rv = ready!(socket.poll_recv_from_with_ctrl(cx, &mut read_buf));

            match rv {
                Ok((n, src, target, _, ctrl)) => {
                    // Canonicalize IPv4-mapped IPv6 source addresses (e.g.
                    // ::ffff:x.x.x.x → x.x.x.x) so the key stored here
                    // matches the canonical sess.source the dispatcher assigns
                    // after commit 6783909.  Without this, the Sink's
                    // client_controls lookup uses the canonical address
                    // (from pkt.dst_addr = sess.source) but finds no entry
                    // because it was stored under the raw IPv4-mapped form,
                    // producing "no control entry" and dropping all IPv4 UDP
                    // replies.
                    let src = src.to_canonical();

                    let now = Instant::now();
                    if now.duration_since(*last_sweep) >= CLIENT_SWEEP_INTERVAL {
                        client_controls.retain(|_, c| {
                            now.duration_since(c.last_active) < CLIENT_IDLE_TIMEOUT
                        });
                        *last_sweep = now;
                    }

                    // Upsert the per-client control entry so responses to this
                    // client are encrypted with the correct uPSK and echo the
                    // correct client_session_id. `ctrl` is only Some for
                    // AEAD-2022; other ciphers still need an entry so their
                    // replies are sent at all.
                    let entry = client_controls.entry(src).or_insert_with(|| {
                        let mut control = UdpSocketControlData::default();
                        control.server_session_id = rand::random::<u64>();
                        ClientControl {
                            control,
                            last_active: now,
                        }
                    });
                    entry.last_active = now;
                    if let Some(ref c) = ctrl {
                        entry.control.client_session_id = c.client_session_id;
                        entry.control.user = c.user.clone();
                    }

                    return Poll::Ready(Some(UdpPacket {
                        data: read_buf.filled()[..n].to_vec(),
                        src_addr: src.into(),
                        dst_addr: match target {
                            shadowsocks::relay::Address::SocketAddress(a) => {
                                a.into()
                            }
                            shadowsocks::relay::Address::DomainNameAddress(
                                domain,
                                port,
                            ) => SocksAddr::Domain(domain, port),
                        },
                        inbound_user: ctrl
                            .and_then(|c| c.user)
                            .map(|u| u.name().to_owned()),
                    }));
                }
                Err(e) => {
                    // Log the error but keep the stream alive. Without looping
                    // here, returning Poll::Pending would leave the task
                    // without a registered waker (the waker
                    // was consumed when data
                    // arrived), permanently suspending the UDP dispatch loop.
                    error!("failed to receive udp packet: {}", e);
                    // Fall through to the next loop iteration: if the socket
                    // is empty, poll_recv_from_with_ctrl will re-register the
                    // waker and return Poll::Pending via ready!().
                }
            }
        }
    }
}

impl futures::Sink<UdpPacket> for InboundShadowsocksDatagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.pkt.is_some() {
            match self.poll_flush(cx)? {
                Poll::Ready(()) => {}
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        let pin = self.get_mut();
        pin.pkt = Some(item);
        debug!("start sending udp packet: {:?}", pin.pkt);
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        if self.pkt.is_none() {
            return Poll::Ready(Ok(()));
        }

        let Self {
            ref mut socket,
            ref mut pkt,
            ref mut client_controls,
            ..
        } = *self;

        let pkt_container = pkt;

        if let Some(pkt) = pkt_container {
            let addr: shadowsocks::relay::Address = match &pkt.src_addr {
                SocksAddr::Ip(addr) => {
                    shadowsocks::relay::Address::SocketAddress(*addr)
                }
                SocksAddr::Domain(host, port) => {
                    shadowsocks::relay::Address::DomainNameAddress(
                        host.clone(),
                        *port,
                    )
                }
            };

            // Look up the per-client control for this response's destination.
            // This entry must already exist: a response can only arrive after
            // poll_next() has received and dispatched the corresponding request
            // from this client, which is what populates client_controls.
            // A missing entry would mean we have no user key, so we'd silently
            // encrypt with iPSK and the client would get a MAC failure --
            // exactly the bug we are fixing. Error out loudly instead.
            let client_addr = pkt.dst_addr.clone().must_into_socket_addr();
            let control = match client_controls.get_mut(&client_addr) {
                Some(c) => {
                    c.last_active = Instant::now();
                    &mut c.control
                }
                None => {
                    error!(
                        "no control entry for client {client_addr} - dropping \
                         response to avoid iPSK fallback"
                    );
                    *pkt_container = None;
                    return Poll::Ready(Ok(()));
                }
            };

            let n = match ready!(socket.poll_send_to_with_ctrl(
                client_addr,
                &addr,
                control,
                pkt.data.as_ref(),
                cx
            )) {
                Ok(n) => n,
                Err(e) => {
                    // The transport may have sent some or all of it before
                    // failing; never reuse its packet_id, or the peer's
                    // replay filter drops the next packet. Gaps are fine.
                    advance_packet_id(control);
                    // Drop the packet: leaving it in the slot would make
                    // every later poll_ready retry it, fail again and block
                    // replies to all clients sharing this socket.
                    *pkt_container = None;
                    return Poll::Ready(Err(e.into()));
                }
            };

            debug!("send udp packet to client {}", pkt);

            advance_packet_id(control);

            let wrote_all = n == pkt.data.len();
            *pkt_container = None;

            let res = if wrote_all {
                Ok(())
            } else {
                Err(new_io_error(format!(
                    "failed to write entire datagram, written: {n}"
                )))
            };
            Poll::Ready(res)
        } else {
            debug!("no udp packet to send");
            Poll::Ready(Err(std::io::Error::other("no packet to send")))
        }
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

/// Move to the next packet id. On overflow, start a new server session for
/// this client rather than reuse a (session_id, packet_id) nonce or fail the
/// listener shared by every other client.
fn advance_packet_id(control: &mut UdpSocketControlData) {
    match control.packet_id.checked_add(1) {
        Some(id) => control.packet_id = id,
        None => {
            control.server_session_id = rand::random::<u64>();
            control.packet_id = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use shadowsocks::{
        ServerConfig,
        config::ServerType,
        context::Context,
        crypto::CipherKind,
        relay::{Address, udprelay::proxy_socket::UdpSocketType},
    };
    use std::time::Duration;

    /// Classic AEAD clients carry no per-packet control data. Replies to them
    /// used to be dropped with "no control entry"; check one makes it back.
    #[tokio::test]
    async fn classic_aead_reply_reaches_client() {
        let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_udp.local_addr().unwrap();
        let cfg =
            ServerConfig::new(server_addr, "password", CipherKind::AES_256_GCM)
                .unwrap();

        let server = ProxySocket::from_socket(
            UdpSocketType::Server,
            Context::new_shared(ServerType::Server),
            &cfg,
            shadowsocks::net::UdpSocket::from(server_udp),
        );
        let mut inbound = InboundShadowsocksDatagram::new(server);

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_udp.local_addr().unwrap();
        let client = ProxySocket::from_socket(
            UdpSocketType::Client,
            Context::new_shared(ServerType::Local),
            &cfg,
            shadowsocks::net::UdpSocket::from(client_udp),
        );

        let target: SocketAddr = "1.2.3.4:53".parse().unwrap();
        client
            .send_to(server_addr, &Address::SocketAddress(target), b"ping")
            .await
            .unwrap();

        let req = tokio::time::timeout(Duration::from_secs(5), inbound.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.data, b"ping");
        assert_eq!(req.src_addr, SocksAddr::Ip(client_addr));

        inbound
            .send(UdpPacket {
                data: b"pong".to_vec(),
                src_addr: target.into(),
                dst_addr: client_addr.into(),
                inbound_user: None,
            })
            .await
            .unwrap();

        let mut buf = [0u8; 1024];
        let (n, addr, _) =
            tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
                .await
                .expect("reply was dropped")
                .unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(addr, Address::SocketAddress(target));
    }

    #[tokio::test]
    async fn idle_clients_are_evicted() {
        let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = ServerConfig::new(
            server_udp.local_addr().unwrap(),
            "password",
            CipherKind::AES_256_GCM,
        )
        .unwrap();
        let server = ProxySocket::from_socket(
            UdpSocketType::Server,
            Context::new_shared(ServerType::Server),
            &cfg,
            shadowsocks::net::UdpSocket::from(server_udp),
        );
        let mut inbound = InboundShadowsocksDatagram::new(server);

        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(long_ago) =
            Instant::now().checked_sub(CLIENT_IDLE_TIMEOUT + Duration::from_secs(1))
        else {
            return;
        };
        inbound.client_controls.insert(
            "127.0.0.1:1".parse().unwrap(),
            ClientControl {
                control: UdpSocketControlData::default(),
                last_active: long_ago,
            },
        );
        inbound.last_sweep = long_ago;

        // Any received packet triggers the sweep.
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = ProxySocket::from_socket(
            UdpSocketType::Client,
            Context::new_shared(ServerType::Local),
            &cfg,
            shadowsocks::net::UdpSocket::from(client_udp),
        );
        client
            .send_to(
                cfg.addr().to_string().parse().unwrap(),
                &Address::SocketAddress("1.2.3.4:53".parse().unwrap()),
                b"x",
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), inbound.next())
            .await
            .unwrap()
            .unwrap();

        assert_eq!(inbound.client_controls.len(), 1);
        assert!(
            !inbound
                .client_controls
                .contains_key(&"127.0.0.1:1".parse().unwrap())
        );
    }
    #[test]
    fn packet_id_overflow_starts_a_new_session() {
        let mut control = UdpSocketControlData::default();
        control.server_session_id = 7;
        control.packet_id = u64::MAX - 1;
        advance_packet_id(&mut control);
        assert_eq!(
            (control.server_session_id, control.packet_id),
            (7, u64::MAX)
        );
        advance_packet_id(&mut control);
        assert_eq!(control.packet_id, 0);
        assert_ne!(control.server_session_id, 7);
    }
}

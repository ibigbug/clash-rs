use crate::{
    proxy::{
        datagram::UdpPacket,
        packet_datagram::{PacketIo, check_sent},
        utils::ToCanonical,
    },
    session::SocksAddr,
};
use shadowsocks::{
    ProxySocket,
    relay::udprelay::{
        options::UdpSocketControlData, proxy_socket::ProxySocketError,
    },
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    task::{Context, Poll, ready},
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

pub(crate) struct ShadowsocksInboundIo {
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
    buf: Vec<u8>,
}

impl std::fmt::Debug for ShadowsocksInboundIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksInboundIo")
            .field("clients", &self.client_controls.len())
            .field("socket", &self.socket)
            .finish()
    }
}

impl ShadowsocksInboundIo {
    pub fn new(socket: ProxySocket<shadowsocks::net::UdpSocket>) -> Self {
        Self {
            buf: vec![0u8; 65535],
            socket,
            client_controls: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }
}

impl PacketIo for ShadowsocksInboundIo {
    type Outgoing = UdpPacket;

    fn prepare(&mut self, pkt: UdpPacket) -> std::io::Result<UdpPacket> {
        Ok(pkt)
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<UdpPacket>> {
        let mut read_buf = ReadBuf::new(&mut self.buf);
        let (n, src, target, _, ctrl) =
            match ready!(self.socket.poll_recv_from_with_ctrl(cx, &mut read_buf)) {
                Ok(v) => v,
                Err(ProxySocketError::IoError(e)) => return Poll::Ready(Err(e)),
                // Anyone can send us a packet that fails to decrypt.
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e,
                    )));
                }
            };
        // Key client_controls by the canonical address: replies are
        // addressed to the canonical sess.source the dispatcher assigns.
        let src = src.to_canonical();

        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= CLIENT_SWEEP_INTERVAL {
            self.client_controls.retain(|_, c| {
                now.duration_since(c.last_active) < CLIENT_IDLE_TIMEOUT
            });
            self.last_sweep = now;
        }

        // Replies to this client must use its uPSK and echo its session id.
        // `ctrl` is only Some for AEAD-2022; other ciphers still need an
        // entry so their replies are sent at all.
        let entry = self.client_controls.entry(src).or_insert_with(|| {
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

        Poll::Ready(Ok(UdpPacket {
            data: read_buf.filled()[..n].to_vec(),
            src_addr: src.into(),
            dst_addr: match target {
                shadowsocks::relay::Address::SocketAddress(a) => a.into(),
                shadowsocks::relay::Address::DomainNameAddress(domain, port) => {
                    SocksAddr::Domain(domain, port)
                }
            },
            inbound_user: ctrl.and_then(|c| c.user).map(|u| u.name().to_owned()),
        }))
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        pkt: &mut UdpPacket,
    ) -> Poll<std::io::Result<()>> {
        let addr: shadowsocks::relay::Address = match &pkt.src_addr {
            SocksAddr::Ip(addr) => shadowsocks::relay::Address::SocketAddress(*addr),
            SocksAddr::Domain(host, port) => {
                shadowsocks::relay::Address::DomainNameAddress(host.clone(), *port)
            }
        };

        // The entry exists once poll_recv saw a request from this client.
        // Without it we'd have no user key and silently fall back to iPSK,
        // which the client rejects, so drop the reply instead.
        let client_addr = pkt.dst_addr.clone().must_into_socket_addr();
        let Some(client) = self.client_controls.get_mut(&client_addr) else {
            error!(
                "no control entry for client {client_addr} - dropping response to \
                 avoid iPSK fallback"
            );
            return Poll::Ready(Ok(()));
        };
        client.last_active = Instant::now();
        let control = &mut client.control;

        let res = ready!(self.socket.poll_send_to_with_ctrl(
            client_addr,
            &addr,
            control,
            &pkt.data,
            cx
        ));
        // Even a failed send may have gone out in part; never reuse its
        // packet_id, or the peer's replay filter drops the next packet.
        advance_packet_id(control);
        let n = res?;
        debug!("send udp packet to client {}", pkt);
        Poll::Ready(check_sent(n, pkt.data.len()))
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
    use crate::proxy::packet_datagram::PacketDatagram;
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
        let mut inbound = PacketDatagram::new(ShadowsocksInboundIo::new(server));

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

    /// Undecryptable input from anyone must not end the shared listener.
    #[tokio::test]
    async fn invalid_packet_is_skipped() {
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
        let mut inbound = PacketDatagram::new(ShadowsocksInboundIo::new(server));

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.send_to(&[0u8; 64], server_addr).await.unwrap();
        let client = ProxySocket::from_socket(
            UdpSocketType::Client,
            Context::new_shared(ServerType::Local),
            &cfg,
            shadowsocks::net::UdpSocket::from(client_udp),
        );
        client
            .send_to(
                server_addr,
                &Address::SocketAddress("1.2.3.4:53".parse().unwrap()),
                b"ping",
            )
            .await
            .unwrap();

        let req = tokio::time::timeout(Duration::from_secs(5), inbound.next())
            .await
            .unwrap()
            .expect("stream must survive the invalid packet");
        assert_eq!(req.data, b"ping");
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
        let mut inbound = PacketDatagram::new(ShadowsocksInboundIo::new(server));

        // `Instant` can't go below boot time on some platforms (Windows).
        let Some(long_ago) =
            Instant::now().checked_sub(CLIENT_IDLE_TIMEOUT + Duration::from_secs(1))
        else {
            return;
        };
        inbound.io.client_controls.insert(
            "127.0.0.1:1".parse().unwrap(),
            ClientControl {
                control: UdpSocketControlData::default(),
                last_active: long_ago,
            },
        );
        inbound.io.last_sweep = long_ago;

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

        assert_eq!(inbound.io.client_controls.len(), 1);
        assert!(
            !inbound
                .io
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

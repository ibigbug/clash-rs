use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};

use rand::seq::IndexedRandom;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::Device,
    socket::{tcp, udp},
    time::Instant,
    wire::IpCidr,
};
use tokio::sync::{
    Mutex, Notify,
    mpsc::{Receiver, Sender},
};
use tracing::{Instrument, debug, error, trace, trace_span, warn};

use crate::{
    app::dns::ThreadSafeDNSResolver, proxy::datagram::UdpPacket, session::SocksAddr,
};

use super::{
    events::PortProtocol,
    ports::PortPool,
    stack::{
        tcp::SocketPair,
        udp::{MAX_PACKET, UdpPair},
    },
};

#[allow(clippy::large_enum_variant)]
enum Socket {
    Tcp(
        tcp::Socket<'static>,
        SocketAddr,
        Sender<Bytes>,
        Receiver<Bytes>,
    ),
    Udp(udp::Socket<'static>, Sender<UdpPacket>, Receiver<UdpPacket>),
}

enum Transfer {
    /// Handle, generation, packet, still open.
    Udp(SocketHandle, u64, UdpPacket, bool),
}

/// Device-side state of a UDP socket. smoltcp reuses handles, so transfers
/// carry the generation of the socket they were sent for.
struct UdpLocal {
    generation: u64,
    queue: VecDeque<(UdpPacket, bool)>,
    forwarder: tokio::task::AbortHandle,
    closed_by_local: bool,
}

enum SenderType {
    Tcp(TcpPipe),
    Udp(Sender<UdpPacket>),
}

/// The device end of a TCP `SocketPair`.
struct TcpPipe {
    /// Taken once the remote's FIN is delivered, which reads as EOF.
    to_local: Option<Sender<Bytes>>,
    from_local: Receiver<Bytes>,
    /// Received but not yet accepted by the smoltcp send buffer.
    pending: Option<Bytes>,
    /// Taken out of a TIME-WAIT socket, which drops its buffer on expiry.
    unread: VecDeque<Bytes>,
    fin_sent: bool,
    /// Send queue length after the last pump, and since when it has not
    /// shrunk while nobody waits on the connection.
    last_queue: usize,
    stalled_since: Option<Instant>,
    /// Kicks the device when `from_local` has news.
    waker: Waker,
}

struct Kick(Arc<Notify>);

impl Wake for Kick {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

impl TcpPipe {
    fn new(
        to_local: Sender<Bytes>,
        from_local: Receiver<Bytes>,
        kick: Arc<Notify>,
    ) -> Self {
        Self {
            to_local: Some(to_local),
            from_local,
            pending: None,
            unread: VecDeque::new(),
            fin_sent: false,
            last_queue: 0,
            stalled_since: None,
            waker: Arc::new(Kick(kick)).into(),
        }
    }

    fn recv(socket: &mut tcp::Socket<'static>) -> Option<Bytes> {
        match socket.recv(|data| (data.len(), Bytes::copy_from_slice(data))) {
            Ok(data) => Some(data),
            Err(e) => {
                warn!("failed to receive tcp packet: {:?}", e);
                None
            }
        }
    }

    fn has_unread(&self, socket: &tcp::Socket<'static>) -> bool {
        socket.can_recv() || !self.unread.is_empty()
    }

    /// Move data between `socket` and the channels as far as both allow.
    /// Returns when the socket must be pumped again at the latest.
    fn pump(
        &mut self,
        socket: &mut tcp::Socket<'static>,
        now: Instant,
    ) -> Option<Instant> {
        use tcp::State;

        let acked = socket.send_queue() < self.last_queue;

        let mut reader_gone = false;
        if let Some(tx) = &self.to_local {
            if socket.state() == State::TimeWait {
                while socket.can_recv() {
                    let Some(data) = Self::recv(socket) else {
                        break;
                    };
                    self.unread.push_back(data);
                }
            }
            while self.has_unread(socket) {
                // A full channel leaves data in the socket, closing the TCP
                // window; the reader kicks the device once it makes room.
                let permit = match tx.try_reserve() {
                    Ok(permit) => permit,
                    Err(tokio::sync::mpsc::error::TrySendError::Full(())) => break,
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                        reader_gone = true;
                        break;
                    }
                };
                let data = match self.unread.pop_front() {
                    Some(data) => data,
                    None => match Self::recv(socket) {
                        Some(data) => data,
                        None => break,
                    },
                };
                permit.send(data);
            }
            reader_gone |= tx.is_closed();
            let remote_fin = matches!(
                socket.state(),
                State::CloseWait | State::LastAck | State::Closing | State::TimeWait
            );
            if remote_fin && !self.has_unread(socket) {
                self.to_local = None;
            }
        }

        // A reset socket sends nothing more: fail later writes.
        if socket.state() == State::Closed {
            self.from_local.close();
        }

        loop {
            if self.pending.is_none() {
                // `try_recv` would park the thread on a send in progress.
                let mut cx = Context::from_waker(&self.waker);
                match self.from_local.poll_recv(&mut cx) {
                    Poll::Ready(Some(data)) => self.pending = Some(data),
                    Poll::Pending => break,
                    Poll::Ready(None) => {
                        // Closing before the handshake ends would drop the
                        // connection instead of half-closing it.
                        let connecting = matches!(
                            socket.state(),
                            State::SynSent | State::SynReceived
                        );
                        if !self.fin_sent && !connecting {
                            trace!("local side shut down, sending FIN");
                            socket.close();
                            self.fin_sent = true;
                        }
                        break;
                    }
                }
            }
            if !socket.can_send() {
                break;
            }
            let Some(data) = self.pending.take() else {
                break;
            };
            match socket.send_slice(&data) {
                Ok(sent) if sent < data.len() => {
                    self.pending = Some(data.slice(sent..));
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    error!(
                        "Failed to send slice via virtual client socket: {:?}",
                        e
                    );
                    break;
                }
            }
        }

        match socket.state() {
            // Nobody will use a connection still being set up.
            State::SynSent | State::SynReceived
                if reader_gone && self.from_local.is_closed() =>
            {
                trace!("tcp socket dropped while connecting, aborting");
                socket.abort();
            }
            // Nobody will read the rest and everything we sent was
            // acknowledged.
            State::FinWait2 if reader_gone && self.fin_sent => {
                trace!("tcp reader gone after FIN, aborting");
                socket.abort();
            }
            _ => {}
        }
        // Nobody waits on this connection: give up on a peer that stops
        // taking data. Not a smoltcp timeout, which counts idle time from
        // before the FIN and also misses a peer answering zero-window probes.
        let orphaned =
            self.from_local.is_closed() && (reader_gone || self.to_local.is_none());
        let mut deadline = None;
        if orphaned && socket.is_active() {
            let since = match self.stalled_since {
                Some(since) if !acked => since,
                _ => *self.stalled_since.insert(now),
            };
            if now >= since + CLOSE_TIMEOUT {
                trace!("orphaned tcp socket made no progress, aborting");
                socket.abort();
            } else {
                deadline = Some(since + CLOSE_TIMEOUT);
            }
        }
        self.last_queue = socket.send_queue();
        deadline
    }

    /// Whether the socket can be removed.
    fn finished(&self, socket: &tcp::Socket<'static>) -> bool {
        if socket.is_active() {
            return false;
        }
        // An aborted socket sends its RST on the next poll.
        if socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some()
        {
            return false;
        }
        let reader_waits = self.to_local.as_ref().is_some_and(|tx| !tx.is_closed());
        !(self.has_unread(socket) && reader_waits)
    }
}

#[derive(Clone, Copy)]
enum NextPoll {
    Now,
    At(tokio::time::Instant),
    Idle,
}

const CLOSE_TIMEOUT: smoltcp::time::Duration =
    smoltcp::time::Duration::from_secs(60);

async fn new_udp_socket(socket_notifier: &Sender<Socket>) -> UdpPair {
    let socket = DeviceManager::new_client_datagram();
    let read_pair = tokio::sync::mpsc::channel(1024);
    let write_pair = tokio::sync::mpsc::channel(1024);

    // Refused once the tunnel is closed: the pair is then closed too.
    let _ = socket_notifier
        .send(Socket::Udp(socket, read_pair.0, write_pair.1))
        .await;
    UdpPair::new(write_pair.0, read_pair.1)
}

/// Hands a received datagram to the reader. Drops it if the reader is behind;
/// returns false once the reader is gone.
fn deliver_udp(sender: &Sender<UdpPacket>, pkt: UdpPacket) -> bool {
    match sender.try_send(pkt) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            debug!("wireguard: udp reader is behind, dropping packet");
            true
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Resolves UDP destinations outside the poll loop: a lookup over the tunnel
/// needs that loop to run.
#[derive(Clone)]
struct UdpDns {
    addr_v6: Option<Ipv6Addr>,
    resolver: ThreadSafeDNSResolver,
    dns_servers: Vec<SocketAddr>,
    socket_notifier: Sender<Socket>,
}

impl UdpDns {
    async fn new_udp_socket(&self) -> UdpPair {
        new_udp_socket(&self.socket_notifier).await
    }

    async fn resolve(&self, domain: &str) -> Option<IpAddr> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Some(ip);
        }
        let dns_server = self.dns_servers.choose(&mut rand::rng());
        if let Some(dns_server) = dns_server {
            let ip = self.look_up_dns(domain, *dns_server).await;
            if let Some(ip) = ip {
                debug!("host {} resolved to {} on wg stack", domain, ip);
            }
            ip
        } else {
            match self.resolver.resolve(domain, false).await {
                Ok(Some(ip)) => {
                    debug!("host {} resolved to {} on local", domain, ip);
                    Some(ip)
                }
                _ => None,
            }
        }
    }

    async fn look_up_dns(&self, host: &str, server: SocketAddr) -> Option<IpAddr> {
        debug!("looking up {} on {}", host, server);

        async fn query(
            rtype: hickory_proto::rr::RecordType,
            host: &str,
            server: SocketAddr,
            mut socket: UdpPair,
        ) -> Option<IpAddr> {
            let mut host = host.to_string();
            'outer: loop {
                let mut msg = hickory_proto::op::Message::query();

                // `host` comes from the session destination (and from CNAME
                // targets below), so an invalid name must fail the lookup
                // rather than abort the process.
                let name = hickory_proto::rr::Name::from_str_relaxed(&host)
                    .ok()?
                    .append_domain(&hickory_proto::rr::Name::root())
                    .ok()?;
                msg.add_query({
                    let mut q = hickory_proto::op::Query::new();
                    q.set_name(name);
                    q.set_query_type(rtype);
                    q
                });

                msg.metadata.recursion_desired = true;
                msg.metadata.id = rand::random();
                let id = msg.metadata.id;

                let pkt = UdpPacket::new(
                    msg.to_vec().ok()?,
                    SocksAddr::any_ipv4(),
                    server.into(),
                );

                socket.feed(pkt).await.ok()?;
                socket.flush().await.ok()?;
                trace!("sent dns query: {:?}", msg);

                // Only the queried server's answer to this query counts.
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let msg = loop {
                    let pkt = match tokio::time::timeout_at(deadline, socket.next())
                        .await
                    {
                        Ok(Some(pkt)) => pkt,
                        _ => {
                            warn!("wg dns query timed out with server {server}");
                            return None;
                        }
                    };
                    if pkt.src_addr != SocksAddr::Ip(server) {
                        continue;
                    }
                    match hickory_proto::op::Message::from_vec(&pkt.data) {
                        Ok(msg) if msg.metadata.id == id => break msg,
                        _ => continue,
                    }
                };
                trace!("got dns response: {:?}", msg);
                for ans in msg.answers.iter() {
                    if ans.record_type() == rtype {
                        match (rtype, &ans.data) {
                            (_, hickory_proto::rr::RData::CNAME(cname)) => {
                                debug!(
                                    "{} resolved to CNAME {}, asking recursively",
                                    host, cname.0
                                );
                                host = cname.0.to_ascii();
                                continue 'outer;
                            }
                            (
                                hickory_proto::rr::RecordType::A,
                                hickory_proto::rr::RData::A(addr),
                            ) => {
                                return Some(std::net::IpAddr::V4(addr.0));
                            }
                            (
                                hickory_proto::rr::RecordType::AAAA,
                                hickory_proto::rr::RData::AAAA(addr),
                            ) => {
                                return Some(std::net::IpAddr::V6(addr.0));
                            }
                            _ => return None,
                        }
                    }
                }
                return None;
            }
        }

        let socket = self.new_udp_socket().await;
        let v4_query = query(hickory_proto::rr::RecordType::A, host, server, socket);
        if self.addr_v6.is_some() {
            let socket = self.new_udp_socket().await;
            let v6_query =
                query(hickory_proto::rr::RecordType::AAAA, host, server, socket);
            match tokio::time::timeout(
                Duration::from_secs(5),
                futures::future::join(v4_query, v6_query),
            )
            .await
            {
                Ok((_, Some(v6))) => Some(v6),
                Ok((v4, _)) => v4,
                _ => {
                    warn!("wg dns query timed out with server {server}");
                    None
                }
            }
        } else {
            tokio::time::timeout(Duration::from_secs(5), v4_query)
                .await
                .ok()?
        }
    }
}

pub struct DeviceManager {
    addr: Ipv4Addr,
    addr_v6: Option<Ipv6Addr>,
    resolver: ThreadSafeDNSResolver,
    dns_servers: Vec<SocketAddr>,

    socket_set: Arc<Mutex<SocketSet<'static>>>,
    socket_pairs: Arc<Mutex<HashMap<SocketHandle, SenderType>>>,

    tcp_port_pool: PortPool,
    udp_port_pool: PortPool,

    packet_notifier: Arc<Mutex<Receiver<()>>>,

    socket_notifier: Sender<Socket>,
    socket_notifier_receiver: Arc<Mutex<Receiver<Socket>>>,

    /// Woken by TCP sockets with new data, a shutdown, or room to read.
    kick: Arc<Notify>,

    #[cfg(test)]
    polls: std::sync::atomic::AtomicUsize,
}

impl DeviceManager {
    pub fn new(
        addr: Ipv4Addr,
        addr_v6: Option<Ipv6Addr>,
        resolver: ThreadSafeDNSResolver,
        dns_servers: Vec<SocketAddr>,
        packet_notifier: Receiver<()>,
    ) -> Self {
        let socket_set = Arc::new(Mutex::new(SocketSet::new(Vec::new())));
        let socket_pairs = Arc::new(Mutex::new(HashMap::new()));

        let tcp_port_pool = PortPool::new();
        let udp_port_pool = PortPool::new();

        let (socket_notifier, socket_notifier_receiver) =
            tokio::sync::mpsc::channel(1024);

        Self {
            addr,
            addr_v6,

            resolver,
            dns_servers,

            socket_set,
            socket_pairs,

            tcp_port_pool,
            udp_port_pool,

            packet_notifier: Arc::new(Mutex::new(packet_notifier)),

            socket_notifier,
            socket_notifier_receiver: Arc::new(Mutex::new(socket_notifier_receiver)),

            kick: Arc::new(Notify::new()),

            #[cfg(test)]
            polls: Default::default(),
        }
    }

    pub async fn new_tcp_socket(&self, remote: SocketAddr) -> SocketPair {
        let socket = Self::new_client_socket();
        let read_pair = tokio::sync::mpsc::channel(1024);
        let write_pair = tokio::sync::mpsc::channel(1024);

        // Refused once the tunnel is closed: the pair is then closed too.
        let _ = self
            .socket_notifier
            .send(Socket::Tcp(socket, remote, read_pair.0, write_pair.1))
            .await;
        SocketPair::new(read_pair.1, write_pair.0, self.kick.clone())
    }

    pub async fn new_udp_socket(&self) -> UdpPair {
        new_udp_socket(&self.socket_notifier).await
    }

    /// Ends every socket and refuses new ones. For a tunnel that was replaced
    /// and whose poller was stopped.
    pub async fn close(&self) {
        let mut pending = self.socket_notifier_receiver.lock().await;
        pending.close();
        // Also takes registrations that were mid-send when it closed.
        while pending.recv().await.is_some() {}
        self.socket_pairs.lock().await.clear();
    }

    pub async fn look_up_dns(
        &self,
        host: &str,
        server: SocketAddr,
    ) -> Option<IpAddr> {
        self.udp_dns().look_up_dns(host, server).await
    }

    fn udp_dns(&self) -> UdpDns {
        UdpDns {
            addr_v6: self.addr_v6,
            resolver: self.resolver.clone(),
            dns_servers: self.dns_servers.clone(),
            socket_notifier: self.socket_notifier.clone(),
        }
    }

    pub async fn poll_sockets(&self, mut device: VirtualIpDevice) {
        let mut config = Config::new(smoltcp::wire::HardwareAddress::Ip);
        config.random_seed = rand::random();

        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(self.addr.into(), 32)).unwrap();

            if let Some(addr_v6) = self.addr_v6 {
                addrs.push(IpCidr::new(addr_v6.into(), 128)).unwrap();
            }
        });

        let (device_sender, mut device_receiver) = tokio::sync::mpsc::channel(1024);

        let mut udp_queue: HashMap<SocketHandle, UdpLocal> = HashMap::new();
        let mut next_generation: u64 = 0;
        // Ports we allocated, by socket. smoltcp clears a socket's endpoint
        // when it closes, so the port must be remembered here to be released.
        let mut bound_ports: HashMap<SocketHandle, u16> = HashMap::new();
        let mut next_poll = NextPoll::Now;

        loop {
            let mut sockets = self.socket_set.lock().await;
            let mut socket_pairs = self.socket_pairs.lock().await;

            let mut packet_notifier = self.packet_notifier.lock().await;
            let mut socket_notifier_receiver =
                self.socket_notifier_receiver.lock().await;

            tokio::select! {
                Some(socket) = socket_notifier_receiver.recv() => {
                    trace!("got new socket, notifying to poll sockets");
                    // Rejected connections `continue` past the `next_poll`
                    // reset below: they add no socket, and resetting the
                    // timer for each one would let a flood of them keep
                    // pre-empting the poll that existing sockets are due.

                    match socket {
                        Socket::Tcp(mut socket, remote, sender, receiver) => {
                            // Dropping `sender`/`receiver` on failure closes the
                            // pair, so the caller sees a reset instead of the
                            // whole process aborting.
                            let local_ip = match remote {
                                SocketAddr::V4(_) => Some(IpAddr::V4(self.addr)),
                                SocketAddr::V6(_) => self.addr_v6.map(IpAddr::V6),
                            };
                            let Some(local_ip) = local_ip else {
                                warn!("wireguard: no ipv6 address configured, dropping tcp connection to {}", remote);
                                continue;
                            };
                            let local_port = match self.tcp_port_pool.next().await {
                                Ok(port) => port,
                                Err(e) => {
                                    warn!("wireguard: dropping tcp connection to {}: {}", remote, e);
                                    continue;
                                }
                            };
                            if let Err(e) = socket.connect(iface.context(), remote, (local_ip, local_port)) {
                                warn!("wireguard: failed to connect to {}: {}", remote, e);
                                self.release_ephemeral_tcp_port(local_port).await;
                                continue;
                            }

                            let handle = sockets.add(socket);
                            bound_ports.insert(handle, local_port);

                            socket_pairs.insert(handle, SenderType::Tcp(TcpPipe::new(sender, receiver, self.kick.clone())));

                        }
                        Socket::Udp(socket, sender, mut receiver) => {
                            let handle = sockets.add(socket);

                            let device_sender = device_sender.clone();
                            let dns = self.udp_dns();
                            let generation = next_generation;
                            next_generation += 1;
                            let forwarder = tokio::spawn(async move {
                                loop {
                                    let mut data = match receiver.recv().await {
                                        Some(data) => data,
                                        None => {
                                            break;
                                        }
                                    };
                                    if let SocksAddr::Domain(domain, port) = &data.dst_addr {
                                        // Ends with the poller, e.g. when the tunnel is replaced.
                                        let resolved = tokio::select! {
                                            ip = dns.resolve(domain) => ip,
                                            _ = device_sender.closed() => return,
                                        };
                                        let Some(ip) = resolved else {
                                            warn!("failed to resolve domain on wireguard: {}", domain);
                                            continue;
                                        };
                                        data.dst_addr = SocksAddr::Ip(SocketAddr::new(ip, *port));
                                    }

                                    // Fails once the tunnel stopped.
                                    if device_sender
                                        .send(Transfer::Udp(handle, generation, data, true))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }

                                trace!("socket {} closed, sending close signal", handle);
                                let _ = device_sender
                                    .send(Transfer::Udp(handle, generation, UdpPacket::default(), false))
                                    .await;
                            });

                            socket_pairs.insert(handle, SenderType::Udp(sender));
                            udp_queue.insert(handle, UdpLocal {
                                generation,
                                queue: VecDeque::new(),
                                forwarder: forwarder.abort_handle(),
                                closed_by_local: false,
                            });
                        }
                    };


                    next_poll = NextPoll::Now;
                }

                _ = self.kick.notified() => {
                    next_poll = NextPoll::Now;
                }

                notified = packet_notifier.recv() => {
                    // Closed once the tunnel stopped delivering packets:
                    // recv would return at once forever.
                    if notified.is_none() {
                        trace!("wireguard transport ended, stopping the device");
                        return;
                    }
                    trace!("lower layer packet received, polling sockets");
                    next_poll = NextPoll::Now;
                }

                Some(transfer) = device_receiver.recv() => {
                    match transfer {
                        Transfer::Udp(handle, generation, data, active) => {
                            if let Some(local) = udp_queue.get_mut(&handle)
                                && local.generation == generation
                            {
                                local.queue.push_back((data, active));
                                next_poll = NextPoll::Now;
                            }
                        }
                    }
                }

                _ = match (next_poll, socket_pairs.len()) {
                    (NextPoll::Now, 1..) => {
                        tokio::time::sleep(Duration::ZERO)
                    },
                    // An absolute deadline: rebuilding a relative sleep on
                    // every loop pass let a stream of incoming events keep
                    // pushing back retransmit timers.
                    (NextPoll::At(deadline), _) => {
                        tokio::time::sleep_until(deadline)
                    }
                    // Every source of work wakes one of the other branches.
                    _ => {
                        tokio::time::sleep(Duration::MAX)
                    },
                } => {
                    let _ = trace_span!("poll_sockets").enter();
                    #[cfg(test)]
                    self.polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                    let timestamp = Instant::now();
                    iface.poll(timestamp, &mut device, &mut sockets);

                    let mut pipe_deadline: Option<Instant> = None;
                    for (handle, sender) in socket_pairs.iter_mut() {
                        match sender {
                            SenderType::Tcp(pipe) => {
                                let deadline = pipe.pump(sockets.get_mut::<tcp::Socket>(*handle), timestamp);
                                if let Some(d) = deadline {
                                    pipe_deadline = Some(pipe_deadline.map_or(d, |p| p.min(d)));
                                }
                            }
                            SenderType::Udp(sender) => {
                                let socket = sockets.get_mut::<udp::Socket>(*handle);
                                // Drain it all: nothing re-polls an idle device.
                                while socket.can_recv() {
                                    match socket.recv() {
                                        Ok((data, md)) if !data.is_empty() => {
                                            let pkt = UdpPacket::new(data.into(), crate::session::SocksAddr::Ip(SocketAddr::new(md.endpoint.addr.into(), md.endpoint.port)), SocksAddr::any_ipv4());
                                            if !deliver_udp(sender, pkt) {
                                                trace!("socket {} closed from remote(?), aboring connection", handle);
                                                socket.close();
                                                break;
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(udp::RecvError::Exhausted) => {
                                            trace!("no more data");
                                            break;
                                        }
                                        Err(udp::RecvError::Truncated) => {
                                            warn!("wireguard: dropping truncated udp packet on socket {}", handle);
                                        }
                                    }
                                }
                                if !socket.is_open() && bound_ports.contains_key(handle) {
                                    continue;
                                }

                                if let Some(local) = udp_queue.get_mut(handle) {
                                    while socket.can_send() {
                                        let data = local.queue.pop_front();
                                        if let Some((pkt, active)) = data {
                                            if !active {
                                                trace!("socket {} closed from local(?), aboring socket", handle);
                                                // close() is a no-op on an unbound socket.
                                                local.closed_by_local = true;
                                                socket.close();
                                                break;
                                            } else {
                                                let ip = match &pkt.dst_addr {
                                                    SocksAddr::Ip(addr) => addr.ip(),
                                                    // Resolved by the socket's forwarding task.
                                                    SocksAddr::Domain(domain, _) => {
                                                        warn!("wireguard: dropping udp packet to unresolved {}", domain);
                                                        continue;
                                                    }
                                                };

                                                // Without an IPv6 address we can't send this packet, but
                                                // the association must stay alive for later IPv4 packets.
                                                let unroutable_v6 = ip.is_ipv6() && self.addr_v6.is_none();
                                                if !socket.is_open() {
                                                    let local_addr: IpAddr = match (ip, self.addr_v6) {
                                                        (IpAddr::V6(_), Some(v6)) => v6.into(),
                                                        _ => self.addr.into(),
                                                    };
                                                    let local_port = match self.udp_port_pool.next().await {
                                                        Ok(port) => port,
                                                        Err(e) => {
                                                            warn!("wireguard: dropping udp packet to {}: {}", ip, e);
                                                            continue;
                                                        }
                                                    };
                                                    if let Err(e) = socket.bind((local_addr, local_port)) {
                                                        // The next packet retries the bind.
                                                        warn!("wireguard: failed to bind udp socket: {}", e);
                                                        self.release_ephemeral_udp_port(local_port).await;
                                                        continue;
                                                    }
                                                    bound_ports.insert(*handle, local_port);
                                                }
                                                if unroutable_v6 {
                                                    warn!("wireguard: no ipv6 address configured, dropping udp packet to {}", ip);
                                                    continue;
                                                }

                                                match socket.send_slice(&pkt.data, (ip, pkt.dst_addr.port())) {
                                                    Ok(_) => {}
                                                    Err(e) => {
                                                        error!(
                                                            "Failed to send slice via virtual client socket: {:?}",
                                                            e
                                                        );
                                                    }
                                                }
                                            }
                                        } else {
                                            break;
                                        }
                                    }
                                }

                            }
                        };
                    }

                    let mut tcp_port_to_release = Vec::new();
                    let mut udp_port_to_release = Vec::new();

                    socket_pairs.retain(|handle, sender_type| {
                        match sender_type {
                            SenderType::Tcp(pipe) => {
                                let socket = sockets.get::<tcp::Socket>(*handle);
                                if !pipe.finished(socket) {
                                    true
                                } else {
                                    if let Some(port) = bound_ports.remove(handle) {
                                        tcp_port_to_release.push(port);
                                    }

                                    trace!("socket {} closed, shutting down connection and releasing resources", handle);
                                    sockets.remove(*handle);
                                    false

                                }
                            }
                            SenderType::Udp(sender) => {
                                let socket = sockets.get::<udp::Socket>(*handle);
                                // A new socket is bound by its first packet.
                                let unbound = !bound_ports.contains_key(handle);
                                let closed_by_local =
                                    udp_queue.get(handle).is_some_and(|l| l.closed_by_local);
                                if socket.is_open()
                                    || (unbound && !sender.is_closed() && !closed_by_local)
                                {
                                    true
                                } else {
                                    if let Some(port) = bound_ports.remove(handle) {
                                        udp_port_to_release.push(port);
                                    }

                                    trace!("socket {} closed, shutting down connection and releasing resources", handle);
                                    sockets.remove(*handle);

                                    if let Some(local) = udp_queue.remove(handle) {
                                        local.forwarder.abort();
                                    }
                                    false
                                }
                            }
                        }
                    });

                    for port in tcp_port_to_release {
                        self.release_ephemeral_tcp_port(port).await;
                    }
                    for port in udp_port_to_release {
                        self.release_ephemeral_udp_port(port).await;
                    }

                    let pipe_delay = pipe_deadline.map(|d| d - timestamp);
                    let delay = match (iface.poll_delay(timestamp, &sockets), pipe_delay) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    // `None`: smoltcp waits for ingress, which the packet
                    // notifier signals.
                    next_poll = match delay {
                        Some(smoltcp::time::Duration::ZERO) => NextPoll::Now,
                        Some(delay) => {
                            trace!("device poll delay: {:?}", delay);
                            NextPoll::At(tokio::time::Instant::now() + Duration::from(delay))
                        }
                        None => NextPoll::Idle,
                    };
                }
            }
        }
    }

    async fn release_ephemeral_tcp_port(&self, port: u16) {
        self.tcp_port_pool.release(port).await;
    }

    async fn release_ephemeral_udp_port(&self, port: u16) {
        self.udp_port_pool.release(port).await;
    }

    fn new_client_socket() -> tcp::Socket<'static> {
        tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 65535]),
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 65535]),
        )
    }

    fn new_client_datagram() -> udp::Socket<'static> {
        let rx_meta = vec![udp::PacketMetadata::EMPTY; 10];
        let tx_meta = vec![udp::PacketMetadata::EMPTY; 10];
        let rx_data = vec![0u8; MAX_PACKET];
        let tx_data = vec![0u8; MAX_PACKET];
        let udp_rx_buffer = udp::PacketBuffer::new(rx_meta, rx_data);
        let udp_tx_buffer = udp::PacketBuffer::new(tx_meta, tx_data);

        udp::Socket::new(udp_rx_buffer, udp_tx_buffer)
    }
}

pub struct VirtualIpDevice {
    mtu: usize,

    packet_sender: Sender<Bytes>,
    packet_receiver: Receiver<(PortProtocol, Bytes)>,
}

impl VirtualIpDevice {
    pub fn new(
        // send packet to wg stack
        packet_sender: Sender<Bytes>,
        // when wg stack receives a packet, it will send it to this receiver
        mut packet_receiver: Receiver<(PortProtocol, Bytes)>,

        // when wg stack receives a packet, it will send a notification to this
        // sender
        packet_notifier: Sender<()>,
        mtu: usize,
    ) -> Self {
        let (inner_packet_sender, inner_packet_receiver) =
            tokio::sync::mpsc::channel(1024);
        tokio::spawn(async move {
            loop {
                let span = trace_span!("receive_packet");

                match packet_receiver.recv().instrument(span).await {
                    Some((proto, data)) => {
                        inner_packet_sender.send((proto, data)).await.unwrap();
                        let _ = packet_notifier.try_send(());
                    }
                    _ => {
                        break;
                    }
                }
            }
        });

        Self {
            mtu,
            packet_sender,
            packet_receiver: inner_packet_receiver,
        }
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let next = self.packet_receiver.try_recv().ok();
        match next {
            Some((_proto, data)) => {
                // Convert to mutable buffer for potential checksum fix
                let mut buffer = BytesMut::from(&data[..]);

                // Fix UDP checksum if needed
                // Some environments (NAT, checksum offload, virtualization) may
                // corrupt the checksum We recalculate it here since
                // WireGuard AEAD already guarantees data integrity
                // Note: An alternative approach is to skip RX checksum
                // verification by setting `caps.checksum.udp =
                // smoltcp::phy::Checksum::Tx` in capabilities(), but
                // recalculating feels cleaner than disabling verification
                // entirely
                use smoltcp::wire::*;
                if let Ok(IpVersion::Ipv4) = IpVersion::of_packet(&buffer)
                    && let Ok(ipv4) = Ipv4Packet::new_checked(&buffer[..])
                    && ipv4.next_header() == IpProtocol::Udp
                {
                    let src_addr = ipv4.src_addr();
                    let dst_addr = ipv4.dst_addr();
                    let ip_header_len = ipv4.header_len() as usize;

                    // Recalculate UDP checksum
                    if let Ok(mut udp) =
                        UdpPacket::new_checked(&mut buffer[ip_header_len..])
                    {
                        udp.fill_checksum(
                            &IpAddress::Ipv4(src_addr),
                            &IpAddress::Ipv4(dst_addr),
                        );
                    }
                }

                let rx_token = RxToken { buffer };
                let tx_token = TxToken {
                    sender: self.packet_sender.clone(),
                };
                Some((rx_token, tx_token))
            }
            None => None,
        }
    }

    fn transmit(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<Self::TxToken<'_>> {
        Some(TxToken {
            sender: self.packet_sender.clone(),
        })
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub struct RxToken {
    buffer: BytesMut,
}

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.buffer)
    }
}

pub struct TxToken {
    sender: Sender<Bytes>,
}

impl smoltcp::phy::TxToken for TxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        match self.sender.try_send(buffer.into()) {
            Ok(_) => {}
            Err(err) => {
                error!("failed to send packet: {}", err);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::app::dns::MockClashResolver;

    #[tokio::test]
    async fn a_closed_tunnel_ends_its_sockets() {
        let (_notify, packets) = tokio::sync::mpsc::channel(1);
        let manager = DeviceManager::new(
            Ipv4Addr::new(10, 0, 0, 2),
            None,
            Arc::new(MockClashResolver::new()),
            vec![],
            packets,
        );
        let remote = "192.0.2.1:80".parse().unwrap();
        let mut before = manager.new_tcp_socket(remote).await;
        manager.close().await;
        let mut after = manager.new_tcp_socket(remote).await;
        let mut buf = [0; 1];
        for socket in [&mut before, &mut after] {
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                socket.read(&mut buf),
            );
            assert_eq!(read.await.expect("EOF, not a hang").unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn a_closed_tunnel_ends_its_udp_sockets() {
        let (_notify, packets) = tokio::sync::mpsc::channel(1);
        let manager = DeviceManager::new(
            Ipv4Addr::new(10, 0, 0, 2),
            None,
            Arc::new(MockClashResolver::new()),
            vec![],
            packets,
        );
        let mut before = manager.new_udp_socket().await;
        manager.close().await;
        let mut after = manager.new_udp_socket().await;
        for socket in [&mut before, &mut after] {
            let next = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                socket.next(),
            );
            assert!(next.await.expect("end, not a hang").is_none());
            let err = socket.send(UdpPacket::default()).await.unwrap_err();
            assert!(crate::proxy::datagram::is_sink_closed(&err));
        }
    }

    use smoltcp::{
        phy::{Loopback, Medium},
        wire::{HardwareAddress, IpAddress},
    };
    use tcp::State;

    /// A client `TcpPipe` and a server socket on one loopback interface.
    struct Net {
        iface: Interface,
        device: Loopback,
        sockets: SocketSet<'static>,
        client: SocketHandle,
        server: SocketHandle,
        pipe: TcpPipe,
        reader: Option<Receiver<Bytes>>,
        writer: Option<Sender<Bytes>>,
        kick: Arc<Notify>,
    }

    impl Net {
        fn new() -> Self {
            let mut device = Loopback::new(Medium::Ip);
            let mut iface = Interface::new(
                Config::new(HardwareAddress::Ip),
                &mut device,
                Instant::now(),
            );
            iface.update_ip_addrs(|addrs| {
                addrs
                    .push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
                    .unwrap();
            });
            let mut sockets = SocketSet::new(Vec::new());
            let mut server = DeviceManager::new_client_socket();
            server.listen(80).unwrap();
            let server = sockets.add(server);
            let mut client = DeviceManager::new_client_socket();
            client
                .connect(
                    iface.context(),
                    (IpAddress::v4(10, 0, 0, 1), 80),
                    (IpAddress::v4(10, 0, 0, 1), 4000),
                )
                .unwrap();
            let client = sockets.add(client);
            let (to_local, reader) = tokio::sync::mpsc::channel(1);
            let (writer, from_local) = tokio::sync::mpsc::channel(1);
            let kick = Arc::new(Notify::new());
            Self {
                iface,
                device,
                sockets,
                client,
                server,
                pipe: TcpPipe::new(to_local, from_local, kick.clone()),
                reader: Some(reader),
                writer: Some(writer),
                kick,
            }
        }

        fn step(&mut self) {
            self.step_at(Instant::now());
        }

        fn step_at(&mut self, now: Instant) {
            for _ in 0..10 {
                self.iface.poll(now, &mut self.device, &mut self.sockets);
                self.pump(now);
            }
        }

        fn pump(&mut self, now: Instant) -> Option<Instant> {
            self.pipe
                .pump(self.sockets.get_mut::<tcp::Socket>(self.client), now)
        }

        fn client(&self) -> &tcp::Socket<'static> {
            self.sockets.get::<tcp::Socket>(self.client)
        }

        fn server(&mut self) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut::<tcp::Socket>(self.server)
        }

        fn finished(&self) -> bool {
            self.pipe.finished(self.client())
        }

        fn established() -> Self {
            let mut net = Self::new();
            net.step();
            assert_eq!(net.client().state(), State::Established);
            net
        }
    }

    #[test]
    fn data_left_in_time_wait_still_reaches_the_reader() {
        let mut net = Net::established();
        drop(net.writer.take());
        net.server().send_slice(b"hello").unwrap();
        net.step();
        // The channel is full: the rest stays in the socket.
        net.server().send_slice(b"world").unwrap();
        net.server().close();
        net.step();
        assert_eq!(net.client().state(), State::TimeWait);
        assert!(!net.finished(), "unread data is kept for the reader");

        // TIME-WAIT expires and smoltcp clears the socket.
        let later = Instant::now() + smoltcp::time::Duration::from_secs(60);
        net.iface.poll(later, &mut net.device, &mut net.sockets);
        assert_eq!(net.client().state(), State::Closed);
        assert!(!net.finished(), "unread data outlives TIME-WAIT");

        let mut reader = net.reader.take().unwrap();
        assert_eq!(reader.try_recv().unwrap(), &b"hello"[..]);
        net.pump(Instant::now());
        assert_eq!(reader.try_recv().unwrap(), &b"world"[..]);
        assert!(net.finished());
    }

    #[test]
    fn dropped_while_connecting_aborts() {
        let mut net = Net::new();
        drop(net.reader.take());
        drop(net.writer.take());
        assert_eq!(net.client().state(), State::SynSent);
        net.pump(Instant::now());
        assert_eq!(net.client().state(), State::Closed);
    }

    #[test]
    fn dropped_after_fin_times_out() {
        let mut net = Net::established();
        drop(net.reader.take());
        drop(net.writer.take());
        let now = Instant::now();
        assert_eq!(net.pump(now), Some(now + CLOSE_TIMEOUT));
        assert_eq!(net.client().state(), State::FinWait1);
    }

    #[test]
    fn abort_in_fin_wait_2_resets_the_peer() {
        let mut net = Net::established();
        drop(net.writer.take());
        net.step();
        assert_eq!(net.client().state(), State::FinWait2);
        drop(net.reader.take());
        net.pump(Instant::now());
        assert_eq!(net.client().state(), State::Closed);
        assert!(!net.finished(), "the RST is not sent yet");

        net.iface
            .poll(Instant::now(), &mut net.device, &mut net.sockets);
        assert!(net.finished());
        net.iface
            .poll(Instant::now(), &mut net.device, &mut net.sockets);
        assert_eq!(net.server().state(), State::Closed, "the peer saw the RST");
    }

    #[test]
    fn orphan_facing_a_closed_window_is_aborted() {
        let mut net = Net::established();
        let big = Bytes::from(vec![0u8; 200_000]);
        net.writer.as_ref().unwrap().try_send(big).unwrap();
        let start = Instant::now();
        net.step_at(start);
        drop(net.writer.take());
        drop(net.reader.take());
        net.step_at(start);
        assert_eq!(net.client().state(), State::Established, "FIN is queued");
        assert_eq!(net.pump(start), Some(start + CLOSE_TIMEOUT));

        // The peer never reads but answers every zero-window probe.
        let mut secs = 0;
        while net.client().is_active() {
            secs += 1;
            assert!(secs < 120, "orphaned socket never ended");
            net.step_at(start + smoltcp::time::Duration::from_secs(secs));
        }
        assert!(secs >= 60, "aborted only after {secs}s without progress");
        assert_eq!(net.server().state(), State::Closed, "the peer saw the RST");
    }

    #[test]
    fn slow_orphan_is_not_aborted() {
        let mut net = Net::established();
        let big = Bytes::from(vec![0u8; 200_000]);
        net.writer.as_ref().unwrap().try_send(big).unwrap();
        let start = Instant::now();
        net.step_at(start);
        drop(net.writer.take());
        drop(net.reader.take());
        for secs in 1..90 {
            let mut buf = [0u8; 1000];
            net.server().recv_slice(&mut buf).unwrap();
            net.step_at(start + smoltcp::time::Duration::from_secs(secs));
            assert!(net.client().is_active(), "aborted after {secs}s");
        }
    }

    #[test]
    fn closing_after_a_long_idle_sends_a_fin() {
        let mut net = Net::established();
        let later = Instant::now() + smoltcp::time::Duration::from_secs(120);
        net.step_at(later);
        drop(net.reader.take());
        drop(net.writer.take());
        net.pump(later);
        assert_eq!(net.client().state(), State::FinWait1);
        net.iface.poll(later, &mut net.device, &mut net.sockets);
        net.iface.poll(later, &mut net.device, &mut net.sockets);
        assert_eq!(net.server().state(), State::CloseWait, "FIN, not RST");
    }

    #[test]
    fn writes_fail_after_a_reset_with_unread_data() {
        let mut net = Net::established();
        net.server().set_nagle_enabled(false);
        net.server().send_slice(b"hello").unwrap();
        net.step();
        net.server().send_slice(b"world").unwrap();
        net.step();
        net.server().abort();
        net.step();
        assert_eq!(net.client().state(), State::Closed);
        assert!(!net.finished(), "unread data is kept for the reader");
        let writer = net.writer.take().unwrap();
        assert!(writer.try_send(Bytes::from_static(b"x")).is_err());

        let mut reader = net.reader.take().unwrap();
        assert_eq!(reader.try_recv().unwrap(), &b"hello"[..]);
        net.pump(Instant::now());
        assert_eq!(reader.try_recv().unwrap(), &b"world"[..]);
    }

    #[test]
    fn a_write_kicks_the_device_through_the_pipe() {
        use futures::FutureExt;

        let mut net = Net::established();
        while net.kick.notified().now_or_never().is_some() {}
        net.pump(Instant::now());
        let writer = net.writer.as_ref().unwrap();
        writer.try_send(Bytes::from_static(b"x")).unwrap();
        assert!(net.kick.notified().now_or_never().is_some());
    }

    /// The far end of a `VirtualIpDevice`, for a peer stack in the test.
    struct PeerDevice {
        rx: VecDeque<Bytes>,
        tx: Sender<(PortProtocol, Bytes)>,
    }

    struct PeerRx(Bytes);

    impl smoltcp::phy::RxToken for PeerRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }

    struct PeerTx(Sender<(PortProtocol, Bytes)>);

    impl smoltcp::phy::TxToken for PeerTx {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut buf = vec![0; len];
            let r = f(&mut buf);
            let _ = self.0.try_send((PortProtocol::Tcp, buf.into()));
            r
        }
    }

    impl Device for PeerDevice {
        type RxToken<'a> = PeerRx;
        type TxToken<'a> = PeerTx;

        fn receive(&mut self, _: Instant) -> Option<(PeerRx, PeerTx)> {
            let packet = self.rx.pop_front()?;
            Some((PeerRx(packet), PeerTx(self.tx.clone())))
        }

        fn transmit(&mut self, _: Instant) -> Option<PeerTx> {
            Some(PeerTx(self.tx.clone()))
        }

        fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
            let mut caps = smoltcp::phy::DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1420;
            caps
        }
    }

    enum DnsReply {
        NotDns,
        Silent,
        Answer(Vec<u8>),
        /// A reply with the wrong transaction ID first, then the real one.
        Spoofed(Vec<u8>, Vec<u8>),
    }

    /// Answers an A query with 10.0.0.1, `fail.*` with no records, and never
    /// answers `slow.*`. `spoof.*` first gets a reply with another ID pointing
    /// at 10.0.0.9.
    fn dns_reply(data: &[u8]) -> DnsReply {
        use hickory_proto::{
            op::{Message, MessageType},
            rr::{RData, Record, RecordType, rdata::A},
        };
        let Ok(mut msg) = Message::from_vec(data) else {
            return DnsReply::NotDns;
        };
        let Some(q) = msg.queries.first().cloned() else {
            return DnsReply::NotDns;
        };
        if msg.metadata.message_type != MessageType::Query {
            return DnsReply::NotDns;
        }
        let name = q.name().to_ascii();
        if name.starts_with("slow.") {
            return DnsReply::Silent;
        }
        msg.metadata.message_type = MessageType::Response;
        if q.query_type() == RecordType::A && !name.starts_with("fail.") {
            msg.add_answer(Record::from_rdata(
                q.name().clone(),
                60,
                RData::A(A::new(10, 0, 0, 1)),
            ));
        }
        let Ok(answer) = msg.to_vec() else {
            return DnsReply::NotDns;
        };
        if !name.starts_with("spoof.") {
            return DnsReply::Answer(answer);
        }
        msg.metadata.id = msg.metadata.id.wrapping_add(1);
        msg.answers.clear();
        msg.add_answer(Record::from_rdata(
            q.name().clone(),
            60,
            RData::A(A::new(10, 0, 0, 9)),
        ));
        DnsReply::Spoofed(msg.to_vec().unwrap(), answer)
    }

    /// Echoes TCP on port 80 and UDP on port 53 at 10.0.0.1, and answers DNS
    /// queries on port 53 as [`dns_reply`] says.
    async fn echo_peer(
        mut from_device: Receiver<Bytes>,
        to_device: Sender<(PortProtocol, Bytes)>,
    ) {
        let mut device = PeerDevice {
            rx: VecDeque::new(),
            tx: to_device,
        };
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            Instant::now(),
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24))
                .unwrap();
        });
        let mut sockets = SocketSet::new(Vec::new());
        let mut tcp = DeviceManager::new_client_socket();
        tcp.listen(80).unwrap();
        let tcp = sockets.add(tcp);
        let mut udp = DeviceManager::new_client_datagram();
        udp.bind(53).unwrap();
        let udp = sockets.add(udp);
        loop {
            tokio::select! {
                packet = from_device.recv() => match packet {
                    Some(packet) => device.rx.push_back(packet),
                    None => return,
                },
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
            while let Ok(packet) = from_device.try_recv() {
                device.rx.push_back(packet);
            }
            iface.poll(Instant::now(), &mut device, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(tcp);
            if socket.can_recv() {
                let data = socket.recv(|d| (d.len(), d.to_vec())).unwrap();
                socket.send_slice(&data).unwrap();
            }
            let socket = sockets.get_mut::<udp::Socket>(udp);
            while let Ok((data, meta)) = socket.recv() {
                let data = match dns_reply(data) {
                    DnsReply::NotDns => data.to_vec(),
                    DnsReply::Silent => continue,
                    DnsReply::Answer(answer) => answer,
                    DnsReply::Spoofed(forged, answer) => {
                        socket.send_slice(&forged, meta.endpoint).unwrap();
                        answer
                    }
                };
                socket.send_slice(&data, meta.endpoint).unwrap();
            }
            iface.poll(Instant::now(), &mut device, &mut sockets);
        }
    }

    #[tokio::test]
    async fn an_idle_device_parks_and_wakes_for_new_data() {
        use futures::{SinkExt, StreamExt};
        use std::sync::atomic::Ordering;
        use tokio::io::AsyncWriteExt;

        let (to_peer, from_device) = tokio::sync::mpsc::channel(1024);
        let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
        let (notifier, notified) = tokio::sync::mpsc::channel(1);
        let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
        let manager = Arc::new(DeviceManager::new(
            Ipv4Addr::new(10, 0, 0, 2),
            None,
            Arc::new(MockClashResolver::new()),
            vec![],
            notified,
        ));
        let poller = tokio::spawn({
            let manager = manager.clone();
            async move { manager.poll_sockets(device).await }
        });
        let peer = tokio::spawn(echo_peer(from_device, to_device));

        let mut tcp = manager.new_tcp_socket("10.0.0.1:80".parse().unwrap()).await;
        let mut udp = manager.new_udp_socket().await;
        let peer_udp: SocketAddr = "10.0.0.1:53".parse().unwrap();
        let wait = Duration::from_secs(2);
        let echo = async |tcp: &mut SocketPair, udp: &mut UdpPair, msg: &[u8]| {
            tcp.write_all(msg).await.unwrap();
            let mut buf = vec![0; msg.len()];
            tokio::time::timeout(wait, tcp.read_exact(&mut buf))
                .await
                .expect("tcp echo")
                .unwrap();
            assert_eq!(buf, msg);
            let packet =
                UdpPacket::new(msg.to_vec(), SocksAddr::any_ipv4(), peer_udp.into());
            udp.send(packet).await.unwrap();
            let reply = tokio::time::timeout(wait, udp.next())
                .await
                .expect("udp echo")
                .unwrap();
            assert_eq!(reply.data, msg);
        };
        echo(&mut tcp, &mut udp, b"ping").await;

        // Let delayed ACKs settle, then count passes while nothing happens.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = manager.polls.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let idle = manager.polls.load(Ordering::Relaxed) - before;
        assert!(idle < 10, "{idle} poll passes while idle");

        echo(&mut tcp, &mut udp, b"after idle").await;
        poller.abort();
        peer.abort();
    }

    #[tokio::test]
    async fn device_stops_when_the_transport_ends() {
        let (to_peer, _from_device) = tokio::sync::mpsc::channel(1024);
        let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
        let (notifier, notified) = tokio::sync::mpsc::channel(1);
        let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
        let manager = Arc::new(DeviceManager::new(
            Ipv4Addr::new(10, 0, 0, 2),
            None,
            Arc::new(MockClashResolver::new()),
            vec![],
            notified,
        ));
        let poller = tokio::spawn(async move { manager.poll_sockets(device).await });

        drop(to_device);
        tokio::time::timeout(Duration::from_secs(5), poller)
            .await
            .expect("device poller should stop")
            .unwrap();
    }

    #[test]
    fn a_full_udp_reader_drops_the_packet_and_keeps_the_socket() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let pkt = |b: u8| {
            UdpPacket::new(vec![b], SocksAddr::any_ipv4(), SocksAddr::any_ipv4())
        };
        assert!(deliver_udp(&tx, pkt(1)));
        assert!(deliver_udp(&tx, pkt(2)), "full reader keeps the socket");
        assert_eq!(rx.try_recv().unwrap().data, [1]);
        assert!(rx.try_recv().is_err(), "second packet was dropped");
        assert!(deliver_udp(&tx, pkt(3)), "delivers again once drained");
        assert_eq!(rx.try_recv().unwrap().data, [3]);
        drop(rx);
        assert!(!deliver_udp(&tx, pkt(4)), "gone reader ends the socket");
    }

    #[tokio::test]
    async fn udp_to_a_domain_resolves_through_the_tunnel_without_stalling() {
        use futures::{SinkExt, StreamExt};

        let (to_peer, from_device) = tokio::sync::mpsc::channel(1024);
        let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
        let (notifier, notified) = tokio::sync::mpsc::channel(1);
        let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
        let manager = Arc::new(DeviceManager::new(
            Ipv4Addr::new(10, 0, 0, 2),
            None,
            Arc::new(MockClashResolver::new()),
            vec!["10.0.0.1:53".parse().unwrap()],
            notified,
        ));
        let poller = tokio::spawn({
            let manager = manager.clone();
            async move { manager.poll_sockets(device).await }
        });
        let peer = tokio::spawn(echo_peer(from_device, to_device));

        let mut udp = manager.new_udp_socket().await;
        let packet = UdpPacket::new(
            b"hello".to_vec(),
            SocksAddr::any_ipv4(),
            SocksAddr::Domain("echo.test".into(), 53),
        );
        udp.send(packet).await.unwrap();
        // The lookup over the tunnel used to wait out its 5s timeout.
        let reply = tokio::time::timeout(Duration::from_secs(2), udp.next())
            .await
            .expect("udp echo via a resolved domain")
            .unwrap();
        assert_eq!(reply.data, b"hello");
        assert_eq!(
            reply.src_addr,
            SocksAddr::Ip("10.0.0.1:53".parse().unwrap())
        );
        poller.abort();
        peer.abort();
    }

    async fn tunnel_with_dns() -> (
        Arc<DeviceManager>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        tunnel(
            MockClashResolver::new(),
            vec!["10.0.0.1:53".parse().unwrap()],
        )
        .await
    }

    async fn tunnel(
        resolver: MockClashResolver,
        dns_servers: Vec<SocketAddr>,
    ) -> (
        Arc<DeviceManager>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (to_peer, from_device) = tokio::sync::mpsc::channel(1024);
        let (to_device, from_peer) = tokio::sync::mpsc::channel(1024);
        let (notifier, notified) = tokio::sync::mpsc::channel(1);
        let device = VirtualIpDevice::new(to_peer, from_peer, notifier, 1420);
        let manager = Arc::new(DeviceManager::new(
            Ipv4Addr::new(10, 0, 0, 2),
            None,
            Arc::new(resolver),
            dns_servers,
            notified,
        ));
        let poller = tokio::spawn({
            let manager = manager.clone();
            async move { manager.poll_sockets(device).await }
        });
        let peer = tokio::spawn(echo_peer(from_device, to_device));
        (manager, poller, peer)
    }

    #[tokio::test(start_paused = true)]
    async fn a_socket_dropped_mid_lookup_leaves_its_handle_successor_alone() {
        use futures::{SinkExt, StreamExt};

        let (manager, poller, peer) = tunnel_with_dns().await;
        let echo = SocksAddr::Ip("10.0.0.1:53".parse().unwrap());
        let ping = |b: &[u8]| {
            UdpPacket::new(b.to_vec(), SocksAddr::any_ipv4(), echo.clone())
        };

        let mut stale = manager.new_udp_socket().await;
        let slow = UdpPacket::new(
            b"stale".to_vec(),
            SocksAddr::any_ipv4(),
            SocksAddr::Domain("slow.test".into(), 53),
        );
        stale.send(slow).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(stale);
        // Registering a socket runs a poll pass, which removes the dropped
        // one; the next socket then reuses its handle.
        let _spacer = manager.new_udp_socket().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut fresh = manager.new_udp_socket().await;
        fresh.send(ping(b"one")).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), fresh.next())
            .await
            .expect("first echo")
            .unwrap();
        assert_eq!(reply.data, b"one");

        // Past the stale lookup's 5s timeout and its close signal.
        tokio::time::sleep(Duration::from_secs(6)).await;
        fresh.send(ping(b"two")).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), fresh.next())
            .await
            .expect("socket still open after the stale lookup ended")
            .unwrap();
        assert_eq!(reply.data, b"two");
        poller.abort();
        peer.abort();
    }

    #[tokio::test]
    async fn closing_an_unbound_socket_ends_its_reader() {
        use futures::{SinkExt, StreamExt};

        let (manager, poller, peer) = tunnel_with_dns().await;
        let mut udp = manager.new_udp_socket().await;
        let unresolvable = UdpPacket::new(
            b"x".to_vec(),
            SocksAddr::any_ipv4(),
            SocksAddr::Domain("fail.test".into(), 53),
        );
        udp.send(unresolvable).await.unwrap();
        udp.close().await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(2), udp.next())
            .await
            .expect("reader ended");
        assert!(end.is_none());
        poller.abort();
        peer.abort();
    }

    #[tokio::test]
    async fn a_dns_reply_with_another_id_is_ignored() {
        use futures::{SinkExt, StreamExt};

        let (manager, poller, peer) = tunnel_with_dns().await;
        let mut udp = manager.new_udp_socket().await;
        let packet = UdpPacket::new(
            b"hello".to_vec(),
            SocksAddr::any_ipv4(),
            SocksAddr::Domain("spoof.test".into(), 53),
        );
        udp.send(packet).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), udp.next())
            .await
            .expect("echo from the real answer, not the forged 10.0.0.9")
            .unwrap();
        assert_eq!(
            reply.src_addr,
            SocksAddr::Ip("10.0.0.1:53".parse().unwrap())
        );
        poller.abort();
        peer.abort();
    }

    #[tokio::test]
    async fn udp_to_a_domain_uses_the_local_resolver_without_tunnel_dns() {
        use futures::{SinkExt, StreamExt};

        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .withf(|host, _| host == "echo.test")
            .returning(|_, _| Ok(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))));
        let (manager, poller, peer) = tunnel(resolver, vec![]).await;
        let mut udp = manager.new_udp_socket().await;
        let packet = UdpPacket::new(
            b"local".to_vec(),
            SocksAddr::any_ipv4(),
            SocksAddr::Domain("echo.test".into(), 53),
        );
        udp.send(packet).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), udp.next())
            .await
            .expect("echo via the local resolver")
            .unwrap();
        assert_eq!(reply.data, b"local");
        poller.abort();
        peer.abort();
    }
}

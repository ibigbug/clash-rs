use crate::{
    app::{
        dns::ClashResolver,
        net::{OutboundBinding, get_interface_by_name},
        outbound::manager::ThreadSafeOutboundManager,
        router::{ArcRouter, RuleEntry},
    },
    common::io::copy_bidirectional,
    config::{
        def::RunMode,
        internal::proxy::{PROXY_DIRECT, PROXY_GLOBAL},
    },
    proxy::{
        AnyInboundDatagram, AnyOutboundHandler, OutboundHandler, ProxyStream,
        datagram::{UdpPacket, is_sink_closed},
        utils::ToCanonical,
    },
    session::{Session, SocksAddr},
};
use futures::{SinkExt, StreamExt};
// 32-bit MIPS has no native 64-bit atomics; use portable_atomic like the rest
// of the crate.
use portable_atomic::AtomicU64;
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    net::SocketAddr,
    sync::{Arc, Weak, atomic::Ordering},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, sync::RwLock, task::JoinHandle, time::Instant};
use tracing::{Instrument, debug, error, info, info_span, instrument, trace, warn};

use crate::app::dns::ThreadSafeDNSResolver;

use super::statistics_manager::Manager;

// SS2022 (AEAD-2022) MAX_PACKET_SIZE is 0xFFFF (65535 bytes). Using a relay
// buffer smaller than that forces the cipher to split every full packet into
// multiple smaller encrypted chunks, multiplying encrypt/decrypt overhead.
// Classic AEAD ciphers cap at 0x3FFF (16383 bytes) so they are unaffected.
const DEFAULT_BUFFER_SIZE: usize = 64 * 1024;

pub struct Dispatcher {
    outbound_manager: ThreadSafeOutboundManager,
    router: ArcRouter,
    resolver: ThreadSafeDNSResolver,
    mode: Arc<RwLock<RunMode>>,
    manager: Arc<Manager>,
    tcp_buffer_size: usize,
}

impl Debug for Dispatcher {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher").finish()
    }
}

impl Dispatcher {
    pub fn new(
        outbound_manager: ThreadSafeOutboundManager,
        router: ArcRouter,
        resolver: ThreadSafeDNSResolver,
        mode: RunMode,
        statistics_manager: Arc<Manager>,
        tcp_buffer_size: Option<usize>,
    ) -> Self {
        Self {
            outbound_manager,
            router,
            resolver,
            mode: Arc::new(RwLock::new(mode)),
            manager: statistics_manager,
            tcp_buffer_size: tcp_buffer_size.unwrap_or(DEFAULT_BUFFER_SIZE),
        }
    }

    pub async fn set_mode(&self, mode: RunMode) {
        info!("run mode switched to {}", mode);

        *self.mode.write().await = mode;
    }

    pub async fn get_mode(&self) -> RunMode {
        *self.mode.read().await
    }

    /// Dial a connection originating in the core using the active routing
    /// policy.
    pub(crate) async fn connect_internal(
        &self,
        mut sess: Session,
    ) -> std::io::Result<super::BoxedInstrumentedStream> {
        let (_, handler, _) = select_outbound(
            &mut sess,
            self.get_mode().await,
            &self.router,
            &self.outbound_manager,
            None,
        )
        .await
        .ok_or_else(|| {
            std::io::Error::other("no outbound for internal connection")
        })?;
        handler.connect_stream(&sess, self.resolver.clone()).await
    }

    #[instrument(skip(self, sess, lhs))]
    pub async fn dispatch_stream(&self, sess: Session, lhs: Box<dyn ProxyStream>) {
        self.dispatch_stream_to(sess, lhs, None).await;
    }

    pub(crate) async fn dispatch_stream_to(
        &self,
        mut sess: Session,
        mut lhs: Box<dyn ProxyStream>,
        proxy: Option<&str>,
    ) {
        let dest: SocksAddr =
            match reverse_lookup(&self.resolver, &sess.destination).await {
                Some(dest) => dest,
                None => {
                    warn!("failed to resolve destination {}", sess);
                    return;
                }
            };

        sess.destination = dest.clone();

        let mode = *self.mode.read().await;
        let Some((outbound_name, handler, rule)) = select_outbound(
            &mut sess,
            mode,
            &self.router,
            &self.outbound_manager,
            proxy,
        )
        .await
        else {
            return;
        };

        match handler
            .connect_stream(&sess, self.resolver.clone())
            .instrument(info_span!("connect_stream", outbound_name = outbound_name,))
            .await
        {
            Ok(mut rhs) => {
                debug!("remote connection established {}", sess);
                rhs.install_tracking(
                    self.manager.clone(),
                    sess.clone(),
                    rule.map(|r| r.matcher()),
                )
                .await;
                match copy_bidirectional(
                    lhs,
                    rhs,
                    self.tcp_buffer_size,
                    Duration::from_secs(10),
                    Duration::from_secs(10),
                )
                .instrument(info_span!(
                    "copy_bidirectional",
                    outbound_name = outbound_name,
                ))
                .await
                {
                    Ok((up, down)) => {
                        debug!(
                            "connection {} closed with {} bytes up, {} bytes down",
                            sess, up, down
                        );
                    }
                    Err(err) => match err {
                        crate::common::io::CopyBidirectionalError::LeftClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by local",
                                    sess, err
                                );
                            }
                        },
                        crate::common::io::CopyBidirectionalError::RightClosed(
                            err,
                        ) => match err.kind() {
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe => {
                                debug!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                            _ => {
                                warn!(
                                    "connection {} closed with error {} by remote",
                                    sess, err
                                );
                            }
                        },
                        crate::common::io::CopyBidirectionalError::Other(err) => {
                            match err.kind() {
                                std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe => {
                                    debug!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                                _ => {
                                    warn!(
                                        "connection {} closed with error {}",
                                        sess, err
                                    );
                                }
                            }
                        }
                    },
                }
            }
            Err(err) => {
                warn!(
                    "failed to establish remote connection {}, error: {}",
                    sess, err
                );
                if let Err(e) = lhs.shutdown().await {
                    warn!("error closing local connection {}: {}", sess, e)
                }
            }
        }
    }

    /// Dispatch a UDP packet to outbound handler
    /// returns the close sender
    #[instrument]
    #[must_use]
    pub async fn dispatch_datagram(
        &self,
        sess: Session,
        udp_inbound: AnyInboundDatagram,
    ) -> tokio::sync::oneshot::Sender<u8> {
        let forwarding = self.datagram_session(sess, udp_inbound, None);
        let (close_sender, close_receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::pin!(forwarding);
            tokio::select! {
                () = &mut forwarding => {},
                signal = close_receiver => {
                    if signal.is_err() { forwarding.await; }
                }
            }
        });
        close_sender
    }

    pub(crate) fn datagram_session(
        &self,
        sess: Session,
        udp_inbound: AnyInboundDatagram,
        proxy: Option<String>,
    ) -> impl Future<Output = ()> + Send + use<> {
        let outbound_handle_guard = TimeoutUdpSessionManager::new();

        let router = self.router.clone();
        let outbound_manager = self.outbound_manager.clone();
        let resolver = self.resolver.clone();
        let mode = self.mode.clone();
        let manager = self.manager.clone();

        #[rustfmt::skip]
        /*
         *  implement details
         *
         *  data structure:
         *    local_r, local_w: stream/sink pair
         *    remote_r, remote_w: stream/sink pair
         *    remote_receiver_r, remote_receiver_w: channel pair
         *    remote_sender, remote_forwarder: channel pair
         *
         *  data flow:
         *    => local_r => init packet => connect_datagram => remote_sender     => remote_forwarder         => remote_w
         *    => local_w                                    <= remote_receiver_r <= NAT + remote_receiver_w  <= remote_r
         *
         *  notice:
         *    the NAT is binded to the session in the dispatch_datagram function arg and the closure
         *    so we need not to add a global NAT table and do the translation
         */
        let (mut local_w, mut local_r) = udp_inbound.split();
        let (remote_receiver_w, mut remote_receiver_r) =
            tokio::sync::mpsc::channel(256);

        let reply_session = sess.clone();
        let forward = async move {
            // Routing runs once per flow; later packets reuse the decision.
            let mut routes = RouteCache::default();
            while let Some(mut packet) = local_r.next().await {
                // Canonicalize IPv4-mapped IPv6 addresses (e.g. SS2022 on a
                // dual-stack socket produces ::ffff:x.x.x.x); without this
                // new_udp_socket picks AF_INET6 with bind_addr 0.0.0.0 →
                // EINVAL.
                if let crate::session::SocksAddr::Ip(addr) = &mut packet.dst_addr {
                    *addr = addr.to_canonical();
                }
                let src_addr = packet.src_addr.clone().must_into_socket_addr();

                let mode = *mode.read().await;
                let route_key = RouteKey {
                    src_addr,
                    dst_addr: packet.dst_addr.clone(),
                    inbound_user: packet.inbound_user.clone(),
                };
                // Resolved on every packet: a fake IP can be reassigned to
                // another domain while a flow is cached.
                let Some(dest) = reverse_lookup(&resolver, &packet.dst_addr).await
                else {
                    warn!("failed to resolve destination {}", packet.dst_addr);
                    continue;
                };
                if routes.get(&route_key, mode, &dest).is_none() {
                    let route = route_udp_flow(
                        &sess,
                        &packet,
                        dest.clone(),
                        mode,
                        &router,
                        &resolver,
                        proxy.as_deref(),
                    )
                    .await;
                    routes.insert(route_key.clone(), route);
                }
                let Some(route) = routes.get(&route_key, mode, &dest) else {
                    continue;
                };

                let Some(handler) = outbound_handler(
                    &outbound_manager,
                    &route.outbound_name,
                    proxy.is_some(),
                )
                .await
                else {
                    continue;
                };
                let active_proxy =
                    if let Some(group) = handler.try_as_group_handler() {
                        group.get_active_proxy().await
                    } else {
                        None
                    };
                let key = OutboundHandleKey::new(
                    route.outbound_name.clone(),
                    src_addr,
                    route.sess.iface.as_ref(),
                );
                let handlers = UdpSessionHandlers::new(
                    &handler,
                    active_proxy.as_ref(),
                    route.sess.iface.as_ref(),
                );
                let dest = route.dest.clone();

                // Never waits on the outbound: a slow connect or a congested
                // association must not hold up other flows of this session.
                outbound_handle_guard
                    .dispatch(
                        key,
                        handlers,
                        (packet, dest),
                        |forwarder, activity| {
                            tokio::spawn(connect_udp_association(
                                handler.clone(),
                                route.sess.clone(),
                                resolver.clone(),
                                manager.clone(),
                                route.rule.map(|index| (router.clone(), index)),
                                forwarder,
                                remote_receiver_w.clone(),
                                activity,
                            ))
                        },
                    )
                    .await;
            }

            trace!("UDP session local -> remote finished for {}", sess);
        };

        let replies = async move {
            while let Some(packet) = remote_receiver_r.recv().await {
                match local_w.send(packet).await {
                    Ok(_) => {}
                    Err(err) if is_sink_closed(&err) => {
                        warn!(
                            "local udp sink closed for {}: {}",
                            reply_session, err
                        );
                        break;
                    }
                    Err(err) => {
                        error!("failed to send packet to local: {}", err);
                    }
                }
            }
            trace!("UDP session remote -> local finished for {}", reply_session);
        };
        async move {
            tokio::join!(forward, replies);
        }
    }
}

async fn select_outbound<'a>(
    sess: &mut Session,
    mode: RunMode,
    router: &'a ArcRouter,
    mgr: &ThreadSafeOutboundManager,
    proxy: Option<&str>,
) -> Option<(String, AnyOutboundHandler, Option<&'a RuleEntry>)> {
    let (outbound_name, rule) = route_session(sess, mode, router, proxy).await;
    let handler = outbound_handler(mgr, &outbound_name, proxy.is_some()).await?;
    Some((outbound_name, handler, rule))
}

/// Picks the outbound name (and matching rule) for `sess`, applying the
/// rule's interface binding.
async fn route_session<'a>(
    sess: &mut Session,
    mode: RunMode,
    router: &'a ArcRouter,
    proxy: Option<&str>,
) -> (String, Option<&'a RuleEntry>) {
    let (outbound_name, rule) = match (proxy, mode) {
        (Some(name), _) => (name, None),
        (None, RunMode::Global) => (PROXY_GLOBAL, None),
        (None, RunMode::Rule) => router.match_route(sess).await,
        (None, RunMode::Direct) => (PROXY_DIRECT, None),
    };

    if let Some(interface) = rule.and_then(|rule| rule.interface()) {
        match get_interface_by_name(interface) {
            Some(iface) => sess.iface = Some(OutboundBinding::Fixed(iface)),
            None => warn!(
                "rule-selected interface `{}` was not found; using the default \
                 interface",
                interface
            ),
        }
    }
    let outbound_name = outbound_name.to_string();

    debug!("dispatching {} to {}[{}]", sess, outbound_name, mode);

    (outbound_name, rule)
}

/// Looks up the handler for `outbound_name`; an unknown name falls back to
/// DIRECT unless it is a tunnel's fixed proxy.
async fn outbound_handler(
    mgr: &ThreadSafeOutboundManager,
    outbound_name: &str,
    tunnel: bool,
) -> Option<AnyOutboundHandler> {
    match mgr.get_outbound(outbound_name).await {
        Some(h) => Some(h),
        None if tunnel => {
            warn!("tunnel proxy {outbound_name} is unavailable");
            None
        }
        None => {
            debug!("unknown rule: {}, fallback to direct", outbound_name);
            mgr.get_outbound(PROXY_DIRECT).await
        }
    }
}

/// Builds the session for a new UDP flow and routes it. `dest` is the
/// packet's logical destination (fake IPs reversed to their domain).
async fn route_udp_flow(
    base: &Session,
    packet: &UdpPacket,
    dest: SocksAddr,
    mode: RunMode,
    router: &ArcRouter,
    resolver: &ThreadSafeDNSResolver,
    proxy: Option<&str>,
) -> CachedRoute {
    let mut sess = base.clone();
    if let crate::session::SocksAddr::Ip(addr) = &packet.dst_addr {
        sess.resolved_ip = Some(addr.ip());
    }

    // IP rules must not match a fake IP: fake IPv6 ranges usually
    // sit inside the fc00::/7 block that LAN rules cover.
    if dest.is_domain() && resolver.fake_ip_enabled() {
        sess.resolved_ip = None;
    }

    // Canonicalize IPv4-mapped IPv6 source addresses (e.g. a
    // client connecting via IPv4 on a dual-stack inbound socket
    // appears as ::ffff:x.x.x.x).  Without canonicalization,
    // direct/mod.rs sees sess.source.is_ipv4() == false and picks
    // bind_addr=:: while family_hint picks AF_INET for the
    // destination — binding an AF_INET socket to [::]:0 fails with
    // EAFNOSUPPORT (os error 97), silently dropping all UDP
    // replies.
    sess.source = packet
        .src_addr
        .clone()
        .must_into_socket_addr()
        .to_canonical();
    sess.destination = dest.clone();
    sess.inbound_user = packet.inbound_user.clone();

    let (outbound_name, rule) = route_session(&mut sess, mode, router, proxy).await;
    let rule = rule.and_then(|rule| router.rule_index(rule));
    CachedRoute {
        mode,
        outbound_name,
        dest,
        sess,
        rule,
        created: Instant::now(),
    }
}

/// Connects a new UDP association and relays it until it ends. Runs in its
/// own task so the connect never delays other flows.
#[allow(clippy::too_many_arguments)]
async fn connect_udp_association(
    handler: AnyOutboundHandler,
    sess: Session,
    resolver: ThreadSafeDNSResolver,
    manager: Arc<Manager>,
    rule: Option<(ArcRouter, usize)>,
    forwarder: PacketReceiver,
    replies: tokio::sync::mpsc::Sender<UdpPacket>,
    activity: Activity,
) {
    debug!("building {} outbound datagram connecting", sess);
    let mut outbound_datagram = match handler.connect_datagram(&sess, resolver).await
    {
        Ok(v) => v,
        Err(err) => {
            error!("failed to connect outbound: {}", err);
            return;
        }
    };
    debug!("{} outbound datagram connected", sess);

    let rule = rule
        .as_ref()
        .and_then(|(router, index)| router.rule_at(*index));
    outbound_datagram
        .install_tracking(manager, sess.clone(), rule.map(|r| r.matcher()))
        .await;

    let (remote_w, remote_r) = outbound_datagram.split();
    relay_udp_session(remote_w, remote_r, forwarder, replies, sess, activity).await;
}

// helper function to resolve the destination address
// if the destination is an IP address, check if it's a fake IP
// or look for cached IP
// if the destination is a domain name, don't resolve

/// Per-session relay task: owns orig_map and all dst_addr substitution logic.
/// The local -> remote arm rewrites dst_addr to the logical destination (from
/// reverse_lookup) and saves the original for src_addr restoration. Returns
/// when the outbound stream ends, the session's forwarder is closed, or the
/// outbound sink can never send again.
async fn relay_udp_session<W, R>(
    mut remote_w: W,
    mut remote_r: R,
    mut remote_forwarder: PacketReceiver,
    remote_receiver_w: tokio::sync::mpsc::Sender<UdpPacket>,
    sess: Session,
    activity: Activity,
) where
    W: futures::Sink<UdpPacket, Error = std::io::Error> + Unpin + Send + 'static,
    R: futures::Stream<Item = UdpPacket> + Unpin,
{
    // Bound the reverse-mapping table to prevent unbounded memory growth on
    // long-lived sessions with many dests.
    const ORIG_MAP_MAX: usize = 256;
    let mut orig_map: HashMap<SocksAddr, SocksAddr> = HashMap::new();
    // Best-effort fallback for proxy outbounds that do not echo dst_addr as
    // src_addr in responses (e.g. Shadowsocks returns the real upstream IP).
    let mut last_orig_addr: Option<SocksAddr> = None;
    loop {
        tokio::select! {
            // local -> remote
            pkt = remote_forwarder.recv() => {
                let Some((mut packet, dest)) = pkt else { break };
                activity.touch();
                let orig = packet.dst_addr.clone();
                packet.dst_addr = dest;
                if orig != packet.dst_addr {
                    if orig_map.len() >= ORIG_MAP_MAX
                        && let Some(k) =
                            orig_map.keys().next().cloned()
                    {
                        orig_map.remove(&k);
                    }
                    orig_map.insert(packet.dst_addr.clone(), orig.clone());
                }
                last_orig_addr = Some(orig);
                match remote_w.send(packet).await {
                    Ok(_) => {}
                    // The outbound can never send
                    // again: end the session so the
                    // next packet reconnects instead
                    // of failing here until the NAT
                    // entry times out.
                    Err(err) if is_sink_closed(&err) => {
                        warn!(
                            "outbound udp sink closed, \
                             ending session {sess}: {err}"
                        );
                        break;
                    }
                    Err(err) => {
                        warn!(
                            "failed to send packet to \
                             remote: {err:?}"
                        );
                    }
                }
            }
            // remote -> local
            pkt = remote_r.next() => {
                let Some(mut packet) = pkt else { break };
                // Replies keep the association alive too: a flow that only
                // receives (server push, a download over QUIC) is not idle.
                activity.touch();
                if let Some(orig) =
                    orig_map.get(&packet.src_addr).cloned()
                {
                    packet.src_addr = orig;
                } else if !orig_map.is_empty() {
                    // Proxy didn't echo dst_addr as src —
                    // best-effort for single-dest flows.
                    if let Some(ref fallback) = last_orig_addr {
                        packet.src_addr = fallback.clone();
                    }
                }
                packet.dst_addr = sess.source.into();
                trace!(
                    "UDP NAT for packet: {:?}, session: {}",
                    packet, sess
                );
                // The receiver only goes away with the inbound session,
                // so a failed send is final.
                if let Err(err) = remote_receiver_w.send(packet).await {
                    warn!("inbound udp session gone, ending {sess}: {err}");
                    break;
                }
            }
        }
    }
    // Close the sender side first, so the next packet for this flow sees the
    // session as dead and reconnects at once.
    drop(remote_forwarder);
    // Best effort: let stream-based outbounds send FIN / close_notify instead
    // of just dropping the connection. Detached, because the reconnect aborts
    // this task (and would cancel the close with it).
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), remote_w.close()).await;
    });
}

async fn reverse_lookup(
    resolver: &Arc<dyn ClashResolver>,
    dst: &SocksAddr,
) -> Option<SocksAddr> {
    let dst = match dst {
        crate::session::SocksAddr::Ip(socket_addr) => {
            if resolver.fake_ip_enabled() {
                let ip = socket_addr.ip();
                if resolver.is_fake_ip(ip).await {
                    trace!("looking up fake ip: {}", socket_addr.ip());
                    let host = resolver.reverse_lookup(ip).await;
                    match host {
                        Some(host) => match (host, socket_addr.port()).try_into() {
                            Ok(d) => d,
                            Err(e) => {
                                error!("invalid domain from reverse lookup: {e}");
                                return None;
                            }
                        },
                        None => {
                            error!("failed to reverse lookup fake ip: {}", ip);
                            return None;
                        }
                    }
                } else {
                    (*socket_addr).into()
                }
            } else {
                trace!("looking up resolve cache ip: {}", socket_addr.ip());
                match resolver.cached_for(socket_addr.ip()).await {
                    Some(resolved) => {
                        match (resolved, socket_addr.port()).try_into() {
                            Ok(d) => d,
                            Err(e) => {
                                error!("invalid domain from resolver cache: {e}");
                                return None;
                            }
                        }
                    }
                    _ => (*socket_addr).into(),
                }
            }
        }
        crate::session::SocksAddr::Domain(host, port) => {
            match (host.to_owned(), *port).try_into() {
                Ok(d) => d,
                Err(e) => {
                    error!("invalid domain in SocksAddr: {e}");
                    return None;
                }
            }
        }
    };
    Some(dst)
}

/// How long a UDP association may go without a packet in either direction
/// before it is closed. Matches mihomo's UDP NAT timeout; QUIC and other UDP
/// protocols commonly keep alive at 15-30 s, so anything near that range
/// tears down idle-but-live flows.
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
/// How often idle associations are swept.
const UDP_SESSION_SWEEP: Duration = Duration::from_secs(10);
/// Packets queued per association, including while it is still connecting.
/// A full queue drops the packet rather than wait for the outbound.
const UDP_SESSION_QUEUE: usize = 256;
/// Routing decisions cached per inbound session.
const ROUTE_CACHE_MAX: usize = 1024;
/// How long a routing decision is reused, counted from when it was made.
/// Use does not extend it, so rule-provider updates, recovered DNS lookups and
/// interfaces that come up later take effect within this window.
const ROUTE_CACHE_TTL: Duration = Duration::from_secs(10);

type OutboundPacketSender = tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>;
type PacketReceiver = tokio::sync::mpsc::Receiver<(UdpPacket, SocksAddr)>;

/// Last time a packet crossed an association, in either direction. Shared
/// between the relay task, which records it, and the idle sweeper.
#[derive(Clone)]
struct Activity {
    since: Instant,
    last_ms: Arc<AtomicU64>,
}

impl Activity {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            last_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        // Read the clock first: a `touch` after it can only shorten the
        // result, never inflate it.
        let now = self.since.elapsed();
        let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
        now.saturating_sub(last)
    }
}

/// Identifies a UDP flow within an inbound session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RouteKey {
    src_addr: SocketAddr,
    dst_addr: SocksAddr,
    inbound_user: Option<String>,
}

/// Routing decision for a flow. `sess` is only used to connect a new
/// association.
struct CachedRoute {
    mode: RunMode,
    outbound_name: String,
    /// Logical destination (fake IPs reversed to their domain).
    dest: SocksAddr,
    sess: Session,
    /// Index of the matched rule in the router.
    rule: Option<usize>,
    created: Instant,
}

impl CachedRoute {
    fn expired(&self) -> bool {
        self.created.elapsed() >= ROUTE_CACHE_TTL
    }
}

/// Per-session cache of routing decisions, so the rule pipeline (and its DNS
/// lookups) runs at most once per flow every `ROUTE_CACHE_TTL` rather than
/// once per packet. An entry is dropped when it expires, on a run-mode change,
/// and when the flow's destination now resolves differently (a reassigned
/// fake IP).
#[derive(Default)]
struct RouteCache(HashMap<RouteKey, CachedRoute>);

impl RouteCache {
    fn get(
        &self,
        key: &RouteKey,
        mode: RunMode,
        dest: &SocksAddr,
    ) -> Option<&CachedRoute> {
        self.0
            .get(key)
            .filter(|r| r.mode == mode && r.dest == *dest && !r.expired())
    }

    fn insert(&mut self, key: RouteKey, route: CachedRoute) {
        if self.0.len() >= ROUTE_CACHE_MAX && !self.0.contains_key(&key) {
            self.0.retain(|_, r| !r.expired());
            if self.0.len() >= ROUTE_CACHE_MAX {
                self.0.clear();
            }
        }
        self.0.insert(key, route);
    }
}

struct TimeoutUdpSessionManager {
    map: Arc<RwLock<OutboundHandleMap>>,

    cleaner: Option<JoinHandle<()>>,
}

impl Drop for TimeoutUdpSessionManager {
    fn drop(&mut self) {
        trace!("dropping timeout udp session manager");
        if let Some(x) = self.cleaner.take() {
            x.abort()
        }
    }
}

impl TimeoutUdpSessionManager {
    fn new() -> Self {
        let map = Arc::new(RwLock::new(OutboundHandleMap::new()));

        let map_cloned = map.clone();

        let cleaner = tokio::spawn(async move {
            trace!("timeout udp session cleaner scanning");
            let mut interval = tokio::time::interval(UDP_SESSION_SWEEP);

            loop {
                interval.tick().await;
                trace!("timeout udp session cleaner ticking");

                let mut g = map_cloned.write().await;
                let mut alived = 0;
                let mut expired = 0;
                g.0.retain(|k, val| {
                    let alive = val.activity.idle() < UDP_SESSION_TIMEOUT;
                    if !alive {
                        expired += 1;
                        trace!("udp session expired: {:?}", k);
                        val.rw_handle.abort();
                    } else {
                        alived += 1;
                    }
                    alive
                });
                trace!(
                    "timeout udp session cleaner finished, alived: {}, expired: {}",
                    alived, expired
                );
            }
        });

        Self {
            map,

            cleaner: Some(cleaner),
        }
    }

    /// Queues `item` on the association for `key`, starting one with `start`
    /// when there is none. Never waits for the outbound: `start` must spawn
    /// the connect, packets queue while it runs, and a full queue drops the
    /// packet.
    async fn dispatch(
        &self,
        key: OutboundHandleKey,
        handlers: UdpSessionHandlers,
        item: (UdpPacket, SocksAddr),
        start: impl FnOnce(PacketReceiver, Activity) -> JoinHandle<()>,
    ) {
        let sender = {
            let mut map = self.map.write().await;
            match map.get_outbound_sender_mut(&key, &handlers) {
                Some(sender) => sender,
                None => {
                    let (sender, forwarder) =
                        tokio::sync::mpsc::channel(UDP_SESSION_QUEUE);
                    let activity = Activity::new();
                    let rw_handle = start(forwarder, activity.clone());
                    trace!("starting outbound udp session {key:?}");
                    map.insert(key, handlers, rw_handle, sender.clone(), activity);
                    sender
                }
            }
        };
        match sender.try_send(item) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                debug!("outbound udp session queue full, dropping packet");
            }
            // The association ended after the lookup; the next packet
            // reconnects.
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                debug!("outbound udp session closed, dropping packet");
            }
        }
    }
}

/// Key identifying a unique UDP NAT session.
/// Destinations share a full-cone socket when their outbound and binding agree.
#[derive(Debug, PartialEq, Eq, Hash)]
struct OutboundHandleKey {
    outbound_name: String,
    src_addr: SocketAddr,
    #[cfg(windows)]
    binding: Option<UdpBinding>,
}

impl OutboundHandleKey {
    fn new(
        outbound_name: String,
        src_addr: SocketAddr,
        _iface: Option<&OutboundBinding>,
    ) -> Self {
        Self {
            outbound_name,
            src_addr,
            #[cfg(windows)]
            binding: _iface.map(|binding| match binding {
                OutboundBinding::Fixed(iface) => UdpBinding::Fixed(iface.index),
                OutboundBinding::FollowDefaultRoute(_) => {
                    UdpBinding::FollowDefaultRoute
                }
            }),
        }
    }
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq, Hash)]
enum UdpBinding {
    Fixed(u32),
    FollowDefaultRoute,
}

// A provider refresh can replace an outbound or a group's active member under
// the same name. Weak references identify those instances without keeping them
// alive.
struct UdpSessionHandlers {
    outbound: Weak<dyn OutboundHandler>,
    active_proxy: Option<Weak<dyn OutboundHandler>>,
    #[cfg(windows)]
    route_generations: Option<[u64; 2]>,
}

impl UdpSessionHandlers {
    fn new(
        outbound: &AnyOutboundHandler,
        active_proxy: Option<&AnyOutboundHandler>,
        _iface: Option<&OutboundBinding>,
    ) -> Self {
        Self {
            outbound: Arc::downgrade(outbound),
            active_proxy: active_proxy.map(Arc::downgrade),
            #[cfg(windows)]
            route_generations: match _iface {
                Some(OutboundBinding::FollowDefaultRoute(rx)) => {
                    Some(rx.borrow().generations)
                }
                _ => None,
            },
        }
    }

    fn matches(&self, other: &Self) -> bool {
        #[cfg(windows)]
        if self.route_generations != other.route_generations {
            return false;
        }
        self.outbound.ptr_eq(&other.outbound)
            && match (&self.active_proxy, &other.active_proxy) {
                (Some(a), Some(b)) => a.ptr_eq(b),
                (None, None) => true,
                _ => false,
            }
    }
}

struct OutboundHandleVal {
    handlers: UdpSessionHandlers,
    /// Connects, then handles both local→remote and remote→local; owns
    /// orig_map.
    rw_handle: JoinHandle<()>,
    sender: OutboundPacketSender,
    activity: Activity,
}

struct OutboundHandleMap(HashMap<OutboundHandleKey, OutboundHandleVal>);

impl OutboundHandleMap {
    fn new() -> Self {
        Self(HashMap::new())
    }

    fn insert(
        &mut self,
        key: OutboundHandleKey,
        handlers: UdpSessionHandlers,
        rw_handle: JoinHandle<()>,
        sender: OutboundPacketSender,
        activity: Activity,
    ) {
        self.0.insert(
            key,
            OutboundHandleVal {
                handlers,
                rw_handle,
                sender,
                activity,
            },
        );
    }

    fn get_outbound_sender_mut(
        &mut self,
        key: &OutboundHandleKey,
        handlers: &UdpSessionHandlers,
    ) -> Option<OutboundPacketSender> {
        let val = self.0.get_mut(key)?;
        if !val.sender.is_closed() && val.handlers.matches(handlers) {
            return Some(val.sender.clone());
        }
        trace!("evicting stale outbound udp session {key:?}");
        val.rw_handle.abort();
        self.0.remove(key);
        None
    }
}

impl Drop for OutboundHandleMap {
    fn drop(&mut self) {
        trace!(
            "dropping inner outbound handle map that has {} sessions",
            self.0.len()
        );
        for (_, val) in self.0.drain() {
            val.rw_handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    fn udp_key() -> OutboundHandleKey {
        OutboundHandleKey::new("proxy".to_owned(), src(), None)
    }

    fn outbound(name: &str) -> AnyOutboundHandler {
        Arc::new(crate::proxy::direct::Handler::new(name))
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn udp_associations_respect_rule_interface_overrides() {
        let handler = outbound("DIRECT");
        let fixed = |index| {
            OutboundBinding::Fixed(crate::app::net::OutboundInterface {
                index,
                ..Default::default()
            })
        };
        let (routes, rx) = tokio::sync::watch::channel(Arc::new(
            crate::app::net::DefaultRoutes::default(),
        ));
        let auto = OutboundBinding::FollowDefaultRoute(rx);
        let a = fixed(6);
        let b = fixed(10);
        let policies = [Some(&a), Some(&b), Some(&auto), None];
        let key = |iface| OutboundHandleKey::new("DIRECT".to_owned(), src(), iface);
        let handlers = |iface| UdpSessionHandlers::new(&handler, None, iface);
        let mut map = OutboundHandleMap::new();
        let mut receivers = Vec::new();
        for iface in policies {
            assert!(
                map.get_outbound_sender_mut(&key(iface), &handlers(iface))
                    .is_none()
            );
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            map.insert(
                key(iface),
                handlers(iface),
                tokio::spawn(std::future::pending()),
                tx,
                Activity::new(),
            );
            receivers.push(rx);
        }
        for (iface, rx) in policies.into_iter().zip(&mut receivers) {
            let sender = map
                .get_outbound_sender_mut(&key(iface), &handlers(iface))
                .unwrap();
            sender.try_send(packet()).unwrap();
            assert!(rx.try_recv().is_ok());
        }

        routes.send_modify(|snapshot| {
            *snapshot = Arc::new(crate::app::net::DefaultRoutes {
                generations: [1, 0],
                ..Default::default()
            });
        });
        assert!(
            map.get_outbound_sender_mut(&key(Some(&auto)), &handlers(Some(&auto)))
                .is_none()
        );
        for iface in [Some(&a), Some(&b), None] {
            assert!(
                map.get_outbound_sender_mut(&key(iface), &handlers(iface))
                    .is_some()
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "changes the default route; run in an IPv4-only Windows guest"]
    async fn direct_udp_refreshes_after_ipv6_appears() -> std::io::Result<()> {
        use crate::app::net::DefaultRoutes;
        let mut rx = DefaultRoutes::watch(Default::default())?;
        let auto = OutboundBinding::FollowDefaultRoute(rx.clone());
        let initial = rx.borrow().clone();
        let v4 = initial.ipv4.as_ref().unwrap();
        assert!(initial.ipv6.is_none());
        let handler = outbound("DIRECT");
        let route = || UdpSessionHandlers::new(&handler, None, Some(&auto));
        let socket_addr = || {
            crate::proxy::utils::new_dual_stack_udp_socket(Some(&auto), None)?
                .local_addr()
        };
        let before = route();
        assert!(socket_addr()?.is_ipv4());
        let added = crate::app::net::temporary_ipv6_default_route(v4.index);
        drop(
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                rx.wait_for(|routes| routes.ipv6.is_some()),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        let dual_stack = route();
        assert!(socket_addr()?.is_ipv6());
        assert!(
            !before.matches(&dual_stack),
            "cached UDP sender survived a default route change"
        );
        drop(added);
        drop(
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                rx.wait_for(|routes| routes.ipv6.is_none()),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        let after = route();
        assert!(socket_addr()?.is_ipv4());
        assert!(!dual_stack.matches(&after));
        assert!(!before.matches(&after));
        Ok(())
    }

    #[tokio::test]
    async fn closed_udp_session_is_evicted_for_reconnect() {
        let mut map = OutboundHandleMap::new();
        let (tx, rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let handle = tokio::spawn(async {});
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(&handler, None, None);
        map.insert(udp_key(), route(), handle, tx, Activity::new());

        // Receiver alive: the cached sender is reused.
        assert!(map.get_outbound_sender_mut(&udp_key(), &route()).is_some());

        // Receiver dropped (its rw_handle ended): the entry is evicted so the
        // caller rebuilds the association instead of writing to a dead channel.
        drop(rx);
        assert!(map.get_outbound_sender_mut(&udp_key(), &route()).is_none());
        // The entry is removed, not merely skipped.
        assert!(map.0.is_empty());
    }

    #[tokio::test]
    async fn live_udp_session_tracks_the_active_group_member() {
        let mut map = OutboundHandleMap::new();
        let (tx, _rx) = tokio::sync::mpsc::channel::<(UdpPacket, SocksAddr)>(4);
        let handle = tokio::spawn(async {});
        let group = outbound("group");
        let member = outbound("proxy");
        let route = |member: &AnyOutboundHandler| {
            UdpSessionHandlers::new(&group, Some(member), None)
        };
        map.insert(udp_key(), route(&member), handle, tx, Activity::new());

        assert!(
            map.get_outbound_sender_mut(&udp_key(), &route(&member))
                .is_some()
        );
        let replacement = outbound("proxy");
        assert!(
            map.get_outbound_sender_mut(&udp_key(), &route(&replacement))
                .is_none()
        );
        assert!(map.0.is_empty());
    }

    /// Sink that fails every send with `err` and counts close calls.
    struct FailingSink {
        closed_marker: bool,
        sends: usize,
        closes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl futures::Sink<UdpPacket> for FailingSink {
        type Error = std::io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            mut self: std::pin::Pin<&mut Self>,
            _: UdpPacket,
        ) -> std::io::Result<()> {
            self.sends += 1;
            let kind = std::io::ErrorKind::ConnectionReset;
            Err(if self.closed_marker {
                crate::proxy::datagram::sink_closed(kind, "stream reset")
            } else {
                std::io::Error::new(kind, "transient")
            })
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.closes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn packet() -> (UdpPacket, SocksAddr) {
        let dst: SocksAddr = "1.1.1.1:53".parse().unwrap();
        (
            UdpPacket::new(b"q".to_vec(), src().into(), dst.clone()),
            dst,
        )
    }

    fn spawn_relay(
        closed_marker: bool,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::Sender<(UdpPacket, SocksAddr)>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = FailingSink {
            closed_marker,
            sends: 0,
            closes: closes.clone(),
        };
        let (fwd_tx, fwd_rx) = tokio::sync::mpsc::channel(4);
        let (local_tx, _local_rx) = tokio::sync::mpsc::channel(4);
        let sess = Session {
            source: src(),
            ..Default::default()
        };
        let handle = tokio::spawn(relay_udp_session(
            sink,
            futures::stream::pending::<UdpPacket>(),
            fwd_rx,
            local_tx,
            sess,
            Activity::new(),
        ));
        (handle, fwd_tx, closes)
    }

    /// A sink that can never send again ends the session, so the next packet
    /// for the flow reconnects instead of failing until the NAT entry times
    /// out.
    #[tokio::test]
    async fn dead_outbound_sink_ends_udp_session() {
        let (handle, fwd_tx, closes) = spawn_relay(true);
        fwd_tx.send(packet()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("session must end once the outbound sink is dead")
            .unwrap();
        assert!(
            fwd_tx.is_closed(),
            "dispatcher must see the session as dead"
        );
        // The close runs detached; give it a moment.
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while closes.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("outbound sink closed after the session ended");
        assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Other send errors may be transient (one unreachable destination on a
    /// UDP socket); they must not tear the session down.
    #[tokio::test]
    async fn transient_send_error_keeps_udp_session() {
        let (handle, fwd_tx, _closes) = spawn_relay(false);
        fwd_tx.send(packet()).await.unwrap();
        fwd_tx.send(packet()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!handle.is_finished(), "transient error ended the session");
        assert!(!fwd_tx.is_closed());
        handle.abort();
    }

    /// Replies count as activity: a flow where only the server talks (push,
    /// a download over QUIC) must outlive the idle timeout.
    #[tokio::test(start_paused = true)]
    async fn reply_only_udp_session_stays_alive() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(&handler, None, None);
        let (mut reply_tx, reply_rx) = futures::channel::mpsc::channel(8);
        let (local_tx, mut local_rx) = tokio::sync::mpsc::channel(8);
        let sess = Session {
            source: src(),
            ..Default::default()
        };
        mgr.dispatch(udp_key(), route(), packet(), |forwarder, activity| {
            let sink = futures::sink::drain().sink_map_err(
                |e: std::convert::Infallible| -> std::io::Error { match e {} },
            );
            tokio::spawn(relay_udp_session(
                sink, reply_rx, forwarder, local_tx, sess, activity,
            ))
        })
        .await;

        for _ in 0..10 {
            tokio::time::sleep(UDP_SESSION_TIMEOUT / 3).await;
            reply_tx.send(packet().0).await.unwrap();
            local_rx.recv().await.expect("reply relayed");
        }

        let map = mgr.map.read().await;
        let val = map.0.get(&udp_key()).expect("reply-only session expired");
        assert!(!val.rw_handle.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_udp_session_expires() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        mgr.dispatch(
            udp_key(),
            UdpSessionHandlers::new(&handler, None, None),
            packet(),
            |forwarder, _| {
                tokio::spawn(async move {
                    let _forwarder = forwarder;
                    std::future::pending::<()>().await
                })
            },
        )
        .await;

        tokio::time::sleep(UDP_SESSION_TIMEOUT + UDP_SESSION_SWEEP * 2).await;
        assert!(mgr.map.read().await.0.is_empty());
    }

    /// A connect that hangs must not hold up packets for other flows, and
    /// packets for the hanging flow are queued (then dropped), not waited on.
    #[tokio::test]
    async fn pending_udp_connect_does_not_block_other_flows() {
        let mgr = TimeoutUdpSessionManager::new();
        let handler = outbound("proxy");
        let route = || UdpSessionHandlers::new(&handler, None, None);
        let slow_key = || OutboundHandleKey::new("slow".to_owned(), src(), None);

        for _ in 0..UDP_SESSION_QUEUE * 2 {
            tokio::time::timeout(
                Duration::from_secs(1),
                mgr.dispatch(slow_key(), route(), packet(), |forwarder, _| {
                    tokio::spawn(async move {
                        let _forwarder = forwarder;
                        std::future::pending::<()>().await
                    })
                }),
            )
            .await
            .expect("dispatch waited on a pending connect");
        }

        let (got_tx, mut got_rx) = tokio::sync::mpsc::channel(1);
        mgr.dispatch(udp_key(), route(), packet(), |mut forwarder, _| {
            tokio::spawn(async move {
                if let Some(p) = forwarder.recv().await {
                    let _ = got_tx.send(p).await;
                }
            })
        })
        .await;
        tokio::time::timeout(Duration::from_secs(1), got_rx.recv())
            .await
            .expect("other flow stalled behind the pending connect")
            .expect("packet delivered");
    }

    fn cached_route(mode: RunMode) -> CachedRoute {
        CachedRoute {
            mode,
            outbound_name: "proxy".to_owned(),
            dest: packet().1,
            sess: Session::default(),
            rule: None,
            created: Instant::now(),
        }
    }

    fn route_key(port: u16) -> RouteKey {
        RouteKey {
            src_addr: src(),
            dst_addr: SocketAddr::new([1, 1, 1, 1].into(), port).into(),
            inbound_user: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn route_cache_expires_on_ttl_mode_or_destination_change() {
        let dest = packet().1;
        let other: SocksAddr = SocketAddr::new([2, 2, 2, 2].into(), 53).into();
        let mut cache = RouteCache::default();
        cache.insert(route_key(53), cached_route(RunMode::Rule));
        assert!(cache.get(&route_key(53), RunMode::Rule, &dest).is_some());
        assert!(cache.get(&route_key(53), RunMode::Global, &dest).is_none());
        assert!(cache.get(&route_key(54), RunMode::Rule, &dest).is_none());
        // A fake IP now owned by another domain must be routed again.
        assert!(cache.get(&route_key(53), RunMode::Rule, &other).is_none());

        // Use does not extend the entry.
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
        assert!(cache.get(&route_key(53), RunMode::Rule, &dest).is_some());
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
        assert!(cache.get(&route_key(53), RunMode::Rule, &dest).is_none());

        for port in 0..(ROUTE_CACHE_MAX as u16 + 10) {
            cache.insert(route_key(port), cached_route(RunMode::Rule));
        }
        assert!(cache.0.len() <= ROUTE_CACHE_MAX);
    }
}

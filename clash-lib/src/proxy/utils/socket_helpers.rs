use super::platform::must_bind_socket_on_interface;
use crate::app::net::{OutboundInterface, SocketMark};

use futures::{StreamExt, io, stream::FuturesUnordered};
use socket2::TcpKeepalive;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};
use tracing::{debug, error, instrument, trace};

/// Host callback invoked on newly created outbound socket file descriptors so
/// mobile VPN services (OpenHarmony `VpnExtensionAbility`, Android
/// `VpnService`, etc.) can mark outbound sockets to bypass the TUN interface.
///
/// Returning `false` rejects the socket (for example, when the host reports fd
/// exhaustion), causing the connection attempt to fail immediately.
pub type SocketProtectHook = fn(i32) -> bool;

static SOCKET_PROTECT_HOOK: std::sync::RwLock<Option<SocketProtectHook>> =
    std::sync::RwLock::new(None);

pub fn set_socket_protect_hook(hook: Option<SocketProtectHook>) {
    match SOCKET_PROTECT_HOOK.write() {
        Ok(mut guard) => *guard = hook,
        Err(poisoned) => *poisoned.into_inner() = hook,
    }
}

#[cfg(any(unix, test))]
fn run_socket_protect_hook(fd: i32) -> std::io::Result<()> {
    let hook = match SOCKET_PROTECT_HOOK.read() {
        Ok(guard) => *guard,
        Err(poisoned) => *poisoned.into_inner(),
    };
    match hook {
        Some(hook) if !hook(fd) => Err(std::io::Error::other(
            "outbound socket rejected by host protect hook",
        )),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn protect_socket(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    run_socket_protect_hook(socket.as_raw_fd())
}

#[cfg(not(unix))]
fn protect_socket(_socket: &socket2::Socket) -> std::io::Result<()> {
    Ok(())
}

pub fn apply_tcp_options(s: &TcpStream) -> std::io::Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        let sock_ref = socket2::SockRef::from(s);
        sock_ref.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(10))
                .with_interval(Duration::from_secs(1))
                .with_retries(3),
        )?;
    }
    #[cfg(target_os = "windows")]
    {
        let sock_ref = socket2::SockRef::from(s);
        sock_ref.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(10))
                .with_interval(Duration::from_secs(1)),
        )?;
    }
    // Disable Nagle's algorithm so that small writes (e.g. HTTP response
    // headers arriving from the proxy side) are forwarded to the client
    // immediately without waiting for a full TCP segment.
    s.set_nodelay(true)
}

const OUTBOUND_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const OUTBOUND_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "windows"))]
const OUTBOUND_TCP_KEEPALIVE_RETRIES: u32 = 6;

fn outbound_tcp_keepalive() -> TcpKeepalive {
    let keepalive = TcpKeepalive::new()
        .with_time(OUTBOUND_TCP_KEEPALIVE_IDLE)
        .with_interval(OUTBOUND_TCP_KEEPALIVE_INTERVAL);
    #[cfg(not(target_os = "windows"))]
    let keepalive = keepalive.with_retries(OUTBOUND_TCP_KEEPALIVE_RETRIES);
    keepalive
}

/// Only Linux routes by socket marks.
fn mark_value(so_mark: Option<SocketMark>) -> Option<u32> {
    #[cfg(target_os = "linux")]
    return so_mark.map(u32::from);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = so_mark;
        None
    }
}

/// The interface a socket sending to `dst` must be bound to, if any.
///
/// A detected interface only keeps our traffic out of the TUN: it is bound
/// only where the TUN would capture `dst`, so destinations routed elsewhere
/// (LAN, other VPNs) keep their route. Android routes for us, and loopback
/// is unreachable through a physical interface.
fn binding_for(
    iface: Option<&OutboundInterface>,
    dst: Option<SocketAddr>,
    protocol: socket2::Protocol,
    so_mark: Option<SocketMark>,
) -> Option<&OutboundInterface> {
    let iface = iface.filter(|_| !cfg!(target_os = "android"))?;
    match dst {
        Some(dst) if dst.ip().is_loopback() => None,
        Some(dst)
            if matches!(iface, OutboundInterface::Detected(_))
                && !crate::app::net::sys::routes_into_tun(
                    dst,
                    protocol,
                    mark_value(so_mark),
                ) =>
        {
            None
        }
        _ => Some(iface),
    }
}

#[instrument(skip(so_mark))]
pub async fn new_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<TcpStream> {
    let family = socket2::Domain::for_address(endpoint);
    let socket = socket2::Socket::new(family, socket2::Type::STREAM, None)?;
    debug!("created tcp socket");
    protect_socket(&socket)?;

    if let Some(iface) =
        binding_for(iface, Some(endpoint), socket2::Protocol::TCP, so_mark)
    {
        must_bind_socket_on_interface(&socket, iface, family)?;
        trace!("tcp socket bound to interface: {socket:?}");
    }

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    socket.set_keepalive(true)?;
    // OS default keepalive idle is 2 hours on macOS/Windows, leaving quiet
    // long-lived streams (SSE, SSH, WebSocket) exposed to NAT/middlebox idle
    // eviction while delaying detection of genuinely dead peers.
    if let Err(err) = socket.set_tcp_keepalive(&outbound_tcp_keepalive()) {
        debug!("failed to configure outbound tcp keepalive: {err}");
    }
    socket.set_tcp_nodelay(true)?;
    socket.set_nonblocking(true)?;

    timeout(
        Duration::from_secs(10),
        TcpSocket::from_std_stream(socket.into()).connect(endpoint),
    )
    .await?
}

/// Default connection attempt delay for Happy Eyeballs v2 (RFC 8305 Section
/// 5.2).
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);

/// Sorts socket addresses according to RFC 8305 Section 5 (Happy Eyeballs v2).
///
/// IPv6 and IPv4 addresses are interleaved, starting with IPv6:
/// `[v6_0, v4_0, v6_1, v4_1, ...]`
pub fn sort_addrs_happy_eyeballs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();

    for &addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }

    if v6.is_empty() {
        return v4;
    }
    if v4.is_empty() {
        return v6;
    }

    let mut result = Vec::with_capacity(addrs.len());
    let mut v6_iter = v6.into_iter();
    let mut v4_iter = v4.into_iter();

    loop {
        match (v6_iter.next(), v4_iter.next()) {
            (Some(a6), Some(a4)) => {
                result.push(a6);
                result.push(a4);
            }
            (Some(a6), None) => {
                result.push(a6);
                result.extend(v6_iter);
                break;
            }
            (None, Some(a4)) => {
                result.push(a4);
                result.extend(v4_iter);
                break;
            }
            (None, None) => break,
        }
    }

    result
}

/// Connects to one of the candidate endpoints using Happy Eyeballs v2 (RFC
/// 8305).
///
/// Addresses are sorted and interleaved (IPv6 first). The preferred address is
/// dialed immediately. If the first attempt does not connect within
/// [`HAPPY_EYEBALLS_DELAY`], subsequent candidates are dialed in parallel.
/// Whichever TCP connection succeeds first is returned immediately,
/// and the remaining in-flight attempts are aborted.
#[instrument(skip(so_mark))]
pub async fn new_tcp_stream_happy_eyeballs(
    endpoints: &[SocketAddr],
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<TcpStream> {
    if endpoints.is_empty() {
        return Err(std::io::Error::other("no destination address provided"));
    }
    if endpoints.len() == 1 {
        return new_tcp_stream(endpoints[0], iface, so_mark).await;
    }

    async fn connect_candidate(
        addr: SocketAddr,
        iface: Option<OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> (std::io::Result<TcpStream>, SocketAddr) {
        let res = new_tcp_stream(addr, iface.as_ref(), so_mark).await;
        (res, addr)
    }

    let sorted = sort_addrs_happy_eyeballs(endpoints);
    let mut candidate_idx = 0;
    let mut in_flight = FuturesUnordered::new();
    let mut last_error = None;

    // Start dialing the first candidate immediately
    let first_addr = sorted[candidate_idx];
    candidate_idx += 1;
    in_flight.push(connect_candidate(first_addr, iface.cloned(), so_mark));

    let mut delay_timer = Some(Box::pin(tokio::time::sleep(HAPPY_EYEBALLS_DELAY)));

    loop {
        tokio::select! {
            res = in_flight.next() => {
                match res {
                    Some((Ok(stream), addr)) => {
                        trace!(addr = %addr, "happy eyeballs: connection established");
                        return Ok(stream);
                    }
                    Some((Err(err), addr)) => {
                        trace!(addr = %addr, error = %err, "happy eyeballs: connection attempt failed");
                        last_error = Some(err);
                        // If no other connections are currently in flight and more candidates remain,
                        // start the next candidate immediately (RFC 8305 Section 5.2)
                        if in_flight.is_empty() && candidate_idx < sorted.len() {
                            let next_addr = sorted[candidate_idx];
                            candidate_idx += 1;
                            in_flight.push(connect_candidate(
                                next_addr,
                                iface.cloned(),
                                so_mark,
                            ));
                            delay_timer = if candidate_idx < sorted.len() {
                                Some(Box::pin(tokio::time::sleep(HAPPY_EYEBALLS_DELAY)))
                            } else {
                                None
                            };
                        }
                    }
                    None => {
                        if candidate_idx >= sorted.len() {
                            break;
                        }
                    }
                }
            }

            _ = async {
                if let Some(ref mut timer) = delay_timer {
                    timer.as_mut().await
                } else {
                    futures::future::pending::<()>().await
                }
            }, if delay_timer.is_some() && candidate_idx < sorted.len() => {
                let next_addr = sorted[candidate_idx];
                candidate_idx += 1;
                in_flight.push(connect_candidate(
                    next_addr,
                    iface.cloned(),
                    so_mark,
                ));
                delay_timer = if candidate_idx < sorted.len() {
                    Some(Box::pin(tokio::time::sleep(HAPPY_EYEBALLS_DELAY)))
                } else {
                    None
                };
            }
        }
    }

    Err(last_error
        .unwrap_or_else(|| std::io::Error::other("all connection attempts failed")))
}

/// Synchronous core of [`new_udp_socket`], for callers that cannot await
pub fn new_udp_socket_blocking(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<std::net::UdpSocket> {
    // Determine the socket family based on the source address or interface
    // logic:
    // - If family_hint is provided, use it.
    // - Use the explicit source family on Windows and Android, or IPv6 for an
    //   IPv6 source.
    // - If iface is provided and is IPv6, use IPv6.
    // - Otherwise, default to IPv4.
    let (socket, family) = match (family_hint, src, iface) {
        (Some(family_hint), ..) => {
            let domain = socket2::Domain::for_address(family_hint);
            (
                socket2::Socket::new(domain, socket2::Type::DGRAM, None)?,
                domain,
            )
        }
        (None, Some(src), _)
            if src.is_ipv6() || cfg!(any(windows, target_os = "android")) =>
        {
            (
                try_create_dualstack_socket(src, socket2::Type::DGRAM)?.0,
                socket2::Domain::for_address(src),
            )
        }
        // Dual-stack: the destination may still be IPv4, and Windows makes
        // IPv6 sockets IPv6-only by default.
        (None, _, Some(iface)) if iface.addr_v6.is_some() => (
            try_create_dualstack_socket(
                (Ipv6Addr::UNSPECIFIED, 0).into(),
                socket2::Type::DGRAM,
            )?
            .0,
            socket2::Domain::IPV6,
        ),
        _ => (
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV4,
        ),
    };
    debug!("created udp socket");
    protect_socket(&socket)?;

    let bind_iface =
        binding_for(iface, family_hint, socket2::Protocol::UDP, so_mark);
    if let Some(iface) = bind_iface {
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(
            |error| {
                error!("failed to bind socket to interface: {error}");
            },
        )?;
    }

    // Winsock interface options do not assign a local port. QUIC needs a
    // usable local address even when no specific source was requested.
    #[cfg(windows)]
    let bind_addr = Some(src.unwrap_or_else(|| {
        if family == socket2::Domain::IPV6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }
    }));
    #[cfg(not(windows))]
    let bind_addr = src.filter(|_| bind_iface.is_none());
    if let Some(addr) = bind_addr {
        socket.bind(&addr.into())?;
        trace!(?addr, "udp socket bound: {socket:?}");
    }

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;

    Ok(socket.into())
}

#[instrument(skip(so_mark))]
pub async fn new_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
    // Optional family hint for the socket.
    // If not provided, the family will be determined based on the source
    // address or interface.
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<UdpSocket> {
    let std_socket = new_udp_socket_blocking(src, iface, so_mark, family_hint)?;
    UdpSocket::from_std(std_socket)
}

/// Convert ipv6 mapped ipv4 address back to ipv4. Other address remain
/// unchanged. e.g. ::ffff:127.0.0.1 -> 127.0.0.1
pub trait ToCanonical {
    fn to_canonical(self) -> SocketAddr;
}

impl ToCanonical for SocketAddr {
    fn to_canonical(mut self) -> SocketAddr {
        self.set_ip(self.ip().to_canonical());
        self
    }
}

/// Create dualstack socket if it can
/// If failed, fallback to single stack silently
pub fn try_create_dualstack_socket(
    addr: SocketAddr,
    tcp_or_udp: socket2::Type,
) -> std::io::Result<(socket2::Socket, bool)> {
    let domain = socket2::Domain::for_address(addr);
    let mut dualstack = false;
    let socket = socket2::Socket::new(domain, tcp_or_udp, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        if let Err(e) = socket.set_only_v6(false) {
            // If setting dualstack fails, fallback to single stack
            tracing::warn!(
                "dualstack not supported, falling back to ipv6 only: {e}"
            );
        } else {
            dualstack = true;
        }
    };
    Ok((socket, dualstack))
}

/// Create a dual-stack UDP socket bound to `[::]`, falling back to an IPv4
/// socket bound to `0.0.0.0` if IPv6 is unavailable.  The resulting socket
/// can send to both IPv4 and IPv6 destinations without EAFNOSUPPORT, which
/// is required when one outbound socket is reused across destinations with
/// different address families (e.g. in the DIRECT handler).
pub fn new_dual_stack_udp_socket(
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<UdpSocket> {
    let dual_stack = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let ipv4_only = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));

    let (socket, bind_addr) =
        match try_create_dualstack_socket(dual_stack, socket2::Type::DGRAM) {
            Ok((s, true)) => (s, dual_stack),
            Ok((_, false)) | Err(_) => (
                socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    None,
                )?,
                ipv4_only,
            ),
        };

    protect_socket(&socket)?;

    if let Some(iface) = iface {
        let family = socket2::Domain::for_address(bind_addr);
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(|x| {
            error!("failed to bind socket to interface: {}", x);
        })?;
    }
    // must_bind_socket_on_interface only sets a socket option (SO_BINDTODEVICE
    // / IP_BOUND_IF / IPV6_UNICAST_IF); it does not assign a local port.
    // Always bind explicitly so the socket has a valid local address on all
    // platforms — required on Windows to avoid WSAEINVAL (10022) from sendto.
    socket.bind(&bind_addr.into())?;

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

pub fn try_create_dualstack_tcplistener(
    addr: SocketAddr,
) -> io::Result<TcpListener> {
    let (socket, _dualstack) =
        try_create_dualstack_socket(addr, socket2::Type::STREAM)?;

    socket.set_nonblocking(true)?;
    // For fast restart avoid Address In Use Error
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;

    let listener = TcpListener::from_std(socket.into())?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddrV6, time::Duration};

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_udp_interface_gets_local_port_before_io() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        for (hint, loopback) in [
            ("192.0.2.1:443", SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            (
                "[2001:db8::1]:443",
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            ),
        ] {
            // A non-loopback hint selects the interface-binding path.
            let socket = new_udp_socket(
                None,
                Some(&iface),
                None,
                Some(hint.parse().unwrap()),
            )
            .await?;
            let local = socket.local_addr()?;
            assert_eq!(local.is_ipv4(), loopback.is_ipv4());
            assert!(local.ip().is_unspecified());
            assert_ne!(local.port(), 0);

            let peer = UdpSocket::bind(loopback).await?;
            peer.send_to(b"ping", SocketAddr::new(loopback.ip(), local.port()))
                .await?;
            let mut buf = [0; 4];
            let (n, from) =
                timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                    .await??;
            assert_eq!(&buf[..n], b"ping");
            assert_eq!(from, peer.local_addr()?);
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    #[tokio::test]
    async fn android_udp_binds_explicit_source() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        for src in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            for iface in [None, Some(&iface)] {
                let socket = new_udp_socket(Some(src), iface, None, None).await?;
                let local = socket.local_addr()?;
                assert_eq!(local.ip(), src.ip());
                assert_ne!(local.port(), 0);

                let peer = UdpSocket::bind(src).await?;
                peer.send_to(b"ping", local).await?;
                let mut buf = [0; 4];
                let (n, from) =
                    timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                        .await??;
                assert_eq!(&buf[..n], b"ping");
                assert_eq!(from, peer.local_addr()?);
                let err = new_udp_socket_blocking(Some(local), iface, None, None)
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
            }
        }
        Ok(())
    }

    #[cfg(all(target_os = "android", socket_mark))]
    #[tokio::test]
    #[ignore = "requires SO_MARK, an active Android network and an available bit 29"]
    async fn android_mark_preserves_netd_selection() {
        const MARK: u32 = 1 << 29;
        // Check the pre-connect merge on a socket that already has a netId.
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .unwrap();
        socket.set_mark(100).unwrap();
        let reserved_bit = 1 << 28;
        SocketMark::from(reserved_bit).apply_to(&socket).unwrap();
        SocketMark::from(MARK).apply_to(&socket).unwrap();
        assert_eq!(socket.mark().unwrap(), 100 | reserved_bit | MARK);

        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(addr).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let control = new_tcp_stream(addr, None, None).await.unwrap();
            let expected = socket2::SockRef::from(&control).mark().unwrap();
            assert_ne!(expected & 0xffff, 0, "netd must select a network");
            assert_eq!(expected & MARK, 0);

            let marked =
                new_tcp_stream(addr, None, Some(MARK.into())).await.unwrap();
            assert_eq!(
                socket2::SockRef::from(&marked).mark().unwrap(),
                expected | MARK
            );

            let err = new_tcp_stream(addr, None, Some(256.into()))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    #[cfg(feature = "tun")]
    fn detected_interfaces_are_bound_only_where_the_tun_would_capture() {
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let tcp = socket2::Protocol::TCP;
        let Ok(index) = crate::app::net::sys::route_interface(dst, tcp, None) else {
            return; // no route lookup or no route here
        };
        let uplink = OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            name: "uplink".into(),
            addr_v4: Some("192.0.2.1".parse().unwrap()),
            addr_v6: None,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            index: 9999,
            mac_addr: None,
        });
        let detected = uplink.clone().detected();
        let android = cfg!(target_os = "android");

        // Chosen explicitly: always bound.
        assert_eq!(
            binding_for(Some(&uplink), Some(dst), tcp, None).is_some(),
            !android
        );
        // Detected, and no TUN of ours on the route: the system routes it.
        assert!(binding_for(Some(&detected), Some(dst), tcp, None).is_none());
        // Unknown destination: bound, to be safe.
        assert_eq!(
            binding_for(Some(&detected), None, tcp, None).is_some(),
            !android
        );
        assert!(
            binding_for(
                Some(&uplink),
                Some("127.0.0.1:443".parse().unwrap()),
                tcp,
                None
            )
            .is_none()
        );

        // Pretend the route's interface is our TUN.
        let _tun = crate::app::net::ReceivingTun::register(index);
        assert_eq!(
            binding_for(Some(&detected), Some(dst), tcp, None).is_some(),
            !android
        );
    }

    /// Locate the loopback network interface on the current host.
    /// Returns `None` if the interface cannot be found or enumeration fails.
    fn find_loopback_iface() -> Option<OutboundInterface> {
        use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
        let ifaces = NetworkInterface::show().ok()?;
        let lo = ifaces.into_iter().find(|iface| {
            iface.addr.iter().any(|a| match a {
                Addr::V4(v4) => v4.ip.is_loopback(),
                _ => false,
            })
        })?;
        Some(OutboundInterface::Explicit(
            crate::app::net::InterfaceInfo {
                name: lo.name,
                addr_v4: Some(Ipv4Addr::LOCALHOST),
                addr_v6: Some(Ipv6Addr::LOCALHOST),
                index: lo.index,
                netmask_v4: None,
                broadcast_v4: None,
                netmask_v6: None,
                broadcast_v6: None,
                mac_addr: None,
            },
        ))
    }

    // Regression test for https://github.com/oxi-proxy/clash-rs/issues/1399.
    //
    // new_dual_stack_udp_socket must call bind() even when `iface` is provided.
    // Before the fix, the iface branch skipped bind() so the socket was
    // "unbound"; sendto with an IPv4-mapped destination then returned
    // WSAEINVAL (os error 10022) on Windows.

    /// Without an iface: socket is bound and IPv4-mapped round-trip works.
    #[tokio::test]
    async fn test_dual_stack_no_iface_is_bound_and_sends_ipv4_mapped() {
        let sock = new_dual_stack_udp_socket(None, None)
            .expect("failed to create dual-stack socket");

        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(local.port(), 0, "socket must have a non-zero local port");

        // Only exercise IPv4-mapped sendto when we actually got a dual-stack
        // (IPv6) socket; on hosts without IPv6 the fallback is an IPv4 socket.
        if !local.is_ipv6() {
            return;
        }

        let echo = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let dst = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            echo_port,
            0,
            0,
        ));
        sock.send_to(b"ping", dst).await.expect("send_to failed");

        let mut buf = vec![0u8; 64];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("timed out")
                .expect("recv_from failed");
        assert_eq!(&buf[..n], b"ping");
    }

    /// With an iface (loopback): socket must still be bound after
    /// must_bind_socket_on_interface so that sendto does not return WSAEINVAL.
    ///
    /// Skipped on Linux when SO_BINDTODEVICE requires elevated privileges.
    #[tokio::test]
    async fn test_dual_stack_with_iface_is_bound() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping: loopback interface not found");
            return;
        };

        let result = new_dual_stack_udp_socket(Some(&iface), None);

        // On Linux, SO_BINDTODEVICE requires CAP_NET_RAW; skip gracefully.
        #[cfg(target_os = "linux")]
        if result.is_err() {
            eprintln!("skipping: SO_BINDTODEVICE requires elevated privileges");
            return;
        }

        let sock = result.expect("failed to create dual-stack socket with iface");
        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(
            local.port(),
            0,
            "socket must have a non-zero local port even when iface is set"
        );
    }

    /// Without a family hint, a socket for an interface with IPv6 still
    /// reaches IPv4 destinations.
    #[tokio::test]
    async fn unhinted_udp_socket_on_dual_stack_interface_reaches_ipv4() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping: loopback interface not found");
            return;
        };
        let result = new_udp_socket(None, Some(&iface), None, None).await;
        #[cfg(target_os = "linux")]
        if result.is_err() {
            eprintln!("skipping: SO_BINDTODEVICE requires elevated privileges");
            return;
        }
        let socket = result.expect("failed to create the socket");
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            peer.local_addr().unwrap().port(),
            0,
            0,
        ));
        socket
            .send_to(b"ping", mapped)
            .await
            .expect("send_to failed");
        let mut buf = [0; 4];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("timed out")
                .unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn explicit_ipv4_udp_source_on_dual_stack_interface() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let socket = new_udp_socket(Some(src), Some(&iface), None, None).await?;
        let local = socket.local_addr()?;
        assert_eq!(local.ip(), src.ip());
        assert_ne!(local.port(), 0);

        let peer = UdpSocket::bind(src).await?;
        socket.send_to(b"ping", peer.local_addr()?).await?;
        let mut buf = [0; 4];
        let (n, from) =
            timeout(Duration::from_secs(2), peer.recv_from(&mut buf)).await??;
        assert_eq!(from, local);
        assert_eq!(&buf[..n], b"ping");
        Ok(())
    }

    #[test]
    fn test_sort_addrs_happy_eyeballs() {
        let v4_1: SocketAddr = "1.1.1.1:80".parse().unwrap();
        let v4_2: SocketAddr = "2.2.2.2:80".parse().unwrap();
        let v6_1: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let v6_2: SocketAddr = "[2001:db8::2]:80".parse().unwrap();

        // Dual-stack: should interleave starting with IPv6
        let sorted = super::sort_addrs_happy_eyeballs(&[v4_1, v4_2, v6_1, v6_2]);
        assert_eq!(sorted, vec![v6_1, v4_1, v6_2, v4_2]);

        // Single family IPv4
        let sorted_v4 = super::sort_addrs_happy_eyeballs(&[v4_1, v4_2]);
        assert_eq!(sorted_v4, vec![v4_1, v4_2]);

        // Single family IPv6
        let sorted_v6 = super::sort_addrs_happy_eyeballs(&[v6_1, v6_2]);
        assert_eq!(sorted_v6, vec![v6_1, v6_2]);
    }

    #[tokio::test]
    async fn test_happy_eyeballs_races_and_connects_to_working_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working_addr = listener.local_addr().unwrap();

        // First address is a port on localhost that is not listening
        let non_listening_port = working_addr.port().wrapping_add(100);
        let dummy_addr: SocketAddr =
            format!("127.0.0.1:{non_listening_port}").parse().unwrap();

        let stream = super::new_tcp_stream_happy_eyeballs(
            &[dummy_addr, working_addr],
            None,
            None,
        )
        .await;

        assert!(
            stream.is_ok(),
            "Happy Eyeballs should connect to the working address"
        );
    }

    #[tokio::test]
    async fn test_new_tcp_stream_enables_outbound_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept = tokio::spawn(async move { listener.accept().await });
        let stream = super::new_tcp_stream(addr, None, None).await.unwrap();
        let _peer = accept.await.unwrap().unwrap();

        let sock_ref = socket2::SockRef::from(&stream);
        assert!(sock_ref.keepalive().unwrap());
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        assert_eq!(
            sock_ref.tcp_keepalive_time().unwrap(),
            super::OUTBOUND_TCP_KEEPALIVE_IDLE
        );
    }

    #[test]
    #[serial_test::serial]
    fn socket_protect_hook_accepts_or_rejects_descriptors() {
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                super::set_socket_protect_hook(None);
            }
        }
        let _reset = ResetHook;

        super::set_socket_protect_hook(None);
        assert!(super::run_socket_protect_hook(42).is_ok());

        super::set_socket_protect_hook(Some(|fd| fd == 42));
        assert!(super::run_socket_protect_hook(42).is_ok());
        assert!(super::run_socket_protect_hook(99).is_err());
    }
}

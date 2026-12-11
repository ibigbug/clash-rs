//! FreeBSD TUN routes, set up over a `PF_ROUTE` socket.

use std::{
    ffi::{CStr, CString, c_int, c_uint},
    io,
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicI32, Ordering},
    time::{Duration, Instant},
};

use ipnet::IpNet;
use tracing::{info, warn};

use super::freebsd_route_msg::{
    Gateway, RTM_ADD, RTM_DELETE, RTM_GET, Request, Route, reply,
};
use crate::{
    app::net::OutboundInterface, common::errors::new_io_error,
    config::internal::config::TunConfig,
};

// FreeBSD uses FIBs (Forwarding Information Bases) for multiple routing
// tables instead of Linux's policy routing (`ip rule` + `fwmark`).
//
// The scheme mirrors the Linux implementation but with FIB semantics:
//   * FIB 0 (the default routing table used by every unprivileged process) gets
//     a default route pointing at the tun interface, so all traffic of
//     unrelated processes on the host is captured by clash.
//   * A separate "bypass" FIB (selected by `route_table`, default 2468) is
//     populated with a copy of the host's *original* default route (the real
//     gateway). clash's own outbound sockets are pushed into this bypass FIB
//     via `setfib(2)` so the proxy's traffic escapes through the physical
//     gateway instead of looping back into the tun.
//
// Because `setfib(2)` sets the FIB for the whole process (and applies to all
// sockets opened afterwards, regardless of thread), it is enough to call it
// once after the tun is up and before any proxy traffic is forwarded; there
// is no need to plumb a per-socket option through every outbound connector.
//
// `net.fibs` may only be raised at runtime (never lowered) and is capped at
// 65535. We raise it to `bypass_fib + 1` if it is not already large enough.
// Production deployments that want a small number of FIBs should pick a small
// `route_table` value and/or pre-set `net.fibs` in `/boot/loader.conf`.

/// Routing-table state we persist to disk so clean-up can restore the original
/// default route even after a crash / kill -9.
fn state_file() -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push("clash-rs-fib-tun.state");
    p
}

/// A next hop, with the interface of a link-local one.
type NextHop = (IpAddr, u32);

#[derive(Debug, Clone)]
struct FibState {
    tun_name: String,
    fib: u32,
    gw4: NextHop,
    gw6: Option<NextHop>,
    /// true if setup moved FIB 0's default route onto the tun (route_all). When
    /// false (partial mode) cleanup must NOT reinstall a default route in FIB 0
    /// since it was never moved.
    route_all: bool,
    /// true if setup also moved FIB 0's IPv6 default route onto the tun.
    route_all_v6: bool,
}

impl FibState {
    fn save(&self) -> io::Result<()> {
        let mut s = format!(
            "tun={}\nfib={}\ngw4={}\n",
            self.tun_name,
            self.fib,
            format_hop(self.gw4)
        );
        if let Some(g) = self.gw6 {
            s.push_str(&format!("gw6={}\n", format_hop(g)));
        }
        s.push_str(&format!("route_all={}\n", self.route_all));
        s.push_str(&format!("route_all_v6={}\n", self.route_all_v6));
        std::fs::write(state_file(), s)
    }

    /// The saved state. One that lacks the TUN, the FIB or the gateway is
    /// unusable: restoring from it could remove the wrong routes.
    fn load() -> Option<FibState> {
        let s = std::fs::read_to_string(state_file()).ok()?;
        let field = |key: &str| {
            s.lines()
                .filter_map(|line| line.split_once('='))
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        };
        let state = (|| {
            Some(FibState {
                tun_name: field("tun")?,
                fib: field("fib")?.parse().ok()?,
                gw4: parse_hop(&field("gw4")?).filter(|(ip, _)| ip.is_ipv4())?,
                gw6: field("gw6").and_then(|g| {
                    let hop = parse_hop(&g).filter(|(ip, _)| ip.is_ipv6());
                    if hop.is_none() {
                        warn!("freebsd tun: saved IPv6 gateway {g} is unusable");
                    }
                    hop
                }),
                route_all: field("route_all").as_deref() == Some("true"),
                route_all_v6: field("route_all_v6").as_deref() == Some("true"),
            })
        })();
        if state.is_none() {
            warn!(
                "freebsd tun: ignoring unreadable state file {}",
                state_file().display()
            );
        }
        state
    }

    fn remove() {
        let _ = std::fs::remove_file(state_file());
    }
}

/// `route`'s form: `fe80::1%em0` for a link-local next hop.
fn format_hop((ip, scope): NextHop) -> String {
    if scope == 0 {
        return ip.to_string();
    }
    match interface_name(scope) {
        Some(name) => format!("{ip}%{name}"),
        None => format!("{ip}%{scope}"),
    }
}

/// The next hop in [`format_hop`]'s form. `None` if its interface is gone:
/// a link-local address means nothing without it.
fn parse_hop(s: &str) -> Option<NextHop> {
    let s = s.trim();
    let (ip, zone) = s.split_once('%').map_or((s, None), |(ip, z)| (ip, Some(z)));
    let ip: IpAddr = ip.parse().ok()?;
    let link_local = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
    let scope = match (link_local, zone) {
        (false, None) => 0,
        (true, Some(z)) => match interface_index(z) {
            0 => u32::from(z.parse::<u16>().ok().filter(|&i| i != 0)?),
            index => index,
        },
        _ => return None,
    };
    Some((ip, scope))
}

fn interface_name(index: u32) -> Option<String> {
    let mut buf = [0 as std::ffi::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` holds IF_NAMESIZE bytes, as if_indextoname(3) needs.
    let name = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if name.is_null() {
        return None;
    }
    // SAFETY: on success the name in `buf` is NUL-terminated.
    Some(
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn interface_index(name: &str) -> u32 {
    let Ok(name) = CString::new(name) else {
        return 0;
    };
    // SAFETY: `name` is NUL-terminated.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

fn default_net(ipv6: bool) -> IpNet {
    if ipv6 {
        IpNet::V6(Default::default())
    } else {
        IpNet::V4(Default::default())
    }
}

/// A `PF_ROUTE` socket whose requests go to `fib`, whatever the process FIB.
fn route_socket(fib: u32) -> io::Result<OwnedFd> {
    fn set<T>(fd: &OwnedFd, option: c_int, value: T) -> io::Result<()> {
        // SAFETY: `value` is a live T of the size passed.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const value).cast(),
                size_of::<T>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    // SAFETY: plain socket(2) call; the result is checked below.
    let fd = unsafe {
        libc::socket(
            libc::PF_ROUTE,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::AF_UNSPEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set(&fd, libc::SO_SETFIB, fib as c_int)?;
    Ok(fd)
}

const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs a read(2) or write(2), again if a signal interrupted it.
fn retry_interrupted(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let n = call();
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Sends a routing request to `fib`, and returns the route an `RTM_GET`
/// finds.
fn route_request(
    fib: u32,
    kind: u8,
    (dst, dst_scope): (IpNet, u32),
    gateway: Option<Gateway>,
) -> io::Result<Option<Route>> {
    static SEQ: AtomicI32 = AtomicI32::new(0);
    let fd = route_socket(fib)?;
    let pid = std::process::id() as i32;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let msg = Request {
        kind,
        dst,
        dst_scope,
        gateway,
        pid,
        seq,
    }
    .encode();
    retry_interrupted(|| {
        // SAFETY: `msg` is a live buffer of the length passed.
        unsafe { libc::write(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len()) }
    })?;
    if kind != RTM_GET {
        return Ok(None);
    }
    // Every routing message reaches the socket: find our answer, while other
    // messages keep coming.
    let deadline = Instant::now() + ANSWER_TIMEOUT;
    let mut buf = vec![0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is one live pollfd.
        let ready =
            unsafe { libc::poll(&mut pfd, 1, left.as_millis().max(1) as c_int) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if ready == 0 {
            continue;
        }
        // SAFETY: `buf` is a live buffer of the length passed.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(e);
        }
        let n = n as usize;
        if Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(answer) = reply(&buf[..n], pid, seq) {
            return answer.map(Some).map_err(io::Error::from_raw_os_error);
        }
    }
}

fn describe(fib: u32, dst: IpNet, gateway: Option<Gateway>) -> String {
    let dst = if dst.prefix_len() == 0 {
        "default".to_string()
    } else {
        dst.to_string()
    };
    let gateway = match gateway {
        Some(Gateway::Ip(ip, scope)) => format!(" {}", format_hop((ip, scope))),
        Some(Gateway::Link(index)) => format!(
            " -interface {}",
            interface_name(index).unwrap_or_else(|| format!("#{index}"))
        ),
        None => String::new(),
    };
    format!("{dst}{gateway} (FIB {fib})")
}

/// Adds a route, accepting one already there: a run that was killed may have
/// left it.
fn add(fib: u32, dst: (IpNet, u32), gateway: Gateway) -> io::Result<()> {
    match add_new(fib, dst, gateway) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        added => added,
    }
}

/// Adds a route that must not be there yet.
fn add_new(fib: u32, dst: (IpNet, u32), gateway: Gateway) -> io::Result<()> {
    let route = describe(fib, dst.0, Some(gateway));
    info!("adding route {route}");
    match route_request(fib, RTM_ADD, dst, Some(gateway)) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Err(e),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("adding route {route} failed: {e}"),
        )),
        Ok(_) => Ok(()),
    }
}

/// Removes a route, best effort: it may be gone already.
fn delete(fib: u32, dst: (IpNet, u32)) {
    let route = describe(fib, dst.0, None);
    match route_request(fib, RTM_DELETE, dst, None) {
        Ok(_) => info!("removed route {route}"),
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
        Err(e) => warn!("removing route {route} failed: {e}"),
    }
}

/// The default route of FIB 0, or `None` if there is none.
fn default_route(ipv6: bool) -> io::Result<Option<Route>> {
    match route_request(0, RTM_GET, (default_net(ipv6), 0), None) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(None),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("looking up the default route failed: {e}"),
        )),
        route => route,
    }
}

/// Self-heal a stale routing state at startup.
///
/// When the process is killed before the TUN runner can call
/// [`maybe_routes_clean_up`], the FIB tables can be left dirty:
///   * FIB 0's default may still point at the (now-destroyed) tun, leaving the
///     host with no usable default route, which would make a fresh
///     [`setup_policy_routing`] abort with "requires an existing IPv4 default
///     route".
///   * the bypass FIB may still hold the old gateway/default routes.
///
/// To break that deadlock, every tun setup first checks for a leftover state
/// file. If one exists, this function restores FIB 0's default from the saved
/// gateway (so the host regains connectivity and the bypass FIB is clean),
/// removes the stale state, and lets the caller proceed with a fresh setup.
/// A missing/None gateway is skipped. If restoring fails, the state is kept
/// and the error returned, so setup stops and a later run can retry.
fn restore_stale_state(prev: &FibState) -> io::Result<()> {
    info!(
        "freebsd tun: found state left by a previous run (tun={}, fib={}, gw4={}); \
         restoring before a fresh setup",
        prev.tun_name,
        prev.fib,
        format_hop(prev.gw4)
    );
    let restored = restore_defaults(prev);
    uninstall_bypass_default(prev.fib, prev.gw4, prev.gw6);
    restored?;
    FibState::remove();
    Ok(())
}

/// Restores the FIB 0 defaults `state` moved, both families, returning the
/// first error.
fn restore_defaults(state: &FibState) -> io::Result<()> {
    let tun = &state.tun_name;
    let v4 = state
        .route_all
        .then(|| restore_default(false, Some(state.gw4), tun));
    let v6 = state
        .route_all_v6
        .then(|| restore_default(true, state.gw6, tun));
    [v4, v6]
        .into_iter()
        .flatten()
        .find_map(Result::err)
        .map_or(Ok(()), Err)
}

/// Whether FIB 0's default route is missing or goes through `tun`: one setup
/// installed, not the system.
fn default_is_ours(route: Option<&Route>, tun: &str) -> bool {
    route.is_none_or(|route| {
        interface_name(route.index).is_none_or(|name| name == tun)
    })
}

/// Gives FIB 0's IPv4 or IPv6 default route back to `gateway`, if it still
/// goes through `tun` or is missing. Otherwise the system has installed a
/// current one since (DHCP, another network), which a saved gateway would
/// replace with a stale one.
fn restore_default(
    ipv6: bool,
    gateway: Option<NextHop>,
    tun: &str,
) -> io::Result<()> {
    let family = if ipv6 { "IPv6" } else { "IPv4" };
    // An inconclusive lookup keeps whatever route there is.
    if !default_is_ours(default_route(ipv6)?.as_ref(), tun) {
        info!("freebsd tun: FIB 0 has a new {family} default route, keeping it");
        return Ok(());
    }
    delete(0, (default_net(ipv6), 0));
    let Some((ip, scope)) = gateway else {
        return Ok(());
    };
    // Strict: if the TUN's default is still there, it was not restored.
    add_new(0, (default_net(ipv6), 0), Gateway::Ip(ip, scope))?;
    info!(
        "freebsd tun: restored FIB 0 {family} default -> {}",
        format_hop((ip, scope))
    );
    Ok(())
}

// `libc::setfib` is not re-exported by the `libc` crate, so declare the
// symbol directly (it lives in libc, which clash links against).
unsafe extern "C" {
    fn setfib(fib: c_int) -> c_int;
    fn kldload(file: *const std::ffi::c_char) -> c_int;
}

fn set_process_fib(fib: u32) -> io::Result<()> {
    // SAFETY: `setfib(2)` simply stores the integer in the process/thread
    // control block; it does not read user memory and is always safe to call
    // with an in-range value (EINVAL otherwise).
    let rc = unsafe { setfib(fib as c_int) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(new_io_error(format!("setfib({}) failed: {}", fib, err)));
    }
    info!("process default FIB set to {}", fib);
    Ok(())
}

fn ensure_fibs(needed: u32) -> io::Result<()> {
    let mut current: c_uint = 0;
    let mut len = size_of::<c_uint>();
    // SAFETY: `current` and `len` are live and describe a c_uint.
    let rc = unsafe {
        libc::sysctlbyname(
            c"net.fibs".as_ptr(),
            (&raw mut current).cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    if rc == 0 && current >= needed {
        return Ok(());
    }
    info!("setting net.fibs to {needed}");
    let value: c_uint = needed;
    // SAFETY: `value` is a live c_uint of the size passed.
    let rc = unsafe {
        libc::sysctlbyname(
            c"net.fibs".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            (&raw const value).cast(),
            size_of::<c_uint>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        Err(io::Error::new(
            e.kind(),
            format!("setting net.fibs to {needed} failed: {e}"),
        ))
    }
}

/// The default route's gateway and the interface the kernel reaches it
/// through, which the bypass FIB needs to make the gateway on-link before
/// installing a `default -> <gw>` route: it has no on-link subnet routes to
/// resolve it with. `None` if there is no default route; an error if the
/// lookup failed or the route has no gateway to restore it with.
fn default_gateway_and_iface(ipv6: bool) -> io::Result<Option<(NextHop, u32)>> {
    let Some(route) = default_route(ipv6)? else {
        return Ok(None);
    };
    match route.gateway {
        Some(gateway) => Ok(Some((gateway, route.index))),
        // E.g. an interface route: it could not be restored.
        None => Err(new_io_error(format!(
            "unsupported default route, without a gateway, through {}",
            interface_name(route.index)
                .unwrap_or_else(|| format!("#{}", route.index))
        ))),
    }
}

/// Ensure the FreeBSD tun/tap network interface (and its `/dev/<name>` device
/// node) exists before [`tun_rs`] tries to `open()` it.
///
/// Background: on FreeBSD the `/dev/tun<N>` (and `/dev/tap<N>`) character
/// device nodes are **not** static. They are materialised by devfs only while
/// the matching network interface exists — i.e. after `ifconfig <name>
/// create` (and they disappear again on `destroy`).
///
/// `tun-rs`'s `DeviceBuilder::build_async()` on FreeBSD resolves a named device
/// like `tun0` to `/dev/tun0` and calls `open("/dev/tun0", O_RDWR)` directly
/// without creating the interface first. If the interface does not already
/// exist, that `open()` fails with `ENOENT` ("No such file or directory"),
/// which bubbles up as `tun initialization I/O error: No such file or
/// directory (os error 2)` from `TunRunner::new_internal`.
///
/// Pre-creating the interface here fixes that. We deliberately accept an
/// interface that already exists because the caller only invokes this
/// when it has decided the interface is missing, but a parallel creator (or a
/// leftover from a previous run) could race us. Any other error is fatal —
/// tun creation is a prerequisite for everything that follows.
pub fn ensure_tun_device(name: &str) -> io::Result<()> {
    // `_IOWR('i', 124, struct ifreq)`, as `ifconfig create` uses.
    const SIOCIFCREATE2: libc::c_ulong = 0xc020_697c;

    let (fd, mut ifr) = interface_request(name)?;
    let mut create = || {
        // SAFETY: SIOCIFCREATE2 reads and writes one ifreq, which `ifr` is.
        match unsafe { libc::ioctl(fd.as_raw_fd(), SIOCIFCREATE2, &mut ifr) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    let mut created = create();
    if created
        .as_ref()
        .is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL))
    {
        // No such cloner: load the driver, as `ifconfig create` does.
        // SAFETY: kldload(2) with a NUL-terminated name.
        let loaded = unsafe { kldload(c"if_tuntap".as_ptr()) } >= 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST);
        if loaded {
            created = create();
        }
    }
    match created {
        Ok(()) => {
            info!("freebsd: created tun interface {name} (dev node materialised)");
            Ok(())
        }
        // Someone else created it.
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            info!("freebsd: tun interface {name} already exists");
            Ok(())
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("creating tun interface {name} failed: {e}"),
        )),
    }
}

/// Destroys the interface [`ensure_tun_device`] created, like `ifconfig
/// <name> destroy`.
pub fn destroy_tun_device(name: &str) -> io::Result<()> {
    // `_IOW('i', 121, struct ifreq)`.
    const SIOCIFDESTROY: libc::c_ulong = 0x8020_6979;

    let (fd, mut ifr) = interface_request(name)?;
    // SAFETY: SIOCIFDESTROY reads one ifreq, which `ifr` is.
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCIFDESTROY, &mut ifr) } == 0 {
        info!("freebsd: destroyed tun interface {name}");
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        Err(io::Error::new(
            e.kind(),
            format!("destroying tun interface {name} failed: {e}"),
        ))
    }
}

/// A socket and an `ifreq` naming `name`, for an interface ioctl.
fn interface_request(name: &str) -> io::Result<(OwnedFd, libc::ifreq)> {
    const _: () = assert!(size_of::<libc::ifreq>() == 32);

    // SAFETY: an all-zero ifreq is valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.is_empty() || name.contains('\0') || name.len() >= ifr.ifr_name.len() {
        return Err(new_io_error(format!("invalid tun name: {name:?}")));
    }
    for (dst, src) in ifr.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as std::ffi::c_char;
    }
    // SAFETY: plain socket(2) call; the result is checked below.
    let fd = unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is owned by nothing else.
    Ok((unsafe { OwnedFd::from_raw_fd(fd) }, ifr))
}

/// Per-destination route used when `route_all` is disabled (the same role as
/// the Linux `add_route`). Adds an interface route into the default FIB 0.
pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    let scope = match dest.addr() {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => via.index,
        _ => 0,
    };
    add(0, (*dest, scope), Gateway::Link(via.index))
}

/// Install `default -> <real gateway>` into the bypass FIB so that clash (which
/// runs inside that FIB) can reach the internet directly. Shared by both
/// full-tun (`route_all`) and partial-tun modes.
///
/// Because the bypass FIB starts empty (it has none of FIB 0's on-link subnet
/// routes), adding a `default -> <gw>` route would fail with `Invalid
/// argument` (the kernel can't resolve the gateway). We therefore first install
/// a host route marking the gateway as on-link via the original outgoing
/// interface, then add the default route.
///
/// Every add accepts an existing route: a run that was killed may have left
/// the bypass FIB dirty.
fn install_bypass_default(
    bypass: &Bypass,
    fib: u32,
    require_v6: bool,
) -> io::Result<()> {
    let ((gw4, _), iface4) = bypass.v4;
    add(fib, (IpNet::from(gw4), 0), Gateway::Link(iface4))?;
    add(fib, (default_net(false), 0), Gateway::Ip(gw4, 0))?;
    let Some(((gw6, scope), iface6)) = bypass.v6 else {
        return Ok(());
    };
    if let Err(e) = add(fib, (IpNet::from(gw6), scope), Gateway::Link(iface6)) {
        warn!("freebsd tun: no IPv6 gateway host route in bypass FIB {fib}: {e}");
    }
    match add(fib, (default_net(true), 0), Gateway::Ip(gw6, scope)) {
        Err(e) if !require_v6 => {
            warn!("freebsd tun: no IPv6 default route in bypass FIB {fib}: {e}");
            Ok(())
        }
        added => added,
    }
}

/// Tear down [`install_bypass_default`] in best-effort fashion (used by both
/// full-tun crashes and clean shutdown).
fn uninstall_bypass_default(fib: u32, gw4: NextHop, gw6: Option<NextHop>) {
    for (ipv6, (gw, scope)) in
        [(false, gw4)].into_iter().chain(gw6.map(|g| (true, g)))
    {
        delete(fib, (default_net(ipv6), 0));
        delete(fib, (IpNet::from(gw), scope));
    }
}

/// The host's default gateways, captured before FIB 0 changes, with the
/// interfaces the bypass FIB needs to mark them on-link.
struct Bypass {
    v4: (NextHop, u32),
    v6: Option<(NextHop, u32)>,
}

/// The bypass FIB: not FIB 0, the host's own, and net.fibs is at most 65535.
/// Checked before changing any route.
pub fn check_route_table(cfg: &TunConfig) -> io::Result<()> {
    if !(1..65535).contains(&cfg.route_table) {
        return Err(new_io_error(format!(
            "route-table {} is not a FreeBSD bypass FIB (1-65534)",
            cfg.route_table
        )));
    }
    Ok(())
}

/// What both setups do first: restore what a killed run left, read the
/// gateways, and make room for the bypass FIB. With `strict_v6`, an IPv6
/// default that cannot be looked up is an error: route_all would replace it
/// without being able to restore it.
fn prepare_bypass(cfg: &TunConfig, strict_v6: bool) -> io::Result<Bypass> {
    check_route_table(cfg)?;
    // A previous run that was killed did not clean up: FIB 0's default may
    // still point at its TUN.
    if let Some(prev) = FibState::load() {
        restore_stale_state(&prev)?;
    }
    let v4 = default_gateway_and_iface(false)?.ok_or_else(|| {
        new_io_error(
            "freebsd tun requires an existing IPv4 default route to back up into \
             the bypass FIB"
                .to_string(),
        )
    })?;
    let v6 = if cfg.gateway_v6.is_none() {
        None
    } else if strict_v6 {
        default_gateway_and_iface(true)?
    } else {
        default_gateway_and_iface(true).unwrap_or_else(|e| {
            warn!("freebsd tun: no IPv6 default for the bypass FIB: {e}");
            None
        })
    };
    ensure_fibs(cfg.route_table + 1)?;
    Ok(Bypass { v4, v6 })
}

/// FIB-based policy routing, the FreeBSD analogue of Linux's
/// `setup_policy_routing` (used when `route_all` is true).
///
/// State is persisted so crashes can be cleaned up and a relaunch is
/// idempotent: if a previous run left the routing tables already migrated we
/// reuse the saved original gateway instead of re-reading (now incorrect)
/// the default route, which by then points at the tun.
pub fn setup_policy_routing(
    tun_cfg: &TunConfig,
    via: &OutboundInterface,
) -> io::Result<()> {
    let bypass_fib = tun_cfg.route_table;
    let enable_v6 = tun_cfg.gateway_v6.is_some();
    let bypass = prepare_bypass(tun_cfg, true)?;

    // Saved first: if we are killed or rollback fails, the next run restores
    // FIB 0 from it.
    let state = FibState {
        tun_name: via.name.clone(),
        fib: bypass_fib,
        gw4: bypass.v4.0,
        gw6: bypass.v6.map(|(gw, _)| gw),
        route_all: true,
        route_all_v6: enable_v6,
    };
    state.save()?;

    // Switch FIB 0 (default routing table) over to the tun interface. The
    // `add` accepts an existing route in case FIB 0 default already points at
    // the tun (e.g. a previous run crashed after moving it but before writing
    // state). Without the IPv6 one, IPv6 traffic would bypass the tun.
    let families: &[bool] = if enable_v6 { &[false, true] } else { &[false] };
    let moved = families.iter().try_for_each(|&ipv6| {
        delete(0, (default_net(ipv6), 0));
        add(0, (default_net(ipv6), 0), Gateway::Link(via.index))
    });

    // If installing the bypass default fails we must roll FIB 0's default route
    // back so the host does NOT lose connectivity (the most expensive mistake
    // this module can make).
    let set_up =
        moved.and_then(|()| install_bypass_default(&bypass, bypass_fib, enable_v6));
    if let Err(e) = set_up {
        warn!("freebsd tun setup failed, rolling FIB 0 default back: {e}");
        let restored = restore_defaults(&state);
        uninstall_bypass_default(bypass_fib, state.gw4, state.gw6);
        match restored {
            Ok(()) => FibState::remove(),
            Err(r) => warn!("freebsd tun: rollback failed, state kept: {r}"),
        }
        return Err(e);
    }

    // Push the whole clash process onto the bypass FIB so every outbound socket
    // it opens hereafter uses the physical gateway directly (no tun loop).
    set_process_fib(bypass_fib)?;

    Ok(())
}

/// Partial-tun setup: like `setup_policy_routing` but leaves FIB 0's default
/// route untouched. Only the per-listed `routes` (already added to FIB 0 by the
/// caller via `add_route`) are funnelled into the tun; everything else on the
/// host still uses the normal default route. clash itself is moved onto the
/// bypass FIB so its own DIRECT outbounds escape via the physical gateway
/// instead of looping back through the tun for the captured destinations.
///
/// This is the FreeBSD equivalent of Linux's `routes: [...]+ fwmark` rollback
/// (FreeBSD has no fwmark, so we lean on FIBs instead).
pub fn setup_partial_fib(
    tun_cfg: &TunConfig,
    via: &OutboundInterface,
) -> io::Result<()> {
    let bypass_fib = tun_cfg.route_table;
    // FIB 0's IPv6 default stays: without a usable one, the bypass FIB just
    // has none.
    let bypass = prepare_bypass(tun_cfg, false)?;
    // Partial mode never moved FIB 0's default, so there is nothing to roll
    // back on failure — just propagate the error.
    install_bypass_default(&bypass, bypass_fib, false)?;

    FibState {
        tun_name: via.name.clone(),
        fib: bypass_fib,
        gw4: bypass.v4.0,
        gw6: bypass.v6.map(|(gw, _)| gw),
        route_all: false,
        route_all_v6: false,
    }
    .save()?;

    set_process_fib(bypass_fib)?;
    Ok(())
}

/// Reverse the FIB setup performed by `setup_policy_routing` /
/// `setup_partial_fib`: drop the bypass-FIB default route, and (only for the
/// full `route_all` case, where we moved FIB 0's default onto the tun) restore
/// the original default route in FIB 0. Best-effort — missing state means a
/// clean-up was already performed (or setup never happened), which is fine.
pub fn maybe_routes_clean_up(tun_cfg: &TunConfig) -> io::Result<()> {
    if !tun_cfg.enable {
        return Ok(());
    }

    let Some(state) = FibState::load() else {
        warn!(
            "freebsd tun clean-up: no persisted state, nothing to restore (already \
             clean or setup never completed)"
        );
        return Ok(());
    };
    let bypass_fib = state.fib;
    // Sockets opened from now on use FIB 0 again.
    let _ = set_process_fib(0);

    // Restore the original IPv4/IPv6 default route in FIB 0 *only* if we
    // actually moved it during setup (route_all). Partial mode leaves FIB 0's
    // default untouched, so reinstalling here would duplicate an existing
    // route and produce "route already in table" noise.
    let restored = restore_defaults(&state);

    // Drop the bypass-FIB default route(s) installed by both modes, plus the
    // on-link host route(s) we added for the gateways (see
    // install_bypass_default).
    uninstall_bypass_default(bypass_fib, state.gw4, state.gw6);

    // Kept on failure, so the next setup tries restoring again.
    restored?;
    FibState::remove();
    info!(
        "freebsd tun routing cleaned up (fib {} restored to 0, route_all={})",
        bypass_fib, state.route_all
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Run as root in a disposable FreeBSD VM with an IPv4 default route.
    use std::{
        process::Command,
        sync::{Mutex, MutexGuard},
    };

    use super::*;

    /// The tests share FIB 0, the bypass FIB and the state file.
    fn serial() -> MutexGuard<'static, ()> {
        static ROUTES: Mutex<()> = Mutex::new(());
        ROUTES.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sh(cmd: &str) -> String {
        let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr)
    }

    /// `route -n get` for `dst` in `fib`: its gateway and interface.
    fn route_get(
        fib: u32,
        family: &str,
        dst: &str,
    ) -> (Option<String>, Option<String>) {
        let text = sh(&format!("setfib {fib} route -n get {family} {dst}"));
        let field = |name: &str| {
            text.lines()
                .find_map(|l| l.trim().strip_prefix(name))
                .map(|v| v.trim().to_string())
        };
        (field("gateway:"), field("interface:"))
    }

    fn tun(name: &str) -> OutboundInterface {
        ensure_tun_device(name).unwrap();
        sh(&format!("ifconfig {name} up"));
        crate::app::net::get_interface_by_name(name).unwrap()
    }

    fn config(fib: u32, v6: bool) -> TunConfig {
        TunConfig {
            enable: true,
            route_all: true,
            route_table: fib,
            gateway_v6: v6.then(|| "fd00:198:19::1/64".parse().unwrap()),
            ..Default::default()
        }
    }

    #[test]
    #[ignore = "requires root in a disposable FreeBSD VM"]
    fn creates_tun_devices() {
        let _serial = serial();
        ensure_tun_device("tun91").unwrap();
        assert_ne!(interface_index("tun91"), 0);
        // Again: it exists.
        ensure_tun_device("tun91").unwrap();
        destroy_tun_device("tun91").unwrap();
        assert_eq!(interface_index("tun91"), 0);
        // Gone already.
        assert!(destroy_tun_device("tun91").is_err());
        // No cloner by that name, with if_tuntap loaded.
        assert!(ensure_tun_device("clashnope0").is_err());
    }

    #[test]
    fn parses_saved_next_hops() {
        let lo = interface_index("lo0");
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(parse_hop("192.0.2.1"), Some((ip("192.0.2.1"), 0)));
        assert_eq!(parse_hop("fe80::1%lo0"), Some((ip("fe80::1"), lo)));
        assert_eq!(parse_hop("fe80::1%7"), Some((ip("fe80::1"), 7)));
        assert_eq!(format_hop((ip("fe80::1"), lo)), "fe80::1%lo0");
        // A link-local address needs its interface, and only it has one.
        assert_eq!(parse_hop("fe80::1"), None);
        assert_eq!(parse_hop("fe80::1%nosuch0"), None);
        assert_eq!(parse_hop("fe80::1%65536"), None);
        assert_eq!(parse_hop("192.0.2.1%lo0"), None);
    }

    #[test]
    #[ignore = "requires root in a disposable FreeBSD VM"]
    fn reads_the_default_route() {
        let _serial = serial();
        let (gateway, iface) = route_get(0, "-4", "default");
        let ((ip, scope), index) =
            default_gateway_and_iface(false).unwrap().unwrap();
        assert_eq!(Some(ip.to_string()), gateway);
        assert_eq!(scope, 0);
        assert_eq!(interface_name(index), iface);
        // An empty FIB has none.
        ensure_fibs(5).unwrap();
        assert!(
            route_request(4, RTM_GET, (default_net(false), 0), None)
                .is_err_and(|e| e.raw_os_error() == Some(libc::ESRCH))
        );
    }

    #[test]
    #[ignore = "requires root in a disposable FreeBSD VM"]
    fn adds_partial_routes() {
        let _serial = serial();
        let via = tun("tun92");
        for (dst, family, probe) in [
            ("192.0.2.0/24", "-4", "192.0.2.7"),
            ("198.51.100.9/32", "-4", "198.51.100.9"),
            ("2001:db8::/32", "-6", "2001:db8::7"),
        ] {
            add_route(&via, &dst.parse().unwrap()).unwrap();
            // Already there.
            add_route(&via, &dst.parse().unwrap()).unwrap();
            assert_eq!(
                route_get(0, family, probe).1.as_deref(),
                Some("tun92"),
                "{dst}"
            );
        }
        sh("ifconfig tun92 destroy");
    }

    #[test]
    #[ignore = "requires root in a disposable FreeBSD VM"]
    fn policy_routing_moves_and_restores_the_default() {
        let _serial = serial();
        let before = route_get(0, "-4", "default");
        let via = tun("tun93");
        let cfg = config(3, false);
        setup_policy_routing(&cfg, &via).unwrap();
        assert_eq!(route_get(0, "-4", "default").1.as_deref(), Some("tun93"));
        assert_eq!(route_get(3, "-4", "default"), before);
        assert_eq!(route_get(3, "-4", before.0.as_deref().unwrap()).1, before.1);
        assert!(sh("sysctl -n net.fibs").trim().parse::<u32>().unwrap() >= 4);

        maybe_routes_clean_up(&cfg).unwrap();
        assert_eq!(route_get(0, "-4", "default"), before);
        assert_eq!(route_get(3, "-4", "default"), (None, None));
        assert!(FibState::load().is_none());
        sh("ifconfig tun93 destroy");
    }

    #[test]
    #[ignore = "requires root in a disposable FreeBSD VM"]
    fn setup_restores_what_a_killed_run_left() {
        let _serial = serial();
        let before = route_get(0, "-4", "default");
        let via = tun("tun94");
        let cfg = config(3, false);
        setup_policy_routing(&cfg, &via).unwrap();
        // Killed, and its TUN destroyed with it.
        sh("ifconfig tun94 destroy");
        assert_eq!(route_get(0, "-4", "default"), (None, None));

        let via = tun("tun95");
        setup_policy_routing(&cfg, &via).unwrap();
        assert_eq!(route_get(0, "-4", "default").1.as_deref(), Some("tun95"));
        assert_eq!(route_get(3, "-4", "default"), before);
        maybe_routes_clean_up(&cfg).unwrap();
        assert_eq!(route_get(0, "-4", "default"), before);
        sh("ifconfig tun95 destroy");
    }

    #[test]
    #[ignore = "requires root in a disposable FreeBSD VM with a link-local IPv6 \
                default route"]
    fn link_local_ipv6_gateways_survive_the_bypass() {
        let _serial = serial();
        let before = route_get(0, "-6", "default");
        assert!(
            before.0.as_deref().is_some_and(|g| g.starts_with("fe80:")),
            "{before:?}"
        );
        let via = tun("tun96");
        let cfg = config(3, true);
        setup_policy_routing(&cfg, &via).unwrap();
        assert_eq!(route_get(0, "-6", "default").1.as_deref(), Some("tun96"));
        assert_eq!(route_get(3, "-6", "default"), before);
        let saved = std::fs::read_to_string(state_file()).unwrap();
        assert!(
            saved.contains(&format!("gw6={}", before.0.as_deref().unwrap())),
            "{saved}"
        );

        maybe_routes_clean_up(&cfg).unwrap();
        assert_eq!(route_get(0, "-6", "default"), before);
        assert_eq!(route_get(3, "-6", "default"), (None, None));
        sh("ifconfig tun96 destroy");
    }
}

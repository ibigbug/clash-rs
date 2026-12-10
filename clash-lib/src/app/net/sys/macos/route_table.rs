//! The macOS default route.
//!
//! The TUN covers the default route with more specific routes and leaves the
//! system's own in place. A socket bound to an interface with `IP_BOUND_IF`
//! that has no route scoped to that interface falls back to the unscoped
//! default route, if it goes through the same interface. Binding to the
//! interface of that route takes traffic past the TUN, through a route the
//! system keeps up to date itself.

use std::io;

use tracing::debug;

use super::route_msg;
use crate::app::net::{OutboundInterface, find_interface};

/// The interface of the system's default route, IPv4 first. Other VPNs'
/// tunnels are not used.
pub fn default_interface() -> Option<OutboundInterface> {
    [libc::AF_INET, libc::AF_INET6]
        .into_iter()
        .find_map(|family| {
            let dump = route_dump(family)
                .inspect_err(|e| debug!("failed to read the routing table: {e}"))
                .ok()?;
            let index = route_msg::primary_interface(&dump)?;
            find_interface(|iface| iface.index == index)
                .filter(|iface| !iface.name.starts_with("utun"))
        })
}

/// The routing table of `family`, as `rt_msghdr` messages.
fn route_dump(family: libc::c_int) -> io::Result<Vec<u8>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_DUMP,
        0,
    ];
    // The table can grow between asking its size and reading it.
    for _ in 0..3 {
        let mut len = 0;
        // SAFETY: a size query: nothing is written but `len`.
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; len + len / 4];
        let mut len = buf.len();
        // SAFETY: `buf` holds `len` writable bytes.
        let ret = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret == 0 {
            buf.truncate(len);
            return Ok(buf);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOMEM) {
            return Err(e);
        }
    }
    Err(io::Error::other("the routing table kept growing"))
}

/// The interface the system routes `dst` through, by a routing socket
/// `RTM_GET`. macOS has no socket marks.
/// Routes do not depend on ports or marks here.
pub fn route_interface(
    dst: std::net::SocketAddr,
    _protocol: socket2::Protocol,
    _mark: Option<u32>,
) -> io::Result<u32> {
    let dst = dst.ip();
    use std::{
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::atomic::{AtomicI32, Ordering},
    };

    static SEQ: AtomicI32 = AtomicI32::new(1);

    // `sockaddr_in` / `sockaddr_in6`: length, family, port, (flowinfo,)
    // address; both sizes are multiples of 4, as the routing socket needs.
    let addr = match dst {
        std::net::IpAddr::V4(ip) => {
            let mut sa = vec![16, libc::AF_INET as u8, 0, 0];
            sa.extend(ip.octets());
            sa.resize(16, 0);
            sa
        }
        std::net::IpAddr::V6(ip) => {
            let mut sa = vec![28, libc::AF_INET6 as u8, 0, 0, 0, 0, 0, 0];
            sa.extend(ip.octets());
            sa.resize(28, 0);
            sa
        }
    };
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let header_len = size_of::<libc::rt_msghdr>();
    // SAFETY: an all-zero `rt_msghdr` is valid.
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_msglen = (header_len + addr.len()) as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_GET as u8;
    header.rtm_addrs = libc::RTA_DST;
    header.rtm_seq = seq;
    let mut req = vec![0u8; header_len];
    // SAFETY: `req` holds exactly one `rt_msghdr`.
    unsafe { std::ptr::write_unaligned(req.as_mut_ptr().cast(), header) };
    req.extend(addr);

    // SAFETY: plain socket(2) call; the result is checked below.
    let fd =
        unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: setsockopt with a `timeval` of that size.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // SAFETY: writing a buffer of the given length.
    if unsafe { libc::write(fd.as_raw_fd(), req.as_ptr().cast(), req.len()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getpid has no preconditions.
    let pid = unsafe { libc::getpid() };
    let mut buf = [0u8; 2048];
    // Every routing socket sees every routing message: skip others'.
    loop {
        // SAFETY: reading into a stack buffer of its length.
        let n = unsafe {
            libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if (n as usize) < header_len {
            continue;
        }
        // SAFETY: the buffer holds at least one `rt_msghdr`.
        let reply: libc::rt_msghdr =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
        if reply.rtm_pid != pid
            || reply.rtm_seq != seq
            || reply.rtm_type != libc::RTM_GET as u8
        {
            continue;
        }
        if reply.rtm_errno != 0 {
            return Err(io::Error::from_raw_os_error(reply.rtm_errno));
        }
        return Ok(reply.rtm_index.into());
    }
}

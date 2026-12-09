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

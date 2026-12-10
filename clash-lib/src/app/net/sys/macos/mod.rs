//! macOS: the routing table and the routing socket (`PF_ROUTE`).
//!
//! Message parsing is built on every platform so its tests run anywhere.

mod route_msg;
mod route_socket;
#[cfg(target_os = "macos")]
mod route_table;

#[cfg(target_os = "macos")]
pub use imp::{EventSource, carries_outbound};
#[cfg(target_os = "macos")]
pub use route_table::{default_interface, route_interface};

#[cfg(target_os = "macos")]
mod imp {
    use std::io;

    use super::{super::LinkEvent, route_socket::RouteSocket};
    use crate::app::net::OutboundInterface;

    /// Our TUN and other VPNs' utun interfaces never carry outbound traffic.
    pub fn carries_outbound(iface: &OutboundInterface) -> bool {
        !iface.name.starts_with("utun")
    }

    /// Routing socket events, without those of utun interfaces.
    pub struct EventSource(RouteSocket);

    impl EventSource {
        pub fn open() -> io::Result<Self> {
            RouteSocket::open().map(Self)
        }

        pub async fn next(&mut self) -> io::Result<LinkEvent> {
            loop {
                let event = self.0.next().await?;
                if !is_utun(event.index) {
                    return Ok(event);
                }
            }
        }
    }

    fn is_utun(index: u32) -> bool {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: `name` holds IF_NAMESIZE bytes as if_indextoname requires.
        let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
        // SAFETY: on success the buffer holds a NUL-terminated name.
        !found.is_null()
            && unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
                .to_bytes()
                .starts_with(b"utun")
    }
}

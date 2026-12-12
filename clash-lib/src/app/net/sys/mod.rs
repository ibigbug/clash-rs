//! What clash-rs reads from the operating system's network configuration,
//! one module per platform. Each provides:
//!
//! - `default_interface()`: the interface of the system's default route, if the
//!   platform can read its routing table;
//! - `carries_outbound(iface)`: false for interfaces that never carry outbound
//!   traffic, such as our TUN;
//! - `EventSource`: link, address and route changes of interfaces that can
//!   carry outbound traffic, with `open()` and `next()`. Where there is none,
//!   `open()` fails with `Unsupported`.
//!
//! Event sources:
//!
//! - macOS: a `PF_ROUTE` socket, which the kernel writes to when an interface
//!   goes up or down (including around sleep), when addresses are added or
//!   removed, and when default routes change.
//! - Windows: IP Helper notifications for routes, IP interfaces and unicast
//!   addresses.
//! - Linux: rtnetlink link, address and route notifications.

#[cfg(any(all(target_os = "linux", not(target_env = "ohos")), test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(not(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "macos",
    windows
)))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
use self::linux as platform;
#[cfg(target_os = "macos")]
use self::macos as platform;
#[cfg(not(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "macos",
    windows
)))]
use self::other as platform;
#[cfg(windows)]
use self::windows as platform;

/// rtnetlink requests, for the TUN's routes and rules.
#[cfg(all(target_os = "linux", not(target_env = "ohos"), feature = "tun"))]
pub(crate) mod netlink {
    pub(crate) use super::linux::{dump_messages, transact};
}

pub use platform::{
    EventSource, carries_outbound, default_interface, route_interface,
};

/// The TUN interfaces this process runs; embedded runtimes can run several.
static RECEIVING_TUNS: std::sync::Mutex<Vec<u32>> =
    std::sync::Mutex::new(Vec::new());

/// Registers a running TUN interface, by index, for as long as it lives.
#[cfg(feature = "tun")]
pub(crate) struct ReceivingTun(u32);

#[cfg(feature = "tun")]
impl ReceivingTun {
    pub(crate) fn register(index: u32) -> Self {
        RECEIVING_TUNS.lock().unwrap().push(index);
        Self(index)
    }
}

#[cfg(feature = "tun")]
impl Drop for ReceivingTun {
    fn drop(&mut self) {
        let mut indices = RECEIVING_TUNS.lock().unwrap();
        if let Some(pos) = indices.iter().position(|&index| index == self.0) {
            indices.swap_remove(pos);
        }
    }
}

pub(crate) fn is_receiving_tun(index: u32) -> bool {
    RECEIVING_TUNS.lock().unwrap().contains(&index)
}

/// Whether a socket with `mark` sending `protocol` to `dst` would enter one of
/// our TUNs. When the system cannot tell, assume it would.
pub(crate) fn routes_into_tun(
    dst: std::net::SocketAddr,
    protocol: socket2::Protocol,
    mark: Option<u32>,
) -> bool {
    route_interface(dst, protocol, mark).map_or(true, is_receiving_tun)
}

/// An interface's link state, addresses or routes changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkEvent {
    pub index: u32,
    pub kind: LinkEventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkEventKind {
    /// The link went up or down, or its flags changed.
    Link,
    /// An address was added or removed.
    Address,
    /// A route through the interface was added, removed or changed.
    Route,
}

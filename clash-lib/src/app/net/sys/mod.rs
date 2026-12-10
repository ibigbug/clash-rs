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

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use self::linux as platform;
#[cfg(target_os = "macos")]
use self::macos as platform;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use self::other as platform;
#[cfg(windows)]
use self::windows as platform;

#[cfg(all(windows, feature = "tun"))]
pub(crate) use self::windows::ReceivingTun;
pub use platform::{EventSource, carries_outbound, default_interface};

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

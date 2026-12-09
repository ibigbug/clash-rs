//! Notifications that an interface's link state, addresses or routes changed.
//!
//! - macOS: a `PF_ROUTE` socket, which the kernel writes to when an interface
//!   goes up or down (including around sleep), when addresses are added or
//!   removed, and when default routes change.
//! - Windows: IP Helper notifications for routes, IP interfaces and unicast
//!   addresses.

/// An interface's link state or addresses changed.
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

#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(windows)]
mod win;

#[cfg(target_os = "macos")]
pub use macos::RouteSocket;
#[cfg(windows)]
pub use win::NotifySource;

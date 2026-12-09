//! Notifications that an interface's link state, addresses or routes changed.
//!
//! - macOS: a `PF_ROUTE` socket, which the kernel writes to when an interface
//!   goes up or down (including around sleep) and when addresses are added or
//!   removed.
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

#[cfg(target_os = "macos")]
pub use macos::RouteSocket;
#[cfg(windows)]
pub use win::NotifySource;

/// Decodes the interface and address messages a Darwin routing socket
/// returns, ignoring every other message.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_route_messages(mut buf: &[u8]) -> Vec<LinkEvent> {
    // <net/route.h>
    const RTM_VERSION: u8 = 5;
    const RTM_NEWADDR: u8 = 0xc;
    const RTM_DELADDR: u8 = 0xd;
    const RTM_IFINFO: u8 = 0xe;
    // `if_msghdr` and `ifa_msghdr` both start with u16 length, u8 version,
    // u8 type, i32 addrs, i32 flags, u16 index.
    const INDEX_OFFSET: usize = 12;

    let mut events = Vec::new();
    while buf.len() >= 4 {
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        if len < 4 || len > buf.len() {
            break;
        }
        let (msg, rest) = buf.split_at(len);
        buf = rest;
        if msg[2] != RTM_VERSION || msg.len() < INDEX_OFFSET + 2 {
            continue;
        }
        let kind = match msg[3] {
            RTM_IFINFO => LinkEventKind::Link,
            RTM_NEWADDR | RTM_DELADDR => LinkEventKind::Address,
            _ => continue,
        };
        let index =
            u16::from_ne_bytes([msg[INDEX_OFFSET], msg[INDEX_OFFSET + 1]]) as u32;
        events.push(LinkEvent { index, kind });
    }
    events
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        collections::VecDeque,
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    use tokio::io::{Interest, unix::AsyncFd};

    use super::{LinkEvent, parse_route_messages};

    /// A nonblocking `PF_ROUTE` socket.
    pub struct RouteSocket {
        fd: AsyncFd<OwnedFd>,
        pending: VecDeque<LinkEvent>,
    }

    impl RouteSocket {
        pub fn open() -> io::Result<Self> {
            // SAFETY: plain socket(2) call; the result is checked below.
            let fd = unsafe {
                libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC)
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a newly created descriptor we own.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: fcntl on a valid descriptor.
            let set = unsafe {
                let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
                flags >= 0
                    && libc::fcntl(
                        fd.as_raw_fd(),
                        libc::F_SETFL,
                        flags | libc::O_NONBLOCK,
                    ) >= 0
            };
            if !set {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the `OwnedFd` keeps the descriptor open for as long as
            // the `AsyncFd` owns it.
            let fd =
                unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }
                    .map_err(io::Error::from)?;
            Ok(Self {
                fd,
                pending: VecDeque::new(),
            })
        }

        pub async fn next(&mut self) -> io::Result<LinkEvent> {
            let mut buf = [0u8; 2048];
            loop {
                if let Some(event) = self.pending.pop_front() {
                    return Ok(event);
                }
                let n = self
                    .fd
                    .async_io(Interest::READABLE, |fd| {
                        // SAFETY: reading into a stack buffer of the given
                        // length.
                        let n = unsafe {
                            libc::read(
                                fd.as_raw_fd(),
                                buf.as_mut_ptr().cast(),
                                buf.len(),
                            )
                        };
                        if n < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    })
                    .await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.pending.extend(parse_route_messages(&buf[..n]));
            }
        }
    }
}

#[cfg(windows)]
mod win {
    use std::{collections::HashMap, ffi::c_void, io, ptr::NonNull};

    use tokio::sync::mpsc;
    use windows::Win32::{
        Foundation::HANDLE,
        NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, FreeMibTable, GetIpInterfaceEntry,
            GetIpInterfaceTable, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
            MibParameterNotification, NotifyIpInterfaceChange, NotifyRouteChange2,
            NotifyUnicastIpAddressChange,
        },
        Networking::WinSock::{ADDRESS_FAMILY, AF_UNSPEC},
    };

    use super::{LinkEvent, LinkEventKind};

    enum Change {
        Route(u32),
        Address(u32),
        Interface(ADDRESS_FAMILY, u32),
    }

    type Sender = mpsc::UnboundedSender<Change>;
    type InterfaceKey = (u16, u32);
    /// The parameters that can change which interface carries outbound traffic.
    type InterfaceState = (bool, u32);

    /// Route, IP interface and unicast address change notifications.
    pub struct NotifySource {
        changes: mpsc::UnboundedReceiver<Change>,
        interfaces: HashMap<InterfaceKey, InterfaceState>,
        registrations: Vec<Registration>,
        /// Read by the callbacks until the registrations are cancelled.
        sender: NonNull<Sender>,
    }

    // SAFETY: `sender` is only read through shared references, and
    // `UnboundedSender` is `Sync`.
    unsafe impl Send for NotifySource {}

    impl Drop for NotifySource {
        fn drop(&mut self) {
            // Cancelling waits for callbacks in progress.
            self.registrations.clear();
            // SAFETY: from `Box::into_raw` in `open`; no callback runs any
            // more.
            drop(unsafe { Box::from_raw(self.sender.as_ptr()) });
        }
    }

    struct Registration(HANDLE);

    impl Drop for Registration {
        fn drop(&mut self) {
            // SAFETY: the handle comes from a successful Notify* call and is
            // cancelled once.
            if let Err(e) = unsafe { CancelMibChangeNotify2(self.0) }.ok() {
                tracing::warn!(
                    "failed to cancel a network change notification: {e}"
                );
            }
        }
    }

    /// # Safety
    /// `context` must be null or point to a live `Sender`.
    unsafe fn send(context: *const c_void, change: Change) {
        // SAFETY: the caller guarantees `context`.
        if let Some(sender) = unsafe { context.cast::<Sender>().as_ref() } {
            // The receiver is gone once the watch has stopped.
            let _ = sender.send(change);
        }
    }

    // Parameter notifications also report routine updates, such as address
    // lifetimes refreshed by router advertisements or DHCP renewals.

    unsafe extern "system" fn route_changed(
        context: *const c_void,
        row: *const MIB_IPFORWARD_ROW2,
        typ: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: the OS passes the registered context and a row or null.
        unsafe {
            let Some(row) = row.as_ref() else { return };
            if typ != MibParameterNotification
                || row.DestinationPrefix.PrefixLength == 0
            {
                send(context, Change::Route(row.InterfaceIndex));
            }
        }
    }

    unsafe extern "system" fn interface_changed(
        context: *const c_void,
        row: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: the OS passes the registered context and a row or null.
        unsafe {
            if let Some(row) = row.as_ref() {
                send(context, Change::Interface(row.Family, row.InterfaceIndex));
            }
        }
    }

    unsafe extern "system" fn address_changed(
        context: *const c_void,
        row: *const MIB_UNICASTIPADDRESS_ROW,
        typ: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: the OS passes the registered context and a row or null.
        unsafe {
            if let Some(row) = row.as_ref()
                && typ != MibParameterNotification
            {
                send(context, Change::Address(row.InterfaceIndex));
            }
        }
    }

    fn interface_state(
        family: ADDRESS_FAMILY,
        index: u32,
    ) -> Option<InterfaceState> {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceIndex: index,
            ..Default::default()
        };
        // SAFETY: `row` names the interface to read and receives its entry.
        unsafe { GetIpInterfaceEntry(&mut row) }
            .is_ok()
            .then_some((row.Connected, row.Metric))
    }

    fn interface_states() -> io::Result<HashMap<InterfaceKey, InterfaceState>> {
        let mut table = std::ptr::null_mut();
        // SAFETY: on success `table` points to a table we free below.
        unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut table) }.ok()?;
        let Some(table) = NonNull::new(table) else {
            return Ok(HashMap::new());
        };
        let table = table.as_ptr();
        crate::defer! { unsafe { FreeMibTable(table.cast()); } };
        // SAFETY: the table holds NumEntries rows.
        let rows = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
                (*table).NumEntries as usize,
            )
        };
        Ok(rows
            .iter()
            .map(|row| {
                (
                    (row.Family.0, row.InterfaceIndex),
                    (row.Connected, row.Metric),
                )
            })
            .collect())
    }

    impl NotifySource {
        pub fn open() -> io::Result<Self> {
            let (sender, changes) = mpsc::unbounded_channel();
            // On an early return, dropping `source` cancels the registrations
            // made so far and then frees the sender.
            let mut source = Self {
                changes,
                interfaces: interface_states()?,
                registrations: Vec::with_capacity(3),
                sender: NonNull::from(Box::leak(Box::new(sender))),
            };
            let context: *const c_void = source.sender.as_ptr().cast_const().cast();
            let mut handle = HANDLE::default();
            // SAFETY: `context` stays valid until the registrations are
            // cancelled.
            unsafe {
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(route_changed),
                    context,
                    false,
                    &mut handle,
                )
                .ok()?;
                source.registrations.push(Registration(handle));
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface_changed),
                    Some(context),
                    false,
                    &mut handle,
                )
                .ok()?;
                source.registrations.push(Registration(handle));
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address_changed),
                    Some(context),
                    false,
                    &mut handle,
                )
                .ok()?;
                source.registrations.push(Registration(handle));
            }
            Ok(source)
        }

        pub async fn next(&mut self) -> io::Result<LinkEvent> {
            loop {
                let change = self
                    .changes
                    .recv()
                    .await
                    .ok_or(io::ErrorKind::UnexpectedEof)?;
                let (index, kind) = match change {
                    Change::Route(index) => (index, LinkEventKind::Route),
                    Change::Address(index) => (index, LinkEventKind::Address),
                    Change::Interface(family, index) => {
                        if !self.interface_changed(family, index) {
                            continue;
                        }
                        (index, LinkEventKind::Link)
                    }
                };
                return Ok(LinkEvent { index, kind });
            }
        }

        /// Whether the interface appeared, went away, or changed its link
        /// state or metric.
        fn interface_changed(&mut self, family: ADDRESS_FAMILY, index: u32) -> bool {
            let key = (family.0, index);
            let current = interface_state(family, index);
            let previous = match current {
                Some(state) => self.interfaces.insert(key, state),
                None => self.interfaces.remove(&key),
            };
            previous != current
        }
    }

    #[cfg(test)]
    mod tests {
        use windows::Win32::Networking::WinSock::AF_INET;

        use super::*;

        #[tokio::test]
        async fn routine_interface_updates_are_ignored() {
            // The IPv4 loopback pseudo-interface.
            const LOOPBACK: u32 = 1;
            let mut source = NotifySource::open().unwrap();
            assert!(!source.interface_changed(AF_INET, LOOPBACK));
            source.interfaces.clear();
            assert!(source.interface_changed(AF_INET, LOOPBACK));
            assert!(!source.interface_changed(AF_INET, LOOPBACK));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(version: u8, typ: u8, index: u16, len: u16) -> Vec<u8> {
        let mut msg = vec![0u8; len as usize];
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        msg[2] = version;
        msg[3] = typ;
        msg[12..14].copy_from_slice(&index.to_ne_bytes());
        msg
    }

    #[test]
    fn decodes_interface_and_address_messages() {
        let mut buf = message(5, 0xe, 4, 112);
        buf.extend(message(5, 0x1, 4, 92)); // RTM_ADD is ignored
        buf.extend(message(5, 0xc, 7, 20));
        buf.extend(message(5, 0xd, 7, 20));
        buf.extend(message(4, 0xe, 9, 112)); // other version is ignored
        assert_eq!(
            parse_route_messages(&buf),
            [
                LinkEvent {
                    index: 4,
                    kind: LinkEventKind::Link
                },
                LinkEvent {
                    index: 7,
                    kind: LinkEventKind::Address
                },
                LinkEvent {
                    index: 7,
                    kind: LinkEventKind::Address
                },
            ]
        );
    }

    #[test]
    fn stops_at_truncated_messages() {
        let mut buf = message(5, 0xe, 4, 112);
        buf.truncate(50);
        assert!(parse_route_messages(&buf).is_empty());
        assert!(parse_route_messages(&[3, 0, 5]).is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_notifications_register_and_cancel() {
        drop(NotifySource::open().unwrap());
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "adds a route; run as administrator in a disposable Windows guest"]
    async fn windows_route_change_reports_the_interface() {
        fn powershell(command: &str) {
            let status = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("$ErrorActionPreference='Stop'; {command}"),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "{command}");
        }
        // The IPv4 loopback pseudo-interface.
        const LOOPBACK: u32 = 1;
        let route = format!(
            "-DestinationPrefix 198.51.100.0/24 -InterfaceIndex {LOOPBACK} \
             -PolicyStore ActiveStore"
        );
        let expected = LinkEvent {
            index: LOOPBACK,
            kind: LinkEventKind::Route,
        };
        let mut source = NotifySource::open().unwrap();
        powershell(&format!("New-NetRoute {route} | Out-Null"));
        let seen = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let event = source.next().await.unwrap();
                if event == expected {
                    return;
                }
            }
        })
        .await;
        powershell(&format!("Remove-NetRoute {route} -Confirm:$false"));
        seen.expect("no route event for the loopback interface");
    }
}

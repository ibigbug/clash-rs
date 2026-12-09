//! The macOS `PF_ROUTE` event source.

use super::route_msg::{
    RTM_ADD, RTM_CHANGE, RTM_DELADDR, RTM_DELETE, RTM_IFINFO, RTM_NEWADDR,
    RTM_VERSION, default_route, messages,
};
use crate::app::net::sys::{LinkEvent, LinkEventKind};

/// Decodes the interface, address and default route messages a Darwin
/// routing socket returns, ignoring every other message.
pub(super) fn parse_route_messages(buf: &[u8]) -> Vec<LinkEvent> {
    // `if_msghdr` and `ifa_msghdr` both start with u16 length, u8 version,
    // u8 type, i32 addrs, i32 flags, u16 index.
    const INDEX_OFFSET: usize = 12;

    let mut events = Vec::new();
    for msg in messages(buf) {
        if msg[2] != RTM_VERSION {
            continue;
        }
        let event = match msg[3] {
            // The primary interface moves with the unscoped default route,
            // and sockets bound to an interface go out through its default
            // routes.
            RTM_ADD | RTM_DELETE | RTM_CHANGE => {
                default_route(msg).map(|route| LinkEvent {
                    index: route.index,
                    kind: LinkEventKind::Route,
                })
            }
            kind @ (RTM_IFINFO | RTM_NEWADDR | RTM_DELADDR)
                if msg.len() >= INDEX_OFFSET + 2 =>
            {
                Some(LinkEvent {
                    index: u16::from_ne_bytes([
                        msg[INDEX_OFFSET],
                        msg[INDEX_OFFSET + 1],
                    ]) as u32,
                    kind: if kind == RTM_IFINFO {
                        LinkEventKind::Link
                    } else {
                        LinkEventKind::Address
                    },
                })
            }
            _ => None,
        };
        events.extend(event);
    }
    events
}

#[cfg(target_os = "macos")]
pub use socket::RouteSocket;

#[cfg(target_os = "macos")]
mod socket {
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
            // Waking from sleep brings a burst of messages; the default
            // buffer is small. Best effort: a smaller one still works.
            let size: libc::c_int = 256 * 1024;
            // SAFETY: setsockopt with a c_int option value of that size.
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const size).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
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

#[cfg(test)]
mod tests {
    use super::{
        super::route_msg::tests::{
            DEFAULT_V4, HOST_V4, RTF_GATEWAY, RTF_IFSCOPE, RTF_UP, default_v6, route,
        },
        *,
    };

    fn message(version: u8, typ: u8, index: u16, len: u16) -> Vec<u8> {
        let mut msg = vec![0u8; len as usize];
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        msg[2] = version;
        msg[3] = typ;
        msg[12..14].copy_from_slice(&index.to_ne_bytes());
        msg
    }

    fn event(index: u32, kind: LinkEventKind) -> LinkEvent {
        LinkEvent { index, kind }
    }

    #[test]
    fn decodes_interface_and_address_messages() {
        let mut buf = message(5, RTM_IFINFO, 4, 112);
        buf.extend(message(5, RTM_NEWADDR, 7, 20));
        buf.extend(message(5, RTM_DELADDR, 7, 20));
        buf.extend(message(4, RTM_IFINFO, 9, 112)); // other version is ignored
        let mut short = message(5, RTM_IFINFO, 9, 14);
        short.truncate(8);
        short[..2].copy_from_slice(&8u16.to_ne_bytes());
        buf.extend(short); // too short to hold the index
        assert_eq!(
            parse_route_messages(&buf),
            [
                event(4, LinkEventKind::Link),
                event(7, LinkEventKind::Address),
                event(7, LinkEventKind::Address),
            ]
        );
    }

    #[test]
    fn reports_default_route_changes() {
        let up = RTF_UP | RTF_GATEWAY;
        let mut buf = route(RTM_DELETE, 4, up | RTF_IFSCOPE, &DEFAULT_V4);
        buf.extend(route(RTM_ADD, 4, up, &DEFAULT_V4));
        buf.extend(route(RTM_CHANGE, 6, up, &default_v6()));
        assert_eq!(
            parse_route_messages(&buf),
            [
                event(4, LinkEventKind::Route),
                event(4, LinkEventKind::Route),
                event(6, LinkEventKind::Route),
            ]
        );
    }

    #[test]
    fn ignores_other_routes_and_lookups() {
        let up = RTF_UP | RTF_GATEWAY;
        let mut buf = route(RTM_ADD, 4, up, &HOST_V4);
        buf.extend(route(RTM_DELETE, 4, up, &HOST_V4));
        buf.extend(route(0x4, 4, up, &DEFAULT_V4)); // RTM_GET
        assert!(parse_route_messages(&buf).is_empty());
    }
}

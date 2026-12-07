//! Notifications that an interface's link state or addresses changed.
//!
//! Only macOS has an event source so far: a `PF_ROUTE` socket, which the
//! kernel writes to when an interface goes up or down (including around
//! sleep) and when addresses are added or removed.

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
}

#[cfg(target_os = "macos")]
pub use macos::RouteSocket;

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
}

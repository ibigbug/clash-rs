//! Linux: the routing table and network changes, over rtnetlink.
//!
//! Message parsing is built on every platform so its tests run anywhere.

#[cfg_attr(
    not(all(target_os = "linux", not(target_env = "ohos"))),
    allow(dead_code)
)]
mod netlink_msg;

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
pub use imp::{EventSource, carries_outbound, default_interface, route_interface};
#[cfg(all(target_os = "linux", not(target_env = "ohos"), feature = "tun"))]
pub(crate) use imp::{dump_messages, transact};

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod imp {
    use std::{
        collections::{HashMap, VecDeque},
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    use tokio::io::{Interest, unix::AsyncFd};
    use tracing::debug;

    use super::netlink_msg as msg;
    use crate::app::net::{OutboundInterface, find_interface, sys::LinkEvent};

    const RTMGRP_LINK: u32 = 0x1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;

    /// The interface of the main table's default route. Our TUN routes
    /// through its own table and rules, so it is never found here.
    pub fn default_interface() -> Option<OutboundInterface> {
        [libc::AF_INET, libc::AF_INET6]
            .into_iter()
            .find_map(|family| {
                let dump = dump(msg::RTM_GETROUTE, family)
                    .inspect_err(|e| debug!("failed to read the routing table: {e}"))
                    .ok()?;
                let index = msg::primary_interface(&dump)?;
                find_interface(|iface| iface.index == index)
            })
    }

    pub fn carries_outbound(_: &OutboundInterface) -> bool {
        true
    }

    /// The interface a socket with `mark` would send `protocol` to `dst`
    /// through.
    pub fn route_interface(
        dst: std::net::SocketAddr,
        protocol: socket2::Protocol,
        mark: Option<u32>,
    ) -> io::Result<u32> {
        let fd = request(&msg::route_request(dst, i32::from(protocol) as u8, mark))?;
        let mut buf = [0u8; 4096];
        let n = recv(&fd, &mut buf)?;
        for (typ, payload) in msg::messages(&buf[..n]) {
            match typ {
                msg::RTM_NEWROUTE => {
                    return msg::output_interface(payload)
                        .ok_or_else(|| io::ErrorKind::NotFound.into());
                }
                msg::NLMSG_ERROR => return Err(nlmsg_error(payload)),
                _ => {}
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }

    #[cfg(feature = "tun")]
    fn encode(
        message: netlink_packet_route::RouteNetlinkMessage,
        flags: u16,
    ) -> Vec<u8> {
        let mut message = netlink_packet_core::NetlinkMessage::from(message);
        message.header.flags = netlink_packet_core::NLM_F_REQUEST | flags;
        message.header.sequence_number = 1;
        message.finalize();
        let mut buf = vec![0; message.buffer_len()];
        message.serialize(&mut buf);
        buf
    }

    /// Sends `message` with `flags` and waits for the kernel to acknowledge
    /// it.
    #[cfg(feature = "tun")]
    pub(crate) fn transact(
        message: netlink_packet_route::RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<()> {
        let fd = request(&encode(message, netlink_packet_core::NLM_F_ACK | flags))?;
        let mut buf = [0u8; 4096];
        loop {
            let n = recv(&fd, &mut buf)?;
            // A datagram without a whole message (truncated or empty) would
            // leave us waiting for an answer already sent.
            if msg::messages(&buf[..n]).next().is_none() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            for (typ, payload) in msg::messages(&buf[..n]) {
                if typ == msg::NLMSG_ERROR {
                    let e = nlmsg_error(payload);
                    return if e.raw_os_error() == Some(0) {
                        Ok(())
                    } else {
                        Err(e)
                    };
                }
            }
        }
    }

    /// The kernel's answer to the dump request `message`.
    #[cfg(feature = "tun")]
    pub(crate) fn dump_messages(
        message: netlink_packet_route::RouteNetlinkMessage,
    ) -> io::Result<Vec<netlink_packet_route::RouteNetlinkMessage>> {
        use netlink_packet_core::{NetlinkMessage, NetlinkPayload};

        let fd = request(&encode(message, netlink_packet_core::NLM_F_DUMP))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = recv(&fd, &mut buf)?;
            if n < 16 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut rest = &buf[..n];
            while rest.len() >= 16 {
                let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
                if len < 16 || len > rest.len() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let message = NetlinkMessage::<
                    netlink_packet_route::RouteNetlinkMessage,
                >::deserialize(&rest[..len]);
                let typ = u16::from_ne_bytes([rest[4], rest[5]]);
                rest = rest.get((len + 3) & !3..).unwrap_or(&[]);
                // One message the crate cannot decode (such as a rule with a
                // `tun_id`) must not hide the others. A control message
                // (`NLMSG_DONE`, `NLMSG_ERROR`) ends the dump, decoded or not.
                let message = match message {
                    Ok(message) => message,
                    Err(e) if typ < 16 => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            e.to_string(),
                        ));
                    }
                    Err(e) => {
                        tracing::debug!("skipping undecodable netlink message: {e}");
                        continue;
                    }
                };
                match message.payload {
                    // A dump can also end with an error code here.
                    NetlinkPayload::Done(done) if done.code < 0 => {
                        return Err(io::Error::from_raw_os_error(
                            done.code.wrapping_neg(),
                        ));
                    }
                    NetlinkPayload::Done(_) => return Ok(out),
                    NetlinkPayload::Error(e) => {
                        return Err(match e.code {
                            Some(code) => io::Error::from_raw_os_error(
                                code.get().wrapping_neg(),
                            ),
                            None => io::ErrorKind::InvalidData.into(),
                        });
                    }
                    NetlinkPayload::InnerMessage(inner) => out.push(inner),
                    _ => {}
                }
            }
        }
    }

    /// The error an `NLMSG_ERROR` payload carries.
    fn nlmsg_error(payload: &[u8]) -> io::Error {
        match payload.get(..4) {
            Some(code) => io::Error::from_raw_os_error(
                i32::from_ne_bytes(code.try_into().unwrap()).wrapping_neg(),
            ),
            None => io::ErrorKind::InvalidData.into(),
        }
    }

    /// A netlink socket that `req` was sent on, for its answer.
    fn request(req: &[u8]) -> io::Result<OwnedFd> {
        let fd = open(0, 0)?;
        loop {
            // SAFETY: sending a buffer of the given length.
            let sent = unsafe {
                libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0)
            };
            if sent >= 0 {
                return Ok(fd);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    fn open(groups: u32, flags: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: plain socket(2) call; the result is checked below.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created descriptor we own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: an all-zero `sockaddr_nl` is valid.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = groups;
        // SAFETY: binding to a `sockaddr_nl` of its own size.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    fn recv(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: receiving into a buffer of the given length.
            let n = unsafe {
                libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// The kernel's answer to a dump request `typ` for `family`, as netlink
    /// messages.
    fn dump(typ: u16, family: libc::c_int) -> io::Result<Vec<u8>> {
        const NLM_F_REQUEST: u16 = 0x1;
        const NLM_F_DUMP: u16 = 0x300;

        // `nlmsghdr`, then an `rtmsg` (12 bytes; `ifaddrmsg` needs 8) with
        // only the family set.
        let mut req = [0u8; 28];
        req[..4].copy_from_slice(&28u32.to_ne_bytes());
        req[4..6].copy_from_slice(&typ.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[16] = family as u8;
        let fd = request(&req)?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = recv(&fd, &mut buf)?;
            for (typ, payload) in msg::messages(&buf[..n]) {
                match typ {
                    msg::NLMSG_DONE => return Ok(out),
                    msg::NLMSG_ERROR => return Err(nlmsg_error(payload)),
                    _ => {}
                }
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    /// Link, address and default route changes.
    pub struct EventSource {
        fd: AsyncFd<OwnedFd>,
        pending: VecDeque<LinkEvent>,
        /// The flags of each address known to exist, so a renewed one is
        /// not a change.
        addresses: Addresses,
    }

    impl EventSource {
        pub fn open() -> io::Result<Self> {
            let fd = open(
                RTMGRP_LINK
                    | RTMGRP_IPV4_IFADDR
                    | RTMGRP_IPV4_ROUTE
                    | RTMGRP_IPV6_IFADDR
                    | RTMGRP_IPV6_ROUTE,
                libc::SOCK_NONBLOCK,
            )?;
            // Subscribed first, so no address added meanwhile is missed.
            let mut addresses =
                msg::messages(&dump(msg::RTM_GETADDR, libc::AF_UNSPEC)?)
                    .filter(|&(typ, _)| typ == msg::RTM_NEWADDR)
                    .filter_map(|(_, payload)| msg::address(payload))
                    .map(|addr| (addr.key, addr.flags))
                    .collect();
            // Changes queued while the snapshot was taken may already be in
            // it: report them all rather than drop them as unchanged, but
            // still track them, so later renewals are recognized.
            let mut pending = VecDeque::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match recv(&fd, &mut buf) {
                    Ok(n) => {
                        for (typ, payload) in msg::messages(&buf[..n]) {
                            is_change(&mut addresses, typ, payload);
                            pending.extend(msg::link_event(typ, payload));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            // SAFETY: the `OwnedFd` keeps the descriptor open for as long as
            // the `AsyncFd` owns it.
            let fd =
                unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }
                    .map_err(io::Error::from)?;
            Ok(Self {
                fd,
                pending,
                addresses,
            })
        }

        /// The next change. Fails when the kernel dropped events because
        /// they were not read in time (`ENOBUFS`).
        pub async fn next(&mut self) -> io::Result<LinkEvent> {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if let Some(event) = self.pending.pop_front() {
                    return Ok(event);
                }
                let n = self
                    .fd
                    .async_io(Interest::READABLE, |fd| recv(fd, &mut buf))
                    .await?;
                for (typ, payload) in msg::messages(&buf[..n]) {
                    if !is_change(&mut self.addresses, typ, payload) {
                        continue;
                    }
                    self.pending.extend(msg::link_event(typ, payload));
                }
            }
        }
    }

    type Addresses = HashMap<(u32, u8, Vec<u8>), u32>;

    /// Whether a message reports a change, tracking addresses in `addresses`.
    fn is_change(addresses: &mut Addresses, typ: u16, payload: &[u8]) -> bool {
        let addr = match typ {
            msg::RTM_NEWADDR | msg::RTM_DELADDR => msg::address(payload),
            _ => return true,
        };
        let Some(addr) = addr else { return false };
        if typ == msg::RTM_DELADDR {
            addresses.remove(&addr.key);
            return true;
        }
        addresses.insert(addr.key, addr.flags) != Some(addr.flags)
    }

    #[cfg(test)]
    mod tests {
        use std::{process::Command, time::Duration};

        use super::*;
        use crate::app::net::sys::LinkEventKind;

        fn ip(args: &[&str]) -> String {
            let out = Command::new("ip").args(args).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        }

        #[test]
        fn finds_the_interface_of_the_default_route() {
            let Ok(out) = Command::new("ip")
                .args(["-4", "route", "show", "default", "table", "main"])
                .output()
            else {
                return; // no iproute2 here
            };
            let route = String::from_utf8(out.stdout).unwrap();
            let Some(dev) = route
                .split_whitespace()
                .skip_while(|word| *word != "dev")
                .nth(1)
            else {
                return; // no IPv4 default route here
            };
            assert_eq!(default_interface().unwrap().name, dev);
        }

        #[tokio::test]
        #[ignore = "requires CAP_NET_ADMIN, e.g. a disposable network namespace"]
        async fn reports_changes_but_not_renewals() {
            let mut events = EventSource::open().unwrap();
            let mut next = async || {
                tokio::time::timeout(Duration::from_millis(500), events.next())
                    .await
                    .ok()
                    .map(Result::unwrap)
            };
            ip(&["link", "add", "crs-test0", "type", "dummy"]);
            let index = find_interface(|i| i.name == "crs-test0").unwrap().index;
            let link = LinkEvent {
                index,
                kind: LinkEventKind::Link,
            };
            assert_eq!(next().await, Some(link));
            while next().await.is_some() {}

            // Finite lifetimes, as DHCP and router advertisements give.
            let lifetimes = |lft| {
                ip(&[
                    "addr",
                    "replace",
                    "192.0.2.7/24",
                    "dev",
                    "crs-test0",
                    "valid_lft",
                    lft,
                    "preferred_lft",
                    lft,
                ])
            };
            lifetimes("3600");
            let event = next().await.unwrap();
            assert_eq!((event.index, event.kind), (index, LinkEventKind::Address));
            while next().await.is_some() {}

            // The kernel reports the address again; nothing changed.
            lifetimes("7200");
            assert_eq!(next().await, None);

            ip(&["link", "del", "crs-test0"]);
            assert!(next().await.is_some());
        }
    }
}

//! Darwin routing messages (`<net/route.h>`), decoded on every platform so
//! the parsing can be tested anywhere.

pub(crate) const RTM_VERSION: u8 = 5;
pub(crate) const RTM_ADD: u8 = 0x1;
pub(crate) const RTM_DELETE: u8 = 0x2;
pub(crate) const RTM_CHANGE: u8 = 0x3;
pub(crate) const RTM_NEWADDR: u8 = 0xc;
pub(crate) const RTM_DELADDR: u8 = 0xd;
pub(crate) const RTM_IFINFO: u8 = 0xe;

/// Splits a buffer into its messages. Each starts with u16 length, u8
/// version and u8 type.
pub(crate) fn messages(mut buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if buf.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        if len < 4 || len > buf.len() {
            return None;
        }
        let (msg, rest) = buf.split_at(len);
        buf = rest;
        Some(msg)
    })
}

/// A default route an `rt_msghdr` message describes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    pub index: u32,
    /// Scoped to its interface: only sockets bound to it use the route.
    pub scoped: bool,
    pub up: bool,
}

/// The default route `msg` describes, if it is a route message about one.
pub(crate) fn default_route(msg: &[u8]) -> Option<DefaultRoute> {
    // `rt_msghdr`: u16 length, u8 version, u8 type, u16 index, i32 flags at
    // 8, i32 addrs at 12; the addresses follow its 92 bytes, destination
    // first.
    const HEADER_LEN: usize = 92;
    const RTA_DST: i32 = 0x1;
    const RTF_UP: i32 = 0x1;
    const RTF_HOST: i32 = 0x4;
    const RTF_IFSCOPE: i32 = 0x100_0000;

    #[cfg(target_os = "macos")]
    const _: () = assert!(size_of::<libc::rt_msghdr>() == HEADER_LEN);

    if msg.len() < HEADER_LEN || msg[2] != RTM_VERSION {
        return None;
    }
    let int = |at: usize| i32::from_ne_bytes(msg[at..at + 4].try_into().unwrap());
    let (flags, addrs) = (int(8), int(12));
    if addrs & RTA_DST == 0
        || flags & RTF_HOST != 0
        || !is_unspecified(&msg[HEADER_LEN..])
    {
        return None;
    }
    Some(DefaultRoute {
        index: u16::from_ne_bytes([msg[4], msg[5]]) as u32,
        scoped: flags & RTF_IFSCOPE != 0,
        up: flags & RTF_UP != 0,
    })
}

/// The interface of the unscoped default route in a routing table dump: the
/// system's primary interface for that family.
pub(crate) fn primary_interface(dump: &[u8]) -> Option<u32> {
    messages(dump)
        .filter_map(default_route)
        .find(|route| !route.scoped && route.up)
        .map(|route| route.index)
}

/// Whether the sockaddr is the IPv4 or IPv6 unspecified address. Darwin may
/// shorten a sockaddr to its last nonzero byte.
fn is_unspecified(sa: &[u8]) -> bool {
    // Darwin's AF_INET and AF_INET6.
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 30;
    let (Some(&len), Some(&family)) = (sa.first(), sa.get(1)) else {
        return false;
    };
    let (offset, size) = match family {
        AF_INET => (4, 4),
        AF_INET6 => (8, 16),
        _ => return false,
    };
    sa[..(len as usize).min(sa.len())]
        .iter()
        .skip(offset)
        .take(size)
        .all(|&b| b == 0)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const RTF_UP: i32 = 0x1;
    pub(crate) const RTF_GATEWAY: i32 = 0x2;
    pub(crate) const RTF_HOST: i32 = 0x4;
    pub(crate) const RTF_IFSCOPE: i32 = 0x100_0000;

    pub(crate) const DEFAULT_V4: [u8; 16] =
        [16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    pub(crate) const HOST_V4: [u8; 16] =
        [16, 2, 0, 0, 192, 168, 78, 1, 0, 0, 0, 0, 0, 0, 0, 0];

    pub(crate) fn default_v6() -> Vec<u8> {
        let mut sa = vec![0u8; 28];
        sa[0] = 28;
        sa[1] = 30;
        sa
    }

    /// An `rt_msghdr` for a route to `dst` through interface `index`.
    pub(crate) fn route(typ: u8, index: u16, flags: i32, dst: &[u8]) -> Vec<u8> {
        let mut msg = vec![0u8; 92];
        msg[2] = RTM_VERSION;
        msg[3] = typ;
        msg[4..6].copy_from_slice(&index.to_ne_bytes());
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        msg[12..16].copy_from_slice(&0x7i32.to_ne_bytes()); // DST|GATEWAY|NETMASK
        msg.extend(dst);
        msg.extend(HOST_V4); // the gateway
        let len = msg.len() as u16;
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        msg
    }

    const RTM_GET: u8 = 0x4;

    #[test]
    fn decodes_default_routes() {
        let up = RTF_UP | RTF_GATEWAY;
        assert_eq!(
            default_route(&route(RTM_DELETE, 4, up | RTF_IFSCOPE, &DEFAULT_V4)),
            Some(DefaultRoute {
                index: 4,
                scoped: true,
                up: true
            })
        );
        assert_eq!(
            default_route(&route(RTM_ADD, 6, 0, &default_v6())),
            Some(DefaultRoute {
                index: 6,
                scoped: false,
                up: false
            })
        );
        // A shortened sockaddr is still the unspecified address.
        assert!(default_route(&route(RTM_GET, 4, up, &[4, 2, 0, 0])).is_some());
    }

    #[test]
    fn other_routes_are_not_default_routes() {
        let up = RTF_UP | RTF_GATEWAY;
        assert_eq!(default_route(&route(RTM_ADD, 4, up, &HOST_V4)), None);
        // A host route to the unspecified address.
        assert_eq!(
            default_route(&route(RTM_ADD, 4, up | RTF_HOST, &DEFAULT_V4)),
            None
        );
        // AF_LINK
        assert_eq!(default_route(&route(RTM_ADD, 4, up, &[16, 18, 0, 0])), None);
        let mut old = route(RTM_ADD, 4, up, &DEFAULT_V4);
        old[2] = 4;
        assert_eq!(default_route(&old), None);
        assert_eq!(default_route(&old[..60]), None);
    }

    #[test]
    fn the_primary_interface_has_the_unscoped_default_route() {
        let up = RTF_UP | RTF_GATEWAY;
        let mut dump = route(RTM_GET, 9, up | RTF_IFSCOPE, &DEFAULT_V4);
        dump.extend(route(RTM_GET, 7, up, &HOST_V4));
        dump.extend(route(RTM_GET, 3, RTF_GATEWAY, &DEFAULT_V4)); // down
        dump.extend(route(RTM_GET, 4, up, &DEFAULT_V4));
        assert_eq!(primary_interface(&dump), Some(4));
        assert_eq!(
            primary_interface(&route(RTM_GET, 9, up | RTF_IFSCOPE, &DEFAULT_V4)),
            None
        );
    }

    #[test]
    fn stops_at_truncated_messages() {
        let mut buf = route(RTM_GET, 4, RTF_UP, &DEFAULT_V4);
        buf.truncate(50);
        assert_eq!(messages(&buf).count(), 0);
        assert_eq!(messages(&[3, 0, 5]).count(), 0);
    }
}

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
    const RTA_DST: i32 = 0x1;
    const RTA_NETMASK: i32 = 0x4;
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
    if flags & RTF_HOST != 0
        || !sockaddr(msg, addrs, RTA_DST).is_some_and(is_unspecified)
    {
        return None;
    }
    // `0.0.0.0/1` also has the unspecified destination. A netmask is
    // shortened to its last nonzero byte; a default route's has none.
    if sockaddr(msg, addrs, RTA_NETMASK)
        .is_some_and(|mask| mask.iter().skip(2).any(|&b| b != 0))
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

/// The `rt_msghdr` length; its sockaddrs follow.
const HEADER_LEN: usize = 92;

/// The sockaddr for `RTA_*` bit `which`, cut to its own length. They follow
/// the header in bit order, each padded to 4 bytes; an empty one takes 4.
fn sockaddr(msg: &[u8], addrs: i32, which: i32) -> Option<&[u8]> {
    let mut at = HEADER_LEN;
    for bit in (0..8).map(|i| 1 << i) {
        if addrs & bit == 0 {
            continue;
        }
        let len = *msg.get(at)? as usize;
        if bit == which {
            return msg.get(at..(at + len).min(msg.len()));
        }
        at += if len == 0 { 4 } else { (len + 3) & !3 };
    }
    None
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
        msg.extend([0; 4]); // the netmask of a default route
        let len = msg.len() as u16;
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        msg
    }

    const RTM_GET: u8 = 0x4;

    /// `route()` with `mask` as the netmask.
    fn masked(dst: &[u8], mask: &[u8]) -> Vec<u8> {
        let mut msg = route(RTM_DELETE, 4, RTF_UP | RTF_GATEWAY, dst);
        msg.truncate(msg.len() - 4);
        msg.extend(mask);
        msg.resize(msg.len().next_multiple_of(4), 0);
        let len = msg.len() as u16;
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        msg
    }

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
        // 0.0.0.0/1 and ::/1, as another VPN may add them.
        assert_eq!(
            default_route(&masked(&DEFAULT_V4, &[5, 0, 0, 0, 0x80])),
            None
        );
        let mut v6_mask = vec![9, 0, 0, 0, 0, 0, 0, 0, 0x80];
        assert_eq!(default_route(&masked(&default_v6(), &v6_mask)), None);
        // A netmask of zeros is a default route's, whatever its length.
        v6_mask[8] = 0;
        assert!(default_route(&masked(&default_v6(), &v6_mask)).is_some());
        assert!(
            default_route(&masked(&DEFAULT_V4, &[8, 2, 0, 0, 0, 0, 0, 0])).is_some()
        );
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

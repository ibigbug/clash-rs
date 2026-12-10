//! rtnetlink messages (`<linux/rtnetlink.h>`), decoded on every platform so
//! the parsing can be tested anywhere.

use crate::app::net::sys::{LinkEvent, LinkEventKind};

pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub(crate) const RTM_NEWLINK: u16 = 16;
pub(crate) const RTM_DELLINK: u16 = 17;
pub(crate) const RTM_NEWADDR: u16 = 20;
pub(crate) const RTM_DELADDR: u16 = 21;
pub(crate) const RTM_GETADDR: u16 = 22;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
pub(crate) const RTM_GETROUTE: u16 = 26;

/// `nlmsghdr` length; the payload follows.
const HEADER_LEN: usize = 16;
/// `rtmsg` length; its attributes follow.
const RTMSG_LEN: usize = 12;

/// Splits a buffer into `(type, payload)` messages. Each starts with u32
/// length and u16 type and is padded to 4 bytes.
pub(crate) fn messages(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < HEADER_LEN {
            return None;
        }
        let len = u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize;
        if len < HEADER_LEN || len > buf.len() {
            return None;
        }
        let typ = u16::from_ne_bytes([buf[4], buf[5]]);
        let payload = &buf[HEADER_LEN..len];
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
        Some((typ, payload))
    })
}

/// The attributes after `offset` in a payload, as `(type, value)`.
fn attributes(payload: &[u8], offset: usize) -> impl Iterator<Item = (u16, &[u8])> {
    let mut buf = payload.get(offset..).unwrap_or_default();
    std::iter::from_fn(move || {
        if buf.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        if len < 4 || len > buf.len() {
            return None;
        }
        // The top bits are flags.
        let typ = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3fff;
        let value = &buf[4..len];
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
        Some((typ, value))
    })
}

fn u32_at(value: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(value.get(at..at + 4)?.try_into().ok()?))
}

/// A default route of the main table.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DefaultRoute {
    /// The output interface; 0 if the route has none.
    pub index: u32,
    pub metric: u32,
}

/// The main-table default route an `rtmsg` payload describes, if any.
pub(crate) fn default_route(payload: &[u8]) -> Option<DefaultRoute> {
    const RT_TABLE_MAIN: u32 = 254;
    const RTN_UNICAST: u8 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_PRIORITY: u16 = 6;
    const RTA_MULTIPATH: u16 = 9;
    const RTA_TABLE: u16 = 15;

    // `rtmsg`: family, dst_len, src_len, tos, table, protocol, scope, type.
    if payload.len() < RTMSG_LEN || payload[1] != 0 || payload[7] != RTN_UNICAST {
        return None;
    }
    let mut table = u32::from(payload[4]);
    let mut route = DefaultRoute {
        index: 0,
        metric: 0,
    };
    for (typ, value) in attributes(payload, RTMSG_LEN) {
        match typ {
            RTA_TABLE => table = u32_at(value, 0)?,
            RTA_OIF => route.index = u32_at(value, 0)?,
            RTA_PRIORITY => route.metric = u32_at(value, 0)?,
            // `rtnexthop`: u16 length, u8 flags, u8 hops, i32 ifindex.
            RTA_MULTIPATH if route.index == 0 => {
                route.index = u32_at(value, 4).unwrap_or(0)
            }
            _ => {}
        }
    }
    (table == RT_TABLE_MAIN).then_some(route)
}

/// The interface of the main table's default route with the lowest metric in
/// a route dump: the system's primary interface for that family.
pub(crate) fn primary_interface(dump: &[u8]) -> Option<u32> {
    messages(dump)
        .filter(|&(typ, _)| typ == RTM_NEWROUTE)
        .filter_map(|(_, payload)| default_route(payload))
        .filter(|route| route.index != 0)
        .min_by_key(|route| route.metric)
        .map(|route| route.index)
}

/// An `RTM_GETROUTE` request for the route `dst` takes, as for a socket
/// with `mark` sending IP protocol `ip_proto`. The protocol and port select
/// rules such as `ipproto udp dport 53`.
pub(crate) fn route_request(
    dst: std::net::SocketAddr,
    ip_proto: u8,
    mark: Option<u32>,
) -> Vec<u8> {
    const NLM_F_REQUEST: u16 = 0x1;
    const RTA_DST: u16 = 1;
    const RTA_MARK: u16 = 16;
    const RTA_IP_PROTO: u16 = 27;
    const RTA_DPORT: u16 = 29;

    let (family, len, addr) = match dst.ip() {
        std::net::IpAddr::V4(ip) => (2u8, 32u8, ip.octets().to_vec()),
        std::net::IpAddr::V6(ip) => (10u8, 128u8, ip.octets().to_vec()),
    };
    let mut payload = vec![family, len, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut attr = |typ: u16, value: &[u8]| {
        payload.extend(((4 + value.len()) as u16).to_ne_bytes());
        payload.extend(typ.to_ne_bytes());
        payload.extend(value);
        payload.resize(payload.len().next_multiple_of(4), 0);
    };
    attr(RTA_DST, &addr);
    if let Some(mark) = mark {
        attr(RTA_MARK, &mark.to_ne_bytes());
    }
    attr(RTA_IP_PROTO, &[ip_proto]);
    attr(RTA_DPORT, &dst.port().to_be_bytes());
    let mut msg = ((HEADER_LEN + payload.len()) as u32).to_ne_bytes().to_vec();
    msg.extend(RTM_GETROUTE.to_ne_bytes());
    msg.extend(NLM_F_REQUEST.to_ne_bytes());
    msg.extend(1u32.to_ne_bytes()); // seq
    msg.extend(0u32.to_ne_bytes()); // pid: the kernel
    msg.extend(payload);
    msg
}

/// The output interface of a route an `rtmsg` payload describes.
pub(crate) fn output_interface(payload: &[u8]) -> Option<u32> {
    const RTA_OIF: u16 = 4;
    attributes(payload, RTMSG_LEN)
        .find(|&(typ, _)| typ == RTA_OIF)
        .and_then(|(_, value)| u32_at(value, 0))
}

/// An interface address: the kernel reports it again whenever its lifetimes
/// are renewed, e.g. on every IPv6 router advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    /// Interface index, prefix length and address.
    pub key: (u32, u8, Vec<u8>),
    pub flags: u32,
}

/// The address an `ifaddrmsg` payload describes.
pub(crate) fn address(payload: &[u8]) -> Option<Address> {
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    const IFA_FLAGS: u16 = 8;
    const IFADDRMSG_LEN: usize = 8;

    // `ifaddrmsg`: family, prefixlen, flags, scope, index.
    let index = u32_at(payload, 4)?;
    let mut flags = payload[2].into();
    let mut local = Vec::new();
    for (typ, value) in attributes(payload, IFADDRMSG_LEN) {
        match typ {
            IFA_LOCAL => local = value.to_vec(),
            IFA_ADDRESS if local.is_empty() => local = value.to_vec(),
            IFA_FLAGS => flags = u32_at(value, 0)?,
            _ => {}
        }
    }
    Some(Address {
        key: (index, payload[1], local),
        flags,
    })
}

/// The event a message from the link, address or route groups reports.
pub(crate) fn link_event(typ: u16, payload: &[u8]) -> Option<LinkEvent> {
    const IFLA_WIRELESS: u16 = 11;
    const IFINFOMSG_LEN: usize = 16;

    // `ifinfomsg` and `ifaddrmsg` both have the interface index at offset 4.
    let (kind, index) = match typ {
        // Wireless extension events (scans and the like) change nothing.
        RTM_NEWLINK
            if attributes(payload, IFINFOMSG_LEN)
                .any(|(typ, _)| typ == IFLA_WIRELESS) =>
        {
            return None;
        }
        RTM_NEWLINK | RTM_DELLINK => (LinkEventKind::Link, u32_at(payload, 4)?),
        RTM_NEWADDR | RTM_DELADDR => (LinkEventKind::Address, u32_at(payload, 4)?),
        RTM_NEWROUTE | RTM_DELROUTE => {
            (LinkEventKind::Route, default_route(payload)?.index)
        }
        _ => return None,
    };
    Some(LinkEvent { index, kind })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn attr(typ: u16, value: &[u8]) -> Vec<u8> {
        let mut a = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
        a.extend(typ.to_ne_bytes());
        a.extend(value);
        a.resize(a.len().next_multiple_of(4), 0);
        a
    }

    fn message(typ: u16, payload: &[u8]) -> Vec<u8> {
        let mut msg = ((HEADER_LEN + payload.len()) as u32).to_ne_bytes().to_vec();
        msg.extend(typ.to_ne_bytes());
        msg.extend([0; 10]); // flags, seq, pid
        msg.extend(payload);
        msg.resize(msg.len().next_multiple_of(4), 0);
        msg
    }

    /// An `RTM_NEWROUTE` for `dst_len` in `table` through `oif`.
    pub(crate) fn route(dst_len: u8, table: u32, oif: u32, metric: u32) -> Vec<u8> {
        let mut payload =
            vec![2, dst_len, 0, 0, table.min(255) as u8, 3, 0, 1, 0, 0, 0, 0];
        payload.extend(attr(15, &table.to_ne_bytes()));
        payload.extend(attr(6, &metric.to_ne_bytes()));
        payload.extend(attr(4, &oif.to_ne_bytes()));
        message(RTM_NEWROUTE, &payload)
    }

    #[test]
    fn decodes_main_table_default_routes() {
        let msg = route(0, 254, 3, 100);
        let (typ, payload) = messages(&msg).next().unwrap();
        assert_eq!(typ, RTM_NEWROUTE);
        assert_eq!(
            default_route(payload),
            Some(DefaultRoute {
                index: 3,
                metric: 100
            })
        );
        for other in [
            route(24, 254, 3, 0),
            route(0, 2468, 9, 0),
            route(0, 255, 1, 0),
        ] {
            let (_, payload) = messages(&other).next().unwrap();
            assert_eq!(default_route(payload), None);
        }
    }

    #[test]
    fn the_primary_interface_has_the_lowest_metric() {
        let mut dump = route(0, 254, 5, 600); // wlan0
        dump.extend(route(0, 2468, 9, 0)); // our TUN's table
        dump.extend(route(16, 254, 7, 0)); // docker0
        dump.extend(route(0, 254, 2, 100)); // eth0
        dump.extend(message(NLMSG_DONE, &[0; 4]));
        assert_eq!(primary_interface(&dump), Some(2));
        assert_eq!(primary_interface(&route(0, 2468, 9, 0)), None);
    }

    #[test]
    fn multipath_routes_use_the_first_hop() {
        let mut payload = vec![2, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        let mut hop = 8u16.to_ne_bytes().to_vec();
        hop.extend([0, 0]);
        hop.extend(6i32.to_ne_bytes());
        payload.extend(attr(9, &hop));
        let msg = message(RTM_NEWROUTE, &payload);
        assert_eq!(primary_interface(&msg), Some(6));
    }

    #[test]
    fn reports_link_address_and_default_route_changes() {
        let mut ifinfo = vec![0u8; 16];
        ifinfo[4..8].copy_from_slice(&4i32.to_ne_bytes());
        assert_eq!(
            link_event(RTM_DELLINK, &ifinfo),
            Some(LinkEvent {
                index: 4,
                kind: LinkEventKind::Link
            })
        );
        let mut ifaddr = vec![10u8, 64, 0, 0];
        ifaddr.extend(4u32.to_ne_bytes());
        assert_eq!(
            link_event(RTM_NEWADDR, &ifaddr),
            Some(LinkEvent {
                index: 4,
                kind: LinkEventKind::Address
            })
        );
        let msg = route(0, 254, 4, 0);
        let (_, payload) = messages(&msg).next().unwrap();
        assert_eq!(
            link_event(RTM_DELROUTE, payload),
            Some(LinkEvent {
                index: 4,
                kind: LinkEventKind::Route
            })
        );
        let msg = route(24, 254, 4, 0);
        let (_, payload) = messages(&msg).next().unwrap();
        assert_eq!(link_event(RTM_NEWROUTE, payload), None);
        assert_eq!(link_event(RTM_NEWLINK, &[0; 3]), None);
        ifinfo.extend(attr(11, &[0; 8]));
        assert_eq!(link_event(RTM_NEWLINK, &ifinfo), None);
    }

    #[test]
    fn addresses_differ_by_value_prefix_and_flags() {
        let ifaddr = |prefix: u8, flags: u32, ip: [u8; 4]| {
            let mut payload = vec![2, prefix, 0, 0];
            payload.extend(3u32.to_ne_bytes());
            payload.extend(attr(1, &ip));
            payload.extend(attr(2, &ip));
            payload.extend(attr(8, &flags.to_ne_bytes()));
            payload
        };
        let a = address(&ifaddr(24, 0x80, [192, 0, 2, 7])).unwrap();
        assert_eq!(a.key.0, 3);
        assert_eq!(a, address(&ifaddr(24, 0x80, [192, 0, 2, 7])).unwrap());
        assert_ne!(a, address(&ifaddr(24, 0x80, [192, 0, 2, 8])).unwrap());
        assert_ne!(a, address(&ifaddr(16, 0x80, [192, 0, 2, 7])).unwrap());
        // e.g. a tentative address passing duplicate address detection
        assert_ne!(a, address(&ifaddr(24, 0xc0, [192, 0, 2, 7])).unwrap());
    }

    #[test]
    fn encodes_route_queries() {
        let req = route_request("192.0.2.7:53".parse().unwrap(), 17, Some(2468));
        let (typ, payload) = messages(&req).next().unwrap();
        assert_eq!(typ, RTM_GETROUTE);
        assert_eq!(&payload[..2], &[2, 32]);
        let attrs: Vec<_> = attributes(payload, RTMSG_LEN).collect();
        assert_eq!(
            attrs,
            [
                (1, &[192, 0, 2, 7][..]),
                (16, &2468u32.to_ne_bytes()[..]),
                (27, &[17][..]),
                (29, &[0, 53][..]),
            ]
        );

        let req = route_request("[2001:db8::1]:443".parse().unwrap(), 6, None);
        let (_, payload) = messages(&req).next().unwrap();
        assert_eq!(&payload[..2], &[10, 128]);
        assert_eq!(attributes(payload, RTMSG_LEN).count(), 3);

        let msg = route(24, 254, 6, 0);
        let (_, payload) = messages(&msg).next().unwrap();
        assert_eq!(output_interface(payload), Some(6));
    }

    #[test]
    fn stops_at_truncated_messages() {
        let mut msg = route(0, 254, 3, 0);
        msg.truncate(20);
        assert_eq!(messages(&msg).count(), 0);
    }
}

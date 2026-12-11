//! FreeBSD routing messages (`<net/route.h>`), encoded on every platform so
//! they can be tested anywhere.

use std::{
    ffi::c_ulong,
    net::{IpAddr, Ipv6Addr},
};

use ipnet::IpNet;

pub(super) const RTM_ADD: u8 = 0x1;
pub(super) const RTM_DELETE: u8 = 0x2;
pub(super) const RTM_GET: u8 = 0x4;

const RTM_VERSION: u8 = 5;
const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_STATIC: i32 = 0x800;
const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;
const RTA_IFP: i32 = 0x10;
const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 28;

/// Sockaddrs are padded to a `long`.
const LONG: usize = size_of::<c_ulong>();
/// `rt_msghdr`: u16 length, u8 version, u8 type, u16 index, u16 spare, i32
/// flags at 8, addrs at 12, pid at 16, seq at 20, errno at 24, fmask at 28,
/// then `u_long rtm_inits` and the 14 `u_long`s of `rt_metrics`.
pub(super) const HEADER_LEN: usize = 32 + 15 * LONG;
/// `sizeof(struct sockaddr_dl)`.
const SOCKADDR_DL_LEN: usize = 54;

/// Where a route sends its traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Gateway {
    /// A next hop. A link-local one also needs its interface's index.
    Ip(IpAddr, u32),
    /// The other end of an interface, like `route add -interface`.
    Link(u32),
}

/// A route request: the type, the destination, and the gateway of a route
/// to add.
pub(super) struct Request {
    pub kind: u8,
    pub dst: IpNet,
    /// The interface of a link-local destination.
    pub dst_scope: u32,
    pub gateway: Option<Gateway>,
    pub pid: i32,
    pub seq: i32,
}

impl Request {
    pub(super) fn encode(&self) -> Vec<u8> {
        let host = self.dst.prefix_len() == self.dst.max_prefix_len();
        let mut flags = if self.kind == RTM_ADD {
            RTF_UP | RTF_STATIC
        } else {
            0
        };
        let mut addrs = RTA_DST;
        let mut body = sockaddr_ip(self.dst.network(), self.dst_scope);
        match self.gateway {
            Some(Gateway::Ip(ip, scope)) => {
                flags |= RTF_GATEWAY;
                addrs |= RTA_GATEWAY;
                body.extend(sockaddr_ip(ip, scope));
            }
            Some(Gateway::Link(index)) => {
                addrs |= RTA_GATEWAY;
                body.extend(sockaddr_dl(index));
            }
            None => {}
        }
        if host {
            flags |= RTF_HOST;
        } else {
            addrs |= RTA_NETMASK;
            body.extend(netmask(&self.dst));
        }
        // An RTM_GET asks for the interface. The kernel cannot find the one
        // of a link-local gateway outside FIB 0 by itself.
        let ifp = match self.gateway {
            _ if self.kind == RTM_GET => Some(0),
            Some(Gateway::Ip(IpAddr::V6(ip), scope))
                if ip.is_unicast_link_local() && scope != 0 =>
            {
                Some(scope)
            }
            _ => None,
        };
        if let Some(index) = ifp {
            addrs |= RTA_IFP;
            body.extend(sockaddr_dl(index));
        }

        let mut msg = vec![0u8; HEADER_LEN];
        let len = u16::try_from(HEADER_LEN + body.len()).expect("a short message");
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        msg[2] = RTM_VERSION;
        msg[3] = self.kind;
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        msg[12..16].copy_from_slice(&addrs.to_ne_bytes());
        msg[16..20].copy_from_slice(&self.pid.to_ne_bytes());
        msg[20..24].copy_from_slice(&self.seq.to_ne_bytes());
        msg.extend(body);
        msg
    }
}

/// A route the kernel reported.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Route {
    /// The interface the route goes out through.
    pub index: u32,
    /// The next hop, with the interface for a link-local one. `None` for an
    /// interface route.
    pub gateway: Option<(IpAddr, u32)>,
}

/// The answer to request `seq` of process `pid` in `msg`: the route, or the
/// error the kernel set. `None` if `msg` answers something else.
pub(super) fn reply(msg: &[u8], pid: i32, seq: i32) -> Option<Result<Route, i32>> {
    let int = |at: usize| i32::from_ne_bytes(msg[at..at + 4].try_into().unwrap());
    if msg.len() < HEADER_LEN
        || usize::from(u16::from_ne_bytes([msg[0], msg[1]])) != msg.len()
        || msg[2] != RTM_VERSION
        || msg[3] != RTM_GET
        || int(16) != pid
        || int(20) != seq
    {
        return None;
    }
    let errno = int(24);
    if errno != 0 {
        return Some(Err(errno));
    }
    let index = u32::from(u16::from_ne_bytes([msg[4], msg[5]]));
    let gateway = if int(8) & RTF_GATEWAY == 0 {
        None
    } else {
        sockaddrs(msg, int(12))
            .find(|&(bit, _)| bit == RTA_GATEWAY)
            .and_then(|(_, sa)| ip_of(sa, index))
    };
    Some(Ok(Route { index, gateway }))
}

/// The sockaddrs after the header, with their `RTA_*` bits.
fn sockaddrs(msg: &[u8], addrs: i32) -> impl Iterator<Item = (i32, &[u8])> {
    let mut at = HEADER_LEN;
    (0..8)
        .map(|i| 1 << i)
        .filter(move |bit| addrs & bit != 0)
        .map_while(move |bit| {
            let len = usize::from(*msg.get(at)?);
            let sa = msg.get(at..at + len)?;
            at += padded(len);
            Some((bit, sa))
        })
}

/// The address in an `AF_INET` or `AF_INET6` sockaddr, with the interface
/// of a link-local IPv6 one (`index` if it has none).
fn ip_of(sa: &[u8], index: u32) -> Option<(IpAddr, u32)> {
    match *sa.get(1)? {
        AF_INET => {
            let ip: [u8; 4] = sa.get(4..8)?.try_into().ok()?;
            Some((IpAddr::from(ip), 0))
        }
        AF_INET6 => {
            let mut ip: [u8; 16] = sa.get(8..24)?.try_into().ok()?;
            let ip6 = Ipv6Addr::from(ip);
            if !ip6.is_unicast_link_local() {
                return Some((ip6.into(), 0));
            }
            let mut scope = sa
                .get(24..28)
                .map_or(0, |s| u32::from_ne_bytes(s.try_into().unwrap()));
            // The kernel's own form keeps the interface in the address.
            let embedded = u16::from_be_bytes([ip[2], ip[3]]);
            if scope == 0 {
                scope = u32::from(embedded);
            }
            ip[2..4].fill(0);
            Some((
                Ipv6Addr::from(ip).into(),
                if scope == 0 { index } else { scope },
            ))
        }
        _ => None,
    }
}

fn padded(len: usize) -> usize {
    if len == 0 {
        LONG
    } else {
        1 + ((len - 1) | (LONG - 1))
    }
}

fn pad(mut sa: Vec<u8>) -> Vec<u8> {
    sa.resize(padded(sa.len()), 0);
    sa
}

fn sockaddr_ip(ip: IpAddr, scope: u32) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => {
            let mut sa = vec![16, AF_INET, 0, 0];
            sa.extend(ip.octets());
            sa.resize(16, 0);
            pad(sa)
        }
        IpAddr::V6(ip) => {
            let mut sa = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
            let mut octets = ip.octets();
            // The kernel takes a link-local scope embedded in the address,
            // as `route` sends it.
            if ip.is_unicast_link_local() {
                octets[2..4].copy_from_slice(&(scope as u16).to_be_bytes());
            }
            sa.extend(octets);
            // Also in `sin6_scope_id`, which the kernel would otherwise fill
            // with the default zone (`net.inet6.ip6.use_defaultzone`).
            let scope = if ip.is_unicast_link_local() { scope } else { 0 };
            sa.extend(scope.to_ne_bytes());
            pad(sa)
        }
    }
}

fn netmask(dst: &IpNet) -> Vec<u8> {
    sockaddr_ip(dst.netmask(), 0)
}

/// An `AF_LINK` sockaddr for interface `index`.
fn sockaddr_dl(index: u32) -> Vec<u8> {
    let mut sa = vec![0u8; SOCKADDR_DL_LEN];
    sa[0] = SOCKADDR_DL_LEN as u8;
    sa[1] = AF_LINK;
    sa[2..4].copy_from_slice(&(index as u16).to_ne_bytes());
    pad(sa)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(msg: &[u8]) -> (u16, u8, u8, i32, i32) {
        let int =
            |at: usize| i32::from_ne_bytes(msg[at..at + 4].try_into().unwrap());
        (
            u16::from_ne_bytes([msg[0], msg[1]]),
            msg[2],
            msg[3],
            int(8),
            int(12),
        )
    }

    #[test]
    fn encodes_a_default_route_through_an_interface() {
        let msg = Request {
            kind: RTM_ADD,
            dst: "0.0.0.0/0".parse().unwrap(),
            dst_scope: 0,
            gateway: Some(Gateway::Link(7)),
            pid: 42,
            seq: 3,
        }
        .encode();
        let (len, version, kind, flags, addrs) = header(&msg);
        assert_eq!(usize::from(len), msg.len());
        assert_eq!((version, kind), (RTM_VERSION, RTM_ADD));
        assert_eq!(flags, RTF_UP | RTF_STATIC);
        assert_eq!(addrs, RTA_DST | RTA_GATEWAY | RTA_NETMASK);
        let sas: Vec<_> = sockaddrs(&msg, addrs).collect();
        assert_eq!(
            sas[0].1,
            [16, AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(sas[1].1[..2], [54, AF_LINK]);
        assert_eq!(u16::from_ne_bytes([sas[1].1[2], sas[1].1[3]]), 7);
        assert_eq!(sas[2].1, sas[0].1);
        assert_eq!(msg.len(), HEADER_LEN + 16 + padded(54) + 16);
    }

    #[test]
    fn encodes_host_routes_without_a_netmask() {
        let msg = Request {
            kind: RTM_ADD,
            dst: "fe80::1/128".parse().unwrap(),
            dst_scope: 5,
            gateway: Some(Gateway::Ip("fe80::2".parse().unwrap(), 5)),
            pid: 1,
            seq: 1,
        }
        .encode();
        let (_, _, _, flags, addrs) = header(&msg);
        assert_eq!(flags, RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST);
        assert_eq!(addrs, RTA_DST | RTA_GATEWAY | RTA_IFP);
        let ifp = sockaddrs(&msg, addrs).nth(2).unwrap().1;
        assert_eq!(ifp[..2], [54, AF_LINK]);
        assert_eq!(u16::from_ne_bytes([ifp[2], ifp[3]]), 5);
        for sa in sockaddrs(&msg, addrs).take(2).map(|(_, sa)| sa) {
            assert_eq!(sa.len(), 28);
            assert_eq!(&sa[10..12], [0, 5]);
            assert_eq!(sa[24..28], 5u32.to_ne_bytes());
        }
    }

    #[test]
    fn encodes_netmasks() {
        let msg = Request {
            kind: RTM_DELETE,
            dst: "2001:db8:1::7/32".parse().unwrap(),
            dst_scope: 0,
            gateway: None,
            pid: 1,
            seq: 1,
        }
        .encode();
        let (_, _, _, flags, addrs) = header(&msg);
        assert_eq!(flags, 0);
        assert_eq!(addrs, RTA_DST | RTA_NETMASK);
        // Without the host bits.
        let dst = sockaddrs(&msg, addrs).next().unwrap().1;
        assert_eq!(
            dst[8..24],
            "2001:db8::".parse::<Ipv6Addr>().unwrap().octets()
        );
        let mask = sockaddrs(&msg, addrs).nth(1).unwrap().1;
        assert_eq!(&mask[8..14], [0xff, 0xff, 0xff, 0xff, 0, 0]);
    }

    fn get(gateway: Option<Gateway>) -> Vec<u8> {
        Request {
            kind: RTM_GET,
            dst: "::/0".parse().unwrap(),
            dst_scope: 0,
            gateway,
            pid: 9,
            seq: 4,
        }
        .encode()
    }

    /// A reply to `get()` through interface `index`.
    fn answered(mut msg: Vec<u8>, index: u16, flags: i32) -> Vec<u8> {
        msg[4..6].copy_from_slice(&index.to_ne_bytes());
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        msg
    }

    #[test]
    fn decodes_replies() {
        let gw: IpAddr = "2001:db8::1".parse().unwrap();
        let msg = answered(get(Some(Gateway::Ip(gw, 0))), 3, RTF_UP | RTF_GATEWAY);
        assert_eq!(
            reply(&msg, 9, 4),
            Some(Ok(Route {
                index: 3,
                gateway: Some((gw, 0))
            }))
        );
        // Through an interface.
        let msg = answered(get(Some(Gateway::Link(3))), 3, RTF_UP);
        assert_eq!(
            reply(&msg, 9, 4),
            Some(Ok(Route {
                index: 3,
                gateway: None
            }))
        );
        // Another request's.
        assert_eq!(reply(&msg, 9, 5), None);
        assert_eq!(reply(&msg, 8, 4), None);
        assert_eq!(reply(&msg[..HEADER_LEN], 9, 4), None);
        let mut failed = msg;
        failed[24..28].copy_from_slice(&3i32.to_ne_bytes());
        assert_eq!(reply(&failed, 9, 4), Some(Err(3)));
    }

    #[test]
    fn link_local_gateways_keep_their_interface() {
        let gw: IpAddr = "fe80::1".parse().unwrap();
        let msg = answered(get(Some(Gateway::Ip(gw, 2))), 3, RTF_GATEWAY);
        assert_eq!(reply(&msg, 9, 4).unwrap().unwrap().gateway, Some((gw, 2)));
        // In `sin6_scope_id` instead.
        let mut msg = answered(get(Some(Gateway::Ip(gw, 0))), 3, RTF_GATEWAY);
        let at = HEADER_LEN + padded(28);
        msg[at + 24..at + 28].copy_from_slice(&2u32.to_ne_bytes());
        assert_eq!(reply(&msg, 9, 4).unwrap().unwrap().gateway, Some((gw, 2)));
        // Neither: the route's interface.
        let msg = answered(get(Some(Gateway::Ip(gw, 0))), 3, RTF_GATEWAY);
        assert_eq!(reply(&msg, 9, 4).unwrap().unwrap().gateway, Some((gw, 3)));
    }
}

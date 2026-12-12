//! TUN routes. Each platform module provides the same functions:
//!
//! - `add_route`: send one destination range to the TUN;
//! - `maybe_routes_clean_up`: undo what the TUN set up.
//!
//! Linux and FreeBSD also provide `setup_policy_routing`, which sends all
//! traffic to the TUN while our own still reaches the network.

#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(any(target_os = "freebsd", test))]
mod freebsd_route_msg;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(
    windows,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
)))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "freebsd")]
use self::freebsd as platform;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
use self::linux as platform;
#[cfg(target_os = "macos")]
use self::macos as platform;
#[cfg(not(any(
    windows,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
)))]
use self::other as platform;
#[cfg(windows)]
use self::windows as platform;

#[cfg(target_os = "freebsd")]
pub use freebsd::{destroy_tun_device, ensure_tun_device};
use platform::add_route;
pub use platform::maybe_routes_clean_up;

use tracing::warn;

use crate::config::internal::config::TunConfig;

use crate::app::net::get_interface_by_name;

fn tun_interface(
    tun_name: &str,
) -> std::io::Result<crate::app::net::OutboundInterface> {
    get_interface_by_name(tun_name).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("tun interface {} not found", tun_name),
        )
    })
}

/// Windows: an adapter that already existed keeps its own DNS settings, so a
/// profile that manages them has to configure it without touching routes.
#[cfg(windows)]
pub(super) fn configure_existing_dns(
    cfg: &TunConfig,
    name: &str,
) -> std::io::Result<()> {
    if cfg.dns_mode.is_some() {
        let iface = tun_interface(name)?;
        if windows::existing_dns_is_reachable(cfg, |ip| {
            windows::routes_to_interface(ip, iface.index)
        }) {
            windows::configure_dns(cfg, &iface)?;
        } else {
            warn!(
                "keeping DNS on existing TUN {name}: configured DNS servers are \
                 not routed through the adapter"
            );
        }
    }
    Ok(())
}

/// Routes that send all traffic to the TUN while leaving the system's
/// default route in place: the two halves of each family.
#[cfg(any(
    test,
    not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    ))
))]
fn all_traffic_routes(v6: bool) -> Vec<ipnet::IpNet> {
    let mut routes = vec!["0.0.0.0/1", "128.0.0.0/1"];
    if v6 {
        routes.extend(["::/1", "8000::/1"]);
    }
    routes.into_iter().map(|r| r.parse().unwrap()).collect()
}

/// `routes` without 0.0.0.0/8 and ::/8, except the NAT64 prefixes (RFC 6052,
/// RFC 8215) in ::/8. macOS finds the default route for sockets bound to an
/// interface by looking up the unspecified address, which must not lead to
/// the TUN.
#[cfg(any(test, target_os = "macos"))]
fn spare_unspecified(routes: &[ipnet::IpNet]) -> Vec<ipnet::IpNet> {
    use ipnet::IpNet;

    fn subtract(net: IpNet, hole: &IpNet, out: &mut Vec<IpNet>) {
        if hole.contains(&net) {
            return;
        }
        if !net.contains(hole) {
            out.push(net);
            return;
        }
        for subnet in net.subnets(net.prefix_len() + 1).unwrap() {
            subtract(subnet, hole, out);
        }
    }

    let holes: [IpNet; 2] = ["0.0.0.0/8".parse().unwrap(), "::/8".parse().unwrap()];
    let mut spared = routes.to_vec();
    for hole in &holes {
        let mut out = Vec::new();
        for net in spared {
            subtract(net, hole, &mut out);
        }
        spared = out;
    }
    for nat64 in ["64:ff9b::/96", "64:ff9b:1::/48"] {
        let nat64: IpNet = nat64.parse().unwrap();
        if routes.iter().any(|r| r.contains(&nat64)) {
            spared.push(nat64);
        }
    }
    spared
}

/// Linux and FreeBSD send all traffic to the TUN by policy routing, keeping
/// our own traffic out with a socket mark or a separate FIB.
#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
))]
fn add_routes(
    cfg: &TunConfig,
    tun_iface: &crate::app::net::OutboundInterface,
) -> std::io::Result<()> {
    if cfg.route_all {
        return platform::setup_policy_routing(cfg, tun_iface);
    }
    #[cfg(target_os = "freebsd")]
    freebsd::check_route_table(cfg)?;
    for r in &distinct(cfg.routes.clone()) {
        add_route(tun_iface, r)?;
    }
    // FreeBSD has no socket marks: our own DIRECT traffic to the listed
    // destinations must take the bypass FIB.
    #[cfg(target_os = "freebsd")]
    freebsd::setup_partial_fib(cfg, tun_iface)?;
    Ok(())
}

/// Elsewhere all traffic goes through the two halves of each family, which
/// leaves the system's default route in place. The TUN may not list its IPv6
/// address yet, so the configuration decides.
///
/// macOS spares the unspecified address: sockets bound to the outbound
/// interface with nothing scoped to it fall back to the default route, which
/// XNU finds by looking that address up.
#[cfg(not(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
)))]
fn add_routes(
    cfg: &TunConfig,
    tun_iface: &crate::app::net::OutboundInterface,
) -> std::io::Result<()> {
    let routes = if cfg.route_all {
        all_traffic_routes(cfg.gateway_v6.is_some())
    } else {
        cfg.routes.clone()
    };
    #[cfg(target_os = "macos")]
    let routes = spare_unspecified(&routes);
    for r in &distinct(routes) {
        add_route(tun_iface, r)?;
    }
    Ok(())
}

/// `routes` without repeats: adding a route twice fails.
fn distinct(mut routes: Vec<ipnet::IpNet>) -> Vec<ipnet::IpNet> {
    routes.sort();
    routes.dedup();
    routes
}

#[allow(dead_code)]
pub fn maybe_add_routes(cfg: &TunConfig, tun_name: &str) -> std::io::Result<()> {
    if cfg.route_all
        || !cfg.routes.is_empty()
        || (cfg!(windows) && cfg.dns_mode.is_some())
    {
        let tun_iface = tun_interface(tun_name)?;

        if cfg.route_all {
            warn!(
                "route_all is enabled, all traffic will be routed through the tun \
                 interface"
            );
        }
        add_routes(cfg, &tun_iface)?;

        #[cfg(windows)]
        windows::configure_dns(cfg, &tun_iface)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{all_traffic_routes, distinct, spare_unspecified};

    fn covered(routes: &[ipnet::IpNet], ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        routes.iter().any(|r| r.contains(&ip))
    }

    #[test]
    fn repeated_routes_are_added_once() {
        let routes: Vec<ipnet::IpNet> = ["10.0.0.0/8", "192.0.2.0/24", "10.0.0.0/8"]
            .map(|r| r.parse().unwrap())
            .to_vec();
        assert_eq!(distinct(routes).len(), 2);
    }

    #[test]
    fn halves_cover_everything() {
        let routes = all_traffic_routes(true);
        assert_eq!(routes.len(), 4);
        for ip in ["0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "ffff::1"] {
            assert!(covered(&routes, ip), "{ip}");
        }
    }

    #[test]
    fn sparing_the_unspecified_address_covers_the_rest() {
        let routes = spare_unspecified(&all_traffic_routes(true));
        assert_eq!(routes.len(), 18);
        for ip in ["0.0.0.0", "0.255.255.255", "::", "::1", "::ffff:1.2.3.4"] {
            assert!(!covered(&routes, ip), "{ip}");
        }
        for ip in [
            "1.0.0.0",
            "1.1.1.1",
            "127.0.0.1",
            "223.5.5.5",
            "255.255.255.255",
            "100::",
            "2001:db8::1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "fe80::1",
            "ffff::1",
        ] {
            assert!(covered(&routes, ip), "{ip}");
        }
        // Without gaps: the IPv4 ranges add up to all but 0.0.0.0/8.
        let v4: u64 = routes
            .iter()
            .filter(|r| matches!(r, ipnet::IpNet::V4(_)))
            .map(|r| 1u64 << (32 - r.prefix_len()))
            .sum();
        assert_eq!(v4, (1u64 << 32) - (1u64 << 24));
        assert!(
            spare_unspecified(&all_traffic_routes(false))
                .iter()
                .all(|r| r.addr().is_ipv4())
        );
    }

    #[test]
    fn partial_routes_spare_the_unspecified_address_too() {
        let routes: Vec<ipnet::IpNet> = [
            "0.0.0.0/5",
            "0.0.0.0/8",
            "0.1.0.0/16",
            "192.168.0.0/16",
            "::/3",
        ]
        .map(|r| r.parse().unwrap())
        .to_vec();
        let spared = spare_unspecified(&routes);
        for ip in ["0.0.0.0", "0.1.2.3", "::"] {
            assert!(!covered(&spared, ip), "{ip}");
        }
        for ip in [
            "1.2.3.4",
            "7.255.255.255",
            "192.168.1.1",
            "1000::1",
            "64:ff9b::1",
        ] {
            assert!(covered(&spared, ip), "{ip}");
        }
        // Routes clear of both ranges stay as they are.
        assert!(spared.contains(&"192.168.0.0/16".parse().unwrap()));
        // NAT64 only where a route covered it.
        let v4_only = spare_unspecified(&routes[..4]);
        assert!(!covered(&v4_only, "64:ff9b::1"));
    }
}

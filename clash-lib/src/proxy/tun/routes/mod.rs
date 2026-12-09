#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::add_route;
#[cfg(windows)]
pub use windows::maybe_routes_clean_up;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos::add_route;
#[cfg(target_os = "macos")]
pub use macos::maybe_routes_clean_up;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::add_route;
#[cfg(target_os = "linux")]
pub use linux::maybe_routes_clean_up;
#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(target_os = "freebsd")]
use freebsd::add_route;
#[cfg(target_os = "freebsd")]
pub use freebsd::ensure_tun_device;
#[cfg(target_os = "freebsd")]
pub use freebsd::maybe_routes_clean_up;

#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd"
)))]
mod other;
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd"
)))]
use other::add_route;
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd"
)))]
pub use other::maybe_routes_clean_up;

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
/// default route in place: the two halves of each family, or with
/// `spare_unspecified`, ranges that leave out 0.0.0.0/8 and ::/8.
///
/// macOS needs the latter: a socket bound to the outbound interface falls
/// back to the default route, which XNU finds by looking up the unspecified
/// address. Under 0.0.0.0/1 that lookup finds the TUN route instead.
#[cfg(any(test, not(any(target_os = "linux", target_os = "freebsd"))))]
fn all_traffic_routes(v6: bool, spare_unspecified: bool) -> Vec<ipnet::IpNet> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ipnet::{IpNet, Ipv4Net, Ipv6Net};

    // (first octet, prefix length)
    let ranges: Vec<(u8, u8)> = if spare_unspecified {
        (1..=8u8).rev().map(|len| (1u8 << (8 - len), len)).collect()
    } else {
        vec![(0, 1), (128, 1)]
    };
    let mut routes: Vec<IpNet> = ranges
        .iter()
        .map(|&(octet, len)| {
            Ipv4Net::new(Ipv4Addr::new(octet, 0, 0, 0), len)
                .unwrap()
                .into()
        })
        .collect();
    if v6 {
        routes.extend(ranges.iter().map(|&(octet, len)| {
            let first = u16::from(octet) << 8;
            IpNet::from(
                Ipv6Net::new(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0), len)
                    .unwrap(),
            )
        }));
    }
    routes
}

#[allow(dead_code)]
pub fn maybe_add_routes(cfg: &TunConfig, tun_name: &str) -> std::io::Result<()> {
    if cfg.route_all
        || !cfg.routes.is_empty()
        || (cfg!(windows) && cfg.dns_mode.is_some())
    {
        #[cfg(target_os = "linux")]
        linux::check_ip_command_installed()?;

        let tun_iface = tun_interface(tun_name)?;

        if cfg.route_all {
            warn!(
                "route_all is enabled, all traffic will be routed through the tun \
                 interface"
            );

            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            for r in all_traffic_routes(
                tun_iface.addr_v6.is_some(),
                cfg!(target_os = "macos"),
            ) {
                add_route(&tun_iface, &r)?;
            }
            #[cfg(target_os = "linux")]
            {
                linux::setup_policy_routing(cfg, &tun_iface)?;
            }
            #[cfg(target_os = "freebsd")]
            {
                freebsd::setup_policy_routing(cfg, &tun_iface)?;
            }
        } else {
            for r in &cfg.routes {
                add_route(&tun_iface, r)?;
            }
            // Even in partial mode we must push the clash process onto the
            // bypass FIB so its own DIRECT outbounds don't loop back into the
            // tun for the per-listed destinations (FreeBSD has no fwmark).
            #[cfg(target_os = "freebsd")]
            {
                freebsd::setup_partial_fib(cfg, &tun_iface)?;
            }
        }

        #[cfg(windows)]
        windows::configure_dns(cfg, &tun_iface)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::all_traffic_routes;

    fn covered(routes: &[ipnet::IpNet], ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        routes.iter().any(|r| r.contains(&ip))
    }

    #[test]
    fn halves_cover_everything() {
        let routes = all_traffic_routes(true, false);
        assert_eq!(routes.len(), 4);
        for ip in ["0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "ffff::1"] {
            assert!(covered(&routes, ip), "{ip}");
        }
    }

    #[test]
    fn sparing_the_unspecified_address_covers_the_rest() {
        let routes = all_traffic_routes(true, true);
        assert_eq!(routes.len(), 16);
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
            all_traffic_routes(false, true)
                .iter()
                .all(|r| r.addr().is_ipv4())
        );
    }
}

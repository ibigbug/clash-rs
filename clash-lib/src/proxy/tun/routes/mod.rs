#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::add_route;
#[cfg(windows)]
pub use windows::maybe_routes_clean_up;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod scoped_default;
#[cfg(target_os = "macos")]
use macos::add_route;
#[cfg(target_os = "macos")]
pub use macos::{maybe_routes_clean_up, repair_default_route};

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
        windows::configure_dns(cfg, &tun_interface(name)?)?;
    }
    Ok(())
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

        #[cfg(windows)]
        match (cfg.dns_mode, windows::configure_dns(cfg, &tun_iface)) {
            // A profile that manages DNS explicitly must not silently lose it.
            (Some(_), Err(e)) => return Err(e),
            (_, Err(e)) => {
                tracing::error!("failed to configure TUN DNS server: {e}");
            }
            _ => {}
        }

        if cfg.route_all {
            warn!(
                "route_all is enabled, all traffic will be routed through the tun \
                 interface"
            );

            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            {
                use ipnet::IpNet;

                use std::net::Ipv4Addr;

                let mut default_routes = vec![
                    IpNet::new(std::net::IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1)
                        .unwrap(),
                    IpNet::new(std::net::IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1)
                        .unwrap(),
                ];

                if tun_iface.addr_v6.is_some() {
                    // Add default IPv6 route
                    default_routes.append(&mut vec![
                        IpNet::new(
                            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                                0, 0, 0, 0, 0, 0, 0, 0,
                            )),
                            1,
                        )
                        .unwrap(),
                        IpNet::new(
                            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                                0x8000, 0, 0, 0, 0, 0, 0, 0,
                            )),
                            1,
                        )
                        .unwrap(),
                    ]);
                }

                for r in default_routes {
                    add_route(&tun_iface, &r)?;
                }

                #[cfg(target_os = "macos")]
                {
                    macos::maybe_add_default_route()?;
                }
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
    }

    Ok(())
}

use ipnet::IpNet;
use tracing::warn;

use crate::{
    app::net::OutboundInterface, common::errors::new_io_error,
    config::internal::config::TunConfig,
};

/// let's assume that the `route` command is available on macOS
pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> std::io::Result<()> {
    let mut cmd = std::process::Command::new("route");
    cmd.arg("add");

    match dest {
        IpNet::V4(_) => {
            cmd.arg("-net")
                .arg(dest.to_string())
                .arg("-interface")
                .arg(&via.name);
            warn!("executing: route add -net {} -interface {}", dest, via.name);
        }
        IpNet::V6(_) => {
            cmd.arg("-inet6")
                .arg(dest.to_string())
                .arg("-interface")
                .arg(&via.name);
            warn!(
                "executing: route add -inet6 {} -interface {}",
                dest, via.name
            );
        }
    }

    let output = cmd.output()?;

    if !output.status.success() {
        Err(new_io_error("add route failed"))
    } else {
        Ok(())
    }
}

/// Sends all traffic to the TUN, leaving out 0.0.0.0/8 and ::/8.
///
/// Sockets bound to the outbound interface need no route of ours: with
/// nothing scoped to that interface, XNU falls back to the default route,
/// which it finds by looking up the unspecified address. Under 0.0.0.0/1
/// that lookup would find the TUN route instead.
pub fn setup_route_all(
    _: &TunConfig,
    tun_iface: &OutboundInterface,
) -> std::io::Result<()> {
    for r in super::spare_unspecified(&super::all_traffic_routes(
        tun_iface.addr_v6.is_some(),
    )) {
        add_route(tun_iface, &r)?;
    }
    Ok(())
}

/// The routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    Ok(())
}

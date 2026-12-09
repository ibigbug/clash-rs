use ipnet::IpNet;
use tracing::warn;

use crate::{app::net::OutboundInterface, config::internal::config::TunConfig};

#[allow(dead_code)]
pub fn add_route(_: &OutboundInterface, _: &IpNet) -> std::io::Result<()> {
    warn!("add_route is not implemented on {}", std::env::consts::OS);
    Ok(())
}

/// Sends all traffic to the TUN through the two halves of each family,
/// leaving the default route in place.
pub fn setup_route_all(
    _: &TunConfig,
    tun_iface: &OutboundInterface,
) -> std::io::Result<()> {
    for r in super::all_traffic_routes(tun_iface.addr_v6.is_some(), false) {
        add_route(tun_iface, &r)?;
    }
    Ok(())
}

pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    warn!(
        "maybe_routes_clean_up is not implemented on {}",
        std::env::consts::OS
    );
    Ok(())
}

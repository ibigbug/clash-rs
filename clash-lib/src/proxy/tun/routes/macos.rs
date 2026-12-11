use std::io;

use ipnet::IpNet;
use route_manager::{Route, RouteManager};
use tracing::info;

use crate::{app::net::OutboundInterface, config::internal::config::TunConfig};

/// Sends `dest` through `via`, like `route add <dest> -interface <via>`.
pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    info!("adding route {dest} -interface {}", via.name);
    let route =
        Route::new(dest.network(), dest.prefix_len()).with_if_index(via.index);
    RouteManager::new()?.add(&route).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("adding route {dest} -interface {} failed: {e}", via.name),
        )
    })
}

/// The routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> io::Result<()> {
    Ok(())
}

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
    if output.status.success() || already_through(via, dest) {
        return Ok(());
    }
    Err(new_io_error(format!(
        "add route {dest} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// The system may route the TUN's own subnet through it already. A route of
/// another interface, such as another VPN's, is not ours to keep.
fn already_through(via: &OutboundInterface, dest: &IpNet) -> bool {
    crate::app::net::sys::route_interface(
        (dest.network(), 0).into(),
        socket2::Protocol::UDP,
        None,
    )
    .is_ok_and(|index| index == via.index)
}

/// The routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    Ok(())
}

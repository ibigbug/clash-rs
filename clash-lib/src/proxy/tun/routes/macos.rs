use ipnet::IpNet;

use crate::{app::net::OutboundInterface, config::internal::config::TunConfig};

pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> std::io::Result<()> {
    let family = match dest {
        IpNet::V4(_) => "-net",
        IpNet::V6(_) => "-inet6",
    };
    let mut cmd = std::process::Command::new("route");
    cmd.args(["add", family, &dest.to_string(), "-interface", &via.name]);
    super::command::run(&mut cmd)
}

/// The routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    Ok(())
}

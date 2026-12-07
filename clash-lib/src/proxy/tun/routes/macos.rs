use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
};

use ipnet::IpNet;
use tracing::warn;

use crate::{
    app::net::{OutboundInterface, get_outbound_interface},
    common::errors::new_io_error,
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

fn get_default_gateway()
-> std::io::Result<(Option<Ipv4Addr>, Option<std::net::Ipv6Addr>)> {
    // IPv4
    let cmd_v4 = std::process::Command::new("route")
        .arg("-n")
        .arg("get")
        .arg("default")
        .output()?;

    let mut gateway_v4 = None;
    if cmd_v4.status.success() {
        let output = String::from_utf8_lossy(&cmd_v4.stdout);
        for line in output.lines() {
            if line.trim().contains("gateway:") {
                gateway_v4 = line
                    .split_whitespace()
                    .last()
                    .and_then(|x| x.parse::<Ipv4Addr>().ok());
                break;
            }
        }
    }

    // IPv6
    let cmd_v6 = std::process::Command::new("route")
        .arg("-n")
        .arg("get")
        .arg("-inet6")
        .arg("default")
        .output()?;

    let mut gateway_v6 = None;
    if cmd_v6.status.success() {
        let output = String::from_utf8_lossy(&cmd_v6.stdout);
        for line in output.lines() {
            if line.trim().contains("gateway:") {
                gateway_v6 = line
                    .split_whitespace()
                    .last()
                    .and_then(|x| x.parse::<std::net::Ipv6Addr>().ok());
                break;
            }
        }
    }

    Ok((gateway_v4, gateway_v6))
}

/// The scoped default routes this process added, so they can be removed
/// exactly, even after the gateway changed.
#[derive(Debug, Clone, PartialEq)]
struct ScopedDefault {
    iface: String,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

static INSTALLED: Mutex<Option<ScopedDefault>> = Mutex::new(None);

fn scoped_default_route(
    op: &str,
    iface: &str,
    gateway: IpAddr,
) -> std::io::Result<()> {
    let mut cmd = std::process::Command::new("route");
    cmd.arg(op);
    let dest = match gateway {
        IpAddr::V4(_) => "0/0",
        IpAddr::V6(_) => {
            cmd.arg("-inet6");
            "::/0"
        }
    };
    let family = if gateway.is_ipv6() { "-inet6 " } else { "" };
    warn!("executing: route {op} {family}-ifscope {iface} {dest} {gateway}");
    let output = cmd
        .arg("-ifscope")
        .arg(iface)
        .arg(dest)
        .arg(gateway.to_string())
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(new_io_error(format!(
            "route {op} {family}-ifscope {iface} {dest} {gateway} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn install(route: &ScopedDefault) -> std::io::Result<()> {
    if let Some(gateway) = route.v4 {
        scoped_default_route("add", &route.iface, gateway.into())
            .map_err(|_| new_io_error("add default route failed"))?;
    }
    if let Some(gateway) = route.v6 {
        scoped_default_route("add", &route.iface, gateway.into())
            .map_err(|_| new_io_error("add default IPv6 route failed"))?;
    }
    Ok(())
}

fn remove(route: &ScopedDefault) -> std::io::Result<()> {
    let mut result = Ok(());
    if let Some(gateway) = route.v4
        && scoped_default_route("delete", &route.iface, gateway.into()).is_err()
    {
        result = Err(new_io_error("delete default IPv4 route failed"));
    }
    if let Some(gateway) = route.v6
        && scoped_default_route("delete", &route.iface, gateway.into()).is_err()
    {
        result = Err(new_io_error("delete default IPv6 route failed"));
    }
    result
}

fn current_scoped_default(
    iface: &OutboundInterface,
) -> std::io::Result<ScopedDefault> {
    let (v4, v6) = get_default_gateway()?;
    Ok(ScopedDefault {
        iface: iface.name.clone(),
        v4,
        v6,
    })
}

/// it seems to be fine to add the default route multiple times
pub fn maybe_add_default_route() -> std::io::Result<()> {
    let default_interface =
        get_outbound_interface().ok_or(new_io_error("get default interface"))?;
    let route = current_scoped_default(&default_interface)?;
    install(&route)?;
    let found_v4 = route.v4.is_some();
    *INSTALLED.lock().unwrap() = Some(route);

    if found_v4 {
        Ok(())
    } else {
        Err(new_io_error(
            "cant set default route, default gateway not found",
        ))
    }
}

/// Points the scoped default route at `iface` and the current gateways
/// again, after the network changed. Does nothing unless
/// [`maybe_add_default_route`] installed one.
pub fn repair_default_route(iface: &OutboundInterface) -> std::io::Result<()> {
    let mut installed = INSTALLED.lock().unwrap();
    let Some(previous) = installed.clone() else {
        return Ok(());
    };
    let route = current_scoped_default(iface)?;
    if route.v4.is_none() && route.v6.is_none() {
        return Err(new_io_error("default gateway not found"));
    }
    // The kernel may have dropped the old route with the address it used, so
    // a failed delete is expected.
    let _ = remove(&previous);
    let result = install(&route);
    *installed = Some(route);
    result
}

/// failing to delete the default route won't cause route failure
pub fn maybe_routes_clean_up(cfg: &TunConfig) -> std::io::Result<()> {
    if !cfg.route_all {
        return Ok(());
    }

    let route = match INSTALLED.lock().unwrap().take() {
        Some(route) => route,
        None => {
            let default_interface = get_outbound_interface()
                .ok_or(new_io_error("get default interface"))?;
            current_scoped_default(&default_interface)?
        }
    };
    if route.v4.is_none() && route.v6.is_none() {
        return Err(new_io_error(
            "cant delete default route, default gateway not found",
        ));
    }
    remove(&route)
}

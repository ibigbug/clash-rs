use std::net::Ipv4Addr;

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

/// The scoped default routes added by [`maybe_add_default_route`], as `route`
/// arguments after `add`/`delete`. Clean-up deletes exactly these: the gateway
/// or the interface may have changed since, and a route that was already
/// present is not ours.
static ADDED: std::sync::Mutex<Vec<Vec<String>>> = std::sync::Mutex::new(Vec::new());

/// Add a scoped default route. One already present, as left by a previous
/// run that could not remove it (it crashed or was killed) or added by the
/// system or another program, is pointed at the current gateway and left
/// there on clean-up.
fn add_scoped_default(args: Vec<String>) -> std::io::Result<()> {
    warn!("executing: route add {}", args.join(" "));
    let output = std::process::Command::new("route")
        .arg("add")
        .args(&args)
        .output()?;
    // `route` can report a routing socket error and still exit with 0.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let exists = stderr.contains("File exists")
        || String::from_utf8_lossy(&output.stdout).contains("File exists");
    if output.status.success() && !exists {
        ADDED.lock().unwrap().push(args);
        return Ok(());
    }
    if exists {
        // It may point at a gateway that is gone (the network changed since
        // a crashed run added it): make it use the current one.
        warn!(
            "route already present, executing: route change {}",
            args.join(" ")
        );
        match std::process::Command::new("route")
            .arg("change")
            .args(&args)
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => warn!(
                "route change {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => warn!("route change {} failed: {e}", args.join(" ")),
        }
        return Ok(());
    }
    Err(new_io_error(format!(
        "route add {} failed: {stderr}",
        args.join(" ")
    )))
}

/// Add a default route scoped to the outbound interface, so that traffic
/// bound to it bypasses the TUN routes.
pub fn maybe_add_default_route() -> std::io::Result<()> {
    let default_interface =
        get_outbound_interface().ok_or(new_io_error("get default interface"))?;
    let (gateway_v4, _) = add_scoped_defaults(&default_interface.name)?;

    if gateway_v4.is_none() {
        Err(new_io_error(
            "cant set default route, default gateway not found",
        ))
    } else {
        Ok(())
    }
}

fn add_scoped_defaults(
    iface: &str,
) -> std::io::Result<(Option<Ipv4Addr>, Option<std::net::Ipv6Addr>)> {
    let (gateway_v4, gateway_v6) = get_default_gateway()?;

    if let Some(gateway) = gateway_v4 {
        add_scoped_default(vec![
            "-ifscope".into(),
            iface.to_owned(),
            "0/0".into(),
            gateway.to_string(),
        ])?;
    }

    if let Some(gateway) = gateway_v6 {
        add_scoped_default(vec![
            "-inet6".into(),
            "-ifscope".into(),
            iface.to_owned(),
            "::/0".into(),
            gateway.to_string(),
        ])?;
    }

    Ok((gateway_v4, gateway_v6))
}

/// Point the scoped default route at `iface` and the current gateway again,
/// after the network changed. The routes added before are deleted first; the
/// kernel may already have dropped them with the address they used.
pub fn repair_default_route(iface: &OutboundInterface) -> std::io::Result<()> {
    for args in std::mem::take(&mut *ADDED.lock().unwrap()) {
        warn!("executing: route delete {}", args.join(" "));
        let _ = std::process::Command::new("route")
            .arg("delete")
            .args(&args)
            .output();
    }
    match add_scoped_defaults(&iface.name)? {
        (None, None) => Err(new_io_error("default gateway not found")),
        _ => Ok(()),
    }
}

/// Delete the scoped default routes [`maybe_add_default_route`] added. The
/// routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    let added = std::mem::take(&mut *ADDED.lock().unwrap());
    let mut result = Ok(());
    for args in added {
        warn!("executing: route delete {}", args.join(" "));
        let output = std::process::Command::new("route")
            .arg("delete")
            .args(&args)
            .output()?;
        if !output.status.success() {
            result = Err(new_io_error(format!(
                "route delete {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
    }
    result
}

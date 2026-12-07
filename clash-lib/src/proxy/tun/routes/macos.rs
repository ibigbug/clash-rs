use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

use ipnet::IpNet;
use tracing::warn;

use super::scoped_default::{Install, RouteCommand, RouteOutput, ScopedDefaults};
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

struct Route;

impl RouteCommand for Route {
    fn run(&self, args: &[&str]) -> std::io::Result<RouteOutput> {
        let output = std::process::Command::new("route").args(args).output()?;
        Ok(RouteOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Locked for every change, so a repair that finishes late cannot interleave
/// with clean-up.
static SCOPED: Mutex<ScopedDefaults> = Mutex::new(ScopedDefaults::new());

fn scoped() -> std::sync::MutexGuard<'static, ScopedDefaults> {
    SCOPED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Add a default route scoped to the outbound interface, so that traffic
/// bound to it bypasses the TUN routes.
pub fn maybe_add_default_route() -> std::io::Result<()> {
    let default_interface =
        get_outbound_interface().ok_or(new_io_error("get default interface"))?;
    let (gateway_v4, _) =
        scoped().install(&Route, &default_interface.name, Install::Startup)?;

    if gateway_v4 {
        Ok(())
    } else {
        Err(new_io_error(
            "cant set default route, default gateway not found",
        ))
    }
}

/// Point the scoped default routes at `iface` and its current gateways again,
/// after the network changed. Does nothing once `active` is cleared: the TUN
/// that asked for it has stopped, and its routes may be cleaned up already.
pub fn repair_default_route(
    iface: &OutboundInterface,
    active: &AtomicBool,
) -> std::io::Result<()> {
    let mut routes = scoped();
    if !active.load(Ordering::SeqCst) {
        return Ok(());
    }
    routes.repair(&Route, iface)
}

/// Delete the scoped default routes [`maybe_add_default_route`] added. The
/// routes through the TUN interface go away with it.
pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    scoped().clean_up(&Route)
}

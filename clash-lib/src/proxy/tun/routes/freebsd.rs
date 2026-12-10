use ipnet::IpNet;
use tracing::{info, warn};

use super::freebsd_route_get::{
    default_is_ours, parse_route_get, route_absent, route_exists,
};
use crate::{
    app::net::OutboundInterface, common::errors::new_io_error,
    config::internal::config::TunConfig,
};

// FreeBSD uses FIBs (Forwarding Information Bases) for multiple routing
// tables instead of Linux's policy routing (`ip rule` + `fwmark`).
//
// The scheme mirrors the Linux implementation but with FIB semantics:
//   * FIB 0 (the default routing table used by every unprivileged process) gets
//     a default route pointing at the tun interface, so all traffic of
//     unrelated processes on the host is captured by clash.
//   * A separate "bypass" FIB (selected by `route_table`, default 2468) is
//     populated with a copy of the host's *original* default route (the real
//     gateway). clash's own outbound sockets are pushed into this bypass FIB
//     via `setfib(2)` so the proxy's traffic escapes through the physical
//     gateway instead of looping back into the tun.
//
// Because `setfib(2)` sets the FIB for the whole process (and applies to all
// sockets opened afterwards, regardless of thread), it is enough to call it
// once after the tun is up and before any proxy traffic is forwarded; there
// is no need to plumb a per-socket option through every outbound connector.
//
// `net.fibs` may only be raised at runtime (never lowered) and is capped at
// 65536. We raise it to `bypass_fib + 1` if it is not already large enough.
// Production deployments that want a small number of FIBs should pick a small
// `route_table` value and/or pre-set `net.fibs` in `/boot/loader.conf`.

/// Routing-table state we persist to disk so clean-up can restore the original
/// default route even after a crash / kill -9.
fn state_file() -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push("clash-rs-fib-tun.state");
    p
}

#[derive(Debug, Default, Clone)]
struct FibState {
    tun_name: Option<String>,
    fib: Option<u32>,
    gw4: Option<String>,
    gw6: Option<String>,
    /// true if setup moved FIB 0's default route onto the tun (route_all). When
    /// false (partial mode) cleanup must NOT reinstall a default route in FIB 0
    /// since it was never moved.
    route_all: bool,
    /// true if setup also moved FIB 0's IPv6 default route onto the tun.
    route_all_v6: bool,
}

impl FibState {
    fn save(&self) -> std::io::Result<()> {
        let mut s = String::new();
        if let Some(n) = &self.tun_name {
            s.push_str(&format!("tun={n}\n"));
        }
        if let Some(f) = self.fib {
            s.push_str(&format!("fib={f}\n"));
        }
        if let Some(g) = &self.gw4 {
            s.push_str(&format!("gw4={g}\n"));
        }
        if let Some(g) = &self.gw6 {
            s.push_str(&format!("gw6={g}\n"));
        }
        s.push_str(&format!("route_all={}\n", self.route_all));
        s.push_str(&format!("route_all_v6={}\n", self.route_all_v6));
        std::fs::write(state_file(), s)
    }

    fn load() -> Option<FibState> {
        let s = std::fs::read_to_string(state_file()).ok()?;
        let mut st = FibState::default();
        for line in s.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "tun" => st.tun_name = Some(v.to_string()),
                    "fib" => st.fib = v.parse().ok(),
                    "gw4" => st.gw4 = Some(v.to_string()),
                    "gw6" => st.gw6 = Some(v.to_string()),
                    "route_all" => st.route_all = v == "true",
                    "route_all_v6" => st.route_all_v6 = v == "true",
                    _ => {}
                }
            }
        }
        Some(st)
    }

    fn remove() {
        let _ = std::fs::remove_file(state_file());
    }
}

/// Self-heal a stale routing state at startup.
///
/// When the process is killed before the TUN runner can call
/// [`maybe_routes_clean_up`], the FIB tables can be left dirty:
///   * FIB 0's default may still point at the (now-destroyed) tun, leaving the
///     host with no usable default route — even `route get default` fails,
///     which would make a fresh [`setup_policy_routing`] abort with "requires
///     an existing IPv4 default route".
///   * the bypass FIB may still hold the old gateway/default routes.
///
/// To break that deadlock, every tun setup first checks for a leftover state
/// file. If one exists, this function restores FIB 0's default from the saved
/// gateway (so the host regains connectivity and the bypass FIB is clean),
/// removes the stale state, and lets the caller proceed with a fresh setup.
/// A missing/None gateway is skipped. If restoring fails, the state is kept
/// and the error returned, so setup stops and a later run can retry.
fn restore_stale_state(prev: &FibState) -> std::io::Result<()> {
    let bypass_fib = prev.fib.unwrap_or(0);
    let restored = restore_defaults(prev);
    uninstall_bypass_default(bypass_fib, prev.gw4.as_deref(), prev.gw6.as_deref());
    restored?;
    FibState::remove();
    info!(
        "freebsd tun self-heal: cleaned stale state (route_all={}, fib={})",
        prev.route_all, bypass_fib
    );
    Ok(())
}

/// Restores the FIB 0 defaults `state` moved, both families, returning the
/// first error.
fn restore_defaults(state: &FibState) -> std::io::Result<()> {
    let tun = state.tun_name.as_deref();
    let v4 = state
        .route_all
        .then(|| restore_default(false, state.gw4.as_deref(), tun));
    let v6 = state
        .route_all_v6
        .then(|| restore_default(true, state.gw6.as_deref(), tun));
    [v4, v6]
        .into_iter()
        .flatten()
        .find_map(Result::err)
        .map_or(Ok(()), Err)
}

/// Gives FIB 0's IPv4 or IPv6 default route back to `gateway`, if it still
/// goes through `tun` or is missing. Otherwise the system has installed a
/// current one since (DHCP, another network), which a saved gateway would
/// replace with a stale one.
fn restore_default(
    ipv6: bool,
    gateway: Option<&str>,
    tun: Option<&str>,
) -> std::io::Result<()> {
    let family = if ipv6 { "-6" } else { "-4" };
    // An inconclusive lookup keeps whatever route there is.
    let current = route_get_default(ipv6)?;
    if !default_is_ours(current.as_deref(), tun) {
        info!("freebsd tun: FIB 0 has a new {family} default route, keeping it");
        return Ok(());
    }
    let _ = run(std::process::Command::new("route")
        .arg(family)
        .arg("delete")
        .arg("default"));
    let Some(gateway) = gateway else {
        return Ok(());
    };
    run(std::process::Command::new("route")
        .arg(family)
        .arg("add")
        .arg("default")
        .arg(gateway))?;
    info!("freebsd tun: restored FIB 0 {family} default -> {gateway}");
    Ok(())
}

/// `route -n get default` output, or `None` if there is no default route.
fn route_get_default(ipv6: bool) -> std::io::Result<Option<String>> {
    let mut cmd = std::process::Command::new("route");
    if ipv6 {
        cmd.arg("-6");
    }
    let out = cmd.arg("-n").arg("get").arg("default").output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        return Ok(Some(stdout));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if route_absent(&stdout) || route_absent(&stderr) {
        return Ok(None);
    }
    Err(new_io_error(format!(
        "route get default failed: {}{}",
        stdout.trim(),
        stderr.trim()
    )))
}

/// Wrap a Command, execute it, log the invocation and return an io::Error on
/// failure with the captured stderr.
fn run(cmd: &mut std::process::Command) -> std::io::Result<()> {
    let cmd_str = format!(
        "{} {}",
        cmd.get_program().to_string_lossy(),
        cmd.get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    warn!("executing: {}", cmd_str);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(new_io_error(format!(
            "{} failed: {}",
            cmd_str,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// Like [`run`] but tolerates "File exists" / "already exists" / EEXIST — i.e.
/// the route is already installed from a previous run that did not clean up
/// (crash, kill -9, or a dirty routing table). Idempotent re-installs are the
/// expected case for tun setup, not an error.
fn run_idempotent(cmd: &mut std::process::Command) -> std::io::Result<()> {
    let cmd_str = format!(
        "{} {}",
        cmd.get_program().to_string_lossy(),
        cmd.get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    warn!("executing: {}", cmd_str);
    let out = cmd.output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        // Reported on stdout by some versions.
        if route_exists(&stderr)
            || route_exists(&String::from_utf8_lossy(&out.stdout))
        {
            info!("{} (already present, ignoring)", cmd_str);
            return Ok(());
        }
        return Err(new_io_error(format!("{} failed: {}", cmd_str, stderr)));
    }
    Ok(())
}

// `libc::setfib` is not re-exported by the `libc` crate, so declare the
// symbol directly (it lives in libc, which clash links against).
unsafe extern "C" {
    fn setfib(fib: std::ffi::c_int) -> std::ffi::c_int;
}

fn set_process_fib(fib: u32) -> std::io::Result<()> {
    // SAFETY: `setfib(2)` simply stores the integer in the process/thread
    // control block; it does not read user memory and is always safe to call
    // with an in-range value (EINVAL otherwise).
    let rc = unsafe { setfib(fib as std::ffi::c_int) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(new_io_error(format!("setfib({}) failed: {}", fib, err)));
    }
    info!("process default FIB set to {}", fib);
    Ok(())
}

fn current_fibs() -> u32 {
    std::process::Command::new("sysctl")
        .arg("-n")
        .arg("net.fibs")
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            } else {
                None
            }
        })
        .unwrap_or(1)
}

fn ensure_fibs(needed: u32) -> std::io::Result<()> {
    let cur = current_fibs();
    if cur >= needed {
        return Ok(());
    }
    run(std::process::Command::new("sysctl")
        .arg("-w")
        .arg(format!("net.fibs={}", needed)))
}

/// Like [`default_gateway`] but also returns the outgoing interface name the
/// kernel uses to reach that gateway. The bypass FIB needs the latter to make
/// the gateway on-link before installing a `default -> <gw>` route (otherwise
/// `setfib N route add default <gw>` fails with `Invalid argument` because the
/// new FIB has no on-link subnet entry to resolve the gateway).
/// `None` if there is no such default route; an error if the lookup failed
/// or the route has no gateway to restore it with.
fn default_gateway_and_iface(
    ipv6: bool,
) -> std::io::Result<Option<(String, String)>> {
    let Some(text) = route_get_default(ipv6)? else {
        return Ok(None);
    };
    match parse_route_get(&text) {
        (Some(gw), Some(iface)) => Ok(Some((gw.to_owned(), iface.to_owned()))),
        // E.g. an interface route: it could not be restored.
        _ => Err(new_io_error(format!(
            "unsupported default route, without a gateway: {}",
            text.trim()
        ))),
    }
}

/// Ensure the FreeBSD tun/tap network interface (and its `/dev/<name>` device
/// node) exists before [`tun_rs`] tries to `open()` it.
///
/// Background: on FreeBSD the `/dev/tun<N>` (and `/dev/tap<N>`) character
/// device nodes are **not** static. They are materialised by devfs only while
/// the matching network interface exists — i.e. after `ifconfig <name>
/// create` (and they disappear again on `destroy`).
///
/// `tun-rs`'s `DeviceBuilder::build_async()` on FreeBSD resolves a named device
/// like `tun0` to `/dev/tun0` and calls `open("/dev/tun0", O_RDWR)` directly
/// without creating the interface first. If the interface does not already
/// exist, that `open()` fails with `ENOENT` ("No such file or directory"),
/// which bubbles up as `tun initialization I/O error: No such file or
/// directory (os error 2)` from `TunRunner::new_internal`.
///
/// Pre-creating the interface here fixes that. We deliberately ignore the
/// "interface already exists" message because the caller only invokes this
/// when it has decided the interface is missing, but a parallel creator (or a
/// leftover from a previous run) could race us. Any other error is fatal —
/// tun creation is a prerequisite for everything that follows.
pub fn ensure_tun_device(name: &str) -> std::io::Result<()> {
    let out = std::process::Command::new("ifconfig")
        .arg(name)
        .arg("create")
        .output()?;
    if out.status.success() {
        info!(
            "freebsd: created tun interface {} (dev node materialised)",
            name
        );
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // "interface already exists" — benign, someone else created it.
    if stderr.contains("already exists") {
        info!(
            "freebsd: tun interface {} already exists (ifconfig create noop)",
            name
        );
        return Ok(());
    }
    Err(new_io_error(format!(
        "ifconfig {} create failed: {}",
        name,
        stderr.trim()
    )))
}

/// Per-destination route used when `route_all` is disabled (the same role as
/// the Linux `add_route`). Adds an interface route into the default FIB 0.
pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> std::io::Result<()> {
    let ipv6 = matches!(dest, IpNet::V6(_));
    let mut cmd = std::process::Command::new("route");
    if ipv6 {
        cmd.arg("-6");
    }
    cmd.arg("add")
        .arg(dest.to_string())
        .arg("-interface")
        .arg(&via.name);
    run_idempotent(&mut cmd)?;
    Ok(())
}

/// Install `default -> <real gateway>` into the bypass FIB so that clash (which
/// runs inside that FIB) can reach the internet directly. Shared by both
/// full-tun (`route_all`) and partial-tun modes.
///
/// Because the bypass FIB starts empty (it has none of FIB 0's on-link subnet
/// routes), adding a `default -> <gw>` route would fail with `Invalid
/// argument` (the kernel can't resolve the gateway). We therefore first install
/// a host route marking the gateway as on-link via the original outgoing
/// interface, then add the default route.
fn install_bypass_default(
    bypass_fib: u32,
    gw4: &str,
    iface4: &str,
    gw6: Option<&str>,
    iface6: Option<&str>,
    // Whether FIB 0's IPv6 default moved to the TUN, so we need this one.
    require_v6: bool,
) -> std::io::Result<()> {
    // All installs are idempotent: a dirty bypass FIB (left over from a
    // previous run that crashed or was kill -9'd) may already hold these
    // routes; re-installing must not fail with EEXIST.
    run_idempotent(
        std::process::Command::new("setfib")
            .arg(bypass_fib.to_string())
            .arg("route")
            .arg("add")
            .arg("-host")
            .arg(gw4)
            .arg("-interface")
            .arg(iface4),
    )?;
    run_idempotent(
        std::process::Command::new("setfib")
            .arg(bypass_fib.to_string())
            .arg("route")
            .arg("add")
            .arg("default")
            .arg(gw4),
    )?;
    if let (Some(gw6), Some(iface6)) = (gw6, iface6) {
        if run_idempotent(
            std::process::Command::new("setfib")
                .arg(bypass_fib.to_string())
                .arg("route")
                .arg("-6")
                .arg("add")
                .arg("-host")
                .arg(gw6)
                .arg("-interface")
                .arg(iface6),
        )
        .is_err()
        {
            warn!(
                "failed to install IPv6 gateway host route into bypass FIB {} \
                 (non-fatal)",
                bypass_fib
            );
        }
        let added = run_idempotent(
            std::process::Command::new("setfib")
                .arg(bypass_fib.to_string())
                .arg("route")
                .arg("-6")
                .arg("add")
                .arg("default")
                .arg(gw6),
        );
        if require_v6 {
            added?;
        } else if added.is_err() {
            warn!(
                "failed to install IPv6 default route into bypass FIB {} \
                 (non-fatal)",
                bypass_fib
            );
        }
    }
    Ok(())
}

/// Tear down [`install_bypass_default`] in best-effort fashion (used by both
/// full-tun crashes and clean shutdown).
fn uninstall_bypass_default(bypass_fib: u32, gw4: Option<&str>, gw6: Option<&str>) {
    if let Some(gw4) = gw4 {
        let _ = run(std::process::Command::new("setfib")
            .arg(bypass_fib.to_string())
            .arg("route")
            .arg("delete")
            .arg("default"));
        let _ = run(std::process::Command::new("setfib")
            .arg(bypass_fib.to_string())
            .arg("route")
            .arg("delete")
            .arg("-host")
            .arg(gw4));
    }
    if let Some(gw6) = gw6 {
        let _ = run(std::process::Command::new("setfib")
            .arg(bypass_fib.to_string())
            .arg("route")
            .arg("-6")
            .arg("delete")
            .arg("default"));
        let _ = run(std::process::Command::new("setfib")
            .arg(bypass_fib.to_string())
            .arg("route")
            .arg("-6")
            .arg("delete")
            .arg("-host")
            .arg(gw6));
    }
}

pub(super) use self::setup_policy_routing as setup_route_all;

/// FIB-based policy routing, the FreeBSD analogue of Linux's
/// `setup_policy_routing` (used when `route_all` is true).
///
/// State is persisted so crashes can be cleaned up and a relaunch is
/// idempotent: if a previous run left the routing tables already migrated we
/// reuse the saved original gateway instead of re-reading (now incorrect)
/// `route get default`, which by then points at the tun.
pub fn setup_policy_routing(
    tun_cfg: &TunConfig,
    via: &OutboundInterface,
) -> std::io::Result<()> {
    let bypass_fib = tun_cfg.route_table;
    let tun_name = via.name.clone();
    let enable_v6 = tun_cfg.gateway_v6.is_some();

    // Self-heal: a previous clash run that was killed (SIGTERM / kill -9)
    // would not have run maybe_routes_clean_up, so the FIB tables may be dirty
    // and FIB 0's default may be gone. Restore from the saved state first so
    // we can read the real gateway below, then proceed with a fresh setup.
    if let Some(prev) = FibState::load() {
        info!(
            "freebsd fib tun: found leftover state from previous run (tun={}, \
             fib={}, gw4={}); restoring before fresh setup",
            prev.tun_name.as_deref().unwrap_or(&tun_name),
            prev.fib.unwrap_or(bypass_fib),
            prev.gw4.as_deref().unwrap_or("?"),
        );
        restore_stale_state(&prev)?;
    }

    // Capture the real default gateway *and* the outgoing interface *before*
    // we touch FIB 0 — the bypass FIB needs the interface to mark the gateway
    // on-link (see `install_bypass_default`).
    let (gw4, iface4) = default_gateway_and_iface(false)?.ok_or_else(|| {
        new_io_error(
            "freebsd tun route_all requires an existing IPv4 default route to back \
             up into the bypass FIB"
                .to_string(),
        )
    })?;
    let (gw6, iface6) = if enable_v6 {
        // An unknown IPv6 default must not be replaced: it could not be
        // restored.
        match default_gateway_and_iface(true)? {
            Some((g, i)) => (Some(g), Some(i)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    ensure_fibs(bypass_fib + 1)?;

    // Saved first: if we are killed or rollback fails, the next run restores
    // FIB 0 from it.
    let state = FibState {
        tun_name: Some(tun_name.clone()),
        fib: Some(bypass_fib),
        gw4: Some(gw4.clone()),
        gw6: gw6.clone(),
        route_all: true,
        route_all_v6: enable_v6,
    };
    state.save()?;

    // Switch FIB 0 (default routing table) over to the tun interface. The
    // `add` is idempotent in case FIB 0 default already points at the tun
    // (e.g. a previous run crashed after moving it but before writing state).
    let _ = run(std::process::Command::new("route")
        .arg("delete")
        .arg("default"));
    let moved = run_idempotent(
        std::process::Command::new("route")
            .arg("add")
            .arg("default")
            .arg("-interface")
            .arg(&tun_name),
    )
    // Without this, IPv6 traffic would bypass the tun.
    .and_then(|()| {
        if !enable_v6 {
            return Ok(());
        }
        let _ = run(std::process::Command::new("route")
            .arg("-6")
            .arg("delete")
            .arg("default"));
        run_idempotent(
            std::process::Command::new("route")
                .arg("-6")
                .arg("add")
                .arg("default")
                .arg("-interface")
                .arg(&tun_name),
        )
    });

    // If installing the bypass default fails we must roll FIB 0's default route
    // back so the host does NOT lose connectivity (the most expensive mistake
    // this module can make).
    let set_up = moved.and_then(|()| {
        install_bypass_default(
            bypass_fib,
            &gw4,
            &iface4,
            gw6.as_deref(),
            iface6.as_deref(),
            enable_v6,
        )
    });
    if let Err(e) = set_up {
        warn!("freebsd tun setup failed, rolling FIB 0 default back: {e}");
        let restored = restore_defaults(&state);
        uninstall_bypass_default(bypass_fib, Some(&gw4), gw6.as_deref());
        match restored {
            Ok(()) => FibState::remove(),
            Err(r) => warn!("freebsd tun: rollback failed, state kept: {r}"),
        }
        return Err(e);
    }

    // Push the whole clash process onto the bypass FIB so every outbound socket
    // it opens hereafter uses the physical gateway directly (no tun loop).
    set_process_fib(bypass_fib)?;

    Ok(())
}

/// Partial-tun setup: like `setup_policy_routing` but leaves FIB 0's default
/// route untouched. Only the per-listed `routes` (already added to FIB 0 by the
/// caller via `add_route`) are funnelled into the tun; everything else on the
/// host still uses the normal default route. clash itself is moved onto the
/// bypass FIB so its own DIRECT outbounds escape via the physical gateway
/// instead of looping back through the tun for the captured destinations.
///
/// This is the FreeBSD equivalent of Linux's `routes: [...]+ fwmark` rollback
/// (FreeBSD has no fwmark, so we lean on FIBs instead).
pub fn setup_partial_fib(
    tun_cfg: &TunConfig,
    via: &OutboundInterface,
) -> std::io::Result<()> {
    let bypass_fib = tun_cfg.route_table;
    let tun_name = via.name.clone();
    let enable_v6 = tun_cfg.gateway_v6.is_some();

    // Self-heal any stale state from a previous killed run before doing a
    // fresh partial setup (see restore_stale_state for why).
    if let Some(prev) = FibState::load() {
        info!(
            "freebsd fib tun (partial): found leftover state (tun={}, fib={}, \
             gw4={}); restoring before fresh setup",
            prev.tun_name.as_deref().unwrap_or(&tun_name),
            prev.fib.unwrap_or(bypass_fib),
            prev.gw4.as_deref().unwrap_or("?"),
        );
        restore_stale_state(&prev)?;
    }

    let (gw4, iface4) = default_gateway_and_iface(false)?.ok_or_else(|| {
        new_io_error(
            "freebsd tun (partial) requires an existing IPv4 default route to back \
             up into the bypass FIB"
                .to_string(),
        )
    })?;
    let (gw6, iface6) = if enable_v6 {
        // Partial mode leaves FIB 0's IPv6 default alone: without a usable
        // one, the bypass FIB just has no IPv6 default.
        match default_gateway_and_iface(true).unwrap_or_else(|e| {
            warn!("freebsd tun (partial): no IPv6 default for the bypass FIB: {e}");
            None
        }) {
            Some((g, i)) => (Some(g), Some(i)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    ensure_fibs(bypass_fib + 1)?;
    // Partial mode never moved FIB 0's default, so there is nothing to roll
    // back on failure — just propagate the error.
    install_bypass_default(
        bypass_fib,
        &gw4,
        &iface4,
        gw6.as_deref(),
        iface6.as_deref(),
        false,
    )?;

    FibState {
        tun_name: Some(tun_name),
        fib: Some(bypass_fib),
        gw4: Some(gw4),
        gw6,
        route_all: false,
        route_all_v6: false,
    }
    .save()?;

    set_process_fib(bypass_fib)?;
    Ok(())
}

/// Reverse the FIB setup performed by `setup_policy_routing` /
/// `setup_partial_fib`: drop the bypass-FIB default route, and (only for the
/// full `route_all` case, where we moved FIB 0's default onto the tun) restore
/// the original default route in FIB 0. Best-effort — missing state means a
/// clean-up was already performed (or setup never happened), which is fine.
pub fn maybe_routes_clean_up(tun_cfg: &TunConfig) -> std::io::Result<()> {
    if !tun_cfg.enable {
        return Ok(());
    }

    let Some(state) = FibState::load() else {
        warn!(
            "freebsd tun clean-up: no persisted state, nothing to restore (already \
             clean or setup never completed)"
        );
        return Ok(());
    };
    let bypass_fib = state.fib.or(Some(tun_cfg.route_table)).unwrap_or(0);
    // Our `route` children inherit the process FIB: restore FIB 0, not the
    // bypass FIB.
    let _ = set_process_fib(0);

    // Restore the original IPv4/IPv6 default route in FIB 0 *only* if we
    // actually moved it during setup (route_all). Partial mode leaves FIB 0's
    // default untouched, so reinstalling here would duplicate an existing
    // route and produce "route already in table" noise.
    let restored = restore_defaults(&state);

    // Drop the bypass-FIB default route(s) installed by both modes, plus the
    // on-link host route(s) we added for the gateways (see
    // install_bypass_default).
    uninstall_bypass_default(bypass_fib, state.gw4.as_deref(), state.gw6.as_deref());

    // Kept on failure, so the next setup tries restoring again.
    restored?;
    FibState::remove();
    info!(
        "freebsd tun routing cleaned up (fib {} restored to 0, route_all={})",
        bypass_fib, state.route_all
    );
    Ok(())
}

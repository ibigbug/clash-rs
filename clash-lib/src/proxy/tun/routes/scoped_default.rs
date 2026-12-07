//! The default routes scoped to the outbound interface on macOS.
//!
//! Sockets bound to the outbound interface only see routes scoped to it, so
//! they bypass the TUN routes through these. The `route` command is passed
//! in, so the logic can be tested anywhere.

use std::io;

use tracing::warn;

use crate::{app::net::OutboundInterface, common::errors::new_io_error};

pub(crate) struct RouteOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `route` with the given arguments.
pub(crate) trait RouteCommand {
    fn run(&self, args: &[&str]) -> io::Result<RouteOutput>;
}

/// When the routes are installed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Install {
    /// Starting the TUN: as before, a route that exists already is pointed at
    /// the current gateway on a best-effort basis, and the primary gateway
    /// is used when the interface has none of its own.
    Startup,
    /// After a network change: anything short of a correct route is an
    /// error, so the caller retries.
    Repair,
}

/// The scoped default routes this process added, as `route` arguments after
/// `add`/`delete`. Clean-up deletes exactly these: the gateway or the
/// interface may have changed since, and a route that was already present is
/// not ours.
#[derive(Default)]
pub(crate) struct ScopedDefaults {
    added: Vec<Vec<String>>,
}

/// The `gateway:` and `interface:` lines of `route -n get`.
fn parse_route_get(stdout: &str) -> (Option<String>, Option<String>) {
    let field = |name: &str| {
        stdout.lines().find_map(|line| {
            line.trim()
                .strip_prefix(name)
                .map(|value| value.trim().to_owned())
        })
    };
    (field("gateway:"), field("interface:"))
}

/// Whether `gateway` is an address of the family, ignoring an IPv6 zone.
fn is_gateway(gateway: &str, v6: bool) -> bool {
    let address = gateway.split('%').next().unwrap_or_default();
    if v6 {
        address.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        address.parse::<std::net::Ipv4Addr>().is_ok()
    }
}

impl ScopedDefaults {
    pub(crate) const fn new() -> Self {
        Self { added: Vec::new() }
    }

    /// The default gateway of `iface`: from the primary default route if it
    /// goes through `iface`, else from the route the system scoped to it.
    fn gateway(
        cmd: &impl RouteCommand,
        iface: &str,
        v6: bool,
        mode: Install,
    ) -> io::Result<Option<String>> {
        let family: &[&str] = if v6 { &["-inet6"] } else { &[] };
        let mut primary = None;
        for scope in [&[][..], &["-ifscope", iface][..]] {
            let args = [&["-n", "get"][..], family, scope, &["default"]].concat();
            let output = cmd.run(&args)?;
            if !output.success {
                continue;
            }
            let (gateway, interface) = parse_route_get(&output.stdout);
            let Some(gateway) = gateway.filter(|g| is_gateway(g, v6)) else {
                continue;
            };
            if interface.as_deref() == Some(iface) {
                return Ok(Some(gateway));
            }
            if scope.is_empty() {
                primary = Some(gateway);
            }
        }
        if mode == Install::Startup && primary.is_some() {
            warn!(
                "no default gateway on {iface}, using the primary one for its \
                 scoped route"
            );
            return Ok(primary);
        }
        Ok(None)
    }

    fn add(
        &mut self,
        cmd: &impl RouteCommand,
        args: Vec<String>,
        mode: Install,
    ) -> io::Result<()> {
        let line = args.join(" ");
        warn!("executing: route add {line}");
        let add = [
            &["add"][..],
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        ]
        .concat();
        let output = cmd.run(&add)?;
        // `route` can report a routing socket error and still exit with 0.
        let exists = output.stderr.contains("File exists")
            || output.stdout.contains("File exists");
        if output.success && !exists {
            self.added.push(args);
            return Ok(());
        }
        if !exists {
            return Err(new_io_error(format!(
                "route add {line} failed: {}",
                output.stderr.trim()
            )));
        }
        // Present already, left by a run that crashed or added by the system
        // or another program. It may point at a gateway that is gone: make it
        // use the current one, and leave it there on clean-up.
        warn!("route already present, executing: route change {line}");
        let mut change = add;
        change[0] = "change";
        let failure = match cmd.run(&change) {
            Ok(o) if o.success => return Ok(()),
            Ok(o) => o.stderr.trim().to_owned(),
            Err(e) => e.to_string(),
        };
        let message = format!("route change {line} failed: {failure}");
        match mode {
            Install::Startup => {
                warn!("{message}");
                Ok(())
            }
            Install::Repair => Err(new_io_error(message)),
        }
    }

    /// Adds default routes scoped to `iface` for each family that has a
    /// gateway, and returns which did.
    pub(crate) fn install(
        &mut self,
        cmd: &impl RouteCommand,
        iface: &str,
        mode: Install,
    ) -> io::Result<(bool, bool)> {
        let gateway_v4 = Self::gateway(cmd, iface, false, mode)?;
        if let Some(gateway) = &gateway_v4 {
            let args = ["-ifscope", iface, "0/0", gateway];
            self.add(cmd, args.map(str::to_owned).to_vec(), mode)?;
        }
        let gateway_v6 = Self::gateway(cmd, iface, true, mode)?;
        if let Some(gateway) = &gateway_v6 {
            let args = ["-inet6", "-ifscope", iface, "::/0", gateway];
            self.add(cmd, args.map(str::to_owned).to_vec(), mode)?;
        }
        Ok((gateway_v4.is_some(), gateway_v6.is_some()))
    }

    /// Deletes the routes added before. One that cannot be deleted, other
    /// than because it is gone, stays recorded for clean-up.
    fn remove_added(&mut self, cmd: &impl RouteCommand) -> io::Result<()> {
        let mut result = Ok(());
        for args in std::mem::take(&mut self.added) {
            warn!("executing: route delete {}", args.join(" "));
            let delete = [
                &["delete"][..],
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
            ]
            .concat();
            let failure = match cmd.run(&delete) {
                Ok(o) if o.success => continue,
                Ok(o) if o.stderr.contains("not in table") => continue,
                Ok(o) => o.stderr.trim().to_owned(),
                Err(e) => e.to_string(),
            };
            result = Err(new_io_error(format!(
                "route delete {} failed: {failure}",
                args.join(" ")
            )));
            self.added.push(args);
        }
        result
    }

    /// Points the scoped default routes at `iface` and its current gateways
    /// again, after the network changed. Fails, so the caller retries, unless
    /// every family `iface` has an address for got a correct route.
    pub(crate) fn repair(
        &mut self,
        cmd: &impl RouteCommand,
        iface: &OutboundInterface,
    ) -> io::Result<()> {
        // The kernel may already have dropped the old routes with the address
        // they used.
        if let Err(e) = self.remove_added(cmd) {
            warn!("{e}");
        }
        let (v4, v6) = self.install(cmd, &iface.name, Install::Repair)?;
        if !v4 && (iface.addr_v4.is_some() || !v6) {
            return Err(new_io_error(format!(
                "no IPv4 default gateway on {} yet",
                iface.name
            )));
        }
        Ok(())
    }

    pub(crate) fn clean_up(&mut self, cmd: &impl RouteCommand) -> io::Result<()> {
        self.remove_added(cmd)
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::VecDeque};

    use super::*;

    /// Answers `route` invocations from a script, and records them.
    #[derive(Default)]
    struct Script {
        replies: RefCell<VecDeque<(&'static str, RouteOutput)>>,
        calls: RefCell<Vec<String>>,
    }

    impl Script {
        /// Reply to the next invocation, which must start with `prefix`.
        fn reply(
            self,
            prefix: &'static str,
            success: bool,
            stdout: &str,
            stderr: &str,
        ) -> Self {
            self.replies.borrow_mut().push_back((
                prefix,
                RouteOutput {
                    success,
                    stdout: stdout.into(),
                    stderr: stderr.into(),
                },
            ));
            self
        }

        fn ok(self, prefix: &'static str) -> Self {
            self.reply(prefix, true, "", "")
        }

        fn get(self, gateway: &str, interface: &str) -> Self {
            let stdout = format!(
                "   route to: default\n    gateway: {gateway}\n  interface: \
                 {interface}\n"
            );
            self.reply("-n get", true, &stdout, "")
        }

        fn missing(self) -> Self {
            self.reply(
                "-n get",
                false,
                "",
                "route: writing to routing socket: not in table",
            )
        }
    }

    impl RouteCommand for Script {
        fn run(&self, args: &[&str]) -> io::Result<RouteOutput> {
            let line = args.join(" ");
            self.calls.borrow_mut().push(line.clone());
            let (prefix, output) = self
                .replies
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| panic!("unexpected: route {line}"));
            assert!(line.starts_with(prefix), "route {line}, expected {prefix}");
            Ok(output)
        }
    }

    fn en0(v4: bool) -> OutboundInterface {
        OutboundInterface {
            addr_v4: v4.then(|| "192.168.1.20".parse().unwrap()),
            ..OutboundInterface::from(network_interface::NetworkInterface {
                name: "en0".into(),
                addr: vec![],
                mac_addr: None,
                index: 4,
                internal: false,
            })
        }
    }

    #[test]
    fn repair_replaces_the_old_route_with_the_interface_gateway() {
        let mut routes = ScopedDefaults {
            added: vec![
                ["-ifscope", "en0", "0/0", "10.0.0.1"]
                    .map(String::from)
                    .to_vec(),
            ],
        };
        let cmd = Script::default()
            .ok("delete -ifscope en0 0/0 10.0.0.1")
            .get("192.168.1.1", "en0")
            .ok("add -ifscope en0 0/0 192.168.1.1")
            .missing()
            .missing();
        routes.repair(&cmd, &en0(true)).unwrap();
        assert_eq!(routes.added, [["-ifscope", "en0", "0/0", "192.168.1.1"]]);
    }

    #[test]
    fn the_gateway_comes_from_the_interface_not_the_primary_route() {
        let mut routes = ScopedDefaults::new();
        let cmd = Script::default()
            .get("10.8.0.1", "en7")
            .get("192.168.1.1", "en0")
            .ok("add -ifscope en0 0/0 192.168.1.1")
            .missing()
            .missing();
        routes.repair(&cmd, &en0(true)).unwrap();

        // Without a gateway of its own, a repair fails so it is retried.
        let cmd = Script::default()
            .get("10.8.0.1", "en7")
            .missing()
            .missing()
            .missing();
        let mut routes = ScopedDefaults::new();
        assert!(routes.repair(&cmd, &en0(true)).is_err());

        // Starting up, the primary gateway is used as before.
        let cmd = Script::default()
            .get("10.8.0.1", "en7")
            .missing()
            .ok("add -ifscope en0 0/0 10.8.0.1")
            .missing()
            .missing();
        assert_eq!(
            routes.install(&cmd, "en0", Install::Startup).unwrap(),
            (true, false)
        );
    }

    #[test]
    fn a_failed_route_change_fails_the_repair() {
        let cmd = || {
            Script::default()
                .get("192.168.1.1", "en0")
                .reply(
                    "add -ifscope en0",
                    true,
                    "",
                    "route: writing to routing socket: File exists",
                )
                .reply(
                    "change -ifscope en0",
                    false,
                    "",
                    "route: writing to routing socket: not in table",
                )
        };
        let mut routes = ScopedDefaults::new();
        assert!(routes.repair(&cmd(), &en0(true)).is_err());
        assert!(routes.added.is_empty());

        let cmd = cmd().missing().missing();
        assert_eq!(
            routes.install(&cmd, "en0", Install::Startup).unwrap(),
            (true, false)
        );
    }

    #[test]
    fn a_route_that_cannot_be_deleted_stays_recorded() {
        let old = ["-ifscope", "en1", "0/0", "10.0.0.1"]
            .map(String::from)
            .to_vec();
        let gone = ["-ifscope", "en2", "0/0", "10.0.0.2"]
            .map(String::from)
            .to_vec();
        let mut routes = ScopedDefaults {
            added: vec![old.clone(), gone],
        };
        let cmd = Script::default()
            .reply(
                "delete -ifscope en1",
                false,
                "",
                "route: Operation not permitted",
            )
            .reply(
                "delete -ifscope en2",
                false,
                "",
                "route: writing to routing socket: not in table",
            );
        assert!(routes.clean_up(&cmd).is_err());
        assert_eq!(routes.added, [old]);
    }

    #[test]
    fn ipv4_needs_a_gateway_when_the_interface_has_an_ipv4_address() {
        let cmd = || {
            Script::default()
                .missing()
                .missing()
                .get("fe80::1%en0", "en0")
                .ok("add -inet6 -ifscope en0 ::/0 fe80::1%en0")
        };
        let mut routes = ScopedDefaults::new();
        assert!(routes.repair(&cmd(), &en0(true)).is_err());
        // An IPv6-only network is complete with its IPv6 route.
        let mut routes = ScopedDefaults::new();
        routes.repair(&cmd(), &en0(false)).unwrap();
    }
}

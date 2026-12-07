//! The default routes scoped to the outbound interface on macOS.
//!
//! Sockets bound to the outbound interface only see routes scoped to it, so
//! they bypass the TUN routes through these. The `route` command is passed
//! in, so the logic can be tested anywhere.

use std::io;

use tracing::warn;

use crate::{app::net::OutboundInterface, common::errors::new_io_error};

pub(crate) struct RouteOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

impl RouteOutput {
    /// `route` can report a routing socket error, such as `File exists` or
    /// `Network is unreachable`, and still exit with 0: such output is a
    /// failure too.
    pub fn new(exit_success: bool, stdout: String, stderr: String) -> Self {
        let reported = |text: &str| text.contains("routing socket");
        Self {
            success: exit_success && !reported(&stdout) && !reported(&stderr),
            stdout,
            stderr,
        }
    }

    fn mentions(&self, text: &str) -> bool {
        self.stderr.contains(text) || self.stdout.contains(text)
    }

    fn error(&self) -> String {
        let stderr = self.stderr.trim();
        if stderr.is_empty() {
            self.stdout.trim().to_owned()
        } else {
            stderr.to_owned()
        }
    }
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

/// The `route` arguments of the scoped default route through `gateway`.
fn route_args(iface: &str, v6: bool, gateway: &str) -> Vec<String> {
    let args: &[&str] = if v6 {
        &["-inet6", "-ifscope", iface, "::/0", gateway]
    } else {
        &["-ifscope", iface, "0/0", gateway]
    };
    args.iter().map(|&arg| arg.to_owned()).collect()
}

fn is_v6_route(args: &[String]) -> bool {
    args.first().is_some_and(|arg| arg == "-inet6")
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
        if output.success {
            if !self.added.contains(&args) {
                self.added.push(args);
            }
            return Ok(());
        }
        if !output.mentions("File exists") {
            return Err(new_io_error(format!(
                "route add {line} failed: {}",
                output.error()
            )));
        }
        // Present already: ours from an earlier attempt, left by a run that
        // crashed, or added by the system or another program. It may point at
        // a gateway that is gone: make it use the current one. One that was
        // not ours is left there on clean-up.
        warn!("route already present, executing: route change {line}");
        let mut change = add;
        change[0] = "change";
        let failure = match cmd.run(&change) {
            Ok(o) if o.success => return Ok(()),
            Ok(o) => o.error(),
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
            self.add(cmd, route_args(iface, false, gateway), mode)?;
        }
        let gateway_v6 = Self::gateway(cmd, iface, true, mode)?;
        if let Some(gateway) = &gateway_v6 {
            self.add(cmd, route_args(iface, true, gateway), mode)?;
        }
        Ok((gateway_v4.is_some(), gateway_v6.is_some()))
    }

    /// Deletes the added routes `which` selects. One that cannot be deleted,
    /// other than because it is gone, stays recorded for clean-up.
    fn remove(
        &mut self,
        cmd: &impl RouteCommand,
        which: impl Fn(&[String]) -> bool,
    ) -> io::Result<()> {
        let mut result = Ok(());
        let (selected, kept) = std::mem::take(&mut self.added)
            .into_iter()
            .partition(|a| which(a));
        self.added = kept;
        for args in selected {
            warn!("executing: route delete {}", args.join(" "));
            let delete = [
                &["delete"][..],
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
            ]
            .concat();
            let failure = match cmd.run(&delete) {
                Ok(o) if o.success || o.mentions("not in table") => continue,
                Ok(o) => o.error(),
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

    /// Points the family's scoped default route at the current gateway of
    /// `iface`, and returns whether it has one. A route that is still
    /// correct is kept rather than deleted and added again.
    fn repair_family(
        &mut self,
        cmd: &impl RouteCommand,
        iface: &str,
        v6: bool,
    ) -> io::Result<bool> {
        let gateway = Self::gateway(cmd, iface, v6, Install::Repair)?;
        let wanted = gateway.map(|gateway| route_args(iface, v6, &gateway));
        // The kernel may already have dropped the old routes with the address
        // they used.
        let stale = |args: &[String]| {
            is_v6_route(args) == v6 && wanted.as_deref() != Some(args)
        };
        if let Err(e) = self.remove(cmd, stale) {
            warn!("{e}");
        }
        match wanted {
            Some(args) => self.add(cmd, args, Install::Repair).map(|()| true),
            None => Ok(false),
        }
    }

    /// Points the scoped default routes at `iface` and its current gateways
    /// again, after the network changed. Each family is repaired on its own.
    /// Fails, so the caller retries, unless every family `iface` needs got a
    /// correct route: IPv4 when it has an IPv4 address or nothing else works,
    /// IPv6 when it has a global IPv6 address. A unique-local address alone
    /// may well have no router.
    pub(crate) fn repair(
        &mut self,
        cmd: &impl RouteCommand,
        iface: &OutboundInterface,
    ) -> io::Result<()> {
        let v4 = self.repair_family(cmd, &iface.name, false);
        let v6 = self.repair_family(cmd, &iface.name, true);
        let has_v6 = matches!(v6, Ok(true));
        let needs_v6 = iface.addr_v6.is_some_and(|addr| !addr.is_unique_local());
        let mut failures = Vec::new();
        match v4 {
            Ok(true) => {}
            Ok(false) if iface.addr_v4.is_some() || !has_v6 => failures
                .push(format!("no IPv4 default gateway on {} yet", iface.name)),
            Ok(false) => {}
            Err(e) => failures.push(e.to_string()),
        }
        match v6 {
            Ok(false) if needs_v6 => failures
                .push(format!("no IPv6 default gateway on {} yet", iface.name)),
            Ok(_) => {}
            Err(e) => failures.push(e.to_string()),
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(new_io_error(failures.join("; ")))
        }
    }

    pub(crate) fn clean_up(&mut self, cmd: &impl RouteCommand) -> io::Result<()> {
        self.remove(cmd, |_| true)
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
                RouteOutput::new(success, stdout.into(), stderr.into()),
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
            .get("192.168.1.1", "en0")
            .ok("delete -ifscope en0 0/0 10.0.0.1")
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
                .missing()
                .missing()
        };
        let mut routes = ScopedDefaults::new();
        assert!(routes.repair(&cmd(), &en0(true)).is_err());
        assert!(routes.added.is_empty());

        assert_eq!(
            routes.install(&cmd(), "en0", Install::Startup).unwrap(),
            (true, false)
        );
    }

    #[test]
    fn route_errors_count_even_when_route_exits_with_0() {
        let error = "route: writing to routing socket: Network is unreachable";
        let cmd = Script::default()
            .get("192.168.1.1", "en0")
            .reply(
                "add -ifscope en0",
                true,
                "add net default: gateway 192.168.1.1: Network is unreachable",
                error,
            )
            .missing()
            .missing();
        let mut routes = ScopedDefaults::new();
        assert!(routes.repair(&cmd, &en0(true)).is_err());
        assert!(routes.added.is_empty(), "a rejected route is not recorded");

        let cmd = Script::default()
            .get("192.168.1.1", "en0")
            .reply(
                "add -ifscope en0",
                true,
                "",
                "route: writing to routing socket: File exists",
            )
            .reply("change -ifscope en0", true, "", error)
            .missing()
            .missing();
        assert!(routes.repair(&cmd, &en0(true)).is_err());

        let old = ["-ifscope", "en1", "0/0", "10.0.0.1"]
            .map(String::from)
            .to_vec();
        let mut routes = ScopedDefaults {
            added: vec![old.clone()],
        };
        let cmd = Script::default().reply("delete -ifscope en1", true, "", error);
        assert!(routes.clean_up(&cmd).is_err());
        assert_eq!(routes.added, [old]);
    }

    #[test]
    fn each_family_is_repaired_on_its_own() {
        let v4 = ["-ifscope", "en0", "0/0", "10.0.0.1"]
            .map(String::from)
            .to_vec();
        let v6 = ["-inet6", "-ifscope", "en0", "::/0", "fe80::1%en0"]
            .map(String::from)
            .to_vec();
        let mut routes = ScopedDefaults {
            added: vec![v4, v6.clone()],
        };
        // No IPv4 gateway yet: the IPv4 route goes, the IPv6 one is still
        // correct and is not deleted.
        let cmd = Script::default()
            .missing()
            .missing()
            .ok("delete -ifscope en0 0/0 10.0.0.1")
            .get("fe80::1%en0", "en0")
            .reply(
                "add -inet6 -ifscope en0 ::/0 fe80::1%en0",
                false,
                "",
                "route: writing to routing socket: File exists",
            )
            .ok("change -inet6 -ifscope en0 ::/0 fe80::1%en0");
        assert!(routes.repair(&cmd, &en0(true)).is_err());
        assert_eq!(routes.added, std::slice::from_ref(&v6));

        // A failed IPv4 add doesn't keep the IPv6 route from being added.
        let mut routes = ScopedDefaults::new();
        let cmd = Script::default()
            .get("192.168.1.1", "en0")
            .reply(
                "add -ifscope en0",
                false,
                "",
                "route: writing to routing socket: Network is unreachable",
            )
            .get("fe80::1%en0", "en0")
            .ok("add -inet6 -ifscope en0 ::/0 fe80::1%en0");
        assert!(routes.repair(&cmd, &en0(true)).is_err());
        assert_eq!(routes.added, [v6]);
    }

    #[test]
    fn ipv6_needs_a_gateway_when_the_interface_has_a_global_ipv6_address() {
        let cmd = || {
            Script::default()
                .get("192.168.1.1", "en0")
                .ok("add -ifscope en0 0/0 192.168.1.1")
                .missing()
                .missing()
        };
        let with_v6 = |addr: &str| OutboundInterface {
            addr_v6: Some(addr.parse().unwrap()),
            ..en0(true)
        };
        let mut routes = ScopedDefaults::new();
        assert!(routes.repair(&cmd(), &with_v6("2001:db8::20")).is_err());
        // A unique-local address may have no router.
        let mut routes = ScopedDefaults::new();
        routes.repair(&cmd(), &with_v6("fd00::20")).unwrap();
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

use std::{collections::BTreeSet, net::IpAddr};

use ipnet::IpNet;
use tracing::warn;

use crate::{
    app::net::OutboundInterface,
    common::errors::new_io_error,
    config::internal::config::{TunConfig, TunDnsHijack},
};

/// TODO: get rid of command execution
pub fn check_ip_command_installed() -> std::io::Result<()> {
    std::process::Command::new("ip")
        .arg("route")
        .output()
        .and_then(|output| {
            if output.status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other("ip command not found"))
            }
        })
}

pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> std::io::Result<()> {
    let cmd = std::process::Command::new("ip")
        .arg("route")
        .arg("add")
        .arg(dest.to_string())
        .arg("dev")
        .arg(&via.name)
        .output()?;
    warn!("executing: ip route add {} dev {}", dest, via.name);
    if !cmd.status.success() {
        return Err(new_io_error(format!(
            "add route failed: {}",
            String::from_utf8_lossy(&cmd.stderr)
        )));
    }
    Ok(())
}

struct PolicyEntry<'a> {
    family: &'static str,
    kind: &'static str,
    args: Vec<&'a str>,
}

/// Protocol id our rules are tagged with, so that they can be told apart from
/// identical rules of other programs (wg-quick adds the same
/// `suppress_prefixlength` rule) and found again after a crash. Not one of the
/// ids in iproute2's `rt_protos`.
const RULE_PROTOCOL: &str = "236";

/// Whether `ip rule` takes `protocol` (iproute2 4.17 and later). Without it
/// rules are not tagged, and leftovers from a crash are not removed.
fn rule_protocol_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        std::process::Command::new("ip")
            .args(["rule", "help"])
            .output()
            .is_ok_and(|o| {
                String::from_utf8_lossy(&o.stderr).contains("protocol")
                    || String::from_utf8_lossy(&o.stdout).contains("protocol")
            })
    })
}

impl PolicyEntry<'_> {
    fn change(&self, action: &str) -> std::io::Result<()> {
        let args = [self.family, self.kind, action];
        let tag: &[&str] = if self.kind == "rule" && rule_protocol_supported() {
            &["protocol", RULE_PROTOCOL]
        } else {
            &[]
        };
        let shown = [self.args.as_slice(), tag].concat().join(" ");
        warn!("executing: ip {} {}", args.join(" "), shown);
        let output = std::process::Command::new("ip")
            .args(args)
            .args(&self.args)
            .args(tag)
            .output()?;
        if !output.status.success() {
            return Err(new_io_error(format!(
                "ip {} {} failed: {}",
                args.join(" "),
                shown,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }
}

fn change_policy(cfg: &TunConfig, device: Option<&str>) -> std::io::Result<()> {
    let table = cfg.route_table.to_string();
    let mark = cfg.so_mark.map(|m| m.to_string());
    let default_route = [
        "default",
        "dev",
        device.unwrap_or_default(),
        "table",
        &table,
    ];
    let bypass = [
        "not",
        "fwmark",
        mark.as_deref().unwrap_or_default(),
        "table",
        &table,
    ];
    let main = ["table", "main", "suppress_prefixlength", "0"];
    let dns_targets: BTreeSet<_> = match &cfg.dns_interception {
        TunDnsHijack::Destinations(targets) => targets
            .iter()
            .filter(|target| target.port() == 53)
            .filter_map(|target| {
                let ip = target.ip();
                // Netstack addresses contain only the IP and port.
                (ip.is_unspecified()
                    || *target == std::net::SocketAddr::from((ip, 53)))
                .then_some(ip)
            })
            .collect(),
        _ => BTreeSet::new(),
    };
    let dns_wildcard = dns_targets.iter().any(IpAddr::is_unspecified);
    let dns_addresses: Vec<_> = dns_targets
        .into_iter()
        .filter(|ip| !dns_wildcard && (ip.is_ipv4() || cfg.gateway_v6.is_some()))
        .map(|ip| (if ip.is_ipv4() { "-4" } else { "-6" }, ip.to_string()))
        .collect();
    let mut entries = Vec::new();
    let mut add = |kind, args: Vec<_>| {
        entries.push(PolicyEntry {
            family: "-4",
            kind,
            args: args.clone(),
        });
        if cfg.gateway_v6.is_some() {
            entries.push(PolicyEntry {
                family: "-6",
                kind,
                args,
            });
        }
    };
    if device.is_some() {
        add("route", default_route.to_vec());
    }
    if mark.is_some() {
        add("rule", bypass.to_vec());
    }
    add("rule", main.to_vec());
    // Only override the main table for port-53 traffic we can intercept.
    if matches!(cfg.dns_interception, TunDnsHijack::Udp53) {
        add(
            "rule",
            vec!["ipproto", "udp", "dport", "53", "table", &table],
        );
    } else if dns_wildcard {
        add("rule", vec!["dport", "53", "table", &table]);
    }
    entries.extend(dns_addresses.iter().map(|(family, ip)| PolicyEntry {
        family,
        kind: "rule",
        args: vec!["to", ip, "dport", "53", "table", &table],
    }));
    // Rules added later come first: our own DNS traffic must not reach the
    // port-53 rules above. (`not` would negate their whole selector.)
    let intercepts_dns = matches!(cfg.dns_interception, TunDnsHijack::Udp53)
        || dns_wildcard
        || !dns_addresses.is_empty();
    // Mark 0 would match every unmarked packet.
    let own_mark = mark
        .as_deref()
        .filter(|_| cfg.so_mark.is_some_and(|m| u32::from(m) != 0));
    if let Some(mark) = own_mark.filter(|_| intercepts_dns) {
        let families: &[_] = if cfg.gateway_v6.is_some() {
            &["-4", "-6"]
        } else {
            &["-4"]
        };
        entries.extend(families.iter().map(|family| PolicyEntry {
            family,
            kind: "rule",
            args: vec!["fwmark", mark, "table", "main"],
        }));
    }

    if device.is_some() {
        for family in ["-4", "-6"] {
            remove_stale_rules(family);
        }
        for (i, entry) in entries.iter().enumerate() {
            if let Err(error) = entry.change("add") {
                for applied in entries[..i].iter().rev() {
                    if let Err(e) = applied.change("del") {
                        warn!("failed to roll back TUN policy: {e}");
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    } else {
        let mut first_error = None;
        for entry in entries.iter().rev() {
            if let Err(e) = entry.change("del") {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// Remove the rules a previous run could not (it crashed or was killed), so
/// they do not pile up: those tagged with [`RULE_PROTOCOL`].
fn remove_stale_rules(family: &str) {
    if !rule_protocol_supported() {
        return;
    }
    // Numeric, as `rt_protos` may give our protocol a name. Older iproute2
    // lacks -N and prints the name if one is configured.
    let list = |numeric: bool| {
        std::process::Command::new("ip")
            .args(numeric.then_some("-N"))
            .args([family, "rule", "show"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| (String::from_utf8_lossy(&o.stdout).into_owned(), numeric))
    };
    let Some((rules, numeric)) = list(true).or_else(|| list(false)) else {
        return;
    };
    for (pref, tagged) in stale_rules(&rules, numeric) {
        let pref = pref.to_string();
        let args = [
            family,
            "rule",
            "del",
            "pref",
            &pref,
            "protocol",
            RULE_PROTOCOL,
        ];
        // A named protocol may be ours. The kernel deletes the rule only if
        // its protocol is ours, so trying is harmless.
        if tagged {
            warn!("removing stale TUN rule: ip {}", args.join(" "));
        }
        match std::process::Command::new("ip").args(args).output() {
            Ok(output) if !output.status.success() => {
                if tagged {
                    warn!(
                        "failed to remove stale TUN rule: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )
                }
            }
            Ok(_) if !tagged => {
                warn!("removed stale TUN rule: ip {}", args.join(" "))
            }
            Ok(_) => {}
            Err(e) => warn!("failed to remove stale TUN rule: {e}"),
        }
    }
}

/// The preferences of the rules that may be tagged with [`RULE_PROTOCOL`] in
/// `ip rule show` output, and whether they certainly are. Without `numeric`
/// output, a protocol given by name may be ours too.
fn stale_rules(rules: &str, numeric: bool) -> Vec<(u32, bool)> {
    rules
        .lines()
        .filter_map(|line| {
            let (pref, rule) = line.split_once(':')?;
            let rule: Vec<&str> = rule.split_whitespace().collect();
            let proto = rule.windows(2).find(|w| w[0] == "proto")?[1];
            let tagged = proto == RULE_PROTOCOL;
            let named = !numeric && !proto.bytes().all(|b| b.is_ascii_digit());
            (tagged || named).then(|| Some((pref.trim().parse().ok()?, tagged)))?
        })
        .collect()
}

#[cfg(test)]
#[test]
fn finds_stale_rules() {
    let rules = "0:\tfrom all lookup local
32760:\tfrom all dport 53 lookup 2468 proto 236
32761:\tfrom all lookup main suppress_prefixlength 0 proto 236
32762:\tnot from all fwmark 0xd3d lookup 2468 proto 236
32763:\tfrom all lookup main suppress_prefixlength 0
32764:\tfrom all lookup 2468 proto 2360
32766:\tfrom all lookup main
32767:\tfrom all lookup default
";
    let tagged = [(32760, true), (32761, true), (32762, true)];
    assert_eq!(stale_rules(rules, true), tagged);
    assert_eq!(stale_rules(rules, false), tagged);
    let named = "32760:\tfrom all lookup 2468 proto clash
32761:\tfrom all lookup main proto 236
32762:\tfrom all lookup 2468 proto 5
";
    assert_eq!(stale_rules(named, true), [(32761, true)]);
    assert_eq!(stale_rules(named, false), [(32760, false), (32761, true)]);
}

pub(super) use self::setup_policy_routing as setup_route_all;

pub fn setup_policy_routing(
    cfg: &TunConfig,
    via: &OutboundInterface,
) -> std::io::Result<()> {
    change_policy(cfg, Some(&via.name))
}

pub fn maybe_routes_clean_up(cfg: &TunConfig) -> std::io::Result<()> {
    if cfg.enable && cfg.route_all {
        change_policy(cfg, None)?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn dns_policy_only_overrides_main_for_intercepted_queries() {
    let ip = |args: &[&str]| {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    ip(&["link", "add", "uplink", "type", "dummy"]);
    crate::defer! {
        ip(&["link", "del", "uplink"]);
    }
    ip(&["link", "set", "uplink", "up"]);
    ip(&["addr", "add", "192.0.2.1/24", "dev", "uplink"]);
    ip(&["route", "add", "default", "dev", "uplink"]);
    let before = ip(&["rule", "show"]);
    let iface = crate::app::net::get_interface_by_name("lo").unwrap();
    for (hijack, listed_udp, listed_tcp, unlisted_udp) in [
        ("['192.0.2.53:53', '192.0.2.54:5353']", "lo", "lo", "uplink"),
        ("['any:5353']", "uplink", "uplink", "uplink"),
        ("['any:53']", "lo", "lo", "lo"),
        ("true", "lo", "uplink", "lo"),
        ("false", "uplink", "uplink", "uplink"),
    ] {
        // Interception needs Clash's DNS.
        let cfg = crate::Config::Str(format!(
            "dns: {{enable: true}}\ntun: {{enable: true, auto-route: false, \
             route-all: true, auto-detect-interface: false, route-table: 23458, \
             dns-hijack: {hijack}}}"
        ))
        .try_parse_strict()
        .unwrap()
        .tun;
        assert!(cfg.so_mark.is_none());
        setup_policy_routing(&cfg, &iface).unwrap();
        for (destination, protocol, device) in [
            ("192.0.2.53", "udp", listed_udp),
            ("192.0.2.53", "tcp", listed_tcp),
            ("192.0.2.54", "udp", unlisted_udp),
            ("203.0.113.53", "udp", unlisted_udp),
        ] {
            let route = ip(&[
                "route",
                "get",
                destination,
                "ipproto",
                protocol,
                "dport",
                "53",
            ]);
            assert!(
                route.contains(&format!(" dev {device} ")),
                "{hijack}: {route}"
            );
        }
        maybe_routes_clean_up(&cfg).unwrap();
        assert_eq!(ip(&["rule", "show"]), before);
        // A real TUN device would remove this route when it closes.
        ip(&["route", "del", "default", "dev", "lo", "table", "23458"]);
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn our_own_dns_queries_bypass_the_interception() {
    let ip = |args: &[&str]| {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    ip(&["link", "add", "uplink", "type", "dummy"]);
    crate::defer! {
        ip(&["link", "del", "uplink"]);
    }
    ip(&["link", "set", "uplink", "up"]);
    ip(&["addr", "add", "192.0.2.1/24", "dev", "uplink"]);
    ip(&["route", "add", "default", "dev", "uplink"]);
    let before = ip(&["rule", "show"]);
    let iface = crate::app::net::get_interface_by_name("lo").unwrap();
    for hijack in [
        TunDnsHijack::Udp53,
        TunDnsHijack::Destinations(["0.0.0.0:53".parse().unwrap()].into()),
        TunDnsHijack::Destinations(["192.0.2.53:53".parse().unwrap()].into()),
    ] {
        let cfg = TunConfig {
            enable: true,
            route_all: true,
            route_table: 23459,
            so_mark: Some(1234.into()),
            dns_interception: hijack.clone(),
            ..Default::default()
        };
        setup_policy_routing(&cfg, &iface).unwrap();
        for (mark, device) in [("0", "lo"), ("1234", "uplink")] {
            let route = ip(&[
                "route",
                "get",
                "192.0.2.53",
                "ipproto",
                "udp",
                "dport",
                "53",
                "mark",
                mark,
            ]);
            assert!(
                route.contains(&format!(" dev {device} ")),
                "{hijack:?}, mark {mark}: {route}"
            );
        }
        maybe_routes_clean_up(&cfg).unwrap();
        assert_eq!(ip(&["rule", "show"]), before);
        ip(&["route", "del", "default", "dev", "lo", "table", "23459"]);
    }
    // With mark 0 there is nothing to tell our queries apart: all are
    // intercepted.
    let cfg = TunConfig {
        enable: true,
        route_all: true,
        route_table: 23459,
        so_mark: Some(0.into()),
        dns_interception: TunDnsHijack::Udp53,
        ..Default::default()
    };
    setup_policy_routing(&cfg, &iface).unwrap();
    let route = ip(&[
        "route",
        "get",
        "192.0.2.53",
        "ipproto",
        "udp",
        "dport",
        "53",
    ]);
    assert!(route.contains(" dev lo "), "mark 0: {route}");
    maybe_routes_clean_up(&cfg).unwrap();
    assert_eq!(ip(&["rule", "show"]), before);
    ip(&["route", "del", "default", "dev", "lo", "table", "23459"]);
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn marked_sockets_never_route_into_the_tun() {
    use crate::app::net::{ReceivingTun, sys::routes_into_tun};
    let ip = |args: &[&str]| {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    ip(&["link", "add", "uplink", "type", "dummy"]);
    crate::defer! {
        ip(&["link", "del", "uplink"]);
    }
    ip(&["link", "set", "uplink", "up"]);
    ip(&["addr", "add", "192.0.2.1/24", "dev", "uplink"]);
    ip(&["route", "add", "default", "dev", "uplink"]);
    // `lo` stands in for the TUN.
    let tun = crate::app::net::get_interface_by_name("lo").unwrap();
    let _tun = ReceivingTun::register(tun.index);
    let cfg = TunConfig {
        enable: true,
        route_all: true,
        route_table: 23460,
        so_mark: Some(1234.into()),
        ..Default::default()
    };
    let (tcp, udp) = (socket2::Protocol::TCP, socket2::Protocol::UDP);
    setup_policy_routing(&cfg, &tun).unwrap();
    let dst = "203.0.113.7:443".parse().unwrap();
    assert!(routes_into_tun(dst, tcp, None));
    assert!(!routes_into_tun(dst, tcp, Some(1234)));
    maybe_routes_clean_up(&cfg).unwrap();
    ip(&["route", "del", "default", "dev", "lo", "table", "23460"]);

    // DNS on the uplink's own subnet: only port-53 rules send it to the TUN.
    let cfg = TunConfig {
        dns_interception: TunDnsHijack::Udp53,
        ..cfg
    };
    setup_policy_routing(&cfg, &tun).unwrap();
    let dns = "192.0.2.53:53".parse().unwrap();
    assert!(routes_into_tun(dns, udp, None));
    assert!(!routes_into_tun(dns, tcp, None));
    assert!(!routes_into_tun(dns, udp, Some(1234)));
    maybe_routes_clean_up(&cfg).unwrap();
    ip(&["route", "del", "default", "dev", "lo", "table", "23460"]);

    // Partial routes live in the main table: marked sockets need binding.
    ip(&["route", "add", "203.0.113.0/24", "dev", "lo"]);
    assert!(routes_into_tun(dst, tcp, Some(1234)));
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn partial_policy_setup_preserves_existing_route() {
    let ip = |args: &[&str]| {
        std::process::Command::new("ip")
            .args(args)
            .output()
            .unwrap()
    };
    let route = [
        "-6", "route", "add", "default", "dev", "lo", "table", "23456",
    ];
    assert!(ip(&route).status.success());
    crate::defer! {
        let mut remove = route;
        remove[2] = "del";
        let _ = ip(&remove);
    }
    let routes = || {
        [
            ip(&["-4", "route", "show", "table", "all"]).stdout,
            ip(&["-6", "route", "show", "table", "all"]).stdout,
        ]
    };
    let before = routes();
    let cfg = TunConfig {
        route_table: 23456,
        gateway_v6: Some("fd00::1/64".parse().unwrap()),
        ..Default::default()
    };
    let iface = crate::app::net::get_interface_by_name("lo").unwrap();
    assert!(setup_policy_routing(&cfg, &iface).is_err());
    assert_eq!(routes(), before);
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace"]
fn cleanup_removes_remaining_rules_after_a_missing_rule() {
    let ip_rule = |args: &[&str]| {
        let output = std::process::Command::new("ip")
            .args(["-4", "rule"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let before = ip_rule(&["show"]);
    ip_rule(&[
        "add",
        "not",
        "fwmark",
        "1234",
        "table",
        "23457",
        "protocol",
        RULE_PROTOCOL,
    ]);
    ip_rule(&[
        "add",
        "ipproto",
        "udp",
        "dport",
        "53",
        "table",
        "23457",
        "protocol",
        RULE_PROTOCOL,
    ]);
    // The suppress_prefixlength rule normally installed between them is
    // missing.
    let cfg = TunConfig {
        enable: true,
        route_all: true,
        route_table: 23457,
        so_mark: Some(1234.into()),
        dns_interception: TunDnsHijack::Udp53,
        ..Default::default()
    };
    assert!(maybe_routes_clean_up(&cfg).is_err());
    assert_eq!(ip_rule(&["show"]), before);
}

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace with loopback up"]
fn setup_replaces_rules_left_by_a_crash() {
    let ip_rule = |args: &[&str]| {
        let output = std::process::Command::new("ip")
            .args(["-4", "rule"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    // The same rule from another program (wg-quick) must be left alone.
    ip_rule(&["add", "table", "main", "suppress_prefixlength", "0"]);
    crate::defer! {
        let _ = std::process::Command::new("ip")
            .args(["-4", "rule", "del", "table", "main", "suppress_prefixlength", "0"])
            .output();
    }
    let before = ip_rule(&["show"]);
    let cfg = TunConfig {
        enable: true,
        route_all: true,
        route_table: 23458,
        so_mark: Some(1234.into()),
        dns_hijack: true,
        ..Default::default()
    };
    let iface = crate::app::net::get_interface_by_name("lo").unwrap();
    // A run that exited without cleaning up.
    setup_policy_routing(&cfg, &iface).unwrap();
    let _ = std::process::Command::new("ip")
        .args(["-4", "route", "del", "default", "table", "23458"])
        .output();
    let after_one = ip_rule(&["show"]);

    setup_policy_routing(&cfg, &iface).unwrap();
    let rules = ip_rule(&["show"]);
    assert_eq!(rules.lines().count(), after_one.lines().count(), "{rules}");
    maybe_routes_clean_up(&cfg).unwrap();
    assert_eq!(ip_rule(&["show"]), before);
}

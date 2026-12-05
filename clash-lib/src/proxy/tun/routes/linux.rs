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

impl PolicyEntry<'_> {
    fn change(&self, action: &str) -> std::io::Result<()> {
        let args = [self.family, self.kind, action];
        warn!("executing: ip {} {}", args.join(" "), self.args.join(" "));
        let output = std::process::Command::new("ip")
            .args(args)
            .args(&self.args)
            .output()?;
        if !output.status.success() {
            return Err(new_io_error(format!(
                "ip {} {} failed: {}",
                args.join(" "),
                self.args.join(" "),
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
                (ip.is_unspecified() || *target == (ip, 53).into()).then_some(ip)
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

    if device.is_some() {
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
        let cfg = crate::Config::Str(format!(
            "tun: {{enable: true, auto-route: false, route-all: true, \
             auto-detect-interface: false, route-table: 23458, dns-hijack: \
             {hijack}}}"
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
    ip_rule(&["add", "not", "fwmark", "1234", "table", "23457"]);
    ip_rule(&["add", "ipproto", "udp", "dport", "53", "table", "23457"]);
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

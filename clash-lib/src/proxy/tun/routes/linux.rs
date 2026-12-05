use ipnet::IpNet;
use tracing::warn;

use crate::{
    app::net::OutboundInterface, common::errors::new_io_error,
    config::internal::config::TunConfig,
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
    args: &'a [&'a str],
}

impl PolicyEntry<'_> {
    fn change(&self, action: &str) -> std::io::Result<()> {
        let args = [self.family, self.kind, action];
        warn!("executing: ip {} {}", args.join(" "), self.args.join(" "));
        let output = std::process::Command::new("ip")
            .args(args)
            .args(self.args)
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
    let dns = ["dport", "53", "table", &table];
    let mut entries = Vec::new();
    let mut add = |kind, args| {
        entries.push(PolicyEntry {
            family: "-4",
            kind,
            args,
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
        add("route", &default_route[..]);
    }
    if mark.is_some() {
        add("rule", &bypass[..]);
    }
    add("rule", &main[..]);
    if cfg.dns_hijack {
        add("rule", &dns[..]);
    }

    if device.is_some() {
        for family in ["-4", "-6"] {
            remove_stale_rules(family, &table);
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
/// they do not pile up: every rule looking up our table, and the
/// `suppress_prefixlength` rule installed right next to them. A
/// `suppress_prefixlength` rule elsewhere may belong to another program
/// (wg-quick adds the same one) and is left alone.
fn remove_stale_rules(family: &str, table: &str) {
    let Ok(output) = std::process::Command::new("ip")
        .args([family, "rule", "show"])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    for (pref, table) in stale_rules(&String::from_utf8_lossy(&output.stdout), table)
    {
        let pref = pref.to_string();
        let mut args = vec![family, "rule", "del", "pref", &pref, "table", table];
        if table == "main" {
            args.extend(["suppress_prefixlength", "0"]);
        }
        warn!("removing stale TUN rule: ip {}", args.join(" "));
        match std::process::Command::new("ip").args(&args).output() {
            Ok(output) if !output.status.success() => warn!(
                "failed to remove stale TUN rule: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
            Ok(_) => {}
            Err(e) => warn!("failed to remove stale TUN rule: {e}"),
        }
    }
}

/// From `ip rule show` output, the rules [`remove_stale_rules`] removes: their
/// preference and the table they look up (`main` for `suppress_prefixlength`).
fn stale_rules<'a>(rules: &str, table: &'a str) -> Vec<(u32, &'a str)> {
    const MAIN: [&str; 6] = [
        "from",
        "all",
        "lookup",
        "main",
        "suppress_prefixlength",
        "0",
    ];
    let rules: Vec<(u32, Vec<&str>)> = rules
        .lines()
        .filter_map(|line| {
            let (pref, rule) = line.split_once(':')?;
            Some((pref.trim().parse().ok()?, rule.split_whitespace().collect()))
        })
        .collect();
    let ours = |rule: &[&str]| rule.windows(2).any(|w| w == ["lookup", table]);
    let ours_at = |pref: u32| rules.iter().any(|(p, r)| *p == pref && ours(r));
    rules
        .iter()
        .filter_map(|(pref, rule)| {
            if ours(rule) {
                Some((*pref, table))
            } else if *rule == MAIN
                && (pref.checked_add(1).is_some_and(ours_at)
                    || pref.checked_sub(1).is_some_and(ours_at))
            {
                Some((*pref, "main"))
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
#[test]
fn finds_stale_rules() {
    let rules = "0:\tfrom all lookup local
32757:\tfrom all lookup main suppress_prefixlength 0
32760:\tfrom all dport 53 lookup 2468
32761:\tfrom all lookup main suppress_prefixlength 0
32762:\tnot from all fwmark 0xd3d lookup 2468
32763:\tfrom all lookup 24680
32766:\tfrom all lookup main
32767:\tfrom all lookup default
";
    assert_eq!(
        stale_rules(rules, "2468"),
        [(32760, "2468"), (32761, "main"), (32762, "2468")]
    );
    // Only a suppress_prefixlength rule: nothing tells it is ours.
    assert!(
        stale_rules(
            "32765:\tfrom all lookup main suppress_prefixlength 0\n",
            "2468"
        )
        .is_empty()
    );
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
    ip_rule(&["add", "dport", "53", "table", "23457"]);
    // The suppress_prefixlength rule normally installed between them is
    // missing.
    let cfg = TunConfig {
        enable: true,
        route_all: true,
        route_table: 23457,
        so_mark: Some(1234.into()),
        dns_hijack: true,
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

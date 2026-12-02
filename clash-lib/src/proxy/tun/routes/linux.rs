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
        for entry in entries {
            entry.change("del")?;
        }
        Ok(())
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

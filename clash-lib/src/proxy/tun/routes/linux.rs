//! Linux TUN routes over rtnetlink: a default route through the TUN in its
//! own table, and policy rules that send traffic there.

use std::{collections::BTreeSet, io, net::IpAddr};

use ipnet::IpNet;
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::{
    AddressFamily, IpProtocol, RouteNetlinkMessage,
    route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope,
        RouteType,
    },
    rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange},
};
use tracing::{info, warn};

use crate::{
    app::net::{OutboundInterface, sys::netlink},
    config::internal::config::{TunConfig, TunDnsHijack},
};

/// Protocol id our rules are tagged with, so that they can be told apart from
/// identical rules of other programs (wg-quick adds the same
/// `suppress_prefixlength` rule) and found again after a crash. Not one of the
/// ids in iproute2's `rt_protos`.
const RULE_PROTOCOL: u8 = 236;
const MAIN_TABLE: u32 = 254;

/// Sends `dest` through `via`, in the main table.
pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    PolicyEntry::route(Some(dest.trunc()), via.index, MAIN_TABLE).add()
}

/// A route or rule of ours, with how `ip` would show it.
struct PolicyEntry {
    shown: String,
    message: Entry,
}

enum Entry {
    Route(RouteMessage),
    Rule(RuleMessage),
}

fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

fn address(ip: IpAddr) -> RouteAddress {
    match ip {
        IpAddr::V4(ip) => RouteAddress::Inet(ip),
        IpAddr::V6(ip) => RouteAddress::Inet6(ip),
    }
}

impl PolicyEntry {
    /// An on-link route to `dest` (the default route if `None`) through the
    /// interface `oif`, like `ip route add <dest> dev <oif> table <table>`.
    fn route(dest: Option<IpNet>, oif: u32, table: u32) -> Self {
        Self::route_of(dest.is_some_and(|d| d.addr().is_ipv6()), dest, oif, table)
    }

    fn route_of(v6: bool, dest: Option<IpNet>, oif: u32, table: u32) -> Self {
        let mut message = RouteMessage::default();
        message.header.address_family = family(v6);
        message.header.destination_prefix_length =
            dest.map_or(0, |d| d.prefix_len());
        message.header.table = u8::try_from(table).unwrap_or(0);
        message.header.protocol = RouteProtocol::Boot;
        // As `ip` sends them: the kernel ignores an IPv6 route's scope.
        message.header.scope = if v6 {
            RouteScope::Universe
        } else {
            RouteScope::Link
        };
        message.header.kind = RouteType::Unicast;
        if let Some(dest) = dest {
            message
                .attributes
                .push(RouteAttribute::Destination(address(dest.addr())));
        }
        message.attributes.push(RouteAttribute::Table(table));
        message.attributes.push(RouteAttribute::Oif(oif));
        let shown = format!(
            "ip -{} route {} dev #{oif} table {table}",
            if v6 { 6 } else { 4 },
            dest.map_or("default".to_string(), |d| d.to_string()),
        );
        Self {
            shown,
            message: Entry::Route(message),
        }
    }

    /// A rule sending what `selector` matches to `table`, tagged as ours.
    fn rule(
        v6: bool,
        table: u32,
        shown: &str,
        selector: impl FnOnce(&mut RuleMessage),
    ) -> Self {
        let mut message = RuleMessage::default();
        message.header.family = family(v6);
        message.header.action = RuleAction::ToTable;
        message.header.table = u8::try_from(table).unwrap_or(0);
        message.attributes.push(RuleAttribute::Table(table));
        message
            .attributes
            .push(RuleAttribute::Protocol(RouteProtocol::from(RULE_PROTOCOL)));
        selector(&mut message);
        Self {
            shown: format!(
                "ip -{} rule {shown} table {table}",
                if v6 { 6 } else { 4 }
            ),
            message: Entry::Rule(message),
        }
    }

    fn add(&self) -> io::Result<()> {
        info!("adding: {}", self.shown);
        let message = match &self.message {
            Entry::Route(m) => RouteNetlinkMessage::NewRoute(m.clone()),
            Entry::Rule(m) => RouteNetlinkMessage::NewRule(m.clone()),
        };
        netlink::transact(message, NLM_F_CREATE | NLM_F_EXCL).map_err(|e| {
            io::Error::new(e.kind(), format!("{} failed: {e}", self.shown))
        })
    }

    fn del(&self) -> io::Result<()> {
        info!("removing: {}", self.shown);
        let message = match &self.message {
            Entry::Route(m) => RouteNetlinkMessage::DelRoute(m.clone()),
            Entry::Rule(m) => RouteNetlinkMessage::DelRule(m.clone()),
        };
        netlink::transact(message, 0).map_err(|e| {
            io::Error::new(e.kind(), format!("removing {} failed: {e}", self.shown))
        })
    }
}

fn dport_53(rule: &mut RuleMessage) {
    rule.attributes
        .push(RuleAttribute::DestinationPortRange(RulePortRange {
            start: 53,
            end: 53,
        }));
}

fn change_policy(
    cfg: &TunConfig,
    device: Option<&OutboundInterface>,
) -> io::Result<()> {
    let table = cfg.route_table;
    let mark = cfg.so_mark.map(u32::from);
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
    let dns_addresses: Vec<IpAddr> = dns_targets
        .into_iter()
        .filter(|ip| !dns_wildcard && (ip.is_ipv4() || cfg.gateway_v6.is_some()))
        .collect();
    let families: &[bool] = if cfg.gateway_v6.is_some() {
        &[false, true]
    } else {
        &[false]
    };

    // Each kind for both families, as `ip` was run: the default routes
    // exist before any rule leads to them.
    let mut entries = Vec::new();
    let mut add = |entry: &dyn Fn(bool) -> PolicyEntry| {
        entries.extend(families.iter().map(|&v6| entry(v6)));
    };
    if let Some(device) = device {
        add(&|v6| PolicyEntry::route_of(v6, None, device.index, table));
    }
    if let Some(mark) = mark {
        add(&|v6| {
            PolicyEntry::rule(v6, table, &format!("not fwmark {mark:#x}"), |r| {
                r.header.flags |= RuleFlags::Invert;
                r.attributes.push(RuleAttribute::FwMark(mark));
            })
        });
    }
    add(&|v6| {
        PolicyEntry::rule(v6, MAIN_TABLE, "suppress_prefixlength 0", |r| {
            r.attributes.push(RuleAttribute::SuppressPrefixLen(0))
        })
    });
    // Only override the main table for port-53 traffic we can intercept.
    if matches!(cfg.dns_interception, TunDnsHijack::Udp53) {
        add(&|v6| {
            PolicyEntry::rule(v6, table, "ipproto udp dport 53", |r| {
                r.attributes
                    .push(RuleAttribute::IpProtocol(IpProtocol::Udp));
                dport_53(r);
            })
        });
    } else if dns_wildcard {
        add(&|v6| PolicyEntry::rule(v6, table, "dport 53", dport_53));
    }
    for ip in &dns_addresses {
        entries.push(PolicyEntry::rule(
            ip.is_ipv6(),
            table,
            &format!("to {ip} dport 53"),
            |r| {
                r.header.dst_len = if ip.is_ipv4() { 32 } else { 128 };
                r.attributes.push(RuleAttribute::Destination(*ip));
                dport_53(r);
            },
        ));
    }
    // Rules added later come first: our own DNS traffic must not reach the
    // port-53 rules above. (`not` would negate their whole selector.)
    let intercepts_dns = matches!(cfg.dns_interception, TunDnsHijack::Udp53)
        || dns_wildcard
        || !dns_addresses.is_empty();
    // Mark 0 would match every unmarked packet.
    if let Some(mark) = mark.filter(|&m| m != 0 && intercepts_dns) {
        entries.extend(families.iter().map(|&v6| {
            PolicyEntry::rule(v6, MAIN_TABLE, &format!("fwmark {mark:#x}"), |r| {
                r.attributes.push(RuleAttribute::FwMark(mark))
            })
        }));
    }

    if device.is_some() {
        remove_stale_rules();
        for (i, entry) in entries.iter().enumerate() {
            if let Err(error) = entry.add() {
                for applied in entries[..i].iter().rev() {
                    if let Err(e) = applied.del() {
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
            if let Err(e) = entry.del() {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// Whether `rule` is a unicast rule tagged as ours. (Multicast routing has
/// rules of its own families.)
fn is_ours(rule: &RuleMessage) -> bool {
    matches!(
        rule.header.family,
        AddressFamily::Inet | AddressFamily::Inet6
    ) && rule
        .attributes
        .iter()
        .any(|a| *a == RuleAttribute::Protocol(RouteProtocol::from(RULE_PROTOCOL)))
}

/// Remove the rules a previous run could not (it crashed or was killed), so
/// they do not pile up: those tagged with [`RULE_PROTOCOL`].
fn remove_stale_rules() {
    let rules = match netlink::dump_messages(RouteNetlinkMessage::GetRule(
        RuleMessage::default(),
    )) {
        Ok(rules) => rules,
        Err(e) => {
            warn!("failed to list policy rules: {e}");
            return;
        }
    };
    for message in rules {
        let RouteNetlinkMessage::NewRule(rule) = message else {
            continue;
        };
        if !is_ours(&rule) {
            continue;
        }
        warn!("removing stale TUN rule: {:?}", rule.attributes);
        if let Err(e) = netlink::transact(RouteNetlinkMessage::DelRule(rule), 0) {
            warn!("failed to remove stale TUN rule: {e}");
        }
    }
}

#[cfg(test)]
#[test]
fn only_tagged_rules_are_ours() {
    let ours = PolicyEntry::rule(false, 2468, "dport 53", dport_53);
    let Entry::Rule(ours) = ours.message else {
        unreachable!()
    };
    assert!(is_ours(&ours));
    let mut multicast = ours.clone();
    multicast.header.family = AddressFamily::Other(128);
    assert!(!is_ours(&multicast));
    let mut other = ours;
    other
        .attributes
        .retain(|a| !matches!(a, RuleAttribute::Protocol(_)));
    other
        .attributes
        .push(RuleAttribute::Protocol(RouteProtocol::Static));
    assert!(!is_ours(&other));
}

pub fn setup_policy_routing(
    cfg: &TunConfig,
    via: &OutboundInterface,
) -> io::Result<()> {
    change_policy(cfg, Some(via))
}

pub fn maybe_routes_clean_up(cfg: &TunConfig) -> io::Result<()> {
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
        &RULE_PROTOCOL.to_string(),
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
        &RULE_PROTOCOL.to_string(),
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
    // And one netlink-packet-route cannot decode must not stop the cleanup.
    ip_rule(&["add", "tun_id", "7", "table", "100"]);
    crate::defer! {
        let _ = std::process::Command::new("ip")
            .args(["-4", "rule", "del", "table", "main", "suppress_prefixlength", "0"])
            .output();
        let _ = std::process::Command::new("ip")
            .args(["-4", "rule", "del", "tun_id", "7", "table", "100"])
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

#[cfg(test)]
#[test]
#[ignore = "requires a disposable Linux network namespace"]
fn routes_go_through_the_interface() {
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
    ip(&["link", "add", "rt-test0", "type", "dummy"]);
    ip(&["link", "set", "rt-test0", "up"]);
    let iface = crate::app::net::get_interface_by_name("rt-test0").unwrap();
    for (dest, family) in [("192.0.2.0/24", "-4"), ("2001:db8::/32", "-6")] {
        add_route(&iface, &dest.parse().unwrap()).unwrap();
        let routes = ip(&[family, "route", "show", dest]);
        assert!(routes.contains("dev rt-test0"), "{routes}");
        // A second add fails, as `ip route add` does.
        assert!(add_route(&iface, &dest.parse().unwrap()).is_err());
    }
    ip(&["link", "del", "rt-test0"]);
}

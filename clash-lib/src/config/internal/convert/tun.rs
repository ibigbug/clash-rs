use ipnet::IpNet;
use std::net::{Ipv4Addr, SocketAddr};

use crate::{
    Error,
    config::{config, def},
};

pub fn convert(
    before: Option<def::TunConfig>,
    ipv6: bool,
    dns: &crate::app::dns::Config,
) -> Result<config::TunConfig, crate::Error> {
    match before {
        Some(t) if cfg!(target_os = "linux") && t.enable && t.auto_redirect => {
            Err(Error::InvalidConfig(
                "tun.auto-redirect requires a Linux redirect backend, which \
                 ClashRS does not provide"
                    .into(),
            ))
        }
        Some(t) => {
            if !cfg!(windows) && t.enable && t.strict_route {
                tracing::warn!("tun.strict-route is only supported on Windows");
            }
            let shared_defaults = t.uses_shared_profile_defaults();
            let auto_route = t.auto_route.unwrap_or(true);
            let gateway = ipv4_gateway(&t, dns.fake_ip_range.0)?;
            let gateway_v6 = t
                .gateway_v6
                .as_deref()
                .or((shared_defaults && ipv6).then_some("fdfe:dcba:9876::1/126"))
                .map(str::parse)
                .transpose()
                .map_err(|x| {
                    Error::InvalidConfig(format!("parse tun gateway_v6: {x}"))
                })?;
            let (route_all, routes) = routes(&t, gateway_v6.is_some())?;
            let mut so_mark = t.so_mark;
            if cfg!(target_os = "linux") && t.enable && route_all && auto_route {
                // Use the same mark for the policy rule and outbound sockets.
                so_mark.get_or_insert_with(|| t.route_table.into());
            }
            let dns_interception = match t.dns_hijack {
                Some(def::DnsHijack::Switch(true)) => config::TunDnsHijack::Udp53,
                Some(def::DnsHijack::Switch(false)) => {
                    config::TunDnsHijack::Disabled
                }
                Some(def::DnsHijack::List(entries)) => {
                    dns_targets(&entries, gateway, gateway_v6)?
                }
                // A shared profile that leaves dns-hijack unset expects the
                // port to be hijacked.
                None if shared_defaults && dns.enable => {
                    dns_targets(&["any:53".to_owned()], gateway, gateway_v6)?
                }
                None => config::TunDnsHijack::Disabled,
            };
            // A system resolver cannot exchange intercepted DNS messages.
            let dns_interception = if shared_defaults && !dns.enable {
                config::TunDnsHijack::Disabled
            } else {
                dns_interception
            };
            // Auto follows the profile: hijack while the TUN owns routing,
            // which macOS does not support.
            let dns_mode = t
                .dns_mode
                .or(shared_defaults.then_some(def::TunDnsMode::Auto))
                .map(|mode| match mode {
                    def::TunDnsMode::Auto
                        if auto_route
                            && dns_interception.is_enabled()
                            && !cfg!(target_os = "macos") =>
                    {
                        def::TunDnsMode::Hijack
                    }
                    def::TunDnsMode::Auto => def::TunDnsMode::Disabled,
                    mode => mode,
                });
            if t.enable
                && matches!(
                    dns_mode,
                    Some(def::TunDnsMode::Native | def::TunDnsMode::Hijack)
                )
                && !dns_interception.is_enabled()
            {
                return Err(Error::InvalidConfig(
                    "tun.dns-mode native or hijack requires enabled DNS and DNS \
                     interception"
                        .into(),
                ));
            }
            Ok(config::TunConfig {
                enable: t.enable,
                stack: t.stack,
                device_id: t.device_id,
                route_all,
                routes,
                gateway,
                gateway_v6,
                mtu: t.mtu,
                so_mark,
                route_table: t.route_table,
                auto_detect_interface: t.auto_detect_interface,
                dns_hijack: dns_interception.is_enabled(),
                dns_interception,
                dns_mode,
                strict_route: cfg!(windows) && auto_route && t.strict_route,
                auto_route,
                #[cfg(windows)]
                strict_route_ipv6_exclusions: t
                    .route_exclude_address
                    .into_iter()
                    .filter_map(|network| match network {
                        IpNet::V4(_) => None,
                        IpNet::V6(network) => Some(network),
                    })
                    .collect(),
            })
        }
        None => Ok(config::TunConfig::default()),
    }
}

fn dns_targets(
    entries: &[String],
    gateway: ipnet::Ipv4Net,
    gateway_v6: Option<ipnet::Ipv6Net>,
) -> Result<config::TunDnsHijack, Error> {
    if entries.is_empty() {
        return Ok(config::TunDnsHijack::Disabled);
    }
    let mut targets = entries
        .iter()
        .map(|entry| {
            // A transport prefix is optional. Each target matches both TCP and
            // UDP.
            let address = entry
                .split_once("://")
                .map_or(entry.as_str(), |(_, address)| address);
            let target = match address.strip_prefix("any:") {
                Some(port) => port
                    .parse()
                    .ok()
                    .map(|port| SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))),
                None => address.parse().ok(),
            };
            target.ok_or_else(|| {
                Error::InvalidConfig(
                    "invalid tun.dns-hijack address; expected IP:port or any:port"
                        .into(),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    // The adapter's own DNS address is inside the TUN subnet.
    targets.extend(
        config::tun_dns_servers(gateway, gateway_v6)
            .map(|ip| SocketAddr::new(ip, 53)),
    );
    Ok(config::TunDnsHijack::Destinations(targets.into()))
}

// Windows and macOS install two /1 routes to outrank the physical default
// route.
fn routes(tun: &def::TunConfig, ipv6: bool) -> Result<(bool, Vec<IpNet>), Error> {
    let native = tun
        .routes
        .iter()
        .flatten()
        .map(|route| route.parse())
        .collect::<Result<Vec<IpNet>, _>>()
        .map_err(|e| Error::InvalidConfig(format!("parse tun routes: {e}")))?;
    let has_prefixes =
        !tun.route_address.is_empty() || !tun.route_exclude_address.is_empty();
    if !tun.auto_route.unwrap_or(true) {
        return Ok((tun.route_all, native));
    }
    if !has_prefixes {
        return Ok((true, Vec::new()));
    }

    let mut selected = tun.route_address.clone();
    if selected.is_empty() {
        selected.push(ipnet::Ipv4Net::default().into());
        if ipv6 {
            selected.push(ipnet::Ipv6Net::default().into());
        }
    }
    selected.extend(native);
    let mut routes = Vec::new();
    for network in IpNet::aggregate(&selected) {
        collect_routes(network, &tun.route_exclude_address, &mut routes);
    }
    Ok((false, routes))
}

fn ipv4_gateway(
    tun: &def::TunConfig,
    fake_ip_range: Option<ipnet::Ipv4Net>,
) -> Result<ipnet::Ipv4Net, Error> {
    use ipnet::Ipv4Net;
    use std::net::Ipv4Addr;

    if let Some(gateway) = &tun.gateway {
        return gateway
            .parse()
            .map_err(|e| Error::InvalidConfig(format!("parse tun gateway: {e}")));
    }
    if tun.enable
        && tun.stack.is_some()
        && let Some(pool) = fake_ip_range
    {
        // Fake IPv4 leases start at network + 2. Use the reserved first host.
        return Ok(Ipv4Net::new_assert(
            Ipv4Addr::from_bits(pool.network().to_bits() + 1),
            30,
        ));
    }
    Ok(Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 1), 24))
}

fn collect_routes(network: IpNet, excluded: &[IpNet], routes: &mut Vec<IpNet>) {
    if excluded.iter().any(|range| range.contains(&network)) {
        return;
    }
    if network.prefix_len() == 0
        || excluded.iter().any(|range| network.contains(range))
    {
        // A strict subnet or the default route always has room for another
        // prefix bit.
        for subnet in network.subnets(network.prefix_len() + 1).unwrap() {
            collect_routes(subnet, excluded, routes);
        }
    } else {
        routes.push(network);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, session::Network};
    use ipnet::IpNet;

    fn parsed(yaml: &str) -> crate::config::config::TunConfig {
        Config::Str(format!("tun: {{{yaml}}}"))
            .try_parse_strict()
            .unwrap()
            .tun
    }

    #[test]
    fn tun_dns_hijack_matches_listed_destinations_on_both_transports() {
        let hijack = parsed(
            "dns-hijack: ['192.0.2.53:53', 'tcp://[2001:db8::53]:53', 'any:5353']",
        )
        .dns_interception;
        for network in [Network::Udp, Network::Tcp] {
            for address in [
                "192.0.2.53:53",
                "[2001:db8::53]:53",
                "192.0.2.1:5353",
                "[2001:db8::1]:5353",
            ] {
                assert!(hijack.matches(address.parse().unwrap(), network));
            }
            assert!(!hijack.matches("192.0.2.1:53".parse().unwrap(), network));
            assert!(!hijack.matches("192.0.2.53:54".parse().unwrap(), network));
        }
    }

    #[test]
    fn tun_dns_hijack_boolean_keeps_legacy_udp_behavior() {
        let destination = "192.0.2.53:53".parse().unwrap();
        let enabled = parsed("dns-hijack: true").dns_interception;
        assert!(enabled.matches(destination, Network::Udp));
        assert!(!enabled.matches(destination, Network::Tcp));
        for yaml in ["", "dns-hijack: false", "dns-hijack: []"] {
            let disabled = parsed(yaml).dns_interception;
            assert!(!disabled.matches(destination, Network::Udp));
            assert!(!disabled.matches(destination, Network::Tcp));
        }
    }

    #[test]
    fn tun_dns_hijack_rejects_invalid_destinations() {
        for address in ["any:65536", "192.0.2.53", "host.example:53"] {
            let err = Config::Str(format!("tun: {{dns-hijack: ['{address}']}}"))
                .try_parse_strict()
                .err()
                .expect("invalid DNS destination must fail");
            assert!(err.to_string().contains("tun.dns-hijack"));
        }
    }

    #[test]
    fn shared_profile_stack_values() {
        use crate::config::def::TunStack;
        assert_eq!(parsed("").stack, None);
        for (name, expected) in [
            ("system", TunStack::System),
            ("gvisor", TunStack::Gvisor),
            ("mixed", TunStack::Mixed),
            ("mips", TunStack::Mips),
        ] {
            assert_eq!(parsed(&format!("stack: {name}")).stack, Some(expected));
        }
        assert!(
            Config::Str("tun: {stack: unknown}".into())
                .try_parse_strict()
                .is_err()
        );
    }

    #[test]
    fn auto_route_defaults_to_true_and_can_be_disabled() {
        assert!(parsed("auto-route: true").route_all);
        assert!(parsed("enable: true").route_all);
        assert!(!parsed("").enable);
        assert!(!parsed("auto-route: false").route_all);
        assert!(parsed("auto-route: false, route-all: true").route_all);
        for yaml in [
            "auto-route: false, routes: [192.0.2.0/24]",
            "auto-route: false, routes: [192.0.2.0/24], route-address: \
             [203.0.113.0/24]",
        ] {
            let tun = parsed(yaml);
            assert!(!tun.route_all);
            assert_eq!(tun.routes, ["192.0.2.0/24".parse::<IpNet>().unwrap()]);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn automatic_full_routing_uses_a_bypass_mark() {
        assert_eq!(
            parsed("enable: true, route-table: 4567").so_mark,
            Some(4567.into())
        );
        let configured = |tun| {
            Config::Str(format!("routing-mark: 71\ntun: {{enable: true{tun}}}"))
                .try_parse()
                .unwrap()
                .tun
                .so_mark
        };
        assert_eq!(configured(""), Some(71.into()));
        assert_eq!(configured(", so-mark: 92"), Some(92.into()));
        for yaml in [
            "enable: false",
            "enable: true, auto-route: false, route-all: true",
            "enable: true, route-address: [192.0.2.0/24]",
        ] {
            assert!(parsed(yaml).so_mark.is_none());
        }
    }

    #[test]
    fn excluded_prefixes_are_removed_from_automatic_and_native_routes() {
        let tun = parsed(
            "route-address: [192.0.2.0/24, '2001:db8::/64'], routes: \
             [198.51.100.9/32], route-exclude-address: [192.0.2.0/25, \
             '2001:db8::/64', 198.51.100.9/32]",
        );
        assert!(!tun.route_all);
        assert_eq!(tun.routes, ["192.0.2.128/25".parse::<IpNet>().unwrap()]);
        let tun = parsed(
            "route-address: [192.0.2.9/32], route-exclude-address: [192.0.2.0/24]",
        );
        assert!(!tun.route_all && tun.routes.is_empty());
    }

    #[test]
    fn exclusions_without_includes_use_configured_gateway_families() {
        let yaml = "route-exclude-address: [0.0.0.0/1]";
        let tun = parsed(yaml);
        assert!(!tun.route_all);
        assert_eq!(tun.routes, ["128.0.0.0/1".parse::<IpNet>().unwrap()]);
        let tun = parsed(&format!("{yaml}, gateway-v6: '2001:db8::1/64'"));
        assert_eq!(
            tun.routes,
            ["128.0.0.0/1", "::/1", "8000::/1"]
                .map(|net| net.parse::<IpNet>().unwrap())
        );
    }

    #[test]
    fn fake_ipv6_range_provides_the_default_gateway() {
        let gateway = |ipv6: bool, tun: &str| {
            Config::Str(format!(
                "ipv6: true
dns: {{enable: true, ipv6: {ipv6}, enhanced-mode: fake-ip, fake-ip-range6: \
                 'fdfe:dcba:9876::/125', nameserver: [1.1.1.1]}}
tun: {{enable: true{tun}}}"
            ))
            .try_parse()
            .map(|config| config.tun.gateway_v6.map(|net| net.to_string()))
        };
        let automatic = (!cfg!(target_vendor = "apple"))
            .then(|| "fdfe:dcba:9876::1/125".to_owned());
        assert_eq!(gateway(true, "").unwrap(), automatic);
        assert_eq!(gateway(false, "").unwrap(), None);
        for address in [
            "fd00::1/64",
            "fdfe:dcba:9876::3/125",
            "fdfe:dcba:9876::7/125",
        ] {
            let tun = format!(", gateway-v6: '{address}'");
            assert_eq!(gateway(true, &tun).unwrap().as_deref(), Some(address));
        }
        for address in ["fdfe:dcba:9876::4/125", "fdfe:dcba:9876::6/125"] {
            assert!(gateway(true, &format!(", gateway-v6: '{address}'")).is_err());
        }
    }

    #[test]
    fn shared_tun_ipv4_gateway_uses_the_reserved_first_host() {
        for (tun, pool, expected) in [
            (
                "enable: true, stack: mixed",
                "198.19.0.10/16",
                "198.19.0.1/30",
            ),
            ("enable: true, stack: mixed", "", "198.18.0.1/24"),
            ("enable: true", "198.19.0.1/16", "198.18.0.1/24"),
            (
                "enable: true, stack: mixed, gateway: 192.0.2.1/24",
                "198.19.0.1/16",
                "192.0.2.1/24",
            ),
        ] {
            let config = Config::Str(format!(
                "dns: {{fake-ip-range: '{pool}'}}\ntun: {{{tun}}}"
            ))
            .try_parse_strict()
            .unwrap();
            assert_eq!(config.tun.gateway.to_string(), expected, "{tun}");
        }
    }

    #[test]
    fn tun_auto_redirect_validation() {
        use crate::{Config, Error};

        for parse in [Config::try_parse, Config::try_parse_strict] {
            for yaml in [
                "tun: {enable: true}",
                "tun: {enable: true, auto-redirect: false}",
                "tun: {enable: false, auto-redirect: true}",
            ] {
                assert!(parse(Config::Str(yaml.into())).is_ok(), "{yaml}");
            }
            let result = parse(Config::Str(
                "tun: {enable: true, auto-redirect: true}".into(),
            ));
            if cfg!(target_os = "linux") {
                assert!(matches!(result, Err(Error::InvalidConfig(message))
                    if message.contains("tun.auto-redirect")));
            } else {
                assert!(result.is_ok());
            }
        }
    }

    #[test]
    fn shared_profile_dns_modes_and_stack_values() {
        let yaml = include_str!("../../../../tests/data/config/shared-tun.yaml");
        for (stack, mode, expected) in [
            ("mips", "", None),
            ("system", "native", Some(def::TunDnsMode::Native)),
            ("gvisor", "disabled", Some(def::TunDnsMode::Disabled)),
            ("mixed", "hijack", Some(def::TunDnsMode::Hijack)),
        ] {
            let yaml = yaml
                .replace("stack: mips", &format!("stack: {stack}"))
                .replace("dns-mode: ''", &format!("dns-mode: '{mode}'"));
            let tun = Config::Str(yaml).try_parse_strict().unwrap().tun;
            assert!(tun.enable && tun.route_all);
            assert_eq!(tun.mtu, Some(1500));
            assert_eq!(tun.device_id, "utun1989");
            assert_eq!(tun.gateway.to_string(), "198.18.0.1/30");
            assert_eq!(tun.gateway_v6.unwrap().to_string(), "fdfe:dcba:9876::1/126");
            assert!(
                tun.dns_interception
                    .matches("8.8.8.8:53".parse().unwrap(), Network::Tcp)
            );
            assert_eq!(tun.auto_detect_interface, Some(true));
            if let Some(expected) = expected {
                assert_eq!(tun.dns_mode, Some(expected));
            }
            // Auto hijacks whenever the TUN owns routing, except on macOS.
            let auto = if cfg!(target_os = "macos") {
                def::TunDnsMode::Disabled
            } else {
                def::TunDnsMode::Hijack
            };
            if mode.is_empty() {
                assert_eq!(tun.dns_mode, Some(auto));
            }
        }
        #[cfg(windows)]
        assert!(
            def::check_unknown_fields(&format!(
                "{yaml}  exclude-interface: [test0]\n"
            ))
            .is_ok()
        );
        assert!(
            def::check_unknown_fields(&yaml.replace("mips", "invalid")).is_err()
        );
    }

    #[test]
    fn shared_dns_defaults_respect_explicit_hijack_settings() {
        let destination = "192.0.2.1:53".parse().unwrap();
        for (extra, udp, tcp) in [
            ("", true, true),
            (", dns-hijack: false", false, false),
            (", dns-hijack: []", false, false),
            (", dns-hijack: true", true, false),
        ] {
            let tun = Config::Str(format!(
                "dns: {{enable: true}}\ntun: {{enable: true, dns-mode: '', \
                 auto-route: false{extra}}}"
            ))
            .try_parse_strict()
            .unwrap()
            .tun;
            assert_eq!(tun.dns_mode, Some(def::TunDnsMode::Disabled));
            assert_eq!(tun.dns_interception.matches(destination, Network::Udp), udp);
            assert_eq!(tun.dns_interception.matches(destination, Network::Tcp), tcp);
        }
        let tun = parsed("");
        assert_eq!(tun.dns_mode, None);
        assert!(tun.gateway_v6.is_none());
    }

    #[test]
    fn automatic_adapter_dns_requires_interception_and_a_resolver() {
        for extra in ["", ", dns-hijack: ['any:53']"] {
            let tun = parsed(&format!("enable: true, stack: mixed{extra}"));
            assert!(!tun.dns_interception.is_enabled());
            assert_eq!(tun.dns_mode, Some(def::TunDnsMode::Disabled));
        }
        let enabled = Config::Str(
            "dns: {enable: true}\ntun: {enable: true, stack: mixed}".into(),
        )
        .try_parse_strict()
        .unwrap()
        .tun;
        let target = "192.0.2.53:53".parse().unwrap();
        for network in [Network::Tcp, Network::Udp] {
            assert!(enabled.dns_interception.matches(target, network));
        }
        let mode = if cfg!(target_os = "macos") {
            def::TunDnsMode::Disabled
        } else {
            def::TunDnsMode::Hijack
        };
        assert_eq!(enabled.dns_mode, Some(mode));
        for opt_out in ["false", "[]"] {
            let config = Config::Str(format!(
                "dns: {{enable: true}}\ntun: {{enable: true, stack: mixed, \
                 dns-hijack: {opt_out}}}"
            ))
            .try_parse_strict()
            .unwrap();
            assert!(!config.tun.dns_interception.is_enabled());
            assert_eq!(config.tun.dns_mode, Some(def::TunDnsMode::Disabled));
        }
        for mode in ["native", "hijack"] {
            assert!(
                Config::Str(format!("tun: {{enable: true, dns-mode: {mode}}}"))
                    .try_parse_strict()
                    .is_err()
            );
        }
    }

    #[test]
    fn shared_ipv6_gateway_respects_profile_and_overrides() {
        let gateway = |ipv6, fields| {
            Config::Str(format!("ipv6: {ipv6}\ntun: {{enable: true{fields}}}"))
                .try_parse_strict()
                .unwrap()
                .tun
                .gateway_v6
        };
        assert_eq!(gateway(false, ", stack: mixed"), None);
        assert_eq!(gateway(true, ""), None);
        assert_eq!(
            gateway(true, ", stack: mixed"),
            Some("fdfe:dcba:9876::1/126".parse().unwrap())
        );
        assert_eq!(
            gateway(true, ", stack: mixed, gateway-v6: '2001:db8::1/64'"),
            Some("2001:db8::1/64".parse().unwrap())
        );
    }

    #[test]
    fn strict_route_requires_auto_route() {
        let yaml = include_str!("../../../../tests/data/config/verge-tun.yaml");
        let yaml = if cfg!(target_os = "macos") {
            yaml.replace("device: Mihomo", "device: utun1989")
        } else {
            yaml.to_owned()
        };
        let parse =
            |yaml: &str| Config::Str(yaml.into()).try_parse_strict().unwrap().tun;
        assert!(!parse(&yaml).strict_route);
        let enabled = yaml.replace("strict-route: false", "strict-route: true");
        assert_eq!(parse(&enabled).strict_route, cfg!(windows));
        assert!(
            !parse(&enabled.replace("auto-route: true", "auto-route: false"))
                .strict_route
        );
    }

    #[cfg(windows)]
    #[test]
    fn strict_route_keeps_explicit_ipv6_exclusions_without_a_gateway() {
        let tun = parsed(
            "strict-route: true, route-exclude-address: ['192.0.2.0/24', \
             '2001:db8::/32']",
        );
        assert!(tun.gateway_v6.is_none());
        assert_eq!(
            tun.strict_route_ipv6_exclusions,
            ["2001:db8::/32".parse::<ipnet::Ipv6Net>().unwrap()]
        );
    }

    #[test]
    fn strict_route_alone_preserves_dns_and_ipv6_defaults() {
        let tun = Config::Str(
            "ipv6: true\ndns: {enable: true, nameserver: [127.0.0.1]}\ntun: \
             {enable: true, strict-route: true}"
                .into(),
        )
        .try_parse_strict()
        .unwrap()
        .tun;
        assert_eq!(tun.strict_route, cfg!(windows));
        assert!(tun.gateway_v6.is_none());
        assert!(!tun.dns_interception.is_enabled());
        assert_eq!(tun.dns_mode, None);
    }

    #[test]
    fn native_dns_list_matches_the_tun_dns_host() {
        let tun = parsed("enable: true, dns-hijack: ['any:5353']");
        assert_eq!(tun.gateway.to_string(), "198.18.0.1/24");
        for network in [Network::Udp, Network::Tcp] {
            for ip in ["192.0.2.1", "2001:db8::1"] {
                let ip = ip.parse().unwrap();
                assert!(
                    tun.dns_interception
                        .matches(SocketAddr::new(ip, 5353), network)
                );
                assert!(
                    !tun.dns_interception
                        .matches(SocketAddr::new(ip, 53), network)
                );
            }
            assert!(
                tun.dns_interception
                    .matches("198.18.0.2:53".parse().unwrap(), network),
                "the adapter DNS address must be hijacked"
            );
        }
    }

    #[test]
    fn tun_dns_uses_a_host_address() {
        let dns = |net: &str| {
            config::tun_dns_servers(net.parse().unwrap(), None).collect::<Vec<_>>()
        };
        assert_eq!(
            dns("198.18.0.2/30"),
            [std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))]
        );
        assert_eq!(
            dns("198.18.0.2/31"),
            [std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3))]
        );
        assert!(dns("198.18.0.2/32").is_empty());
    }
}

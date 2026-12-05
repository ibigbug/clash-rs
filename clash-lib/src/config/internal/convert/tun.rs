use std::net::{Ipv4Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::{
    Error,
    config::{config, def},
};

pub fn convert(
    before: Option<def::TunConfig>,
    ipv6: bool,
    fake_ip_range: Option<Ipv4Net>,
) -> Result<config::TunConfig, Error> {
    let Some(t) = before else {
        return Ok(config::TunConfig::default());
    };
    let mihomo = t.is_mihomo();
    if cfg!(target_os = "linux") && t.enable && t.auto_redirect {
        return Err(Error::InvalidConfig(
            "tun.auto-redirect requires a Linux redirect backend, which ClashRS \
             does not provide"
                .into(),
        ));
    }
    let gateway = match &t.gateway {
        Some(addr) => addr
            .parse()
            .map_err(|e| Error::InvalidConfig(format!("parse tun gateway: {e}")))?,
        None => {
            let address = if mihomo {
                fake_ip_range.map(|pool| pool.addr())
            } else {
                None
            };
            match address {
                Some(addr) => Ipv4Net::new_assert(addr, 30),
                None => Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 1), 24),
            }
        }
    };
    let gateway_v6: Option<Ipv6Net> = t
        .gateway_v6
        .as_deref()
        .or((mihomo && ipv6).then_some("fdfe:dcba:9876::1/126"))
        .map(str::parse)
        .transpose()
        .map_err(|e| Error::InvalidConfig(format!("parse tun gateway-v6: {e}")))?;
    let (route_all, routes) = routes(&t, gateway_v6.is_some())?;
    let auto_route = t.auto_route.unwrap_or(true);
    let mut so_mark = t.so_mark;
    if cfg!(target_os = "linux") && t.enable && route_all && auto_route {
        so_mark.get_or_insert_with(|| t.route_table.into());
    }
    let dns_mode = t.dns_mode.or(mihomo.then_some(def::TunDnsMode::Auto)).map(
        |mode| match mode {
            def::TunDnsMode::Auto if auto_route && !cfg!(target_os = "macos") => {
                def::TunDnsMode::Hijack
            }
            def::TunDnsMode::Auto => def::TunDnsMode::Disabled,
            mode => mode,
        },
    );
    let dns_hijack = match t.dns_hijack {
        Some(def::DnsHijack::Switch(true)) => config::TunDnsHijack::Udp53,
        Some(def::DnsHijack::Switch(false)) => config::TunDnsHijack::Disabled,
        Some(def::DnsHijack::List(list)) => dns_targets(&list, gateway, gateway_v6)?,
        None if mihomo => dns_targets(&["any:53".to_owned()], gateway, gateway_v6)?,
        None => config::TunDnsHijack::Disabled,
    };
    Ok(config::TunConfig {
        enable: t.enable,
        device_id: t.device_id,
        route_all,
        routes,
        gateway,
        gateway_v6,
        mtu: t.mtu,
        so_mark,
        route_table: t.route_table,
        dns_hijack,
        dns_mode,
        stack: t.stack,
        auto_detect_interface: t.auto_detect_interface.or(mihomo.then_some(true)),
        strict_route: auto_route && t.strict_route,
    })
}

fn dns_targets(
    list: &[String],
    v4: Ipv4Net,
    v6: Option<Ipv6Net>,
) -> Result<config::TunDnsHijack, Error> {
    let mut targets = Vec::new();
    for entry in list {
        // Mihomo discards the optional transport prefix and matches both TCP
        // and UDP.
        let address = entry
            .split_once("://")
            .map_or(entry.as_str(), |(_, addr)| addr);
        let socket = match address.strip_prefix("any:") {
            Some(port) => port
                .parse()
                .ok()
                .map(|p| SocketAddr::from((Ipv4Addr::UNSPECIFIED, p))),
            None => address.parse().ok(),
        };
        targets.push(socket.ok_or_else(|| {
            Error::InvalidConfig(
                "invalid tun.dns-hijack address; expected IP:port or any:port"
                    .into(),
            )
        })?);
    }
    targets
        .extend(config::tun_dns_servers(v4, v6).map(|ip| SocketAddr::new(ip, 53)));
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
    if !tun.auto_route.unwrap_or(true) {
        return Ok((tun.route_all, native));
    }
    if tun.route_address.is_empty() && tun.route_exclude_address.is_empty() {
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
    use crate::Config;

    fn parsed(yaml: &str) -> crate::config::config::TunConfig {
        Config::Str(format!("tun: {{{yaml}}}"))
            .try_parse_strict()
            .unwrap()
            .tun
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

    fn parse(yaml: &str) -> config::TunConfig {
        convert(
            Some(serde_yaml::from_str(yaml).unwrap()),
            false,
            Some("198.18.0.1/16".parse().unwrap()),
        )
        .unwrap()
    }

    #[test]
    fn mihomo_profile_accepts_disabled_ipv4_fake_ip_pool() {
        let tun = parsed("enable: true, stack: mixed").gateway;
        let no_pool = Config::Str(
            "tun: {enable: true, stack: mixed}\ndns: {fake-ip-range: ''}".into(),
        )
        .try_parse_strict()
        .unwrap()
        .tun;
        assert_eq!(tun.prefix_len(), 30);
        assert_eq!(no_pool.gateway.to_string(), "198.18.0.1/24");
    }

    #[test]
    fn verge_dialog_defaults_and_variants() {
        let yaml = include_str!("../../../../tests/data/config/verge-tun.yaml");
        for (stack, mode) in [
            ("mips", ""),
            ("system", "native"),
            ("gvisor", "disabled"),
            ("mixed", "hijack"),
        ] {
            let yaml = yaml
                .replace("stack: mips", &format!("stack: {stack}"))
                .replace("dns-mode: ''", &format!("dns-mode: '{mode}'"));
            let cfg = def::check_unknown_fields(&yaml).unwrap();
            let tun =
                convert(cfg.tun, cfg.ipv6, Some("198.19.0.1/16".parse().unwrap()))
                    .unwrap();
            assert!(tun.enable && tun.route_all);
            assert_eq!(tun.mtu, Some(1500));
            assert_eq!(tun.device_id, "Mihomo");
            assert_eq!(tun.gateway.to_string(), "198.19.0.1/30");
            assert_eq!(tun.gateway_v6.unwrap().to_string(), "fdfe:dcba:9876::1/126");
            assert!(tun.dns_hijack.matches("8.8.8.8:53".parse().unwrap(), true));
            assert_eq!(tun.auto_detect_interface, Some(true));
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
    fn verge_dns_targets_and_native_switch() {
        let cfg = parse(
            "stack: mixed\nauto-route: false\nauto-detect-interface: \
             false\nstrict-route: true\ndns-hijack: ['tcp://192.0.2.5:5353', \
             '[2001:db8::1]:53']",
        );
        assert!(!cfg.enable && !cfg.route_all && !cfg.strict_route);
        assert_eq!(cfg.auto_detect_interface, Some(false));
        assert_eq!(cfg.dns_mode, Some(def::TunDnsMode::Disabled));
        for tcp in [true, false] {
            for addr in ["192.0.2.5:5353", "[2001:db8::1]:53", "198.18.0.2:53"] {
                assert!(cfg.dns_hijack.matches(addr.parse().unwrap(), tcp));
            }
            assert!(!cfg.dns_hijack.matches("192.0.2.5:53".parse().unwrap(), tcp));
        }
        let raw =
            serde_yaml::from_str("enable: true\ndns-hijack: ['not an address']")
                .unwrap();
        assert!(
            convert(Some(raw), false, Some("198.18.0.1/16".parse().unwrap()))
                .is_err()
        );
        let cfg = parse("enable: true\ndns-hijack: true");
        let dst = "8.8.8.8:53".parse().unwrap();
        assert!(cfg.dns_hijack.matches(dst, false));
        assert!(!cfg.dns_hijack.matches(dst, true));
        assert_eq!(cfg.gateway.to_string(), "198.18.0.1/24");
        assert!(cfg.route_all);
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

    #[test]
    fn verge_tun_switch_and_native_routes() {
        let tun = parse(
            "enable: true\ndevice: Mihomo\nauto-route: true\ndns-hijack: ['any:53']",
        );
        assert!(
            tun.enable
                && tun.route_all
                && tun.dns_hijack.matches("1.1.1.1:53".parse().unwrap(), false)
        );
        assert_eq!(tun.device_id, "Mihomo");
        assert_eq!(tun.auto_detect_interface, Some(true));
        assert_eq!(tun.gateway.to_string(), "198.18.0.1/30");
        let tun = parse(
            "enable: true\nauto-route: false\nroute-address: \
             [192.0.2.0/24]\ndns-hijack: []",
        );
        assert!(
            !tun.route_all
                && !tun.dns_hijack.matches("1.1.1.1:53".parse().unwrap(), false)
                && tun.routes.is_empty()
        );
        let tun = parse("enable: true\nauto-route: false\nroutes: [192.0.2.0/24]");
        assert_eq!(tun.routes, ["192.0.2.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn native_dns_list_matches_wildcard_port_with_default_routing() {
        for route_all in ["", "route-all: false\n"] {
            let tun = parse(&format!(
                "{route_all}routes: [192.0.2.0/24]\ndns-hijack: ['any:5353']"
            ));
            assert!(tun.route_all && tun.routes.is_empty());
            assert_eq!(tun.gateway.to_string(), "198.18.0.1/24");
            assert_eq!(tun.auto_detect_interface, None);
            for tcp in [false, true] {
                for ip in ["192.0.2.1", "2001:db8::1"] {
                    let ip = ip.parse().unwrap();
                    assert!(tun.dns_hijack.matches(SocketAddr::new(ip, 5353), tcp));
                    assert!(!tun.dns_hijack.matches(SocketAddr::new(ip, 53), tcp));
                }
                assert!(
                    tun.dns_hijack
                        .matches("198.18.0.2:53".parse().unwrap(), tcp)
                );
            }
        }
    }

    #[test]
    fn verge_excluded_routes() {
        let tun = parse(
            "enable: true\nauto-route: true\nroute-address: [192.0.2.0/24, \
             '2001:db8::/64']\nroute-exclude-address: [192.0.2.0/25, \
             '2001:db8::/64']",
        );
        assert!(!tun.route_all);
        assert_eq!(tun.routes, ["192.0.2.128/25".parse::<IpNet>().unwrap()]);
        let tun = parse(
            "enable: true\nauto-route: true\nroute-exclude-address: [0.0.0.0/1]",
        );
        assert_eq!(tun.routes, ["128.0.0.0/1".parse::<IpNet>().unwrap()]);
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
}

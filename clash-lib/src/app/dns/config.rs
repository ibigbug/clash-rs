pub use super::dns_client::DNSNetMode;
use crate::{
    Error,
    app::net::{
        OutboundInterface, SocketMark, get_interface_by_name, get_outbound_interface,
    },
    common::trie,
    config::def::{DNSListen, DNSMode, EdnsClientSubnet as DefEdnsClientSubnet},
};
use ipnet::{Ipv4Net, Ipv6Net};
use std::{
    collections::HashMap,
    fmt::Display,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tracing::warn;
use url::Url;
pub use watfaq_dns::{DNSListenAddr, DoH3Config, DoHConfig, DoTConfig};

#[derive(Clone, Debug)]
pub struct NameServer {
    pub net: DNSNetMode,
    pub host: url::Host<String>,
    pub port: u16,
    pub interface: Option<OutboundInterface>,
    pub proxy: Option<String>,
}
impl Display for NameServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}://{}:{}#{:?}",
            self.net, self.host, self.port, self.interface,
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct FallbackFilter {
    pub geo_ip: bool,
    pub geo_ip_code: String,
    pub ip_cidr: Option<Vec<ipnet::IpNet>>,
    pub domain: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EdnsClientSubnet {
    pub ipv4: Option<Ipv4Net>,
    pub ipv6: Option<Ipv6Net>,
}

/// An empty CIDR disables that address family. Keeping the parser on this
/// type also validates range overrides supplied by native clients.
#[derive(Clone, Copy, Debug)]
pub struct FakeIpRange<N>(pub(crate) Option<N>);

impl<N: Copy + Into<ipnet::IpNet>> FakeIpRange<N> {
    /// Addresses the pool may give to domains, as integers.
    pub(crate) fn leases(&self) -> Option<std::ops::RangeInclusive<u128>> {
        self.0.map(|net| super::fakeip::Pool::leases(net.into()))
    }
}

impl Default for FakeIpRange<Ipv4Net> {
    fn default() -> Self {
        // Retain the native Config default when fake-ip is enabled by a caller.
        Self(Some(Ipv4Net::default()))
    }
}

impl Default for FakeIpRange<Ipv6Net> {
    fn default() -> Self {
        Self(None)
    }
}

impl<N> std::str::FromStr for FakeIpRange<N>
where
    N: std::str::FromStr + Copy + Into<ipnet::IpNet>,
{
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        if value.is_empty() {
            return Ok(Self(None));
        }
        let prefix: N = value.parse().map_err(|_| {
            Error::InvalidConfig(format!("invalid fake IP prefix: {value}"))
        })?;
        let net = prefix.into();
        if net.network().is_multicast() {
            return Err(Error::InvalidConfig(format!(
                "fake IP prefix is multicast: {value}"
            )));
        }
        // Leave room for what the pool reserves, see `Pool::leases`.
        let min_host_bits = if net.network().is_ipv4() { 2 } else { 3 };
        if net.max_prefix_len() - net.prefix_len() < min_host_bits {
            return Err(Error::InvalidConfig(format!(
                "fake IP prefix too small: {value}"
            )));
        }
        Ok(Self(Some(prefix)))
    }
}

#[derive(Default)]
pub struct Config {
    pub enable: bool,
    pub ipv6: bool,
    pub nameserver: Vec<NameServer>,
    pub fallback: Vec<NameServer>,
    pub fallback_filter: FallbackFilter,
    pub listen: DNSListenAddr,
    pub enhance_mode: DNSMode,
    pub default_nameserver: Vec<NameServer>,
    pub proxy_server_nameserver: Option<Vec<NameServer>>,
    pub fake_ip_range: FakeIpRange<Ipv4Net>,
    pub tun_broadcast: Option<std::net::Ipv4Addr>,
    pub fake_ip_range6: FakeIpRange<Ipv6Net>,
    pub fake_ip_filter: Vec<String>,
    pub store_fake_ip: bool,
    pub store_smart_stats: bool,
    pub hosts: Option<trie::StringTrie<IpAddr>>,
    pub nameserver_policy: HashMap<String, NameServer>,
    pub edns_client_subnet: Option<EdnsClientSubnet>,
    pub fw_mark: Option<SocketMark>,
    pub respect_rules: bool,
}

impl Config {
    pub(crate) fn inherit_interface(
        &mut self,
        interface: Option<&OutboundInterface>,
    ) {
        if let Some(interface) = interface {
            for server in self
                .default_nameserver
                .iter_mut()
                .chain(&mut self.nameserver)
                .chain(&mut self.fallback)
                .chain(self.proxy_server_nameserver.iter_mut().flatten())
                .chain(self.nameserver_policy.values_mut())
            {
                server.interface.get_or_insert_with(|| interface.clone());
            }
        }
    }

    pub fn parse_nameserver(servers: &[String]) -> Result<Vec<NameServer>, Error> {
        let mut nameservers = vec![];

        for (i, server) in servers.iter().enumerate() {
            let mut server = server.clone();

            if server == "system" {
                warn!("'system' is not supported as dns nameserver, skipping");
                continue;
            }

            // If the server doesn't contain a scheme, assume it's a UDP
            // address.
            if !server.contains("://") {
                if server.contains(':') && !server.starts_with('[') {
                    server = format!("udp://[{}]", server);
                } else {
                    server = "udp://".to_owned() + &server;
                }
            }

            let url = Url::parse(&server).map_err(|_x| {
                Error::InvalidConfig(format!(
                    "invalid dns server: {}",
                    server.as_str()
                ))
            })?;

            let host = url.host().ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "invalid dns server: no host found in {}",
                    server.as_str()
                ))
            })?;

            let host = match host {
                url::Host::Domain(v) => {
                    // Try to parse domain as IPv4 address because of WHATWG
                    // standard
                    match v.parse::<std::net::Ipv4Addr>() {
                        Ok(ipv4) => url::Host::Ipv4(ipv4),
                        Err(_) => url::Host::Domain(v),
                    }
                }
                v => v,
            };

            let iface = Self::parse_outbound_interface(&url);
            let proxy = Self::parse_outbound_proxy(&url);
            let net: &str;
            let port: u16;

            match url.scheme() {
                "udp" => {
                    port = url.port().unwrap_or(53);
                    net = "UDP";
                }
                "tcp" => {
                    port = url.port().unwrap_or(53);
                    net = "TCP";
                }
                "tls" => {
                    port = url.port().unwrap_or(853);
                    net = "DoT";
                }
                "https" => {
                    port = url.port().unwrap_or(443);
                    net = "DoH";
                }
                "dhcp" => {
                    port = url.port().unwrap_or(0);
                    net = "DHCP";
                }

                _ => {
                    return Err(Error::InvalidConfig(format!(
                        "DNS nameserver [{}] unsupported scheme: {}",
                        i,
                        url.scheme()
                    )));
                }
            }

            let net = net.parse()?;
            nameservers.push(NameServer {
                host: host.to_owned(),
                port,
                net,
                interface: iface
                    .map(|x| match x.as_str() {
                        "auto" => {
                            get_outbound_interface().ok_or(Error::InvalidConfig(
                                "DNS nameserver [auto] no outbound interface found"
                                    .into(),
                            ))
                        }
                        name => get_interface_by_name(name).ok_or(
                            Error::InvalidConfig(format!(
                                "DNS nameserver [{i}] invalid interface: {name}"
                            )),
                        ),
                    })
                    .transpose()?,
                proxy,
            });
        }

        Ok(nameservers)
    }

    pub fn parse_nameserver_policy(
        policy_map: &HashMap<String, String>,
    ) -> Result<HashMap<String, NameServer>, Error> {
        let mut policy = HashMap::new();

        for (domain, server) in policy_map {
            let nameservers =
                Config::parse_nameserver(std::slice::from_ref(server))?;

            let domain = super::normalize_domain(domain);
            let (_, valid) = trie::valid_and_split_domain(&domain);
            if !valid {
                return Err(Error::InvalidConfig(format!(
                    "DNS ResolverRule invalid domain: {domain}"
                )));
            }
            policy.insert(domain, nameservers[0].clone());
        }
        Ok(policy)
    }

    /// Parses `fallback-filter.ipcidr`. An invalid entry is skipped with a
    /// warning so it can't silently disable the remaining entries.
    pub fn parse_fallback_ip_cidr(ipcidr: &[String]) -> Vec<ipnet::IpNet> {
        ipcidr
            .iter()
            .filter_map(|ip| match ip.parse::<ipnet::IpNet>() {
                Ok(net) => Some(net),
                Err(e) => {
                    warn!("ignoring invalid dns fallback-filter ipcidr {ip:?}: {e}");
                    None
                }
            })
            .collect()
    }

    pub fn parse_hosts(
        hosts_mapping: &HashMap<String, String>,
    ) -> anyhow::Result<trie::StringTrie<IpAddr>> {
        let mut tree = trie::StringTrie::new();
        tree.insert(
            "localhost",
            Arc::new("127.0.0.1".parse::<IpAddr>().unwrap()),
        );

        for (host, ip_str) in hosts_mapping.iter() {
            // Skip a bad entry instead of failing: the caller drops the
            // whole table on error, `localhost` included.
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                warn!("ignoring invalid hosts entry {host}: {ip_str}");
                continue;
            };
            tree.insert(&super::normalize_domain(host), Arc::new(ip));
        }

        Ok(tree)
    }
}

fn parse_listen_addr(addr: &str) -> Result<SocketAddr, Error> {
    if addr.starts_with(':') {
        format!("0.0.0.0{addr}").parse().map_err(|_| {
            Error::InvalidConfig(format!("invalid dns listen address: {addr}"))
        })
    } else {
        addr.parse().map_err(|_| {
            Error::InvalidConfig(format!("invalid dns listen address: {addr}"))
        })
    }
}

impl Config {
    pub fn parse_outbound_proxy(url: &Url) -> Option<String> {
        let frag = url.fragment()?;
        let pairs = frag.split("&");
        for pair in pairs {
            if pair.starts_with("proxy=") {
                let outbound = pair.trim_start_matches("proxy=");
                return Some(outbound.into());
            } else if !pair.contains("=") {
                return Some(pair.into());
            }
        }

        None
    }

    pub fn parse_outbound_interface(url: &Url) -> Option<String> {
        let frag = url.fragment()?;
        let pairs = frag.split("&");
        for first in pairs {
            if first.starts_with("interface=") {
                let iface = first.trim_start_matches("interface=");
                return Some(iface.into());
            }
        }

        None
    }
}

impl TryFrom<crate::config::def::Config> for Config {
    type Error = Error;

    fn try_from(value: crate::def::Config) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&crate::config::def::Config> for Config {
    type Error = Error;

    fn try_from(c: &crate::config::def::Config) -> Result<Self, Self::Error> {
        let dc = &c.dns;
        // Shared TUN profiles can enable DNS with only bootstrap servers.
        let use_default_upstream = dc.enable
            && dc.nameserver.is_empty()
            && c.tun.as_ref().is_some_and(|tun| {
                tun.enable
                    && (tun.stack.is_some()
                        || tun.auto_detect_interface.is_some()
                        || tun.auto_route.is_some()
                        || !tun.route_address.is_empty()
                        || !tun.route_exclude_address.is_empty())
            });
        let upstream = if use_default_upstream {
            &dc.default_nameserver
        } else {
            &dc.nameserver
        };
        if dc.enable && upstream.is_empty() {
            return Err(Error::InvalidConfig(String::from(
                "dns enabled, no nameserver specified",
            )));
        }

        let fake_ip_range: FakeIpRange<Ipv4Net> = dc
            .fake_ip_range
            .parse()
            .map_err(|e| Error::InvalidConfig(format!("dns.fake-ip-range: {e}")))?;
        let fake_ip_range6: FakeIpRange<Ipv6Net> = dc
            .fake_ip_range6
            .parse()
            .map_err(|e| Error::InvalidConfig(format!("dns.fake-ip-range6: {e}")))?;
        let ipv6 = c.ipv6 && dc.ipv6;
        if matches!(dc.enhanced_mode, crate::config::def::DNSMode::FakeIp)
            && fake_ip_range.0.is_none()
            && (!ipv6 || fake_ip_range6.0.is_none())
        {
            return Err(Error::InvalidConfig(
                "fake-ip mode requires dns.fake-ip-range or dns.fake-ip-range6 \
                 with both ipv6 and dns.ipv6 enabled"
                    .into(),
            ));
        }

        let nameservers = Config::parse_nameserver(upstream)?;
        if use_default_upstream && nameservers.is_empty() {
            return Err(Error::InvalidConfig(
                "dns.default-nameserver has no usable entries for the TUN DNS \
                 upstream"
                    .into(),
            ));
        }
        let fallback = Config::parse_nameserver(&dc.fallback)?;
        let nameserver_policy =
            Config::parse_nameserver_policy(&dc.nameserver_policy)?;

        if dc.default_nameserver.is_empty() {
            return Err(Error::InvalidConfig(String::from(
                "default nameserver empty",
            )));
        }

        let default_nameserver = Config::parse_nameserver(&dc.default_nameserver)?;

        for ns in &default_nameserver {
            if let url::Host::Domain(_) = ns.host {
                return Err(Error::InvalidConfig(String::from(
                    "default dns must be ip address",
                )));
            }
        }

        // Domain hostnames are allowed here: they are bootstrapped through
        // `default-nameserver` at client-construction time, mirroring how
        // `nameserver` resolves its own DoH/DoT hosts.
        let proxy_server_nameserver = if !dc.proxy_server_nameserver.is_empty() {
            let ns = Config::parse_nameserver(&dc.proxy_server_nameserver)?;
            if ns.is_empty() {
                return Err(Error::InvalidConfig(String::from(
                    "proxy-server-nameserver has no usable entries (all skipped)",
                )));
            }
            Some(ns)
        } else {
            None
        };

        let edns_client_subnet = dc
            .edns_client_subnet
            .as_ref()
            .map(parse_edns_client_subnet)
            .transpose()?;

        Ok(Self {
            enable: dc.enable,
            ipv6,
            fw_mark: c.routing_mark,
            nameserver: nameservers,
            fallback,
            fallback_filter: dc.fallback_filter.clone().into(),
            listen: dc
                .listen
                .clone()
                .map(|l| -> Result<DNSListenAddr, Error> {
                    match l {
                        DNSListen::Udp(u) => {
                            let addr = parse_listen_addr(&u)?;
                            Ok(DNSListenAddr {
                                udp: Some(addr),
                                ..Default::default()
                            })
                        }
                        DNSListen::Multiple(m) => {
                            let udp = m
                                .udp
                                .as_deref()
                                .map(parse_listen_addr)
                                .transpose()?;
                            let tcp = m
                                .tcp
                                .as_deref()
                                .map(parse_listen_addr)
                                .transpose()?;
                            // DoHConfig and DoH3Config have identical fields;
                            // helper
                            // avoids duplication.
                            let map_doh_fields =
                                |c: crate::config::def::DohListenDef| {
                                    parse_listen_addr(&c.addr).map(|addr| {
                                        (addr, c.ca_cert, c.ca_key, c.hostname)
                                    })
                                };
                            let doh = m
                                .doh
                                .map(|c| {
                                    map_doh_fields(c).map(
                                        |(addr, ca_cert, ca_key, hostname)| {
                                            DoHConfig {
                                                addr,
                                                ca_cert,
                                                ca_key,
                                                hostname,
                                            }
                                        },
                                    )
                                })
                                .transpose()?;
                            let dot = m
                                .dot
                                .map(|c| -> Result<DoTConfig, Error> {
                                    Ok(DoTConfig {
                                        addr: parse_listen_addr(&c.addr)?,
                                        ca_cert: c.ca_cert,
                                        ca_key: c.ca_key,
                                    })
                                })
                                .transpose()?;
                            let doh3 = m
                                .doh3
                                .map(|c| {
                                    map_doh_fields(c).map(
                                        |(addr, ca_cert, ca_key, hostname)| {
                                            DoH3Config {
                                                addr,
                                                ca_cert,
                                                ca_key,
                                                hostname,
                                            }
                                        },
                                    )
                                })
                                .transpose()?;
                            Ok(DNSListenAddr {
                                udp,
                                tcp,
                                doh,
                                dot,
                                doh3,
                            })
                        }
                    }
                })
                .transpose()?
                .unwrap_or_default(),
            enhance_mode: dc.enhanced_mode.clone(),
            default_nameserver,
            proxy_server_nameserver,
            fake_ip_range,
            tun_broadcast: None,
            fake_ip_range6,
            fake_ip_filter: dc.fake_ip_filter.clone(),
            store_fake_ip: c.profile.store_fake_ip,
            store_smart_stats: c.profile.store_smart_stats,
            hosts: if dc.use_hosts && !c.hosts.is_empty() {
                Config::parse_hosts(&c.hosts).ok()
            } else {
                let mut tree = trie::StringTrie::new();
                tree.insert(
                    "localhost",
                    Arc::new("127.0.0.1".parse::<IpAddr>().unwrap()),
                );
                Some(tree)
            },
            nameserver_policy,
            edns_client_subnet,
            respect_rules: dc.respect_rules,
        })
    }
}

fn parse_edns_client_subnet(
    ecs: &DefEdnsClientSubnet,
) -> Result<EdnsClientSubnet, Error> {
    let ipv4 = ecs
        .ipv4
        .as_ref()
        .map(|value| {
            value.parse::<Ipv4Net>().map_err(|_| {
                Error::InvalidConfig(format!(
                    "invalid edns-client-subnet ipv4 network: {value}"
                ))
            })
        })
        .transpose()?;

    let ipv6 = ecs
        .ipv6
        .as_ref()
        .map(|value| {
            value.parse::<Ipv6Net>().map_err(|_| {
                Error::InvalidConfig(format!(
                    "invalid edns-client-subnet ipv6 network: {value}"
                ))
            })
        })
        .transpose()?;

    if ipv4.is_none() && ipv6.is_none() {
        return Err(Error::InvalidConfig(
            "edns-client-subnet requires at least one of ipv4/ipv6".into(),
        ));
    }

    Ok(EdnsClientSubnet { ipv4, ipv6 })
}

impl From<crate::config::def::FallbackFilter> for FallbackFilter {
    fn from(c: crate::config::def::FallbackFilter) -> Self {
        Self {
            geo_ip: c.geo_ip,
            geo_ip_code: c.geo_ip_code.to_uppercase(),
            ip_cidr: Some(Config::parse_fallback_ip_cidr(&c.ip_cidr)),
            domain: c
                .domain
                .iter()
                .map(|d| super::normalize_domain(d))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_tun_profile_can_use_default_nameserver_as_upstream() {
        for (nameserver, expected) in [
            ("", "192.0.2.1"),
            (", nameserver: []", "192.0.2.1"),
            (", nameserver: [192.0.2.2]", "192.0.2.2"),
        ] {
            let profile = crate::Config::Str(format!(
                "tun: {{enable: true, stack: mixed}}\ndns: {{enable: true, \
                 default-nameserver: [192.0.2.1]{nameserver}}}"
            ))
            .try_parse_strict()
            .unwrap();
            assert_eq!(profile.dns.nameserver[0].host.to_string(), expected);
        }
    }

    #[test]
    fn shared_tun_requires_a_usable_default_upstream() {
        let config = |servers| {
            crate::Config::Str(format!(
                "tun: {{enable: true, stack: mixed}}\ndns: {{enable: true, \
                 default-nameserver: [{servers}]}}"
            ))
            .try_parse_strict()
        };
        assert!(
            matches!(config("system"), Err(Error::InvalidConfig(message))
            if message.contains("no usable entries"))
        );
        let parsed = config("system, 192.0.2.1").unwrap();
        assert_eq!(parsed.dns.nameserver.len(), 1);
        assert_eq!(parsed.dns.nameserver[0].host.to_string(), "192.0.2.1");
    }

    #[test]
    fn empty_nameserver_is_rejected_without_an_enabled_shared_tun() {
        for tun in ["{}", "{enable: false, stack: mixed}", "{enable: true}"] {
            let profile: crate::config::def::Config =
                serde_yaml::from_str(&format!(
                    "tun: {tun}\ndns: {{enable: true, default-nameserver: \
                     [192.0.2.1]}}"
                ))
                .unwrap();
            assert!(Config::try_from(&profile).is_err(), "{tun}");
        }
    }

    #[test]
    fn dns_servers_inherit_only_missing_interfaces() {
        let interface = |name: &str| {
            OutboundInterface::from(network_interface::NetworkInterface {
                name: name.to_owned(),
                addr: vec![],
                mac_addr: None,
                index: 1,
                internal: false,
            })
        };
        let server = Config::parse_nameserver(&["192.0.2.1".to_owned()])
            .unwrap()
            .remove(0);
        let mut cfg = Config {
            nameserver: vec![NameServer {
                interface: Some(interface("explicit")),
                ..server.clone()
            }],
            default_nameserver: vec![server.clone()],
            fallback: vec![server.clone()],
            proxy_server_nameserver: Some(vec![server.clone()]),
            nameserver_policy: HashMap::from([("example.org".into(), server)]),
            ..Config::default()
        };
        cfg.inherit_interface(None);
        assert!(cfg.default_nameserver[0].interface.is_none());
        cfg.inherit_interface(Some(&interface("detected")));
        for ns in [
            &cfg.default_nameserver[0],
            &cfg.fallback[0],
            &cfg.proxy_server_nameserver.as_ref().unwrap()[0],
            &cfg.nameserver_policy["example.org"],
        ] {
            assert_eq!(ns.interface.as_ref().unwrap().name, "detected");
        }
        assert_eq!(
            cfg.nameserver[0].interface.as_ref().unwrap().name,
            "explicit"
        );
    }

    #[test]
    fn fake_ip_ranges_validate_family_and_capacity() {
        let parse = |fields: &str| {
            let yaml = format!("dns:\n  enhanced-mode: fake-ip\n{fields}");
            let raw: crate::config::def::Config =
                serde_yaml::from_str(&yaml).unwrap();
            Config::try_from(raw)
        };
        let defaults = parse("").unwrap();
        assert_eq!(
            defaults.fake_ip_range.0.unwrap().to_string(),
            "198.18.0.1/16"
        );
        assert!(defaults.fake_ip_range6.0.is_none());
        assert!(
            parse("  fake-ip-range6: ''")
                .unwrap()
                .fake_ip_range6
                .0
                .is_none()
        );
        for fields in [
            "  fake-ip-range: 'fd00::/64'",
            "  fake-ip-range6: '198.18.0.1/16'",
            "  fake-ip-range6: 'fd00::/126'",
            "  fake-ip-range6: 'ff00::/64'",
            "  fake-ip-range6: 'bad-prefix'",
            "  fake-ip-range: ''\n  fake-ip-range6: ''",
        ] {
            assert!(parse(fields).is_err(), "{fields}");
        }
    }

    #[test]
    fn ipv6_only_fake_ip_requires_both_ipv6_settings() {
        for global in [false, true] {
            for dns in [false, true] {
                let yaml = format!(
                    "ipv6: {global}\ndns: {{ipv6: {dns}, enhanced-mode: fake-ip, \
                     fake-ip-range: '', fake-ip-range6: 'fd00::/64'}}"
                );
                let raw: crate::config::def::Config =
                    serde_yaml::from_str(&yaml).unwrap();
                assert_eq!(Config::try_from(raw).is_ok(), global && dns);
            }
        }
    }

    #[test]
    fn parse_nameserver_ipv6_without_scheme() {
        let servers = vec!["2400:3200::1".to_string()];
        let ns = Config::parse_nameserver(&servers).expect("parse failed");
        assert_eq!(ns.len(), 1);
        assert_eq!(ns[0].host.to_string(), "[2400:3200::1]");
        assert_eq!(ns[0].port, 53);
        assert_eq!(ns[0].net, DNSNetMode::Udp);
        let _sock: std::net::SocketAddr = format!("{}:{}", ns[0].host, ns[0].port)
            .parse()
            .expect("address should parse to SocketAddr");
    }

    #[test]
    fn bad_fallback_ip_cidr_entry_keeps_the_rest() {
        let filter: FallbackFilter = crate::config::def::FallbackFilter {
            ip_cidr: vec![
                "240.0.0.0/4".to_owned(),
                "not-a-cidr".to_owned(),
                "0.0.0.0/32".to_owned(),
            ],
            ..Default::default()
        }
        .into();
        let nets = filter.ip_cidr.expect("valid entries must be kept");
        assert_eq!(
            nets,
            vec![
                "240.0.0.0/4".parse::<ipnet::IpNet>().unwrap(),
                "0.0.0.0/32".parse().unwrap()
            ]
        );
    }

    #[test]
    fn dns_domain_keys_are_normalized() {
        let filter: FallbackFilter = crate::config::def::FallbackFilter {
            domain: vec!["+.Google.COM".to_owned()],
            ..Default::default()
        }
        .into();
        assert_eq!(filter.domain, vec!["+.google.com".to_owned()]);

        let policy = Config::parse_nameserver_policy(&HashMap::from([(
            "Example.ORG.".to_owned(),
            "192.0.2.1".to_owned(),
        )]))
        .unwrap();
        assert!(policy.contains_key("example.org"));

        let hosts = Config::parse_hosts(&HashMap::from([(
            "MyHost.LAN".to_owned(),
            "192.168.1.2".to_owned(),
        )]))
        .unwrap();
        assert!(hosts.search("myhost.lan").is_some());
    }

    #[test]
    fn bad_hosts_entry_keeps_the_rest() {
        let hosts = Config::parse_hosts(&HashMap::from([
            ("good.lan".to_owned(), "192.168.1.2".to_owned()),
            ("bad.lan".to_owned(), "not-an-ip".to_owned()),
        ]))
        .unwrap();
        assert!(hosts.search("good.lan").is_some());
        assert!(hosts.search("localhost").is_some());
        assert!(hosts.search("bad.lan").is_none());
    }

    #[test]
    fn parse_nameserver_ipv6_with_brackets_and_port() {
        let servers = vec!["[2400:3200::1]:5353".to_string()];
        let ns = Config::parse_nameserver(&servers).expect("parse failed");
        assert_eq!(ns.len(), 1);
        assert_eq!(ns[0].host.to_string(), "[2400:3200::1]");
        assert_eq!(ns[0].port, 5353);
        assert_eq!(ns[0].net, DNSNetMode::Udp);
        let _sock: std::net::SocketAddr = format!("{}:{}", ns[0].host, ns[0].port)
            .parse()
            .expect("address should parse to SocketAddr");
    }
}

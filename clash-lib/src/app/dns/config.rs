pub use super::dns_client::DNSNetMode;
use crate::{
    Error,
    app::{
        net::{OutboundInterface, SocketMark, get_interface_by_name},
        remote_content_manager::providers::rule_provider::RuleSetBehavior,
    },
    common::trie,
    config::{
        def::{
            DNSListen, DNSMode, EdnsClientSubnet as DefEdnsClientSubnet,
            RuleProviderDef,
        },
        utils::OneOrMany,
    },
};
use indexmap::IndexMap;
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

/// What a `nameserver-policy` key matches.
#[derive(Clone, Debug, PartialEq)]
pub enum PolicyMatcher {
    Domains(Vec<String>),
    RuleSets(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct NameServerPolicy {
    pub matcher: PolicyMatcher,
    pub nameservers: Vec<NameServer>,
}

/// The rule providers named by a `rule-set:a,b` entry.
fn parse_rule_sets(entry: &str) -> Option<Vec<String>> {
    let (prefix, names) = entry.split_once(':')?;
    prefix
        .eq_ignore_ascii_case("rule-set")
        .then(|| names.split(',').map(|x| x.trim().to_owned()).collect())
}

fn check_rule_sets<'a>(
    option: &str,
    names: impl IntoIterator<Item = &'a String>,
    providers: Option<&HashMap<String, RuleProviderDef>>,
) -> Result<(), Error> {
    for name in names {
        let behavior = match providers.and_then(|x| x.get(name)) {
            Some(RuleProviderDef::Http(x)) => x.behavior,
            Some(RuleProviderDef::File(x)) => x.behavior,
            Some(RuleProviderDef::Inline(x)) => x.behavior,
            None => {
                return Err(Error::InvalidConfig(format!(
                    "dns.{option}: rule provider `{name}` not found"
                )));
            }
        };
        if behavior == RuleSetBehavior::Ipcidr {
            return Err(Error::InvalidConfig(format!(
                "dns.{option}: rule provider `{name}` has no domains"
            )));
        }
    }
    Ok(())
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
    pub(crate) tun_reserved_ips: Vec<IpAddr>,
    pub fake_ip_range6: FakeIpRange<Ipv6Net>,
    pub fake_ip_filter: Vec<String>,
    pub fake_ip_filter_rule_sets: Vec<String>,
    pub store_fake_ip: bool,
    pub store_smart_stats: bool,
    pub hosts: Option<trie::StringTrie<Vec<IpAddr>>>,
    pub nameserver_policy: Vec<NameServerPolicy>,
    pub rule_sets: super::RuleSets,
    pub edns_client_subnet: Option<EdnsClientSubnet>,
    pub fw_mark: Option<SocketMark>,
    pub respect_rules: bool,
}

impl Config {
    pub(crate) fn reserve_tun_addresses(
        &mut self,
        tun: &crate::config::config::TunConfig,
    ) -> Result<(), Error> {
        use crate::config::{
            config::{TunDnsHijack, tun_dns_servers},
            def::TunDnsMode,
        };
        if !tun.enable {
            return Ok(());
        }
        if tun.gateway.prefix_len() < 31 {
            self.tun_reserved_ips.push(tun.gateway.broadcast().into());
        }
        if matches!(tun.dns_interception, TunDnsHijack::Destinations(_))
            || matches!(tun.dns_mode, Some(TunDnsMode::Native | TunDnsMode::Hijack))
        {
            self.tun_reserved_ips
                .extend(tun_dns_servers(tun.gateway, tun.gateway_v6));
        }
        if self.enable
            && matches!(self.enhance_mode, crate::config::def::DNSMode::FakeIp)
        {
            for net in [
                self.fake_ip_range.0.map(ipnet::IpNet::V4),
                self.fake_ip_range6
                    .0
                    .filter(|_| self.ipv6)
                    .map(ipnet::IpNet::V6),
            ]
            .into_iter()
            .flatten()
            {
                if super::fakeip::Pool::available_leases(net, &self.tun_reserved_ips)
                    .next()
                    .is_none()
                {
                    return Err(Error::InvalidConfig(format!(
                        "TUN reservations leave no addresses available for fake IP \
                         leases in {net}"
                    )));
                }
            }
        }
        Ok(())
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
                // Only a bare IPv6 address needs brackets: `1.1.1.1:53` has a
                // colon too.
                let end = server.find('#').unwrap_or(server.len());
                let (host, rest) = server.split_at(end);
                server = match host.trim().parse::<std::net::Ipv6Addr>() {
                    Ok(ip) => format!("udp://[{ip}]{rest}"),
                    Err(_) => format!("udp://{server}"),
                };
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
                // `auto` follows the outbound interface as it changes.
                interface: iface
                    .filter(|name| name != "auto")
                    .map(|name| {
                        get_interface_by_name(&name).ok_or(Error::InvalidConfig(
                            format!(
                                "DNS nameserver [{i}] invalid interface: {name}"
                            ),
                        ))
                    })
                    .transpose()?,
                proxy,
            });
        }

        Ok(nameservers)
    }

    pub fn parse_nameserver_policy(
        policy_map: &IndexMap<String, OneOrMany>,
    ) -> Result<Vec<NameServerPolicy>, Error> {
        let mut policy = Vec::with_capacity(policy_map.len());

        for (key, servers) in policy_map {
            let nameservers = Config::parse_nameserver(servers.as_slice())?;
            if nameservers.is_empty() {
                return Err(Error::InvalidConfig(format!(
                    "dns.nameserver-policy: no usable nameserver for {key}"
                )));
            }

            let matcher = if let Some(names) = parse_rule_sets(key) {
                PolicyMatcher::RuleSets(names)
            } else {
                let domains = key
                    .split(',')
                    .map(|x| super::normalize_domain(x.trim()))
                    .collect::<Vec<_>>();
                for domain in &domains {
                    if !trie::valid_and_split_domain(domain).1 {
                        return Err(Error::InvalidConfig(format!(
                            "DNS ResolverRule invalid domain: {domain}"
                        )));
                    }
                }
                PolicyMatcher::Domains(domains)
            };
            policy.push(NameServerPolicy {
                matcher,
                nameservers,
            });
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
        hosts_mapping: &HashMap<String, OneOrMany>,
    ) -> anyhow::Result<trie::StringTrie<Vec<IpAddr>>> {
        let mut tree = trie::StringTrie::new();
        tree.insert("localhost", Arc::new(vec![IpAddr::from([127, 0, 0, 1])]));

        for (host, values) in hosts_mapping {
            // Skip a bad entry instead of failing: the caller drops the
            // whole table on error, `localhost` included.
            let ips = values
                .as_slice()
                .iter()
                .filter_map(|value| {
                    value
                        .parse::<IpAddr>()
                        .inspect_err(|_| {
                            warn!("ignoring invalid hosts entry {host}: {value}")
                        })
                        .ok()
                })
                .collect::<Vec<_>>();
            if !ips.is_empty() {
                tree.insert(&super::normalize_domain(host), Arc::new(ips));
            }
        }

        Ok(tree)
    }
}

/// `Url` percent-encodes non-ASCII names in the fragment.
fn decode_fragment(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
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
                return Some(decode_fragment(outbound));
            } else if !pair.contains("=") {
                return Some(decode_fragment(pair));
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
                return Some(decode_fragment(iface));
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
            && c.tun
                .as_ref()
                .is_some_and(|tun| tun.enable && tun.uses_shared_profile_defaults());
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
        for policy in &nameserver_policy {
            if let PolicyMatcher::RuleSets(names) = &policy.matcher {
                check_rule_sets(
                    "nameserver-policy",
                    names,
                    c.rule_provider.as_ref(),
                )?;
            }
        }
        let mut fake_ip_filter = Vec::new();
        let mut fake_ip_filter_rule_sets = Vec::new();
        for entry in &dc.fake_ip_filter {
            match parse_rule_sets(entry) {
                Some(names) => fake_ip_filter_rule_sets.extend(names),
                None => fake_ip_filter.push(entry.clone()),
            }
        }
        if matches!(dc.enhanced_mode, DNSMode::FakeIp) {
            check_rule_sets(
                "fake-ip-filter",
                &fake_ip_filter_rule_sets,
                c.rule_provider.as_ref(),
            )?;
        }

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
            tun_reserved_ips: Vec::new(),
            fake_ip_range6,
            fake_ip_filter,
            fake_ip_filter_rule_sets,
            rule_sets: Default::default(),
            store_fake_ip: c.profile.store_fake_ip,
            store_smart_stats: c.profile.store_smart_stats,
            hosts: if dc.use_hosts && !c.hosts.is_empty() {
                Config::parse_hosts(&c.hosts).ok()
            } else {
                let mut tree = trie::StringTrie::new();
                tree.insert(
                    "localhost",
                    Arc::new(vec![IpAddr::from([127, 0, 0, 1])]),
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
    fn auto_nameserver_interface_follows_the_outbound_interface() {
        let ns = Config::parse_nameserver(&["1.1.1.1#interface=auto".to_owned()])
            .unwrap();
        assert!(ns[0].interface.is_none());
        assert!(
            Config::parse_nameserver(&[
                "1.1.1.1#interface=missing-clashrs-test-interface".to_owned()
            ])
            .is_err()
        );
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

        let policy = Config::parse_nameserver_policy(&IndexMap::from([(
            "Example.ORG.".to_owned(),
            OneOrMany::One("192.0.2.1".to_owned()),
        )]))
        .unwrap();
        assert_eq!(
            policy[0].matcher,
            PolicyMatcher::Domains(vec!["example.org".to_owned()])
        );

        let hosts = Config::parse_hosts(&HashMap::from([(
            "MyHost.LAN".to_owned(),
            OneOrMany::One("192.168.1.2".to_owned()),
        )]))
        .unwrap();
        assert!(hosts.search("myhost.lan").is_some());
    }

    #[test]
    fn bad_hosts_entry_keeps_the_rest() {
        let hosts = Config::parse_hosts(&HashMap::from([
            (
                "good.lan".to_owned(),
                OneOrMany::One("192.168.1.2".to_owned()),
            ),
            ("bad.lan".to_owned(), OneOrMany::One("not-an-ip".to_owned())),
        ]))
        .unwrap();
        assert!(hosts.search("good.lan").is_some());
        assert!(hosts.search("localhost").is_some());
        assert!(hosts.search("bad.lan").is_none());
    }

    fn parse_dns(yaml: &str) -> Result<Config, Error> {
        yaml.parse::<crate::config::def::Config>()?.try_into()
    }

    #[test]
    fn hosts_accept_a_list() {
        let dns = parse_dns(
            "hosts:\n  a.test: [192.0.2.1, bad, 2001:db8::1]\n  b.test: 192.0.2.2",
        )
        .unwrap();
        let hosts = dns.hosts.unwrap();
        let ips = |host| hosts.search(host).unwrap().get_data().unwrap().clone();
        assert_eq!(
            ips("a.test"),
            ["192.0.2.1", "2001:db8::1"].map(|x| x.parse::<IpAddr>().unwrap())
        );
        assert_eq!(ips("b.test").len(), 1);
    }

    #[test]
    fn rule_sets_and_lists_in_dns_options() {
        let dns = parse_dns(
            r#"
rule-providers:
  one: {type: inline, behavior: domain, payload: [a.test]}
  two: {type: inline, behavior: classical, payload: ["DOMAIN,b.test"]}
dns:
  fake-ip-filter: ["*.lan", "rule-set:one"]
  nameserver-policy:
    "rule-set:one,two": [192.0.2.1, 192.0.2.2]
    "+.a.test,B.test": 192.0.2.3
"#,
        )
        .unwrap();
        assert_eq!(dns.fake_ip_filter, ["*.lan"]);
        assert_eq!(dns.fake_ip_filter_rule_sets, ["one"]);
        let [sets, domains] = dns.nameserver_policy.as_slice() else {
            panic!("expected two policies");
        };
        assert_eq!(
            sets.matcher,
            PolicyMatcher::RuleSets(vec!["one".into(), "two".into()])
        );
        assert_eq!(sets.nameservers.len(), 2);
        assert_eq!(
            domains.matcher,
            PolicyMatcher::Domains(vec!["+.a.test".into(), "b.test".into()])
        );
    }

    #[test]
    fn unusable_rule_sets_are_rejected() {
        let providers = "rule-providers:\n  ip: {type: inline, behavior: ipcidr, \
                         payload: [192.0.2.0/24]}\n";
        for option in [
            "{enhanced-mode: fake-ip, fake-ip-filter: ['rule-set:NAME']}",
            "{nameserver-policy: {'rule-set:NAME': 192.0.2.1}}",
        ] {
            for (name, expected) in [("ip", "has no domains"), ("x", "not found")] {
                let dns = option.replace("NAME", name);
                let err = parse_dns(&format!("{providers}dns: {dns}"))
                    .err()
                    .unwrap()
                    .to_string();
                assert!(err.contains(expected), "{err}");
            }
        }
        // The filter is unused without fake-ip.
        parse_dns("dns: {fake-ip-filter: ['rule-set:x']}").unwrap();
    }

    #[test]
    fn invalid_nameserver_policies_are_rejected() {
        for (policy, expected) in [
            ("{a.test: [system]}", "no usable nameserver"),
            ("{a.test: []}", "no usable nameserver"),
            ("{'a.test,b..test': 192.0.2.1}", "invalid domain"),
        ] {
            let err = parse_dns(&format!("dns:\n  nameserver-policy: {policy}"))
                .err()
                .unwrap()
                .to_string();
            assert!(err.contains(expected), "{err}");
        }
    }

    #[test]
    fn nameserver_fragment_is_decoded() {
        for server in [
            "https://192.0.2.1/dns-query#全球策略",
            "https://192.0.2.1/dns-query#proxy=全球策略",
        ] {
            let ns = Config::parse_nameserver(&[server.to_owned()]).unwrap();
            assert_eq!(ns[0].proxy.as_deref(), Some("全球策略"));
        }
        let url = Url::parse("udp://192.0.2.1#interface=以太网").unwrap();
        assert_eq!(
            Config::parse_outbound_interface(&url).as_deref(),
            Some("以太网")
        );
    }

    #[test]
    fn parse_nameserver_without_scheme() {
        for (server, host, port, proxy) in [
            ("192.0.2.1", "192.0.2.1", 53, None),
            ("192.0.2.1:5353", "192.0.2.1", 5353, None),
            ("192.0.2.1:5353#PROXY", "192.0.2.1", 5353, Some("PROXY")),
            ("dns.example:5353", "dns.example", 5353, None),
            ("2001:db8::1#PROXY", "[2001:db8::1]", 53, Some("PROXY")),
            ("[2001:db8::1]:5353", "[2001:db8::1]", 5353, None),
            ("2001:db8::1\n", "[2001:db8::1]", 53, None),
            // Proxy names are kept as written.
            ("192.0.2.1#P\u{a0}", "192.0.2.1", 53, Some("P\u{a0}")),
        ] {
            let ns = Config::parse_nameserver(&[server.to_owned()]).expect(server);
            assert_eq!(ns[0].net, DNSNetMode::Udp, "{server}");
            assert_eq!(ns[0].host.to_string(), host, "{server}");
            assert_eq!(ns[0].port, port, "{server}");
            assert_eq!(ns[0].proxy.as_deref(), proxy, "{server}");
        }
    }

    #[test]
    fn default_nameserver_without_an_address_is_rejected() {
        assert!(parse_dns("dns: {default-nameserver: ['system ']}").is_err());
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

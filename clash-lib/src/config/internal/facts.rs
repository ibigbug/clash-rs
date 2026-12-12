//! A small, serializable summary of the loaded configuration, kept at
//! runtime for config and leak checks.

use std::net::IpAddr;

use serde::Serialize;

use super::{
    config::{Config, TunDnsHijack},
    listener::InboundOpts,
    proxy::OutboundProxy,
};
use crate::app::dns::config::NameServer;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigFacts {
    pub ipv6: bool,
    /// `authentication` or `users` is set for the HTTP/SOCKS/mixed inbounds.
    pub proxy_auth: bool,
    pub controller: ControllerFacts,
    pub dns: DnsFacts,
    pub tun: TunFacts,
    pub listeners: Vec<ListenerFacts>,
    pub groups: Vec<GroupFacts>,
    /// Outbounds named in a proxy's `connect-via` / `dialer-proxy`.
    pub connect_via: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControllerFacts {
    pub external_controller: Option<String>,
    pub secret_len: usize,
    pub cors_wildcard: bool,
    /// `external-controller-cors` is set (even empty); unset with a secret
    /// allows any origin.
    pub cors_configured: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsFacts {
    pub enable: bool,
    pub ipv6: bool,
    pub enhanced_mode: String,
    pub respect_rules: bool,
    pub listen: bool,
    pub nameservers: Vec<NameServerFacts>,
    pub fallback: Vec<NameServerFacts>,
    pub default_nameservers: Vec<NameServerFacts>,
    /// Upstreams from `nameserver-policy`.
    pub policy: Vec<NameServerFacts>,
    pub proxy_server_nameservers: Vec<NameServerFacts>,
}

impl DnsFacts {
    /// Every upstream that resolves names for traffic.
    pub fn upstreams(&self) -> impl Iterator<Item = &NameServerFacts> {
        self.nameservers
            .iter()
            .chain(&self.fallback)
            .chain(&self.policy)
    }

    /// Every upstream, including bootstrap and proxy-server resolvers.
    pub fn all(&self) -> impl Iterator<Item = &NameServerFacts> {
        self.upstreams()
            .chain(&self.default_nameservers)
            .chain(&self.proxy_server_nameservers)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NameServerFacts {
    pub net: String,
    pub host: String,
    pub port: u16,
    pub proxy: Option<String>,
}

impl NameServerFacts {
    /// Plain DNS (UDP/TCP) whose queries anyone on the path can read.
    pub fn plaintext(&self) -> bool {
        matches!(self.net.as_str(), "udp" | "tcp" | "dhcp")
    }

    /// Sent through a proxy or group rather than DIRECT.
    pub fn via_proxy(&self) -> bool {
        self.proxy.as_deref().is_some_and(|p| p != "DIRECT")
    }

    pub fn ip(&self) -> Option<IpAddr> {
        self.host.trim_matches(['[', ']']).parse().ok()
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunFacts {
    /// TUN is enabled and this build can run it.
    pub enable: bool,
    /// `tun.enable` is set, whether or not this build supports TUN.
    pub requested: bool,
    pub route_all: bool,
    pub routes: usize,
    pub dns_hijack: DnsHijackFacts,
    pub strict_route: bool,
    pub auto_route: bool,
    pub ipv6: bool,
}

/// Which DNS queries entering TUN ClashRS answers itself.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DnsHijackFacts {
    #[default]
    Off,
    /// UDP port 53 only; DNS over TCP is not intercepted.
    Udp53,
    /// Port 53 to any address, UDP and TCP.
    All,
    /// Only these destinations.
    Some(Vec<String>),
}

impl From<&TunDnsHijack> for DnsHijackFacts {
    fn from(h: &TunDnsHijack) -> Self {
        match h {
            TunDnsHijack::Disabled => Self::Off,
            TunDnsHijack::Udp53 => Self::Udp53,
            TunDnsHijack::Destinations(t)
                if t.iter().any(|a| a.ip().is_unspecified() && a.port() == 53) =>
            {
                Self::All
            }
            TunDnsHijack::Destinations(t) => {
                Self::Some(t.iter().map(ToString::to_string).collect())
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerFacts {
    pub name: String,
    pub kind: String,
    pub listen: IpAddr,
    pub port: u16,
    pub allow_lan: bool,
    /// Uses the global `authentication` (HTTP, SOCKS, mixed).
    pub uses_proxy_auth: bool,
    /// Outbound a tunnel listener sends to.
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupFacts {
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    pub providers: Vec<String>,
    pub interval: Option<u64>,
}

/// First string value under `key`, searching nested objects.
fn find_str(v: &serde_json::Value, key: &str) -> Option<String> {
    match v {
        serde_json::Value::Object(m) => m
            .get(key)
            .and_then(|s| s.as_str().map(str::to_owned))
            .or_else(|| m.values().find_map(|v| find_str(v, key))),
        serde_json::Value::Array(a) => a.iter().find_map(|v| find_str(v, key)),
        _ => None,
    }
}

fn ns(list: &[NameServer]) -> Vec<NameServerFacts> {
    list.iter()
        .map(|n| NameServerFacts {
            net: n.net.to_string().to_lowercase(),
            host: n.host.to_string(),
            port: n.port,
            proxy: n.proxy.clone(),
        })
        .collect()
}

fn strings(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

impl From<&InboundOpts> for ListenerFacts {
    fn from(opts: &InboundOpts) -> Self {
        let common = opts.common_opts();
        let v = serde_json::to_value(opts).unwrap_or_default();
        let text = |k: &str| v.get(k).and_then(|s| s.as_str()).map(str::to_owned);
        ListenerFacts {
            name: common.name.clone(),
            kind: text("type").unwrap_or_default(),
            listen: common.listen.0,
            port: common.port,
            allow_lan: common.allow_lan,
            uses_proxy_auth: matches!(
                opts,
                InboundOpts::Http { .. }
                    | InboundOpts::Socks { .. }
                    | InboundOpts::Mixed { .. }
            ),
            proxy: text("proxy"),
        }
    }
}

impl From<&Config> for ConfigFacts {
    fn from(c: &Config) -> Self {
        let controller = &c.general.controller;
        let listeners = c.listeners.iter().map(ListenerFacts::from).collect();
        let mut groups: Vec<GroupFacts> = c
            .proxy_groups
            .values()
            .filter_map(|g| {
                let OutboundProxy::ProxyGroup(g) = g else {
                    return None;
                };
                let v = serde_json::to_value(g).ok()?;
                Some(GroupFacts {
                    name: v.get("name")?.as_str()?.to_owned(),
                    kind: v.get("type")?.as_str()?.to_owned(),
                    members: strings(v.get("proxies")),
                    providers: strings(v.get("use")),
                    interval: v.get("interval").and_then(|i| i.as_u64()),
                })
            })
            .collect();
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        let mut connect_via: Vec<String> = c
            .proxies
            .values()
            .filter_map(|p| match p {
                // Plugins keep raw options; use the reference parsing chose.
                #[cfg(feature = "plugin")]
                OutboundProxy::ProxyServer(
                    super::proxy::OutboundProxyProtocol::Plugin(p),
                ) => p.connect_via.clone(),
                OutboundProxy::ProxyServer(p) => serde_json::to_value(p)
                    .ok()
                    .and_then(|v| find_str(&v, "connect-via")),
                OutboundProxy::ProxyGroup(_) => None,
            })
            .collect();
        connect_via.sort();
        connect_via.dedup();
        Self {
            ipv6: c.general.ipv6,
            proxy_auth: !c.general.authentication.is_empty() || !c.users.is_empty(),
            controller: ControllerFacts {
                external_controller: controller.external_controller.clone(),
                secret_len: controller.secret.as_deref().map_or(0, str::len),
                cors_wildcard: controller
                    .cors_allow_origins
                    .as_ref()
                    .is_some_and(|o| o.iter().any(|o| o.trim() == "*")),
                cors_configured: controller.cors_allow_origins.is_some(),
            },
            dns: DnsFacts {
                enable: c.dns.enable,
                ipv6: c.dns.ipv6,
                enhanced_mode: serde_json::to_value(&c.dns.enhance_mode)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                respect_rules: c.dns.respect_rules,
                listen: c.dns.listen.udp.is_some()
                    || c.dns.listen.tcp.is_some()
                    || c.dns.listen.doh.is_some()
                    || c.dns.listen.dot.is_some()
                    || c.dns.listen.doh3.is_some(),
                nameservers: ns(&c.dns.nameserver),
                fallback: ns(&c.dns.fallback),
                default_nameservers: ns(&c.dns.default_nameserver),
                policy: ns(&c
                    .dns
                    .nameserver_policy
                    .iter()
                    .flat_map(|policy| policy.nameservers.iter().cloned())
                    .collect::<Vec<_>>()),
                proxy_server_nameservers: ns(c
                    .dns
                    .proxy_server_nameserver
                    .as_deref()
                    .unwrap_or_default()),
            },
            tun: TunFacts {
                enable: c.tun.enable && cfg!(feature = "tun"),
                requested: c.tun.enable,
                route_all: c.tun.route_all,
                routes: c.tun.routes.len(),
                dns_hijack: (&c.tun.dns_interception).into(),
                strict_route: c.tun.strict_route,
                auto_route: c.tun.auto_route,
                ipv6: c.tun.gateway_v6.is_some(),
            },
            listeners,
            groups,
            connect_via,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    #[test]
    fn dns_hijack_scope() {
        let dst = |v: &[&str]| {
            TunDnsHijack::Destinations(Arc::from(
                v.iter().map(|a| a.parse().unwrap()).collect::<Vec<_>>(),
            ))
        };
        let of = |h: &TunDnsHijack| DnsHijackFacts::from(h);
        assert_eq!(of(&TunDnsHijack::Disabled), DnsHijackFacts::Off);
        assert_eq!(of(&TunDnsHijack::Udp53), DnsHijackFacts::Udp53);
        assert_eq!(of(&dst(&["0.0.0.0:53"])), DnsHijackFacts::All);
        assert_eq!(of(&dst(&["[::]:53"])), DnsHijackFacts::All);
        assert_eq!(
            of(&dst(&["192.168.1.53:53", "0.0.0.0:5353"])),
            DnsHijackFacts::Some(vec![
                "192.168.1.53:53".into(),
                "0.0.0.0:5353".into()
            ])
        );
    }

    #[test]
    fn find_str_searches_nested_values() {
        let v = json!({"a": 1, "inner": {"connect-via": "Dial"}});
        assert_eq!(find_str(&v, "connect-via").as_deref(), Some("Dial"));
        let v = json!([{"x": {"dialer-proxy": "D2"}}]);
        assert_eq!(find_str(&v, "dialer-proxy").as_deref(), Some("D2"));
        assert_eq!(find_str(&json!({"a": 1}), "connect-via"), None);
    }
}

use std::{collections::HashMap, net::Ipv6Addr};

use serde::{Deserialize, de::value::MapDeserializer};
use serde_yaml::Value;
use tracing::warn;

use crate::{
    Error,
    app::dns,
    common::auth,
    config::{
        def,
        internal::{
            proxy::{OutboundProxy, PROXY_DIRECT, PROXY_REJECT},
            rule::RuleType,
        },
        proxy::{OutboundDirect, OutboundProxyProtocol, OutboundReject},
    },
};

mod general;
mod listener;
mod proxy_group;
mod rule_provider;
mod tun;

use super::{
    config::{self, Profile},
    proxy::{OutboundGroupProtocol, map_serde_error},
};

impl TryFrom<def::Config> for config::Config {
    type Error = crate::Error;

    fn try_from(value: def::Config) -> Result<Self, Self::Error> {
        convert(value)
    }
}

/// Fake IPv6 addresses are only reachable if the TUN handles IPv6, so give it
/// an address from the range. The pool never hands out the first four.
fn set_fake_ip_gateway(
    tun: &mut def::TunConfig,
    dns: &dns::Config,
) -> Result<(), Error> {
    let Some(range) = dns.fake_ip_range6.0 else {
        return Ok(());
    };
    if !tun.enable
        || !dns.enable
        || !dns.ipv6
        || !matches!(dns.enhance_mode, def::DNSMode::FakeIp)
    {
        return Ok(());
    }
    let network = u128::from(range.network());
    match &tun.gateway_v6 {
        // macOS cannot route DIRECT IPv6 traffic around the TUN when the
        // default gateway is link-local, so IPv6 stays opt-in there.
        None if cfg!(target_vendor = "apple") => {}
        None => {
            let gateway = Ipv6Addr::from(network + 1);
            tun.gateway_v6 = Some(format!("{gateway}/{}", range.prefix_len()));
        }
        Some(gateway) => {
            if let Ok(gateway) = gateway.parse::<ipnet::Ipv6Net>()
                && dns
                    .fake_ip_range6
                    .leases()
                    .is_some_and(|leases| leases.contains(&gateway.addr().to_bits()))
            {
                return Err(Error::InvalidConfig(format!(
                    "tun.gateway-v6 {gateway} could be given to a domain: use one \
                     of the first four addresses of dns.fake-ip-range6, its last \
                     address, or an address outside the range"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn convert(mut c: def::Config) -> Result<config::Config, crate::Error> {
    let mut proxy_names =
        vec![String::from(PROXY_DIRECT), String::from(PROXY_REJECT)];

    if c.allow_lan.unwrap_or_default() && c.bind_address.is_localhost() {
        warn!(
            "allow-lan is set to true, but bind-address is set to localhost. This \
             will not allow any connections from the local network."
        );
    }
    if let Some(tun) = &mut c.tun
        && tun.so_mark.is_none()
    {
        tun.so_mark = c.routing_mark;
    }
    let mut dns: dns::Config = (&c).try_into()?;
    if let Some(tun) = &mut c.tun {
        set_fake_ip_gateway(tun, &dns)?;
    }
    let tun = tun::convert(c.tun.take(), c.ipv6, dns.fake_ip_range.0)?;
    if tun.enable && tun.gateway.prefix_len() < 31 {
        dns.tun_broadcast = Some(tun.gateway.broadcast());
    }
    config::Config {
        general: general::convert(&c)?,
        dns,
        experimental: c.experimental.take(),
        tun,
        profile: Profile {
            store_selected: c.profile.store_selected,
            store_smart_stats: c.profile.store_smart_stats,
        },
        rules: c
            .rule
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|x| {
                x.parse::<RuleType>()
                    .map_err(|x| Error::InvalidConfig(x.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?,
        rule_providers: rule_provider::convert(c.rule_provider.take()),
        users: c
            .authentication
            .clone()
            .into_iter()
            .map(|u| {
                let mut parts = u.splitn(2, ':');
                let username = parts.next().unwrap().to_string();
                let password = parts.next().unwrap_or("").to_string();
                auth::User::new(username, password)
            })
            .collect(),
        proxies: c.proxy.take().unwrap_or_default().into_iter().try_fold(
            HashMap::from([
                (
                    String::from(PROXY_DIRECT),
                    OutboundProxy::ProxyServer(OutboundProxyProtocol::Direct(
                        OutboundDirect {
                            name: PROXY_DIRECT.to_string(),
                        },
                    )),
                ),
                (
                    String::from(PROXY_REJECT),
                    OutboundProxy::ProxyServer(OutboundProxyProtocol::Reject(
                        OutboundReject {
                            name: PROXY_REJECT.to_string(),
                        },
                    )),
                ),
            ]),
            |mut rv, protocol| {
                let name = protocol.name().to_owned();
                if rv.contains_key(name.as_str()) {
                    return Err(Error::InvalidConfig(format!(
                        "duplicated proxy name: {name}"
                    )));
                }
                proxy_names.push(name.clone());
                rv.insert(name, OutboundProxy::ProxyServer(protocol));
                Ok(rv)
            },
        )?,
        proxy_groups: proxy_group::convert(c.proxy_group.take(), &mut proxy_names)?,
        proxy_names,
        proxy_providers: c
            .proxy_provider
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|(name, mut provider)| {
                // `name` is `#[serde(skip)]` so it defaults to ""; populate
                // from the map key.
                provider.set_name(name.clone());
                (name, provider)
            })
            .collect(),
        listeners: listener::convert(c.listeners.take(), c.tunnels.take(), &c)?,
        inbound_providers: c
            .inbound_provider
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|(name, mut provider)| {
                provider.set_name(name.clone());
                (name, provider)
            })
            .collect(),
    }
    .validate()
}

impl TryFrom<HashMap<String, Value>> for OutboundGroupProtocol {
    type Error = Error;

    fn try_from(mapping: HashMap<String, Value>) -> Result<Self, Self::Error> {
        let name = mapping
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or(Error::InvalidConfig(
                "missing field `name` in outbound proxy grouop".to_owned(),
            ))?
            .to_owned();
        OutboundGroupProtocol::deserialize(MapDeserializer::new(mapping.into_iter()))
            .map_err(map_serde_error(name))
    }
}

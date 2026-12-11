//! Lifetime-bound Windows Filtering Platform rules for strict TUN routing.
use crate::config::config::TunConfig;
use ipnet::Ipv6Net;
use std::{io, net::Ipv6Addr, os::windows::ffi::OsStrExt, ptr};
use windows::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::*,
        Networking::WinSock::{IPPROTO, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP},
        System::Rpc::RPC_C_AUTHN_DEFAULT,
    },
    core::{GUID, PCWSTR, PWSTR, w},
};

pub(super) struct Policy(HANDLE);

// The dynamic engine is an OS handle without thread affinity. Only the owning
// task closes it.
unsafe impl Send for Policy {}

impl Drop for Policy {
    fn drop(&mut self) {
        // Closing the session removes all its filters, including after a
        // partial install.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn policy_error(operation: &str, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        format!("tun.strict-route: {operation}: {source}"),
    )
}

fn status(operation: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(policy_error(
            operation,
            io::Error::from_raw_os_error(code as i32),
        ))
    }
}

fn condition(
    field: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

fn protocol(protocol: IPPROTO) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_PROTOCOL,
        FWP_UINT8,
        FWP_CONDITION_VALUE0_0 {
            uint8: protocol.0 as u8,
        },
    )
}

fn port(field: GUID, port: u16) -> FWPM_FILTER_CONDITION0 {
    condition(field, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port })
}

fn icmpv6(kind: u16) -> [FWPM_FILTER_CONDITION0; 3] {
    // For ICMP these WFP port fields are aliases for type and code.
    [
        protocol(IPPROTO_ICMPV6),
        port(FWPM_CONDITION_IP_LOCAL_PORT, kind),
        port(FWPM_CONDITION_IP_REMOTE_PORT, 0),
    ]
}

fn ipv6_mask(network: Ipv6Net) -> FWP_V6_ADDR_AND_MASK {
    FWP_V6_ADDR_AND_MASK {
        addr: network.network().octets(),
        prefixLength: network.prefix_len(),
    }
}

fn ipv6_destination(mask: &mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWP_V6_ADDR_MASK,
        FWP_CONDITION_VALUE0_0 { v6AddrMask: mask },
    )
}

impl Policy {
    pub(super) fn install(index: u32, cfg: &TunConfig) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // All pointed-to values outlive their synchronous WFP calls; WFP copies
        // filter inputs.
        unsafe {
            status(
                "FwpmEngineOpen0",
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_DEFAULT as u32,
                    None,
                    Some(&session),
                    &mut handle,
                ),
            )?;
        }
        let engine = Self(handle);
        let id = GUID::from_u128(uuid::Uuid::new_v4().as_u128());
        let display = FWPM_DISPLAY_DATA0 {
            name: PWSTR(w!("ClashRS strict TUN routing").as_ptr().cast_mut()),
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: id,
            displayData: display,
            weight: u16::MAX,
            ..Default::default()
        };
        unsafe {
            status("FwpmTransactionBegin0", FwpmTransactionBegin0(handle, 0))?;
            status(
                "FwpmSubLayerAdd0",
                FwpmSubLayerAdd0(handle, &sublayer, None),
            )?;
        }
        let add =
            |layer, action, weight, conditions: &mut [FWPM_FILTER_CONDITION0]| {
                let filter = FWPM_FILTER0 {
                    displayData: display,
                    layerKey: layer,
                    subLayerKey: id,
                    action: FWPM_ACTION0 {
                        r#type: action,
                        ..Default::default()
                    },
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: weight },
                    },
                    numFilterConditions: conditions.len() as u32,
                    filterCondition: if conditions.is_empty() {
                        ptr::null_mut()
                    } else {
                        conditions.as_mut_ptr()
                    },
                    ..Default::default()
                };
                unsafe {
                    status(
                        "FwpmFilterAdd0",
                        FwpmFilterAdd0(handle, &filter, None, None),
                    )
                }
            };

        let path: Vec<u16> = std::env::current_exe()
            .map_err(|error| policy_error("current_exe", error))?
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut app_id = ptr::null_mut();
        unsafe {
            status(
                "FwpmGetAppIdFromFileName0",
                FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut app_id),
            )?;
        }
        let blob = app_id;
        crate::defer! { unsafe { FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast()); } };
        let app = condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        );
        add_policy_filters(index, cfg, app, add)?;
        unsafe {
            status("FwpmTransactionCommit0", FwpmTransactionCommit0(handle))?;
        }
        Ok(engine)
    }
}

fn add_policy_filters(
    index: u32,
    cfg: &TunConfig,
    app: FWPM_FILTER_CONDITION0,
    mut add: impl FnMut(
        GUID,
        FWP_ACTION_TYPE,
        u8,
        &mut [FWPM_FILTER_CONDITION0],
    ) -> io::Result<()>,
) -> io::Result<()> {
    // Within this sublayer, TUN and loopback permits take precedence over the
    // DNS block. Physical IPv6 exceptions still obey the DNS block.
    const APP_PERMIT: u8 = 15;
    const LOOPBACK_PERMIT: u8 = 14;
    const TUN_PERMIT: u8 = 13;
    const DNS_BLOCK: u8 = 12;
    const IPV6_EXCEPTION: u8 = 11;
    const IPV6_BLOCK: u8 = 10;

    let via_tun = condition(
        FWPM_CONDITION_INTERFACE_INDEX,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 { uint32: index },
    );
    let loopback = FWPM_FILTER_CONDITION0 {
        matchType: FWP_MATCH_FLAGS_ALL_SET,
        ..condition(
            FWPM_CONDITION_FLAGS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        )
    };
    let dns = port(FWPM_CONDITION_IP_REMOTE_PORT, 53);

    for layer in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ] {
        // Use a soft permit so other firewall sublayers can still block
        // connections made by ClashRS.
        add(layer, FWP_ACTION_PERMIT, APP_PERMIT, &mut [app])?;
        add(layer, FWP_ACTION_PERMIT, LOOPBACK_PERMIT, &mut [loopback])?;
        add(layer, FWP_ACTION_PERMIT, TUN_PERMIT, &mut [via_tun])?;
        if cfg.dns_interception.is_enabled() {
            for transport in [IPPROTO_TCP, IPPROTO_UDP] {
                add(
                    layer,
                    FWP_ACTION_BLOCK,
                    DNS_BLOCK,
                    &mut [protocol(transport), dns],
                )?;
            }
        }
    }
    if cfg.gateway_v6.is_none() {
        let layer = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
        let mut permit = |conditions: &mut [_]| {
            add(layer, FWP_ACTION_PERMIT, IPV6_EXCEPTION, conditions)
        };
        let local_networks = [
            Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
            Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            // WFP can classify IPv4 from a dual-stack socket at the v6 layer.
            Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
        ];
        for network in local_networks
            .into_iter()
            .chain(cfg.strict_route_ipv6_exclusions.iter().copied())
        {
            permit(&mut [ipv6_destination(&mut ipv6_mask(network))])?;
        }

        // Neighbour discovery includes solicited-node multicast and messages
        // to or from neighbours with globally scoped addresses.
        let link_multicast = |group| Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, group);
        for (kind, group) in [(133, 2), (134, 1)] {
            let mut destination = ipv6_mask(Ipv6Net::from(link_multicast(group)));
            let [transport, kind, code] = icmpv6(kind);
            permit(&mut [
                transport,
                kind,
                code,
                ipv6_destination(&mut destination),
            ])?;
        }
        for kind in [135, 136] {
            permit(&mut icmpv6(kind))?;
        }
        // MLD queries, reports and done messages target multicast groups.
        let mut multicast = ipv6_mask(Ipv6Net::new_assert(
            Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
            8,
        ));
        for kind in [130, 131, 132, 143] {
            let [transport, kind, code] = icmpv6(kind);
            permit(&mut [transport, kind, code, ipv6_destination(&mut multicast)])?;
        }
        let mut mdns = ipv6_mask(Ipv6Net::from(link_multicast(0xfb)));
        permit(&mut [
            protocol(IPPROTO_UDP),
            port(FWPM_CONDITION_IP_REMOTE_PORT, 5353),
            ipv6_destination(&mut mdns),
        ])?;
        // DHCPv6 client discovery uses the link-scoped relay and server group.
        // Unicast renewals use the permitted local or excluded networks.
        let mut dhcp =
            ipv6_mask(Ipv6Net::from(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2)));
        permit(&mut [
            protocol(IPPROTO_UDP),
            port(FWPM_CONDITION_IP_LOCAL_PORT, 546),
            port(FWPM_CONDITION_IP_REMOTE_PORT, 547),
            ipv6_destination(&mut dhcp),
        ])?;
        add(layer, FWP_ACTION_BLOCK, IPV6_BLOCK, &mut [])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{config::TunDnsHijack, def::TunDnsMode};

    #[test]
    fn ipv6_exceptions_yield_to_dns_protection() -> io::Result<()> {
        let cfg = TunConfig {
            dns_interception: TunDnsHijack::Udp53,
            strict_route_ipv6_exclusions: vec![
                "2001:db8:abcd::1/48".parse().unwrap(),
            ],
            ..Default::default()
        };
        let mut destination_permits = Vec::new();
        let mut dns_weights = Vec::new();
        let mut fallback_weight = None;
        let mut loopback_weights = Vec::new();
        add_policy_filters(
            42,
            &cfg,
            FWPM_FILTER_CONDITION0::default(),
            |layer, action, weight, conditions| {
                if let [flags] = conditions
                    && flags.fieldKey == FWPM_CONDITION_FLAGS
                {
                    assert_eq!(action, FWP_ACTION_PERMIT);
                    assert_eq!(flags.matchType, FWP_MATCH_FLAGS_ALL_SET);
                    assert_eq!(flags.conditionValue.r#type, FWP_UINT32);
                    // The flags condition uses the tagged UINT32 field.
                    let flag_bits = unsafe { flags.conditionValue.Anonymous.uint32 };
                    assert_eq!(flag_bits, FWP_CONDITION_FLAG_IS_LOOPBACK);
                    loopback_weights.push((layer, weight));
                }
                if layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6 {
                    match (action, conditions) {
                        (FWP_ACTION_BLOCK, []) => fallback_weight = Some(weight),
                        (FWP_ACTION_BLOCK, _) => dns_weights.push(weight),
                        (FWP_ACTION_PERMIT, [address])
                            if address.fieldKey
                                == FWPM_CONDITION_IP_REMOTE_ADDRESS =>
                        {
                            assert_eq!(
                                address.conditionValue.r#type,
                                FWP_V6_ADDR_MASK
                            );
                            // The tagged mask points to storage owned by the
                            // active add_policy_filters call.
                            let mask = unsafe {
                                *address.conditionValue.Anonymous.v6AddrMask
                            };
                            let network = Ipv6Net::new_assert(
                                mask.addr.into(),
                                mask.prefixLength,
                            );
                            destination_permits.push((network, weight));
                        }
                        _ => {}
                    }
                }
                Ok(())
            },
        )?;
        assert_eq!(
            destination_permits
                .iter()
                .map(|&(network, _)| network)
                .collect::<Vec<_>>(),
            [
                "fe80::/10",
                "fc00::/7",
                "::ffff:0:0/96",
                "2001:db8:abcd::/48"
            ]
            .map(|network| network.parse::<Ipv6Net>().unwrap())
        );
        for (_, weight) in destination_permits {
            assert!(weight > fallback_weight.unwrap());
            assert!(dns_weights.iter().all(|&dns| weight < dns));
        }
        assert_eq!(
            loopback_weights
                .iter()
                .map(|&(layer, _)| layer)
                .collect::<Vec<_>>(),
            [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6
            ],
        );
        assert!(
            loopback_weights
                .iter()
                .all(|&(_, weight)| dns_weights.iter().all(|&dns| dns < weight))
        );
        Ok(())
    }

    #[test]
    fn dhcpv6_discovery_exception_is_scoped_to_the_link() -> io::Result<()> {
        let mut discovered = false;
        add_policy_filters(
            42,
            &TunConfig::default(),
            FWPM_FILTER_CONDITION0::default(),
            |layer, action, _, conditions| {
                if let [transport, local_port, remote_port, address] = conditions
                    && transport.conditionValue.r#type == FWP_UINT8
                    // The condition tag was checked before reading its value.
                    && unsafe { transport.conditionValue.Anonymous.uint8 } == IPPROTO_UDP.0 as u8
                {
                    assert_eq!(layer, FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                    assert_eq!(action, FWP_ACTION_PERMIT);
                    assert_eq!(transport.fieldKey, FWPM_CONDITION_IP_PROTOCOL);
                    assert_eq!(local_port.fieldKey, FWPM_CONDITION_IP_LOCAL_PORT);
                    assert_eq!(remote_port.fieldKey, FWPM_CONDITION_IP_REMOTE_PORT);
                    assert_eq!(address.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS);
                    assert_eq!(local_port.conditionValue.r#type, FWP_UINT16);
                    assert_eq!(remote_port.conditionValue.r#type, FWP_UINT16);
                    assert_eq!(address.conditionValue.r#type, FWP_V6_ADDR_MASK);
                    // The tagged mask lives through this synchronous call.
                    unsafe {
                        assert_eq!(local_port.conditionValue.Anonymous.uint16, 546);
                        assert_eq!(remote_port.conditionValue.Anonymous.uint16, 547);
                        let mask = *address.conditionValue.Anonymous.v6AddrMask;
                        assert_eq!(
                            Ipv6Addr::from(mask.addr),
                            "ff02::1:2".parse::<Ipv6Addr>().unwrap()
                        );
                        assert_eq!(mask.prefixLength, 128);
                    }
                    discovered = true;
                }
                Ok(())
            },
        )?;
        assert!(discovered);
        Ok(())
    }

    #[test]
    fn off_tun_dns_filters_follow_interception_in_both_families() -> io::Result<()> {
        let mut cfg = TunConfig {
            gateway_v6: Some("fdfe:dcba:9876::1/126".parse().unwrap()),
            dns_mode: Some(TunDnsMode::Native),
            ..Default::default()
        };
        for enabled in [false, true] {
            if enabled {
                cfg.dns_interception = TunDnsHijack::Udp53;
            }
            let mut blocks = Vec::new();
            add_policy_filters(
                42,
                &cfg,
                FWPM_FILTER_CONDITION0::default(),
                |layer, action, _, conditions| {
                    if action == FWP_ACTION_BLOCK {
                        let [protocol, port] = conditions else {
                            panic!("expected a transport and a remote port");
                        };
                        assert_eq!(protocol.fieldKey, FWPM_CONDITION_IP_PROTOCOL);
                        assert_eq!(protocol.conditionValue.r#type, FWP_UINT8);
                        assert_eq!(port.fieldKey, FWPM_CONDITION_IP_REMOTE_PORT);
                        assert_eq!(port.conditionValue.r#type, FWP_UINT16);
                        // Both tags have been checked before reading the union.
                        unsafe {
                            assert_eq!(port.conditionValue.Anonymous.uint16, 53);
                            blocks.push((
                                layer,
                                protocol.conditionValue.Anonymous.uint8,
                            ));
                        }
                    }
                    Ok(())
                },
            )?;
            if enabled {
                assert_eq!(
                    blocks,
                    [
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, IPPROTO_TCP.0 as u8),
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, IPPROTO_UDP.0 as u8),
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, IPPROTO_TCP.0 as u8),
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, IPPROTO_UDP.0 as u8),
                    ]
                );
            } else {
                assert!(blocks.is_empty());
            }
        }
        Ok(())
    }
}

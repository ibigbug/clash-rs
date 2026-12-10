use crate::{
    app::net::OutboundInterface,
    common::errors::new_io_error,
    config::internal::config::{TunConfig, TunDnsHijack},
    defer,
    session::Network,
};
use ipnet::IpNet;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::null_mut,
};
use tracing::{error, info, warn};
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, GetLastError},
        NetworkManagement::{
            IpHelper::{
                CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
                DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, FreeInterfaceDnsSettings,
                GetBestInterfaceEx, GetIfEntry2, GetInterfaceDnsSettings,
                IP_ADDRESS_PREFIX, InitializeIpForwardEntry, MIB_IF_ROW2,
                MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW,
                SetInterfaceDnsSettings,
            },
            Rras::{
                RTM_ENTITY_ID, RTM_ENTITY_ID_0, RTM_ENTITY_ID_0_0, RTM_ENTITY_INFO,
                RTM_NET_ADDRESS, RTM_NEXTHOP_INFO, RTM_REGN_PROFILE,
                RTM_ROUTE_CHANGE_NEW, RTM_ROUTE_INFO, RTM_VIEW_MASK_MCAST,
                RTM_VIEW_MASK_UCAST, RtmAddNextHop, RtmAddRouteToDest,
                RtmDeregisterEntity, RtmRegisterEntity, RtmReleaseNextHops,
            },
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IpPrefixOriginManual, IpSuffixOriginManual,
            PROTO_IP_RIP, SOCKADDR_INET,
        },
    },
    core::{GUID, PWSTR},
};

const PROTO_TYPE_UCAST: u32 = 0;
const PROTO_VENDOR_ID: u32 = 0xFFFF;
#[inline]
fn protocol_id(typ: u32, vendor_id: u32, protocol_id: u32) -> u32 {
    ((typ & 0x03) << 30) | ((vendor_id & 0x3FFF) << 16) | (protocol_id & 0xFFFF)
}

fn on_link_route(interface_index: u32, dest: &IpNet) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceIndex = interface_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: SocketAddr::new(dest.network(), 0).into(),
        PrefixLength: dest.prefix_len(),
    };
    let next_hop: SocketAddr = match dest {
        IpNet::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpNet::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    row.NextHop = next_hop.into();
    row.Metric = 0;
    row
}

pub fn add_route(via: &OutboundInterface, dest: &IpNet) -> io::Result<()> {
    warn!("adding route to destination {} via {}", dest, via.name);
    let row = on_link_route(via.index, dest);
    unsafe { CreateIpForwardEntry2(&row) }
        .to_hresult()
        .ok()
        .inspect_err(|e| {
            error!(
                "failed to add route to destination {} via {}: {}",
                dest, via.name, e
            );
        })
        .map_err(new_io_error)
}

fn get_guid(iface: &OutboundInterface) -> io::Result<GUID> {
    let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    if_row.InterfaceIndex = iface.index;

    let result = unsafe { GetIfEntry2(&mut if_row) }.to_hresult().ok();

    match result {
        Ok(_) => Ok(if_row.InterfaceGuid),
        Err(e) => {
            error!(
                "failed to get interface row with index: {} due to {}",
                iface.index, e
            );
            Err(io::Error::other(format!(
                "interface {} not found",
                iface.name
            )))
        }
    }
}

pub(super) fn configure_dns(
    cfg: &TunConfig,
    iface: &OutboundInterface,
) -> io::Result<()> {
    use crate::config::{config::tun_dns_servers, def::TunDnsMode};
    let Some(mode) = cfg.dns_mode else {
        // Legacy dns-hijack: point the adapter at an address that routes into
        // the TUN so the Windows resolver's queries are intercepted.
        if let Some(server) = adapter_dns_server(cfg, iface.index)
            && let Err(e) = get_guid(iface).and_then(|guid| {
                set_dns(guid, DNS_SETTING_NAMESERVER, &server.to_string())
            })
        {
            warn!("could not configure TUN DNS: {e}");
        }
        return Ok(());
    };
    let mut v4 = String::new();
    let mut v6 = String::new();
    if mode != TunDnsMode::Disabled {
        for address in tun_dns_servers(cfg.gateway, cfg.gateway_v6) {
            match address {
                IpAddr::V4(ip) => v4 = ip.to_string(),
                IpAddr::V6(ip) => v6 = ip.to_string(),
            }
        }
        if v4.is_empty() && v6.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN subnet has no address available for DNS",
            ));
        }
    }
    let guid = get_guid(iface)?;
    if cfg.gateway_v6.is_none() {
        return set_dns(guid, DNS_SETTING_NAMESERVER, &v4);
    }

    let previous_v4 = ipv4_dns_servers(guid)?;
    set_dual_stack_dns(&v4, &v6, &previous_v4, |flags, names| {
        set_dns(guid, flags, names)
    })
}

fn ipv4_dns_servers(guid: GUID) -> io::Result<String> {
    // Version 1 with zero flags reads the adapter's IPv4 settings.
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        ..Default::default()
    };
    unsafe { GetInterfaceDnsSettings(guid, &mut settings) }
        .to_hresult()
        .ok()
        .map_err(new_io_error)?;
    let names = settings.NameServer;
    defer! { unsafe { FreeInterfaceDnsSettings(&mut settings) }; }
    // No static list means automatic DNS. Restore it with an empty list.
    if names.is_null() {
        Ok(String::new())
    } else {
        unsafe { names.to_string() }
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

fn set_dual_stack_dns(
    v4: &str,
    v6: &str,
    previous_v4: &str,
    mut set: impl FnMut(u32, &str) -> io::Result<()>,
) -> io::Result<()> {
    set(DNS_SETTING_NAMESERVER, v4)?;
    set(DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6, v6).inspect_err(|_| {
        if let Err(e) = set(DNS_SETTING_NAMESERVER, previous_v4) {
            error!(
                "failed to restore IPv4 adapter DNS after IPv6 DNS update failed: \
                 {e}"
            );
        }
    })
}

fn set_dns(guid: GUID, flags: u32, servers: &str) -> io::Result<()> {
    let mut names: Vec<u16> = servers.encode_utf16().chain(Some(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(flags),
        NameServer: PWSTR(names.as_mut_ptr()),
        ..Default::default()
    };
    unsafe { SetInterfaceDnsSettings(guid, &settings) }
        .to_hresult()
        .ok()
        .map_err(new_io_error)
}

/// Adding ipv4/v6 address to the interface.
/// See https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry
#[allow(dead_code)]
pub fn add_address(
    iface: &OutboundInterface,
    addr_net: IpNet,
) -> anyhow::Result<()> {
    let mut addr_inet = SOCKADDR_INET::default();
    match addr_net {
        IpNet::V4(ipv4_net) => {
            addr_inet.Ipv4.sin_family =
                windows::Win32::Networking::WinSock::ADDRESS_FAMILY(AF_INET.0);
            addr_inet.Ipv4.sin_addr.S_un.S_addr =
                u32::from_le_bytes(ipv4_net.addr().octets());
        }
        IpNet::V6(ipv6_net) => {
            addr_inet.Ipv6.sin6_family =
                windows::Win32::Networking::WinSock::ADDRESS_FAMILY(AF_INET6.0);
            addr_inet.Ipv6.sin6_addr.u.Byte = ipv6_net.addr().octets();
        }
    }

    let row = MIB_UNICASTIPADDRESS_ROW {
        // Set the interface index
        InterfaceIndex: iface.index,

        // Copy the address
        Address: addr_inet,

        // Set prefix length (subnet mask equivalent for IPv6)
        OnLinkPrefixLength: addr_net.prefix_len(),

        // Set address origin and suffix origin
        PrefixOrigin: IpPrefixOriginManual,
        SuffixOrigin: IpSuffixOriginManual,

        // Set valid and preferred lifetimes (0xffffffff means infinite)
        ValidLifetime: 0xffffffff,
        PreferredLifetime: 0xffffffff,

        // Skip duplicate address detection
        SkipAsSource: false,
        ..Default::default()
    };

    unsafe {
        CreateUnicastIpAddressEntry(&row)
            .to_hresult()
            .ok()
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to add address to tun interface due to:{}",
                    e
                )
            })
    }
}

fn covers_ipv4_default(cfg: &TunConfig) -> bool {
    cfg.route_all
        || IpNet::aggregate(&cfg.routes)
            .contains(&IpNet::V4(ipnet::Ipv4Net::default()))
}

pub(super) fn adapter_dns_server(
    cfg: &TunConfig,
    tun_index: u32,
) -> Option<Ipv4Addr> {
    dns_server_v4(cfg, |ip| routes_to_interface(ip.into(), tun_index))
}

pub(super) fn routes_to_interface(ip: IpAddr, index: u32) -> bool {
    let destination: SOCKADDR_INET = SocketAddr::from((ip, 0)).into();
    let mut best = 0;
    let result =
        unsafe { GetBestInterfaceEx((&raw const destination).cast(), &mut best) };
    result == ERROR_SUCCESS.0 && best == index
}

pub(super) fn existing_dns_is_reachable(
    cfg: &TunConfig,
    routed_to_tun: impl Fn(IpAddr) -> bool,
) -> bool {
    cfg.dns_mode == Some(crate::config::def::TunDnsMode::Disabled)
        || crate::config::config::tun_dns_servers(cfg.gateway, cfg.gateway_v6)
            .all(routed_to_tun)
}

fn dns_server_v4(
    cfg: &TunConfig,
    routed_to_tun: impl Fn(Ipv4Addr) -> bool,
) -> Option<Ipv4Addr> {
    if !covers_ipv4_default(cfg) {
        return None;
    }

    let preferred = Ipv4Addr::new(1, 1, 1, 1);
    if cfg
        .dns_interception
        .matches((preferred, 53).into(), Network::Udp)
        && routed_to_tun(preferred)
    {
        return Some(preferred);
    }

    let TunDnsHijack::Destinations(targets) = &cfg.dns_interception else {
        return None;
    };
    targets.iter().find_map(|target| {
        let SocketAddr::V4(target) = target else {
            return None;
        };
        let ip = *target.ip();
        (target.port() == 53
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && ip != cfg.gateway.addr()
            && routed_to_tun(ip))
        .then_some(ip)
    })
}

#[cfg(test)]
#[test]
fn split_ipv4_default_triggers_dns_setup() {
    let mut cfg = TunConfig {
        routes: vec!["0.0.0.0/1".parse().unwrap(), "::/0".parse().unwrap()],
        ..Default::default()
    };
    assert!(!covers_ipv4_default(&cfg));
    cfg.routes.push("128.0.0.0/1".parse().unwrap());
    assert!(covers_ipv4_default(&cfg));
}

/// Sends all traffic to the TUN through the two halves of each family,
/// leaving the default route in place.
pub fn setup_route_all(
    _: &TunConfig,
    tun_iface: &OutboundInterface,
) -> io::Result<()> {
    for r in super::all_traffic_routes(tun_iface.addr_v6.is_some()) {
        add_route(tun_iface, &r)?;
    }
    Ok(())
}

pub fn maybe_routes_clean_up(_: &TunConfig) -> std::io::Result<()> {
    Ok(())
}

/// Add a route to the routing table.
/// https://learn.microsoft.com/en-us/windows/win32/rras/add-and-update-routes-using-rtmaddroutetodest
/// FIXME: figure out why this doesn't work https://stackoverflow.com/questions/43632619/how-to-properly-use-rtmv2-and-rtmaddroutetodest
#[allow(dead_code)]
pub fn add_route_that_does_not_work(
    via: &OutboundInterface,
    dest: &IpNet,
) -> io::Result<()> {
    let address_family = match dest {
        IpNet::V4(_) => AF_INET,
        IpNet::V6(_) => AF_INET6,
    };

    let mut rtm_reg_handle: isize = 0;
    let mut rtm_entity_info = RTM_ENTITY_INFO::default();
    let mut rtm_regn_profile = RTM_REGN_PROFILE::default();

    rtm_entity_info.RtmInstanceId = 0;
    rtm_entity_info.AddressFamily = address_family.0;
    rtm_entity_info.EntityId = RTM_ENTITY_ID {
        Anonymous: RTM_ENTITY_ID_0 {
            Anonymous: RTM_ENTITY_ID_0_0 {
                EntityProtocolId: PROTO_IP_RIP.0.try_into().unwrap(),
                EntityInstanceId: protocol_id(
                    PROTO_TYPE_UCAST,
                    PROTO_VENDOR_ID,
                    PROTO_IP_RIP.0.try_into().unwrap(),
                ),
            },
        },
    };
    let rv = unsafe {
        RtmRegisterEntity(
            &mut rtm_entity_info,
            null_mut(),
            None,
            false,
            &mut rtm_regn_profile,
            &mut rtm_reg_handle,
        )
    };

    if rv != ERROR_SUCCESS.0 {
        let err = unsafe { GetLastError().to_hresult().message() };
        error!("failed to register entity: {}", err);
        return Err(new_io_error(err));
    }

    defer! {
        let rv = unsafe {RtmDeregisterEntity(rtm_reg_handle)};
        if rv != ERROR_SUCCESS.0 {
            let err = unsafe { GetLastError().to_hresult().message() };
            error!("failed to deregister entity: {}", err);
        }
    }

    let mut next_hop_info = RTM_NEXTHOP_INFO {
        InterfaceIndex: via.index,
        NextHopAddress: RTM_NET_ADDRESS {
            AddressFamily: AF_INET.0,
            NumBits: 32,
            AddrBits: via
                .addr_v4
                .expect("tun interface has no ipv4 address")
                .to_ipv6_compatible()
                .octets(),
        },
        ..Default::default()
    };

    let mut next_hop_handle: isize = 0;
    let mut change_flags = 0u32;

    let status = unsafe {
        RtmAddNextHop(
            rtm_reg_handle,
            &mut next_hop_info,
            &mut next_hop_handle,
            &mut change_flags,
        )
    };

    if status != ERROR_SUCCESS.0 {
        let err = unsafe { GetLastError().to_hresult().message() };
        error!("failed to add next hop: {}", err);
        return Err(new_io_error(err));
    }

    defer! {
        let mut next_hops = [next_hop_handle];
        let rv = unsafe {
            RtmReleaseNextHops(rtm_reg_handle, 1, next_hops.as_mut_ptr())
        };

        if rv != ERROR_SUCCESS.0 {
            let err = unsafe { GetLastError().to_hresult().message() };
            error!("failed to release next hop: {}", err);
        }
    }

    let mut route_info = RTM_ROUTE_INFO::default();
    let mut net_address = RTM_NET_ADDRESS {
        AddressFamily: address_family.0,
        NumBits: dest.prefix_len() as u16,
        AddrBits: match dest {
            IpNet::V4(ip) => ip.addr().to_ipv6_compatible().octets(),
            IpNet::V6(ip) => ip.addr().octets(),
        },
    };
    route_info.Neighbour = next_hop_handle;
    route_info.PrefInfo.Metric = 1;
    route_info.BelongsToViews = RTM_VIEW_MASK_UCAST | RTM_VIEW_MASK_MCAST;
    route_info.NextHopsList.NumNextHops = 1;
    route_info.NextHopsList.NextHops[0] = next_hop_handle;

    let mut change_flags = RTM_ROUTE_CHANGE_NEW;
    let rv = unsafe {
        RtmAddRouteToDest(
            rtm_reg_handle,
            null_mut() as _,
            &mut net_address,
            &mut route_info,
            f32::INFINITY as _,
            0,
            0,
            0,
            &mut change_flags,
        )
    };

    if rv == ERROR_SUCCESS.0 {
        info!("{} is now routed through {}", dest, via.name);
    } else {
        let err = unsafe { GetLastError().to_hresult().message() };
        error!("failed to add route: {}", err);
        return Err(new_io_error(err));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn adapter_dns_uses_an_intercepted_ipv4_server() {
        for (hijack, expected) in [
            ("true", Some("1.1.1.1")),
            ("['192.0.2.53:53', '1.1.1.1:53']", Some("1.1.1.1")),
            ("['any:53']", Some("1.1.1.1")),
            ("['[::]:53']", Some("1.1.1.1")),
            ("['tcp://192.0.2.53:53']", Some("192.0.2.53")),
            (
                "['192.0.2.53:5353', '198.51.100.53:53']",
                Some("198.51.100.53"),
            ),
            (
                "['127.0.0.1:53', '224.0.0.1:53', '255.255.255.255:53']",
                Some("198.18.0.2"),
            ),
            ("['198.18.0.1:53']", Some("198.18.0.2")),
            ("['[2001:db8::53]:53']", Some("198.18.0.2")),
            ("['any:5353']", Some("198.18.0.2")),
            ("[]", None),
            ("false", None),
        ] {
            let cfg = crate::Config::Str(format!(
                "tun: {{gateway: 198.18.0.1/24, dns-hijack: {hijack}}}"
            ))
            .try_parse_strict()
            .unwrap()
            .tun;
            // The adapter's own DNS is a fallback for nonempty lists, only
            // when Windows would send traffic for it through this interface.
            if expected == Some("198.18.0.2") {
                assert_eq!(
                    dns_server_v4(&cfg, |ip| ip != Ipv4Addr::new(198, 18, 0, 2)),
                    None
                );
            }
            assert_eq!(
                dns_server_v4(&cfg, |_| true),
                expected.map(|ip| ip.parse().unwrap()),
                "{hijack}"
            );
        }
        let cfg = crate::Config::Str(
            "tun: {route-address: [192.0.2.0/24], dns-hijack: ['192.0.2.53:53']}"
                .into(),
        )
        .try_parse_strict()
        .unwrap()
        .tun;
        assert_eq!(dns_server_v4(&cfg, |_| true), None);
    }

    #[test]
    fn reused_adapter_checks_both_dns_routes_before_writing_either_family() {
        use crate::config::def::TunDnsMode;
        let mut cfg = TunConfig {
            gateway: "198.18.0.1/30".parse().unwrap(),
            gateway_v6: Some("fd00::1/126".parse().unwrap()),
            dns_mode: Some(TunDnsMode::Native),
            ..Default::default()
        };
        assert!(!existing_dns_is_reachable(&cfg, |ip| ip.is_ipv4()));
        assert!(!existing_dns_is_reachable(&cfg, |ip| ip.is_ipv6()));
        let routed: [IpAddr; 2] =
            ["198.18.0.2".parse().unwrap(), "fd00::2".parse().unwrap()];
        assert!(existing_dns_is_reachable(&cfg, |ip| routed.contains(&ip)));
        cfg.dns_mode = Some(TunDnsMode::Disabled);
        assert!(existing_dns_is_reachable(&cfg, |_| false));
    }

    #[test]
    fn adapter_dns_skips_servers_routed_over_another_interface() {
        let cfg = crate::Config::Str(
            "tun: {dns-hijack: ['any:53', '192.168.1.1:53', '1.1.1.1:53', \
             '9.9.9.9:53']}"
                .into(),
        )
        .try_parse_strict()
        .unwrap()
        .tun;
        let reachable = Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(
            dns_server_v4(&cfg, |ip| ip == reachable || ip.is_unspecified()),
            Some(reachable)
        );
        assert_eq!(dns_server_v4(&cfg, |_| false), None);
    }

    fn ip(address: SOCKADDR_INET) -> IpAddr {
        // The address family selects the active socket address variant.
        unsafe {
            match address.si_family {
                AF_INET => IpAddr::V4(address.Ipv4.sin_addr.into()),
                AF_INET6 => IpAddr::V6(address.Ipv6.sin6_addr.into()),
                family => panic!("unexpected address family {family:?}"),
            }
        }
    }

    #[test]
    fn failed_ipv6_dns_update_restores_static_or_automatic_ipv4_dns() {
        for previous in ["192.0.2.53,192.0.2.54", ""] {
            let mut ipv4 = previous.to_owned();
            let result = set_dual_stack_dns(
                "198.18.0.2",
                "fd00::2",
                previous,
                |flags, servers| {
                    if flags == DNS_SETTING_NAMESERVER {
                        servers.clone_into(&mut ipv4);
                        return Ok(());
                    }
                    assert_eq!(flags, DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6);
                    assert_eq!(ipv4, "198.18.0.2");
                    Err(io::Error::from_raw_os_error(87))
                },
            );
            assert_eq!(result.unwrap_err().raw_os_error(), Some(87));
            assert_eq!(ipv4, previous);
        }
    }

    #[test]
    fn wintun_routes_use_network_prefix_and_on_link_next_hop() {
        for (cidr, network, next_hop) in [
            ("192.0.2.17/24", "192.0.2.0", "0.0.0.0"),
            ("2001:db8::17/64", "2001:db8::", "::"),
        ] {
            let dest: IpNet = cidr.parse().unwrap();
            let row = on_link_route(7, &dest);
            assert_eq!(row.InterfaceIndex, 7);
            assert_eq!(row.DestinationPrefix.PrefixLength, dest.prefix_len());
            assert_eq!(
                ip(row.DestinationPrefix.Prefix),
                network.parse::<IpAddr>().unwrap()
            );
            assert_eq!(ip(row.NextHop), next_hop.parse::<IpAddr>().unwrap());
        }
    }
}

#[cfg(test)]
#[test]
fn native_dns_is_best_effort() {
    assert!(
        super::maybe_add_routes(&TunConfig::default(), "missing-test-interface")
            .is_ok()
    );
    let iface = OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
        index: u32::MAX,
        name: "missing-test-interface".into(),
        addr_v4: None,
        addr_v6: None,
        netmask_v4: None,
        netmask_v6: None,
        broadcast_v4: None,
        broadcast_v6: None,
        mac_addr: None,
    });
    let mut cfg = TunConfig {
        route_all: true,
        dns_hijack: true,
        dns_interception: crate::config::config::TunDnsHijack::Udp53,
        ..Default::default()
    };
    assert!(configure_dns(&cfg, &iface).is_ok());
    cfg.dns_mode = Some(crate::config::def::TunDnsMode::Hijack);
    cfg.gateway = "198.18.0.1/30".parse().unwrap();
    assert!(configure_dns(&cfg, &iface).is_err());
}

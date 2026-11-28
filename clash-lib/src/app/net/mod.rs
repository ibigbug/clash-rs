mod socket_mark;
pub use socket_mark::SocketMark;

use network_interface::{
    NetworkInterface, NetworkInterfaceConfig, V4IfAddr, V6IfAddr,
};
use std::{
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock},
};

use serde::{Deserialize, Serialize};
use tracing::trace;

pub static DEFAULT_OUTBOUND_INTERFACE: LazyLock<
    Arc<tokio::sync::RwLock<Option<OutboundInterface>>>,
> = LazyLock::new(Default::default);
pub static TUN_SOMARK: LazyLock<tokio::sync::RwLock<Option<SocketMark>>> =
    LazyLock::new(Default::default);

/// Detect the outbound interface and set the process defaults for standalone
/// users.
pub async fn init_net_config(tun_somark: Option<SocketMark>) {
    set_net_config(get_outbound_interface(), tun_somark).await;
}

pub(crate) async fn set_net_config(
    iface: Option<OutboundInterface>,
    tun_somark: Option<SocketMark>,
) {
    trace!(
        "default outbound interface: {:?}, tun somark: {:?}",
        iface, tun_somark
    );
    let mut default_interface = DEFAULT_OUTBOUND_INTERFACE.write().await;
    let mut mark = TUN_SOMARK.write().await;
    *default_interface = iface;
    *mark = tun_somark;
}

/// Represents a parsed outbound interface for use in runtime.
#[derive(Default, Serialize, Debug, Clone)]
pub struct OutboundInterface {
    pub name: String,
    pub addr_v4: Option<Ipv4Addr>,
    pub netmask_v4: Option<Ipv4Addr>,
    pub broadcast_v4: Option<Ipv4Addr>,
    pub addr_v6: Option<Ipv6Addr>,
    pub netmask_v6: Option<Ipv6Addr>,
    pub broadcast_v6: Option<Ipv6Addr>,
    pub index: u32,
    pub mac_addr: Option<String>,
    #[cfg(windows)]
    #[serde(skip)]
    pub follow_default_route: bool,
}

impl From<NetworkInterface> for OutboundInterface {
    fn from(iface: NetworkInterface) -> Self {
        fn get_outbound_ip_from_interface(
            iface: &NetworkInterface,
        ) -> (Option<V4IfAddr>, Option<V6IfAddr>) {
            let mut v4 = None;
            let mut v6 = None;

            for addr in iface.addr.iter() {
                trace!("inspect interface address: {:?} on {}", addr, iface.name);

                if v4.is_some() && v6.is_some() {
                    break;
                }

                match addr {
                    network_interface::Addr::V4(addr) => {
                        if !addr.ip.is_loopback()
                            && !addr.ip.is_link_local()
                            && !addr.ip.is_unspecified()
                        {
                            v4 = Some(*addr);
                        }
                    }
                    network_interface::Addr::V6(addr) => {
                        if addr.ip.is_unique_local() || addr.ip.is_global() {
                            v6 = Some(*addr);
                        }
                    }
                }
            }

            (v4, v6)
        }

        let addr = get_outbound_ip_from_interface(&iface);
        OutboundInterface {
            name: iface.name,
            addr_v4: addr.0.map(|x| x.ip),
            netmask_v4: addr.0.and_then(|x| x.netmask),
            broadcast_v4: addr.0.and_then(|x| x.broadcast),
            addr_v6: addr.1.map(|x| x.ip),
            netmask_v6: addr.1.and_then(|x| x.netmask),
            broadcast_v6: addr.1.and_then(|x| x.broadcast),
            index: iface.index,
            mac_addr: iface.mac_addr,
            #[cfg(windows)]
            follow_default_route: false,
        }
    }
}
impl std::fmt::Display for OutboundInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (v4: {}, v6: {}, index: {}, mac: {})",
            self.name,
            self.addr_v4
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "None".to_string()),
            self.addr_v6
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "None".to_string()),
            self.index,
            self.mac_addr.clone().unwrap_or_else(|| "None".to_string())
        )
    }
}

fn find_interface(
    predicate: impl FnMut(&NetworkInterface) -> bool,
) -> Option<OutboundInterface> {
    NetworkInterface::show()
        .ok()?
        .into_iter()
        .find(predicate)
        .map(Into::into)
}

pub fn get_interface_by_name(name: &str) -> Option<OutboundInterface> {
    let now = std::time::Instant::now();
    let outbound = find_interface(|iface| iface.name == name)?;
    trace!(
        "found interface by name: {:?}, took: {}ms",
        outbound,
        now.elapsed().as_millis()
    );
    Some(outbound)
}

pub fn get_outbound_interface() -> Option<OutboundInterface> {
    let now = std::time::Instant::now();

    let mut all_outbounds = network_interface::NetworkInterface::show()
        .ok()?
        .into_iter()
        .map(Into::into)
        .filter(|iface: &OutboundInterface| {
            !iface.name.contains("tun")
                && (iface.addr_v4.is_some() || iface.addr_v6.is_some())
        })
        .collect::<Vec<_>>();

    let priority: &[&str] = if cfg!(target_os = "android") {
        &[
            "wlan",  // Android Wi-Fi interface
            "rmnet", // Android mobile data interface
        ]
    } else if cfg!(target_os = "windows") {
        &["Ethernet", "Wi-Fi", "Tailscale"]
    } else if cfg!(target_os = "linux") {
        &["eth", "wlp", "en", "Tailscale"]
    } else if cfg!(target_os = "macos") {
        &["en", "pdp_ip", "Tailscale"]
    } else {
        &["eth", "en", "wlp"]
    };

    all_outbounds.sort_by(|left, right| {
        match (left.addr_v6, right.addr_v6) {
            (Some(_), None) => return std::cmp::Ordering::Less,
            (None, Some(_)) => return std::cmp::Ordering::Greater,
            (Some(left), Some(right)) => {
                if left.is_unicast_global() && !right.is_unicast_global() {
                    return std::cmp::Ordering::Less;
                } else if !left.is_unicast_global() && right.is_unicast_global() {
                    return std::cmp::Ordering::Greater;
                }
            }
            _ => {}
        }
        let left = priority
            .iter()
            .position(|x| left.name.contains(x))
            .unwrap_or(usize::MAX);
        let right = priority
            .iter()
            .position(|x| right.name.contains(x))
            .unwrap_or(usize::MAX);

        left.cmp(&right)
    });

    trace!(
        "sorted outbound interfaces: {:?}, took: {}ms",
        all_outbounds,
        now.elapsed().as_millis()
    );

    all_outbounds.into_iter().next()
}

#[cfg(windows)]
impl OutboundInterface {
    pub(crate) fn auto_detect() -> Self {
        Self {
            follow_default_route: true,
            ..Self::default()
        }
    }

    // Resolve again for each new flow. This also handles starting offline.
    pub(crate) fn index_for_family(
        &self,
        family: socket2::Domain,
    ) -> std::io::Result<u32> {
        if !self.follow_default_route {
            return Ok(self.index);
        }
        current_default_interface(family)
            .map(|i| i.index)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NetworkUnreachable,
                    "no Windows default outbound interface",
                )
            })
    }
}

#[cfg(windows)]
pub(crate) fn current_default_interface(
    family: socket2::Domain,
) -> Option<Arc<OutboundInterface>> {
    cached_default_route(family).0
}

#[cfg(windows)]
pub(crate) fn default_route_generations() -> [u64; 2] {
    [socket2::Domain::IPV4, socket2::Domain::IPV6]
        .map(|family| cached_default_route(family).1)
}

#[cfg(windows)]
fn cached_default_route(
    family: socket2::Domain,
) -> (Option<Arc<OutboundInterface>>, u64) {
    use std::{
        sync::Mutex,
        time::{Duration, Instant},
    };
    // A single DNS lookup can open several sockets. Share the OS snapshot
    // briefly while still picking up a changed route on the next connection.
    type Cache = Mutex<Option<(Instant, Option<Arc<OutboundInterface>>, u64)>>;
    static IPV4: Cache = Mutex::new(None);
    static IPV6: Cache = Mutex::new(None);
    let (cache, family) = match family {
        socket2::Domain::IPV4 => {
            (&IPV4, windows::Win32::Networking::WinSock::AF_INET)
        }
        socket2::Domain::IPV6 => {
            (&IPV6, windows::Win32::Networking::WinSock::AF_INET6)
        }
        _ => return (None, 0),
    };
    let mut cache = cache.lock().unwrap_or_else(|err| err.into_inner());
    if let Some((when, iface, generation)) = &*cache
        && when.elapsed() < Duration::from_secs(1)
    {
        return (iface.clone(), *generation);
    }
    let iface = windows_default_interface(family)
        .and_then(|index| find_interface(|iface| iface.index == index))
        .map(Arc::new);
    // A socket can be bound between two observations of the same interface.
    let generation = cache.as_ref().map_or(0, |(_, old, generation)| {
        generation
            + u64::from(
                old.as_ref().map(|i| i.index) != iface.as_ref().map(|i| i.index),
            )
    });
    *cache = Some((Instant::now(), iface.clone(), generation));
    (iface, generation)
}

#[cfg(all(test, windows))]
pub(crate) fn temporary_ipv6_default_route(index: u32) -> impl Drop {
    let route = format!(
        "-DestinationPrefix '::/0' -InterfaceIndex {index} -NextHop '::' \
         -PolicyStore ActiveStore"
    );
    let run = |command: String| {
        std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-Command",
                &format!("$ErrorActionPreference='Stop'; {command}"),
            ])
            .status()
            .unwrap()
            .success()
    };
    assert!(run(format!("New-NetRoute {route} | Out-Null")));
    crate::common::defer::ScopeCall {
        c: Some(move || {
            assert!(run(format!("Remove-NetRoute {route} -Confirm:$false")));
        }),
    }
}

/// Find the underlying default route even while the TUN owns two more-specific
/// /1 routes.
#[cfg(windows)]
fn windows_default_interface(
    family: windows::Win32::Networking::WinSock::ADDRESS_FAMILY,
) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPFORWARD_ROW2,
        MIB_IPINTERFACE_ROW,
    };
    let mut table = std::ptr::null_mut();
    // GetIpForwardTable2 returns a variable-length table, owned until
    // FreeMibTable.
    if unsafe { GetIpForwardTable2(family, &mut table) }.is_err() {
        return None;
    }
    crate::defer! { unsafe { FreeMibTable(table.cast()); } };
    let routes = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    };
    routes
        .iter()
        .filter(|route| route.DestinationPrefix.PrefixLength == 0)
        .filter_map(|route| {
            let mut iface = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceIndex: route.InterfaceIndex,
                ..Default::default()
            };
            if unsafe { GetIpInterfaceEntry(&mut iface) }.is_err()
                || !iface.Connected
            {
                return None;
            }
            Some((
                u64::from(route.Metric) + u64::from(iface.Metric),
                route.InterfaceIndex,
            ))
        })
        .min()
        .map(|(_, index)| index)
}

/// Represents a network interface in configuration.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Interface {
    IpAddr(IpAddr),
    Name(String),
}

impl From<&str> for Interface {
    fn from(s: &str) -> Self {
        Self::Name(s.to_owned())
    }
}

impl From<IpAddr> for Interface {
    fn from(ip: IpAddr) -> Self {
        Self::IpAddr(ip)
    }
}

impl Display for Interface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Interface::IpAddr(ip) => write!(f, "{ip}"),
            Interface::Name(name) => write!(f, "{name}"),
        }
    }
}

impl Interface {
    pub(crate) fn resolve(&self) -> Option<OutboundInterface> {
        match self {
            Self::Name(name) => get_interface_by_name(name),
            Self::IpAddr(ip) => find_interface(|iface| {
                iface.addr.iter().any(|addr| addr.ip() == *ip)
            }),
        }
    }

    pub fn into_ip_addr(self) -> Option<IpAddr> {
        match self {
            Interface::IpAddr(ip) => Some(ip),
            _ => None,
        }
    }

    pub fn into_socket_addr(self) -> Option<SocketAddr> {
        match self {
            Interface::IpAddr(ip) => Some(SocketAddr::new(ip, 0)),
            _ => None,
        }
    }

    pub fn into_iface_name(self) -> Option<String> {
        match self {
            Interface::IpAddr(_) => None,
            Interface::Name(name) => Some(name),
        }
    }
}

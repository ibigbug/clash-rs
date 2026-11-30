pub mod link_monitor;
mod socket_mark;
#[cfg(windows)]
mod windows_route;
pub use socket_mark::SocketMark;
#[cfg(all(windows, feature = "tun"))]
pub(crate) use windows_route::ReceivingTun;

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

/// An outbound interface that can be replaced while the runtime is active.
pub type SharedOutboundInterface =
    Arc<tokio::sync::RwLock<Option<OutboundInterface>>>;

pub static DEFAULT_OUTBOUND_INTERFACE: LazyLock<SharedOutboundInterface> =
    LazyLock::new(Default::default);

/// How the TUN outbound interface is chosen, kept so it can be chosen again
/// after the network changes.
#[derive(Debug, Clone)]
pub enum InterfaceSelection {
    Explicit(Interface),
    Detect,
    /// Resolve the default route again for each new flow.
    #[cfg(windows)]
    FollowDefaultRoute,
    Disabled,
}

impl InterfaceSelection {
    pub fn resolve(&self) -> Option<OutboundInterface> {
        match self {
            Self::Explicit(interface) => interface.resolve(),
            Self::Detect => get_outbound_interface(),
            #[cfg(windows)]
            Self::FollowDefaultRoute => Some(OutboundInterface::auto_detect()),
            Self::Disabled => None,
        }
    }
}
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

                if v4.is_some() && v6.is_some_and(|v6: V6IfAddr| v6.ip.is_global()) {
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
                        // A global address beats a unique-local one: it is
                        // the one that reaches the internet.
                        let current_global =
                            v6.is_some_and(|v6: V6IfAddr| v6.ip.is_global());
                        let take = if addr.ip.is_global() {
                            !current_global
                        } else {
                            addr.ip.is_unique_local() && v6.is_none()
                        };
                        if take {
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
impl OutboundInterface {
    /// Whether sockets bound through `self` reach the network the same way as
    /// through `other`.
    pub fn same_binding(&self, other: &Self) -> bool {
        self.index == other.index
            && self.name == other.name
            && self.addr_v4 == other.addr_v4
            && self.addr_v6 == other.addr_v6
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

    #[cfg(windows)]
    if let Some(outbound) = windows_route::default_interface() {
        trace!(
            "found Windows default outbound interface: {:?}, took: {}ms",
            outbound,
            now.elapsed().as_millis()
        );
        return Some(outbound);
    }

    let mut all_outbounds = network_interface::NetworkInterface::show()
        .ok()?
        .into_iter()
        .map(Into::into)
        .filter(|iface: &OutboundInterface| {
            #[cfg(windows)]
            if windows_route::is_receiving_tun(iface.index) {
                return false;
            }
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
    let iface = windows_route::default_interface_index(family)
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

#[cfg(test)]
mod tests {
    use network_interface::{Addr, NetworkInterface, V6IfAddr};

    use super::OutboundInterface;

    #[test]
    fn a_global_ipv6_address_beats_a_unique_local_one() {
        let v6 = |ip: &str| {
            Addr::V6(V6IfAddr {
                ip: ip.parse().unwrap(),
                broadcast: None,
                netmask: None,
            })
        };
        let iface = |addrs: &[&str]| {
            OutboundInterface::from(NetworkInterface {
                name: "en0".into(),
                addr: addrs.iter().map(|ip| v6(ip)).collect(),
                mac_addr: None,
                index: 4,
                internal: false,
            })
            .addr_v6
            .map(|ip| ip.to_string())
        };
        assert_eq!(
            iface(&["fd00::20", "2606:4700::20", "2400:cb00::20"]).as_deref(),
            Some("2606:4700::20")
        );
        assert_eq!(iface(&["fe80::1", "fd00::20"]).as_deref(), Some("fd00::20"));
    }
}

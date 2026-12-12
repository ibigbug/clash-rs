mod socket_mark;
pub mod sys;
pub use socket_mark::SocketMark;
#[cfg(feature = "tun")]
pub(crate) use sys::ReceivingTun;

use network_interface::{
    NetworkInterface, NetworkInterfaceConfig, V4IfAddr, V6IfAddr,
};
use std::{
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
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
    Disabled,
}

impl InterfaceSelection {
    pub fn resolve(&self) -> Option<OutboundInterface> {
        match self {
            Self::Explicit(interface) => interface.resolve(),
            Self::Detect => {
                get_outbound_interface().map(OutboundInterface::detected)
            }
            Self::Disabled => None,
        }
    }
}
pub(crate) async fn set_net_config(iface: Option<OutboundInterface>) {
    trace!("default outbound interface: {:?}", iface);
    *DEFAULT_OUTBOUND_INTERFACE.write().await = iface;
}

/// A parsed network interface.
#[derive(Serialize, Debug, Clone)]
pub struct InterfaceInfo {
    pub name: String,
    pub addr_v4: Option<Ipv4Addr>,
    pub netmask_v4: Option<Ipv4Addr>,
    pub broadcast_v4: Option<Ipv4Addr>,
    pub addr_v6: Option<Ipv6Addr>,
    pub netmask_v6: Option<Ipv6Addr>,
    pub broadcast_v6: Option<Ipv6Addr>,
    pub index: u32,
    pub mac_addr: Option<String>,
}

/// An outbound interface, and why sockets are bound to it.
#[derive(Serialize, Debug, Clone)]
#[serde(untagged)]
pub enum OutboundInterface {
    /// Named by the user: always bound.
    Explicit(InterfaceInfo),
    /// Detected to keep our traffic out of the TUN: bound only for
    /// destinations the TUN would capture.
    Detected(InterfaceInfo),
}

impl std::ops::Deref for OutboundInterface {
    type Target = InterfaceInfo;

    fn deref(&self) -> &InterfaceInfo {
        match self {
            Self::Explicit(info) | Self::Detected(info) => info,
        }
    }
}

impl From<NetworkInterface> for OutboundInterface {
    fn from(iface: NetworkInterface) -> Self {
        Self::Explicit(iface.into())
    }
}

impl From<NetworkInterface> for InterfaceInfo {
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
        InterfaceInfo {
            name: iface.name,
            addr_v4: addr.0.map(|x| x.ip),
            netmask_v4: addr.0.and_then(|x| x.netmask),
            broadcast_v4: addr.0.and_then(|x| x.broadcast),
            addr_v6: addr.1.map(|x| x.ip),
            netmask_v6: addr.1.and_then(|x| x.netmask),
            broadcast_v6: addr.1.and_then(|x| x.broadcast),
            index: iface.index,
            mac_addr: iface.mac_addr,
        }
    }
}
impl OutboundInterface {
    pub fn detected(self) -> Self {
        match self {
            Self::Explicit(info) | Self::Detected(info) => Self::Detected(info),
        }
    }

    /// Both explicit or both detected: sockets are bound alike.
    fn same_source(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

impl InterfaceInfo {
    /// Whether sockets bound through `self` reach the network the same way as
    /// through `other`.
    pub fn same_binding(&self, other: &InterfaceInfo) -> bool {
        // Sockets are bound by interface index or name, never by address, so
        // only whether each family is available matters.
        let same_families = self.addr_v4.is_some() == other.addr_v4.is_some()
            && self.addr_v6.is_some() == other.addr_v6.is_some();
        self.index == other.index && self.name == other.name && same_families
    }
}

#[cfg(feature = "wireguard")]
pub(crate) fn same_binding(
    a: Option<&OutboundInterface>,
    b: Option<&OutboundInterface>,
) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.same_source(b) && a.same_binding(b),
        (None, None) => true,
        _ => false,
    }
}

/// Whether `a` and `b` are the same interface, whatever its addresses: a
/// connection made through it keeps working when it gains or loses a family.
fn same_interface(
    a: Option<&OutboundInterface>,
    b: Option<&OutboundInterface>,
) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a.same_source(b) && a.index == b.index && a.name == b.name
        }
        (None, None) => true,
        _ => false,
    }
}

/// What a proxy keeps per outbound interface, such as its connection: rules
/// can send one proxy through several interfaces.
pub struct PerBinding<T>(Vec<(Option<OutboundInterface>, T)>);

impl<T> Default for PerBinding<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> PerBinding<T> {
    pub fn get(&self, iface: Option<&OutboundInterface>) -> Option<&T> {
        self.0
            .iter()
            .find(|(bound, _)| same_interface(bound.as_ref(), iface))
            .map(|(_, value)| value)
    }

    /// Keeps `value` for `iface`. Returns what it replaces, and what was kept
    /// for interfaces that are gone now, for the caller to close.
    pub fn insert(&mut self, iface: Option<OutboundInterface>, value: T) -> Vec<T> {
        // When listing interfaces fails, nothing is taken for gone.
        let present: Option<Vec<(u32, String)>> = NetworkInterface::show()
            .ok()
            .map(|all| all.into_iter().map(|i| (i.index, i.name)).collect());
        let (retired, kept) =
            std::mem::take(&mut self.0)
                .into_iter()
                .partition(|(bound, _)| {
                    same_interface(bound.as_ref(), iface.as_ref())
                        || bound.as_ref().zip(present.as_ref()).is_some_and(
                            |(bound, present)| {
                                !present.iter().any(|(index, name)| {
                                    *index == bound.index && *name == bound.name
                                })
                            },
                        )
                });
        self.0 = kept;
        self.0.push((iface, value));
        retired.into_iter().map(|(_, value)| value).collect()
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

#[cfg(any(all(target_os = "linux", target_env = "ohos"), test))]
fn ohos_interface_rank(name: &str) -> u8 {
    if name == "wlan0" {
        0
    } else if name.starts_with("wlan") {
        1
    } else if name.starts_with("rmnet") {
        2
    } else if name.starts_with("ancowlan") {
        3
    } else {
        4
    }
}

pub fn get_outbound_interface() -> Option<OutboundInterface> {
    let now = std::time::Instant::now();

    if let Some(outbound) = sys::default_interface()
        .filter(|iface| iface.addr_v4.is_some() || iface.addr_v6.is_some())
    {
        trace!(
            "found the default route's outbound interface: {:?}, took: {}ms",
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
            sys::carries_outbound(iface)
                && !iface.name.contains("tun")
                && (iface.addr_v4.is_some() || iface.addr_v6.is_some())
                // OpenHarmony cellular IMS interfaces (e.g. `rmnet_ims00`) are
                // IPv6-only and cannot carry IPv4 outbound sockets.
                && (!cfg!(all(target_os = "linux", target_env = "ohos"))
                    || iface.addr_v4.is_some())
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

    #[cfg(all(target_os = "linux", target_env = "ohos"))]
    all_outbounds.sort_by_key(|iface| ohos_interface_rank(&iface.name));

    trace!(
        "sorted outbound interfaces: {:?}, took: {}ms",
        all_outbounds,
        now.elapsed().as_millis()
    );

    all_outbounds.into_iter().next()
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
}

#[cfg(test)]
mod tests {
    use network_interface::{Addr, NetworkInterface, V6IfAddr};

    use super::OutboundInterface;

    fn local_interface() -> OutboundInterface {
        use network_interface::NetworkInterfaceConfig;
        NetworkInterface::show()
            .unwrap()
            .into_iter()
            .next()
            .expect("an interface")
            .into()
    }

    #[test]
    fn same_binding_ignores_renumbering() {
        let iface = |v4: &str, v6: Option<&str>| {
            OutboundInterface::Explicit(super::InterfaceInfo {
                name: "eth0".into(),
                addr_v4: Some(v4.parse().unwrap()),
                addr_v6: v6.map(|ip| ip.parse().unwrap()),
                netmask_v4: None,
                broadcast_v4: None,
                netmask_v6: None,
                broadcast_v6: None,
                index: 4,
                mac_addr: None,
            })
        };
        let current = iface("192.0.2.10", Some("2001:db8::10"));
        let renumbered = iface("192.0.2.20", Some("2001:db8::20"));
        assert!(current.same_binding(&renumbered));
        assert!(!current.same_binding(&iface("192.0.2.10", None)));
    }

    #[test]
    fn keeps_one_value_per_binding_and_retires_stale_ones() {
        use super::PerBinding;
        let lo = local_interface();
        let gone = OutboundInterface::Explicit(super::InterfaceInfo {
            name: "crs-gone0".to_owned(),
            index: 999,
            ..super::InterfaceInfo::clone(&lo)
        });
        let mut cache = PerBinding::default();
        assert!(cache.insert(Some(lo.clone()), "lo").is_empty());
        // Another binding does not displace a working one.
        assert!(cache.insert(None, "unbound").is_empty());
        assert!(cache.insert(Some(gone.clone()), "gone").is_empty());
        assert_eq!(cache.get(Some(&lo)), Some(&"lo"));
        assert_eq!(cache.get(None), Some(&"unbound"));
        assert_eq!(cache.get(Some(&gone)), Some(&"gone"));

        // Replacing a value also retires those of vanished interfaces.
        let mut retired = cache.insert(None, "unbound again");
        retired.sort();
        assert_eq!(retired, ["gone", "unbound"]);
        assert_eq!(cache.get(Some(&gone)), None);
        assert_eq!(cache.get(Some(&lo)), Some(&"lo"));
        assert_eq!(cache.get(None), Some(&"unbound again"));

        // The interface gained an address family: same connection.
        let with_v6 = OutboundInterface::Explicit(super::InterfaceInfo {
            addr_v6: Some("2001:db8::7".parse().unwrap()),
            ..super::InterfaceInfo::clone(&lo)
        });
        assert_eq!(cache.get(Some(&with_v6)), Some(&"lo"));
        assert_eq!(cache.insert(None, "unbound once more"), ["unbound again"]);
        assert_eq!(cache.get(Some(&lo)), Some(&"lo"));
    }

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

    #[test]
    fn ohos_interface_ranking_prefers_wifi_over_cellular_and_compat_bridges() {
        use super::ohos_interface_rank;

        assert!(ohos_interface_rank("wlan0") < ohos_interface_rank("wlan1"));
        assert!(ohos_interface_rank("wlan1") < ohos_interface_rank("rmnet0"));
        assert!(
            ohos_interface_rank("rmnet_data0") < ohos_interface_rank("ancowlan0")
        );
        assert!(ohos_interface_rank("ancowlan0") < ohos_interface_rank("chba0"));
    }
}

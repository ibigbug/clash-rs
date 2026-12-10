use std::ptr::NonNull;

use windows::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetBestRoute2, GetIpForwardTable2, GetIpInterfaceEntry,
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, SOCKADDR_INET},
};

use crate::app::net::{OutboundInterface, find_interface, sys::is_receiving_tun};

/// The interface the system routes `dst` through. Windows has no socket
/// marks.
/// Routes do not depend on ports or marks here.
pub fn route_interface(
    dst: std::net::SocketAddr,
    _protocol: socket2::Protocol,
    _mark: Option<u32>,
) -> std::io::Result<u32> {
    let dst: SOCKADDR_INET = std::net::SocketAddr::from((dst.ip(), 0)).into();
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: the pointers are to locals that outlive the call.
    unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut route, &mut source) }
        .ok()
        .map_err(std::io::Error::from)?;
    Ok(route.InterfaceIndex)
}

pub fn default_interface() -> Option<OutboundInterface> {
    [AF_INET, AF_INET6].into_iter().find_map(|family| {
        let index = default_interface_index(family)?;
        find_interface(|iface| iface.index == index)
    })
}

fn default_interface_index(family: ADDRESS_FAMILY) -> Option<u32> {
    let mut table = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) }.is_err() {
        return None;
    }
    let table = NonNull::new(table)?.as_ptr();
    crate::defer! { unsafe { FreeMibTable(table.cast()); } };
    // The Windows API returns NumEntries rows in a variable-length table.
    let routes = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    };
    best_default_route(routes, |index| {
        let mut iface = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIpInterfaceEntry(&mut iface) }.is_err() || !iface.Connected {
            return None;
        }
        Some(iface.Metric)
    })
}

fn best_default_route(
    routes: &[MIB_IPFORWARD_ROW2],
    interface_metric: impl Fn(u32) -> Option<u32>,
) -> Option<u32> {
    routes
        .iter()
        // TUN may cover the default route with two more-specific /1 routes.
        .filter(|route| route.DestinationPrefix.PrefixLength == 0)
        .filter_map(|route| {
            let index = route.InterfaceIndex;
            if is_receiving_tun(index) {
                return None;
            }
            let metric = interface_metric(index)?;
            Some((u64::from(route.Metric) + u64::from(metric), index))
        })
        .min()
        .map(|(_, index)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX;

    fn route(index: u32, prefix: u8, metric: u32) -> MIB_IPFORWARD_ROW2 {
        MIB_IPFORWARD_ROW2 {
            InterfaceIndex: index,
            Metric: metric,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                PrefixLength: prefix,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[cfg(feature = "tun")]
    #[test]
    fn receiving_tun_is_excluded_until_forwarding_stops() {
        use crate::app::net::ReceivingTun;
        let index = 12001;
        let routes = [route(index, 0, 0), route(12002, 0, 10)];
        let best = || best_default_route(&routes, |_| Some(0));
        let receiving = ReceivingTun::register(index);
        assert_eq!(best(), Some(12002));
        drop(receiving);
        assert_eq!(best(), Some(index));
    }

    #[test]
    fn default_route_uses_combined_metric_of_connected_interfaces() {
        let routes = [
            route(1, 1, 0), // TUN split default
            route(2, 0, 0), // Disconnected interface
            route(3, 0, 1), // Lowest route metric
            route(4, 0, 5), // Lowest combined metric
        ];
        let index = best_default_route(&routes, |index| match index {
            1 | 4 => Some(0),
            3 => Some(20),
            _ => None,
        });
        assert_eq!(index, Some(4));
        assert_eq!(best_default_route(&routes, |_| None), None);
    }
}

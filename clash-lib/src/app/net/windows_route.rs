use std::ptr::NonNull;

use windows::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPFORWARD_ROW2,
        MIB_IPINTERFACE_ROW,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6},
};

use super::{OutboundInterface, find_interface};

pub(super) fn default_interface() -> Option<OutboundInterface> {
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

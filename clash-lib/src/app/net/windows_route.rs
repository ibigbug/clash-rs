use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use std::{
    ffi::c_void,
    io,
    ptr::NonNull,
    sync::{Arc, LazyLock, Mutex},
};

use tokio::sync::watch;
use windows::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, HANDLE},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, FreeMibTable, GetIpForwardTable2,
        GetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange, NotifyRouteChange2,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC},
};

use super::{OutboundInterface, find_interface};

// Embedded runtimes can own multiple TUN adapters at once.
static RECEIVING_TUNS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

// Native callbacks and changes to our own TUN exclusion list both invalidate
// route selection. A burst needs only one pending scan per runtime.
static ROUTE_CHANGES: LazyLock<watch::Sender<()>> =
    LazyLock::new(|| watch::Sender::new(()));

unsafe extern "system" fn route_changed(
    _: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    ROUTE_CHANGES.send_replace(());
}

unsafe extern "system" fn interface_changed(
    _: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    ROUTE_CHANGES.send_replace(());
}

struct Notification(HANDLE);

// A registration can be cancelled from any thread outside its callback.
unsafe impl Send for Notification {}

impl Drop for Notification {
    fn drop(&mut self) {
        if let Err(error) = unsafe { CancelMibChangeNotify2(self.0) }.ok() {
            tracing::warn!(
                "could not unregister Windows network notification: {error}"
            );
        }
    }
}

fn register_notifications() -> io::Result<(Notification, Notification)> {
    let mut handle = HANDLE::default();
    // Callbacks have no caller context and reference only process-lifetime
    // state.
    unsafe {
        NotifyRouteChange2(
            AF_UNSPEC,
            Some(route_changed),
            std::ptr::null(),
            false,
            &mut handle,
        )
    }
    .ok()?;
    let route = Notification(handle);
    unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(interface_changed),
            None,
            false,
            &mut handle,
        )
    }
    .ok()?;
    Ok((route, Notification(handle)))
}

#[cfg(feature = "tun")]
pub(crate) struct ReceivingTun(u32);

#[cfg(feature = "tun")]
impl ReceivingTun {
    pub(crate) fn register(index: u32) -> Self {
        RECEIVING_TUNS.lock().unwrap().push(index);
        ROUTE_CHANGES.send_replace(());
        Self(index)
    }
}

#[cfg(feature = "tun")]
impl Drop for ReceivingTun {
    fn drop(&mut self) {
        let mut indices = RECEIVING_TUNS.lock().unwrap();
        if let Some(pos) = indices.iter().position(|&index| index == self.0) {
            indices.swap_remove(pos);
            ROUTE_CHANGES.send_replace(());
        }
    }
}

pub(super) fn is_receiving_tun(index: u32) -> bool {
    RECEIVING_TUNS.lock().unwrap().contains(&index)
}

pub(super) fn default_interface() -> Option<OutboundInterface> {
    [AF_INET, AF_INET6].into_iter().find_map(|family| {
        let index = default_interface_index(family).ok()??;
        find_interface(|iface| iface.index == index)
    })
}

/// One immutable observation for both sides of a dual-stack socket.
#[derive(Debug, Default, PartialEq)]
pub struct DefaultRoutes {
    pub(crate) ipv4: Option<OutboundInterface>,
    pub(crate) ipv6: Option<OutboundInterface>,
    pub(crate) generations: [u64; 2],
}

impl DefaultRoutes {
    pub(crate) fn watch(
        stop: tokio_util::sync::CancellationToken,
    ) -> io::Result<watch::Receiver<Arc<Self>>> {
        let mut changes = ROUTE_CHANGES.subscribe();
        let registrations = register_notifications()?;
        let [ipv4, ipv6] = Self::read()?;
        let (tx, rx) = watch::channel(Arc::new(Self::updated(None, ipv4, ipv6)));
        tokio::spawn(async move {
            let _registrations = registrations;
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = tx.closed() => break,
                    result = changes.changed() => {
                        if result.is_err() { break; }
                    }
                }
                let [ipv4, ipv6] = match tokio::task::spawn_blocking(Self::read)
                    .await
                {
                    Ok(Ok(routes)) => routes,
                    Ok(Err(error)) => {
                        tracing::warn!(
                            "could not refresh Windows default routes: {error}"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        changes.mark_changed();
                        continue;
                    }
                    Err(_) => break,
                };
                tx.send_if_modified(|old| {
                    let next = Self::updated(Some(old), ipv4, ipv6);
                    if **old == next {
                        return false;
                    }
                    *old = Arc::new(next);
                    true
                });
            }
        });
        Ok(rx)
    }

    fn read() -> io::Result<[Option<OutboundInterface>; 2]> {
        let indices = [
            default_interface_index(AF_INET)?,
            default_interface_index(AF_INET6)?,
        ];
        let interfaces = NetworkInterface::show().map_err(io::Error::other)?;
        Ok(indices.map(|index| {
            index
                .and_then(|idx| interfaces.iter().find(|i| i.index == idx).cloned())
                .map(Into::into)
        }))
    }

    fn updated(
        previous: Option<&Self>,
        ipv4: Option<OutboundInterface>,
        ipv6: Option<OutboundInterface>,
    ) -> Self {
        let generations = previous.map_or([0; 2], |old| {
            let changed =
                |old: &Option<OutboundInterface>,
                 new: &Option<OutboundInterface>| {
                    old.as_ref().map(|i| i.index) != new.as_ref().map(|i| i.index)
                };
            [
                old.generations[0]
                    .wrapping_add(u64::from(changed(&old.ipv4, &ipv4))),
                old.generations[1]
                    .wrapping_add(u64::from(changed(&old.ipv6, &ipv6))),
            ]
        });
        Self {
            ipv4,
            ipv6,
            generations,
        }
    }

    pub(crate) fn interface(
        &self,
        family: socket2::Domain,
    ) -> std::io::Result<&OutboundInterface> {
        match family {
            socket2::Domain::IPV4 => self.ipv4.as_ref(),
            socket2::Domain::IPV6 => self.ipv6.as_ref(),
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        }
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NetworkUnreachable,
                "no Windows default outbound interface",
            )
        })
    }
}

fn default_interface_index(family: ADDRESS_FAMILY) -> io::Result<Option<u32>> {
    let mut table = std::ptr::null_mut();
    let result = unsafe { GetIpForwardTable2(family, &mut table) };
    if matches!(result, ERROR_NOT_FOUND | ERROR_NOT_SUPPORTED) {
        return Ok(None);
    }
    result.ok()?;
    let table = NonNull::new(table)
        .ok_or_else(|| io::Error::other("missing Windows routing table"))?
        .as_ptr();
    crate::defer! { unsafe { FreeMibTable(table.cast()); } };
    // The Windows API returns NumEntries rows in a variable-length table.
    let routes = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    };
    Ok(best_default_route(routes, |index| {
        let mut iface = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIpInterfaceEntry(&mut iface) }.is_err() || !iface.Connected {
            return None;
        }
        Some(iface.Metric)
    }))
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

    #[test]
    fn snapshots_track_each_family_independently() {
        use socket2::Domain;
        let iface = |index| {
            Some(OutboundInterface {
                index,
                ..Default::default()
            })
        };
        let first = DefaultRoutes::updated(None, iface(3), iface(7));
        let same = DefaultRoutes::updated(Some(&first), iface(3), iface(7));
        let moved = DefaultRoutes::updated(Some(&same), iface(5), iface(7));
        let offline = DefaultRoutes::updated(Some(&moved), iface(5), None);
        let restored = DefaultRoutes::updated(Some(&offline), iface(5), iface(7));
        assert_eq!(first.interface(Domain::IPV4).unwrap().index, 3);
        assert_eq!(first.interface(Domain::IPV6).unwrap().index, 7);
        assert_eq!(same.generations, first.generations);
        assert_eq!(moved.generations, [1, 0]);
        assert_eq!(offline.generations, [1, 1]);
        assert_eq!(
            offline.interface(Domain::IPV6).unwrap_err().kind(),
            std::io::ErrorKind::NetworkUnreachable
        );
        assert_eq!(restored.generations, [1, 2]);
    }

    #[cfg(feature = "tun")]
    #[tokio::test]
    #[ignore = "observes process-wide route subscriptions; run this test by itself"]
    async fn failed_component_setup_stops_route_monitor() {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let config = crate::Config::Str(
            "tun: {enable: true, auto-detect-interface: true}
dns: {enable: true, respect-rules: true, nameserver: [127.0.0.1]}
mmdb: missing.mmdb
mmdb-download-url: invalid-url"
                .into(),
        )
        .try_parse()
        .unwrap();
        let result =
            crate::create_components(cwd.path().into(), "cache.db", config, None)
                .await;
        assert!(
            matches!(result, Err(crate::Error::InvalidConfig(message)) if message.contains("mmdb download failed"))
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ROUTE_CHANGES.closed(),
        )
        .await
        .expect("failed setup left its Windows route monitor running");
    }

    #[tokio::test]
    async fn stopping_monitor_closes_subscriptions() {
        let stop = tokio_util::sync::CancellationToken::new();
        let mut rx = DefaultRoutes::watch(stop.clone()).unwrap();
        let sibling = rx.clone();
        assert_eq!(
            serde_json::to_value(super::super::OutboundBinding::FollowDefaultRoute(
                sibling
            ))
            .unwrap(),
            "follow-default-route"
        );
        stop.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while rx.changed().await.is_ok() {}
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "changes an interface metric; requires two IPv4 default routes with \
                manual interface metrics in an isolated Windows guest"]
    async fn interface_metric_change_updates_ipv4_subscribers() -> anyhow::Result<()>
    {
        fn powershell(command: &str) -> anyhow::Result<String> {
            let output = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("$ErrorActionPreference='Stop'; {command}"),
                ])
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            Ok(String::from_utf8(output.stdout)?.trim().to_owned())
        }
        let mut rx = DefaultRoutes::watch(Default::default())?;
        let sibling = rx.clone();
        let before = rx.borrow().clone();
        let first = before.ipv4.as_ref().unwrap().index;
        let selector = format!("-AddressFamily IPv4 -InterfaceIndex {first}");
        let old: u32 = powershell(&format!(
            "$iface=Get-NetIPInterface {selector}; if ($iface.AutomaticMetric -ne \
             'Disabled') {{ throw 'manual metric required' }}; \
             $iface.InterfaceMetric"
        ))?
        .parse()?;
        powershell(&format!(
            "Set-NetIPInterface {selector} -InterfaceMetric 9999"
        ))?;
        let restore = crate::common::defer::ScopeCall {
            c: Some(|| {
                powershell(&format!(
                    "Set-NetIPInterface {selector} -InterfaceMetric {old}"
                ))
                .unwrap();
            }),
        };
        let timeout = std::time::Duration::from_secs(15);
        drop(
            tokio::time::timeout(
                timeout,
                rx.wait_for(|r| r.ipv4.as_ref().is_some_and(|i| i.index != first)),
            )
            .await??,
        );
        let moved = sibling.borrow().clone();
        assert_ne!(moved.generations[0], before.generations[0]);
        assert_eq!(moved.generations[1], before.generations[1]);
        drop(restore);
        drop(
            tokio::time::timeout(
                timeout,
                rx.wait_for(|r| r.ipv4.as_ref().is_some_and(|i| i.index == first)),
            )
            .await??,
        );
        Ok(())
    }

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

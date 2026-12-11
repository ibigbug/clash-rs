//! IP Helper notifications for routes, IP interfaces and unicast addresses.

use std::{collections::HashMap, ffi::c_void, io, ptr::NonNull};

use tokio::sync::mpsc;
use windows::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, FreeMibTable, GetIpInterfaceEntry,
        GetIpInterfaceTable, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MibParameterNotification,
        NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_UNSPEC},
};

use crate::app::net::sys::{LinkEvent, LinkEventKind};

enum Change {
    Route(u32),
    Address(u32),
    Interface(ADDRESS_FAMILY, u32),
}

type Sender = mpsc::UnboundedSender<Change>;
type InterfaceKey = (u16, u32);
/// The parameters that can change which interface carries outbound traffic.
type InterfaceState = (bool, u32);

/// Route, IP interface and unicast address change notifications.
pub struct NotifySource {
    changes: mpsc::UnboundedReceiver<Change>,
    interfaces: HashMap<InterfaceKey, InterfaceState>,
    registrations: Vec<HANDLE>,
    /// Read by the callbacks until the registrations are cancelled.
    sender: NonNull<Sender>,
}

// SAFETY: `sender` is only read through shared references, and
// `UnboundedSender` is `Sync`.
unsafe impl Send for NotifySource {}

impl Drop for NotifySource {
    fn drop(&mut self) {
        // Cancelling waits for callbacks in progress.
        let mut cancelled = true;
        for handle in self.registrations.drain(..) {
            // SAFETY: the handle comes from a successful Notify* call and is
            // cancelled once.
            if let Err(e) = unsafe { CancelMibChangeNotify2(handle) }.ok() {
                tracing::warn!(
                    "failed to cancel a network change notification: {e}"
                );
                cancelled = false;
            }
        }
        // A callback still registered may read the sender: leak it then.
        if cancelled {
            // SAFETY: from `Box::leak` in `open`; no callback runs any more.
            drop(unsafe { Box::from_raw(self.sender.as_ptr()) });
        }
    }
}

/// # Safety
/// `context` must be null or point to a live `Sender`.
unsafe fn send(context: *const c_void, change: Change) {
    // SAFETY: the caller guarantees `context`.
    if let Some(sender) = unsafe { context.cast::<Sender>().as_ref() } {
        // The receiver is gone once the watch has stopped.
        let _ = sender.send(change);
    }
}

// Parameter notifications for addresses report routine updates, such as
// lifetimes refreshed by router advertisements or DHCP renewals.

/// Only default routes decide the outbound interface.
unsafe extern "system" fn route_changed(
    context: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the OS passes the registered context and a row or null.
    unsafe {
        if let Some(row) = row.as_ref()
            && row.DestinationPrefix.PrefixLength == 0
        {
            send(context, Change::Route(row.InterfaceIndex));
        }
    }
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the OS passes the registered context and a row or null.
    unsafe {
        if let Some(row) = row.as_ref() {
            send(context, Change::Interface(row.Family, row.InterfaceIndex));
        }
    }
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    typ: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the OS passes the registered context and a row or null.
    unsafe {
        if let Some(row) = row.as_ref()
            && typ != MibParameterNotification
        {
            send(context, Change::Address(row.InterfaceIndex));
        }
    }
}

fn interface_state(family: ADDRESS_FAMILY, index: u32) -> Option<InterfaceState> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: `row` names the interface to read and receives its entry.
    unsafe { GetIpInterfaceEntry(&mut row) }
        .is_ok()
        .then_some((row.Connected, row.Metric))
}

fn interface_states() -> io::Result<HashMap<InterfaceKey, InterfaceState>> {
    let mut table = std::ptr::null_mut();
    // SAFETY: on success `table` points to a table we free below.
    unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut table) }.ok()?;
    let Some(table) = NonNull::new(table) else {
        return Ok(HashMap::new());
    };
    let table = table.as_ptr();
    crate::defer! { unsafe { FreeMibTable(table.cast()); } };
    // SAFETY: the table holds NumEntries rows.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
            (*table).NumEntries as usize,
        )
    };
    Ok(rows
        .iter()
        .map(|row| {
            (
                (row.Family.0, row.InterfaceIndex),
                (row.Connected, row.Metric),
            )
        })
        .collect())
}

impl NotifySource {
    pub fn open() -> io::Result<Self> {
        let (sender, changes) = mpsc::unbounded_channel();
        // On an early return, dropping `source` cancels the registrations
        // made so far and then frees the sender.
        let mut source = Self {
            changes,
            interfaces: interface_states()?,
            registrations: Vec::with_capacity(3),
            sender: NonNull::from(Box::leak(Box::new(sender))),
        };
        let context: *const c_void = source.sender.as_ptr().cast_const().cast();
        let mut handle = HANDLE::default();
        // SAFETY: `context` stays valid until the registrations are
        // cancelled.
        unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_changed),
                context,
                false,
                &mut handle,
            )
            .ok()?;
            source.registrations.push(handle);
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                Some(context),
                false,
                &mut handle,
            )
            .ok()?;
            source.registrations.push(handle);
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_changed),
                Some(context),
                false,
                &mut handle,
            )
            .ok()?;
            source.registrations.push(handle);
        }
        Ok(source)
    }

    pub async fn next(&mut self) -> io::Result<LinkEvent> {
        loop {
            let change = self
                .changes
                .recv()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let (index, kind) = match change {
                Change::Route(index) => (index, LinkEventKind::Route),
                Change::Address(index) => (index, LinkEventKind::Address),
                Change::Interface(family, index) => {
                    if !self.interface_changed(family, index) {
                        continue;
                    }
                    (index, LinkEventKind::Link)
                }
            };
            return Ok(LinkEvent { index, kind });
        }
    }

    /// Whether the interface appeared, went away, or changed its link
    /// state or metric.
    fn interface_changed(&mut self, family: ADDRESS_FAMILY, index: u32) -> bool {
        let key = (family.0, index);
        let current = interface_state(family, index);
        let previous = match current {
            Some(state) => self.interfaces.insert(key, state),
            None => self.interfaces.remove(&key),
        };
        previous != current
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::Networking::WinSock::AF_INET;

    use super::*;

    #[tokio::test]
    async fn routine_interface_updates_are_ignored() {
        // The IPv4 loopback pseudo-interface.
        const LOOPBACK: u32 = 1;
        let mut source = NotifySource::open().unwrap();
        assert!(!source.interface_changed(AF_INET, LOOPBACK));
        source.interfaces.clear();
        assert!(source.interface_changed(AF_INET, LOOPBACK));
        assert!(!source.interface_changed(AF_INET, LOOPBACK));
    }

    #[tokio::test]
    async fn windows_notifications_register_and_cancel() {
        drop(NotifySource::open().unwrap());
    }

    #[tokio::test]
    #[ignore = "adds a default route; run as administrator in a disposable Windows \
                guest"]
    async fn windows_route_change_reports_the_interface() {
        fn powershell(command: &str) {
            let status = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!("$ErrorActionPreference='Stop'; {command}"),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "{command}");
        }
        // The IPv4 loopback pseudo-interface; its index differs between
        // installs.
        let output = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-NetRoute -DestinationPrefix 127.0.0.1/32 | Select-Object \
                 -First 1).ifIndex",
            ])
            .output()
            .unwrap();
        let loopback: u32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .expect("loopback interface index");
        let route = format!(
            "-DestinationPrefix 0.0.0.0/0 -InterfaceIndex {loopback} -RouteMetric \
             9999 -PolicyStore ActiveStore"
        );
        let expected = LinkEvent {
            index: loopback,
            kind: LinkEventKind::Route,
        };
        let mut source = NotifySource::open().unwrap();
        powershell(&format!("New-NetRoute {route} | Out-Null"));
        let seen = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let event = source.next().await.unwrap();
                if event == expected {
                    return;
                }
            }
        })
        .await;
        powershell(&format!("Remove-NetRoute {route} -Confirm:$false"));
        seen.expect("no route event for the loopback interface");
    }
}

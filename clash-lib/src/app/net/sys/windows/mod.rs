//! Windows: the IP Helper routing table and change notifications.

mod notify;
mod route_table;

use std::io;

use super::LinkEvent;
use crate::app::net::OutboundInterface;

#[cfg(feature = "tun")]
pub(crate) use route_table::ReceivingTun;
pub use route_table::default_interface;
use route_table::is_receiving_tun;

/// Our TUN adapters never carry outbound traffic.
pub fn carries_outbound(iface: &OutboundInterface) -> bool {
    !is_receiving_tun(iface.index)
}

/// IP Helper notifications, without those of our TUN adapters, including
/// the routes they install.
pub struct EventSource(notify::NotifySource);

impl EventSource {
    pub fn open() -> io::Result<Self> {
        notify::NotifySource::open().map(Self)
    }

    pub async fn next(&mut self) -> io::Result<LinkEvent> {
        loop {
            let event = self.0.next().await?;
            if !is_receiving_tun(event.index) {
                return Ok(event);
            }
        }
    }
}

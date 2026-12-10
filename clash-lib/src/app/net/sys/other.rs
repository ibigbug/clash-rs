//! Platforms whose routing table and network changes are not read yet.

use std::io;

use super::LinkEvent;
use crate::app::net::OutboundInterface;

pub fn default_interface() -> Option<OutboundInterface> {
    None
}

pub fn carries_outbound(_: &OutboundInterface) -> bool {
    true
}

pub fn route_interface(
    _: std::net::SocketAddr,
    _: socket2::Protocol,
    _: Option<u32>,
) -> io::Result<u32> {
    Err(io::ErrorKind::Unsupported.into())
}

/// No event source on this platform.
pub enum EventSource {}

impl EventSource {
    pub fn open() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub async fn next(&mut self) -> io::Result<LinkEvent> {
        match *self {}
    }
}

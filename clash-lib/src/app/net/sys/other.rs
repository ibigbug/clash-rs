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

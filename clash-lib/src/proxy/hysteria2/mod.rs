//! Wind-backed Hysteria 2 outbound and native Quinn inbound.

mod codec;
mod datagram;
mod salamander;
mod socket;
mod stream;
mod udp_hop;

pub mod inbound;
pub mod outbound;

// Re-export the outbound surface at the module root for existing call sites
// (e.g. `hysteria2::Handler`, `hysteria2::HystOption`).
pub use outbound::{Handler, HystOption, Obfs, SalamanderObfs};

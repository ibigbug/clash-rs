//! Moves UDP sends and 1-RTT packet protection off quinn's connection driver.
//!
//! quinn drives each connection from one task that builds, encrypts and sends
//! every packet, which caps a connection at one core. An offload socket
//! ([`sender`]) sends on a dedicated thread, and the crypto wrappers
//! ([`deferral`], [`crypto`]) leave 1-RTT encryption to that thread too, so
//! the driver only builds packets.
//!
//! The core is independent of the quinn version; each version gets its own
//! socket adapter and crypto wrappers: [`quinn011`] for quinn 0.11
//! (Hysteria2) and [`wind`] for the 0.12 fork Wind uses (TUIC).

mod crypto;
mod deferral;
pub mod quinn011;
mod sender;
#[cfg(feature = "tuic")]
pub mod wind;

pub use deferral::Deferral;

use std::io;

use crate::app::net::OutboundInterface;

/// Linux binds with `SO_BINDTODEVICE`.
#[cfg(any(target_os = "fuchsia", target_os = "linux"))]
pub(crate) fn must_bind_socket_on_interface(
    socket: &socket2::Socket,
    iface: &OutboundInterface,
    _: socket2::Domain,
) -> io::Result<()> {
    socket
        .bind_device(Some(iface.name.as_bytes()))
        .inspect_err(|e| {
            tracing::error!(
                "failed to bind socket to interface {}: {e}",
                iface.name
            );
        })
}

/// Android routes for us (`SO_BINDTODEVICE` needs CAP_NET_RAW). FreeBSD has
/// no equivalent: the TUN moves the whole process to a bypass FIB instead
/// (see `proxy/tun/routes/freebsd.rs`).
#[cfg(any(target_os = "android", target_os = "freebsd"))]
pub(crate) fn must_bind_socket_on_interface(
    _: &socket2::Socket,
    _: &OutboundInterface,
    _: socket2::Domain,
) -> io::Result<()> {
    Ok(())
}

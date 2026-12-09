use socket2::{Domain, Socket, Type};
use std::{io, os::windows::io::AsRawSocket};
use windows::Win32::Networking::WinSock::{
    IP_MULTICAST_IF, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_MULTICAST_IF,
    IPV6_UNICAST_IF, SOCKET, setsockopt,
};

use crate::{app::net::OutboundInterface, common::errors::new_io_error};
use tracing::error;
use windows::Win32::Foundation::GetLastError;

pub(crate) fn must_bind_socket_on_interface(
    socket: &Socket,
    iface: &OutboundInterface,
    family: Domain,
) -> io::Result<()> {
    bind_family(socket, family, iface.index)?;
    if family == Domain::IPV6
        && !socket.only_v6()?
        && let Err(x) = bind_family(socket, Domain::IPV4, iface.index)
    {
        tracing::warn!(
            "try bind dualstack socket on interface failed, it's ipv6 only:{x}"
        );
    }
    Ok(())
}

fn bind_family(socket: &Socket, family: Domain, idx: u32) -> io::Result<()> {
    let handle = SOCKET(socket.as_raw_socket() as usize);
    let udp = socket.r#type()? == Type::DGRAM;
    // Winsock expects IPv4 indices in network byte order and IPv6 indices in
    // host byte order.
    let (level, unicast, multicast, index) = match family {
        Domain::IPV4 => (
            IPPROTO_IP,
            IP_UNICAST_IF,
            IP_MULTICAST_IF,
            idx.to_be_bytes(),
        ),
        Domain::IPV6 => (
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            IPV6_MULTICAST_IF,
            idx.to_ne_bytes(),
        ),
        _ => return Err(io::Error::other("unsupported socket family")),
    };
    let bind = |option| {
        let rc = unsafe { setsockopt(handle, level.0, option, Some(&index)) };
        if rc != 0 {
            let err = unsafe { GetLastError().to_hresult().message() };
            error!("bind socket to interface failed: {err}, errno: {rc}");
            return Err(new_io_error(err));
        }
        Ok(())
    };
    bind(unicast)?;
    if udp {
        bind(multicast)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use network_interface::{NetworkInterface, NetworkInterfaceConfig};
    use std::net::Ipv6Addr;

    #[test]
    #[tracing_test::traced_test]
    fn bind_ipv6_socket_to_interface() -> anyhow::Result<()> {
        let iface: OutboundInterface = NetworkInterface::show()?
            .into_iter()
            .find(|iface| {
                iface
                    .addr
                    .iter()
                    .any(|addr| addr.ip() == Ipv6Addr::LOCALHOST)
            })
            .expect("IPv6 loopback interface")
            .into();
        for only_v6 in [true, false] {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
            socket.set_only_v6(only_v6)?;
            must_bind_socket_on_interface(&socket, &iface, Domain::IPV6)?;
            assert_eq!(socket.multicast_if_v6()?, iface.index);
            if !only_v6 {
                let bound = socket.multicast_if_v4()?;
                socket.set_multicast_if_v4(&iface.index.into())?;
                assert_eq!(bound, socket.multicast_if_v4()?);
            }
        }
        assert!(!logs_contain("bind socket to interface failed"));
        Ok(())
    }
}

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
        && let Err(error) = bind_family(socket, Domain::IPV4, iface.index)
    {
        tracing::warn!(
            "could not bind the IPv4 side of the explicit interface: {error}"
        );
    }
    Ok(())
}

pub(crate) fn bind_default_routes(
    socket: &Socket,
    routes: &crate::app::net::DefaultRoutes,
    family: Domain,
) -> io::Result<()> {
    bind_family(socket, family, routes.interface(family)?.index)?;
    if family == Domain::IPV6 && !socket.only_v6()? {
        if let Some(v4) = &routes.ipv4 {
            bind_family(socket, Domain::IPV4, v4.index)?;
        } else {
            socket.set_only_v6(true)?;
        }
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
    use windows::{Win32::Networking::WinSock::getsockopt, core::PSTR};

    fn interface_index(socket: &Socket, level: i32, option: i32) -> io::Result<u32> {
        let mut bytes = [0; 4];
        let mut len = 4;
        let rc = unsafe {
            getsockopt(
                SOCKET(socket.as_raw_socket() as usize),
                level,
                option,
                PSTR(bytes.as_mut_ptr()),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(len, 4);
        // Winsock reads the unicast interface index back in host byte order.
        Ok(u32::from_ne_bytes(bytes))
    }

    fn system_routes() -> io::Result<[Option<u32>; 2]> {
        let script = r#"
            $ErrorActionPreference = 'Stop'
            $up = Get-NetIPInterface | Where-Object ConnectionState -eq Connected
            $routes = Get-NetRoute -PolicyStore ActiveStore
            function DefaultIndex($prefix, $family) {
                $ids = @($up | Where-Object AddressFamily -eq $family).InterfaceIndex
                ($routes | Where-Object { $_.DestinationPrefix -eq $prefix -and $_.InterfaceIndex -in $ids } |
                    Sort-Object @{Expression={ [long]$_.RouteMetric + $_.InterfaceMetric }},InterfaceIndex |
                    Select-Object -First 1).InterfaceIndex
            }
            ConvertTo-Json -Compress -InputObject @((DefaultIndex '0.0.0.0/0' 'IPv4'),(DefaultIndex '::/0' 'IPv6'))
        "#;
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    #[tokio::test]
    async fn windows_default_routes_bind_each_socket_family() -> anyhow::Result<()> {
        for _ in 0..3 {
            let routes = system_routes()?;
            let result = check_socket_bindings(routes);
            if system_routes()? == routes {
                return result;
            }
        }
        eprintln!("default routes kept changing during the binding check");
        Ok(())
    }

    fn check_socket_bindings([v4, v6]: [Option<u32>; 2]) -> anyhow::Result<()> {
        let rx = crate::app::net::DefaultRoutes::watch(Default::default())?;
        let routes = rx.borrow().clone();
        let auto = crate::app::net::OutboundBinding::FollowDefaultRoute(rx);
        for (domain, expected, level, option) in [
            (Domain::IPV4, v4, IPPROTO_IP.0, IP_UNICAST_IF),
            (Domain::IPV6, v6, IPPROTO_IPV6.0, IPV6_UNICAST_IF),
        ] {
            let socket = Socket::new(domain, Type::STREAM, None)?;
            let bound = bind_default_routes(&socket, &routes, domain);
            if let Some(index) = expected {
                bound?;
                anyhow::ensure!(
                    interface_index(&socket, level, option)? == index,
                    "unexpected interface for {domain:?}"
                );
            } else {
                anyhow::ensure!(
                    matches!(bound, Err(e) if e.kind() == io::ErrorKind::NetworkUnreachable),
                    "expected missing {domain:?} route"
                );
            }
        }
        let socket =
            crate::proxy::utils::new_dual_stack_udp_socket(Some(&auto), None);
        if v4.is_none() && v6.is_none() {
            anyhow::ensure!(
                matches!(socket, Err(e) if e.kind() == io::ErrorKind::NetworkUnreachable),
                "expected missing UDP route"
            );
            return Ok(());
        }
        let socket: Socket = socket?.into_std()?.into();
        if let Some(index) = v4 {
            anyhow::ensure!(
                interface_index(&socket, IPPROTO_IP.0, IP_UNICAST_IF)? == index,
                "unexpected UDP interface for IP"
            );
        }
        if let Some(index) = v6 {
            anyhow::ensure!(
                interface_index(&socket, IPPROTO_IPV6.0, IPV6_UNICAST_IF)? == index,
                "unexpected UDP interface for IPV6"
            );
            anyhow::ensure!(
                socket.only_v6()? == v4.is_none(),
                "unexpected IPv6-only setting"
            );
        }
        Ok(())
    }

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

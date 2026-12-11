use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    thread,
    time::{Duration, Instant},
};

#[cfg(windows)]
mod strict_route_peer;
mod tcp;

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const PAYLOAD: &[u8] = b"wintun-guest-udp-echo";

fn main() -> io::Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    #[cfg(windows)]
    if mode == "strict-route-peer" {
        return strict_route_peer::serve();
    }
    const MTU: u16 = 1500;
    let builder = tun_rs::DeviceBuilder::new().mtu(MTU);
    #[cfg(windows)]
    let builder = {
        let builder = builder.name("TunRsEmbedQA").ipv4(LOCAL, 24, None);
        match mode.as_str() {
            "external" => {
                let dll = std::env::current_exe()?.with_file_name("wintun.dll");
                builder.wintun_file(dll.to_string_lossy().into_owned())
            }
            "embedded" => builder,
            _ => return Err(io::Error::other("expected external or embedded")),
        }
    };
    #[cfg(target_os = "macos")]
    let builder = {
        if mode != "utun" {
            return Err(io::Error::other("expected utun"));
        }
        builder.ipv4(LOCAL, 32, Some(PEER))
    };
    println!("opening adapter ({mode})");
    let device = builder.build_sync()?;
    #[cfg(target_os = "macos")]
    device.set_nonblocking(true)?;
    let name = device.name()?;
    let mtu = device.mtu()?;
    println!("opened {name} mtu={mtu}");
    #[cfg(windows)]
    let expected_name = name == "TunRsEmbedQA";
    #[cfg(target_os = "macos")]
    let expected_name = name.strip_prefix("utun").is_some_and(|index| {
        !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
    });
    if !expected_name || mtu != MTU {
        return Err(io::Error::other(format!(
            "unexpected TUN adapter {name} mtu={mtu}"
        )));
    }
    test_udp(&device)?;
    tcp::test(&device)?;
    println!("tun-echo: ok");
    Ok(())
}

fn read_packet(device: &tun_rs::SyncDevice, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(windows)]
    {
        device.try_recv(buf)
    }
    #[cfg(target_os = "macos")]
    {
        device.recv(buf)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    compile_error!("build this guest probe for Windows or macOS");
}

fn test_udp(device: &tun_rs::SyncDevice) -> io::Result<()> {
    let bind_start = Instant::now();
    let socket = loop {
        match UdpSocket::bind((LOCAL, 0)) {
            Ok(socket) => break socket,
            Err(_) if bind_start.elapsed() < Duration::from_secs(7) => {
                thread::sleep(Duration::from_millis(200));
            }
            Err(err) => return Err(err),
        }
    };
    let peer = SocketAddrV4::new(PEER, 41414);
    socket.connect(peer)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let port = socket.local_addr()?.port().to_be_bytes();
    let mut packet = [0u8; 2048];
    for _ in 0..5 {
        socket.send(PAYLOAD)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            let n = match read_packet(device, &mut packet) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(e) => return Err(e),
            };
            if n < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
                continue;
            }
            let header = usize::from(packet[0] & 15) * 4;
            if header < 20
                || n != header + 8 + PAYLOAD.len()
                || packet[12..16] != LOCAL.octets()
                || packet[16..20] != PEER.octets()
                || packet[header..header + 2] != port
                || packet[header + 2..header + 4] != peer.port().to_be_bytes()
                || &packet[header + 8..n] != PAYLOAD
            {
                continue;
            }
            println!(
                "read outbound UDP payload ({} bytes) from TUN",
                PAYLOAD.len()
            );
            // Reversing both endpoints preserves the IPv4 and UDP checksum
            // sums.
            packet[12..16].copy_from_slice(&PEER.octets());
            packet[16..20].copy_from_slice(&LOCAL.octets());
            packet[header..header + 2].copy_from_slice(&peer.port().to_be_bytes());
            packet[header + 2..header + 4].copy_from_slice(&port);
            if device.send(&packet[..n])? != n {
                return Err(io::Error::other("incomplete TUN packet write"));
            }
            let mut reply = [0; 128];
            if let Ok(len) = socket.recv(&mut reply)
                && &reply[..len] == PAYLOAD
            {
                println!("UDP echo received from {peer} ({} bytes)", len);
                return Ok(());
            }
            break;
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "guest UDP echo"))
}

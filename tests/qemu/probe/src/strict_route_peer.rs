use std::io;

pub fn serve() -> io::Result<()> {
    let device = tun_rs::DeviceBuilder::new()
        .name("StrictRoutePeerQA")
        .mtu(1500)
        .ipv4("10.77.31.1", 24, None)
        .ipv6("fd77:31::1", 64)
        .ipv6("2001:db8:7550::1", 64)
        .ipv6("2001:db8:7551::1", 64)
        .build_sync()?;
    println!("peer ready");
    let mut packet = [0; 1500];
    loop {
        let size = device.recv(&mut packet)?;
        if reply_to_probe(&mut packet[..size])
            && device.send(&packet[..size])? != size
        {
            return Err(io::Error::other("incomplete peer packet write"));
        }
    }
}

fn reply_to_probe(packet: &mut [u8]) -> bool {
    let (udp_start, source, destination, address_size) =
        match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 && packet[9] == 17 => {
                (usize::from(packet[0] & 15) * 4, 12, 16, 4)
            }
            Some(6) if packet.len() >= 40 && packet[6] == 17 => (40, 8, 24, 16),
            _ => return false,
        };
    let Some(udp) = packet.get(udp_start..) else {
        return false;
    };
    if udp.len() != 8 + b"strict-route-probe".len()
        || !matches!(u16::from_be_bytes([udp[2], udp[3]]), 53 | 41416)
        || &udp[8..] != b"strict-route-probe"
    {
        return false;
    }
    // Swapping the addresses and ports keeps the IP and UDP checksum sums.
    for i in 0..address_size {
        packet.swap(source + i, destination + i);
    }
    packet.swap(udp_start, udp_start + 2);
    packet.swap(udp_start + 1, udp_start + 3);
    true
}

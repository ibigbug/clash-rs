use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddrV4, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer};
use smoltcp::time::Instant as StackInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tun_rs::SyncDevice;

use super::PEER;

const PORT: u16 = 41415;
const SIZE: usize = 8192;

// Each poll consumes at most one packet from Wintun and queues the peer's replies.
#[derive(Default)]
struct Wire<'a> {
    incoming: Option<&'a [u8]>,
    outgoing: Vec<Vec<u8>>,
}

struct Incoming<'a>(&'a [u8]);
struct Outgoing<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Incoming<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Wire<'_> {
    type RxToken<'a>
        = Incoming<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Outgoing<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: StackInstant) -> Option<(Incoming<'_>, Outgoing<'_>)> {
        Some((
            Incoming(self.incoming.take()?),
            Outgoing(&mut self.outgoing),
        ))
    }

    fn transmit(&mut self, _: StackInstant) -> Option<Outgoing<'_>> {
        Some(Outgoing(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

fn client(payload: &[u8]) -> io::Result<()> {
    let peer = SocketAddrV4::new(PEER, PORT);
    let timeout = Duration::from_secs(15);
    let mut stream = TcpStream::connect_timeout(&peer.into(), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    println!("TCP connected from {} to {peer}", stream.local_addr()?);
    stream.write_all(payload)?;
    stream.shutdown(Shutdown::Write)?;
    let mut echo = [0; SIZE];
    stream.read_exact(&mut echo)?;
    if echo != payload || stream.read(&mut [0])? != 0 {
        return Err(io::Error::other("TCP echo content or EOF mismatch"));
    }
    println!("TCP echo verified from {peer} ({SIZE} bytes), EOF received");
    Ok(())
}

pub(super) fn test(device: &SyncDevice) -> io::Result<()> {
    let start = Instant::now();
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut Wire::default(),
        StackInstant::ZERO,
    );
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(PEER.into(), 24)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let mut socket = Socket::new(
        SocketBuffer::new(vec![0; SIZE * 2]),
        SocketBuffer::new(vec![0; SIZE * 2]),
    );
    socket.listen(PORT).map_err(io::Error::other)?;
    let handle = sockets.add(socket);
    let payload: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    thread::scope(|scope| {
        let client = scope.spawn(|| client(&payload));
        let mut received = Vec::with_capacity(SIZE);
        let mut echoed = false;
        let mut frame = [0; 65535];
        while !client.is_finished() {
            if start.elapsed() > Duration::from_secs(40) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP peer"));
            }
            let incoming = match super::read_packet(device, &mut frame) {
                Ok(len) => Some(&frame[..len]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => None,
                Err(err) => return Err(err),
            };
            let mut wire = Wire {
                incoming,
                outgoing: vec![],
            };
            let now = StackInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now, &mut wire, &mut sockets);
            for packet in wire.outgoing {
                if device.send(&packet)? != packet.len() {
                    return Err(io::Error::other("short TCP packet write to Wintun"));
                }
            }
            let socket = sockets.get_mut::<Socket>(handle);
            if socket.can_recv() {
                socket
                    .recv(|bytes| {
                        received.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .map_err(io::Error::other)?;
            }
            if !echoed && socket.can_send() && !socket.may_recv() {
                if received != payload
                    || socket.send_slice(&received).map_err(io::Error::other)? != SIZE
                {
                    return Err(io::Error::other(
                        "TCP peer payload mismatch or incomplete send",
                    ));
                }
                let interface = if cfg!(windows) { "Wintun" } else { "utun" };
                println!("TCP peer verified {SIZE} bytes from {interface} and received client FIN");
                socket.close();
                echoed = true;
            }
            if incoming.is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        client
            .join()
            .map_err(|_| io::Error::other("TCP client panicked"))??;
        if !echoed {
            return Err(io::Error::other("TCP peer did not echo the request"));
        }
        Ok(())
    })
}

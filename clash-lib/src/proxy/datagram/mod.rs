use crate::session::SocksAddr;
use std::fmt::{Debug, Display, Formatter};

mod channel;
mod framed;
mod packet;
mod stream_send;

pub(crate) use channel::ChannelDatagram;
#[cfg(test)]
pub(crate) use framed::tests::SplitStream;
pub(crate) use framed::{EmptyPacket, FramedDatagram, LengthPacketCodec};
pub(crate) use packet::{PacketDatagram, PacketIo, check_sent};
pub(crate) use stream_send::StreamSendState;

#[derive(Clone)]
pub struct UdpPacket {
    pub data: Vec<u8>,
    pub src_addr: SocksAddr,
    /// Logical destination for this packet. For fake-IP setups the dispatcher
    /// rewrites this to the resolved domain before forwarding, so proxy
    /// outbounds always see the intended domain rather than a fake-IP.
    pub dst_addr: SocksAddr,
    /// Authenticated user name from SS2022 EIH, propagated to the dispatcher
    /// session for per-user traffic attribution. `None` for all other
    /// protocols.
    pub inbound_user: Option<String>,
}

impl Default for UdpPacket {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            src_addr: SocksAddr::any_ipv4(),
            dst_addr: SocksAddr::any_ipv4(),
            inbound_user: None,
        }
    }
}

impl Debug for UdpPacket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpPacket")
            .field("src_addr", &self.src_addr)
            .field("dst_addr", &self.dst_addr)
            .finish()
    }
}

impl Display for UdpPacket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "UDP Packet from {} to {} with {} bytes",
            self.src_addr,
            self.dst_addr,
            self.data.len()
        )
    }
}

impl UdpPacket {
    pub fn new(data: Vec<u8>, src_addr: SocksAddr, dst_addr: SocksAddr) -> Self {
        Self {
            data,
            src_addr,
            dst_addr,
            inbound_user: None,
        }
    }
}

/// Marks an error from a `Sink<UdpPacket>` after which the sink will never
/// accept another packet, so the caller should end the session instead of
/// retrying (and logging) every later packet. Errors without this marker
/// may be transient (e.g. one unreachable destination on a UDP socket).
#[derive(Debug)]
pub(crate) struct SinkClosed(String);

impl Display for SinkClosed {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SinkClosed {}

pub(crate) fn sink_closed(
    kind: std::io::ErrorKind,
    msg: impl Into<String>,
) -> std::io::Error {
    std::io::Error::new(kind, SinkClosed(msg.into()))
}

/// Whether `e` reports a sink that can never send again (see [`SinkClosed`]).
pub(crate) fn is_sink_closed(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<SinkClosed>())
}

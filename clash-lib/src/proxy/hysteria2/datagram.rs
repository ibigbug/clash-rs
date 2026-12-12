use std::sync::Arc;

use crate::{
    proxy::datagram::{ChannelDatagram, UdpPacket},
    session::SocksAddr,
};

use super::{
    codec::{Defragger, HysUdpPacket},
    outbound::HysteriaConnection,
};

pub struct UdpSession {
    pub incoming: tokio::sync::mpsc::Sender<UdpPacket>,
    pub local_addr: SocksAddr,
    pub defragger: Defragger,
}

impl UdpSession {
    pub fn feed(&mut self, pkt: HysUdpPacket) -> Option<HysUdpPacket> {
        self.defragger.feed(pkt)
    }
}

pub type HysteriaDatagramOutbound = ChannelDatagram;

pub async fn new_datagram(
    session_id: u32,
    conn: Arc<HysteriaConnection>,
    local_addr: SocksAddr,
) -> HysteriaDatagramOutbound {
    tracing::trace!(
        "hysteria2 new datagram: session_id={}, local_addr={:?}",
        session_id,
        local_addr
    );

    let (send_tx, mut send_rx) = tokio::sync::mpsc::channel::<UdpPacket>(32);
    // Filled with try_send by the connection reader, which can deliver a
    // whole coop budget (128 datagrams) before the consumer runs.
    let (recv_tx, recv_rx) = tokio::sync::mpsc::channel::<UdpPacket>(256);
    let udp_sessions = conn.udp_sessions.clone();
    udp_sessions.lock().await.insert(
        session_id,
        UdpSession {
            incoming: recv_tx,
            local_addr,
            defragger: Defragger::default(),
        },
    );

    tokio::spawn(async move {
        let mut next_pkt_id: u16 = 0;
        while let Some(next_send) = send_rx.recv().await {
            let pkt_id = next_pkt_id;
            next_pkt_id = next_pkt_id.wrapping_add(1);
            if let Err(e) = conn.send_packet(
                next_send.data.into(),
                next_send.dst_addr,
                session_id,
                pkt_id,
            ) {
                if is_per_packet_error(&e) {
                    tracing::debug!(
                        "hysteria2 dropped udp packet {pkt_id} in session \
                         [{session_id:#06x}]: {e}"
                    );
                    continue;
                }
                tracing::warn!(
                    "hysteria2 udp session [{session_id:#06x}] failed: {e}"
                );
                break;
            }
        }
        tracing::info!("[udp] [dissociate] closing UDP session [{session_id:#06x}]");
        let entry = udp_sessions.lock().await.remove(&session_id);
        debug_assert!(entry.is_some());
    });

    ChannelDatagram::new(send_tx, recv_rx)
}

fn is_per_packet_error(e: &std::io::Error) -> bool {
    matches!(
        e.get_ref()
            .and_then(|e| e.downcast_ref::<quinn::SendDatagramError>()),
        Some(quinn::SendDatagramError::TooLarge)
    )
}

#[cfg(test)]
mod tests {
    use super::is_per_packet_error;
    use quinn::SendDatagramError;

    #[test]
    fn only_too_large_is_per_packet() {
        assert!(is_per_packet_error(&std::io::Error::other(
            SendDatagramError::TooLarge
        )));
        assert!(!is_per_packet_error(&std::io::Error::other(
            SendDatagramError::Disabled
        )));
        assert!(!is_per_packet_error(&std::io::Error::other("mtu not set")));
    }
}

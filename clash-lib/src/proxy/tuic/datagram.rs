//! Adapter between Clash UDP packets and a Wind TUIC UDP stream.

use std::sync::Arc;

use tracing::debug;
use wind_core::{
    AppContext, FlowContext, Outbound,
    hooks::Protocol,
    rule::NetworkType,
    udp::{UdpPacket as WindUdpPacket, UdpStream as WindUdpStream},
};
use wind_tuic::quinn::outbound::TuicOutbound;

use crate::{
    proxy::{channel_datagram::ChannelDatagram, wind::udp_reply},
    session::{Session, SocksAddr},
};

/// Clash-side handle for one Wind-owned TUIC UDP association.
pub(super) fn new_datagram(
    outbound: Arc<TuicOutbound>,
    ctx: Arc<AppContext>,
    sess: &Session,
) -> ChannelDatagram<WindUdpPacket, WindUdpPacket> {
    let (send_tx, send_rx) = tokio::sync::mpsc::channel(32);
    let (recv_tx, recv_rx) = tokio::sync::mpsc::channel(32);
    let stream = WindUdpStream {
        tx: recv_tx,
        rx: send_rx,
    };
    let flow = FlowContext {
        target: sess.destination.clone().into(),
        network: NetworkType::Udp,
        source: Some(sess.source),
        inbound_tag: "tuic".into(),
        protocol: Protocol::Tuic,
        user: None,
        inbound_port: None,
        inbound_type: None,
    };

    ctx.tasks.spawn(async move {
        if let Err(err) = outbound.handle_udp(flow, stream).await {
            debug!("TUIC UDP session ended: {err}");
        }
    });

    let local_addr: SocksAddr = sess.source.into();
    ChannelDatagram::with_codec(
        send_tx,
        recv_rx,
        |packet| Ok(packet.into()),
        move |packet| Some(udp_reply(packet, local_addr.clone())),
    )
}

use crate::{
    Dispatcher,
    app::net::SocketMark,
    common::auth::ThreadSafeAuthenticator,
    proxy::utils::{ToCanonical, try_create_dualstack_tcplistener},
    session::{Network, Session},
};

use super::{http, inbound::InboundHandlerTrait, socks, utils::apply_tcp_options};
use crate::common::errors::new_io_error;
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// How long a new mixed-port connection may stay silent before we give up
/// trying to tell SOCKS5 from HTTP.
const PROTOCOL_SNIFF_TIMEOUT: Duration = Duration::from_secs(30);
/// Cap on connections still waiting for their first byte, so silent
/// connections can't pile up and exhaust file descriptors.
const MAX_PENDING_SNIFFS: usize = 1024;
use tracing::{debug, info, warn};

pub struct MixedInbound {
    addr: SocketAddr,
    allow_lan: bool,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
}

impl Drop for MixedInbound {
    fn drop(&mut self) {
        info!("MixedPort inbound listener on {} stopped", self.addr);
    }
}

impl MixedInbound {
    pub fn new(
        addr: SocketAddr,
        allow_lan: bool,
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        fw_mark: Option<SocketMark>,
    ) -> Self {
        Self {
            addr,
            allow_lan,
            dispatcher,
            authenticator,
            fw_mark,
        }
    }
}

#[async_trait]
impl InboundHandlerTrait for MixedInbound {
    fn handle_tcp(&self) -> bool {
        true
    }

    fn handle_udp(&self) -> bool {
        false
    }

    async fn listen_tcp(&self) -> std::io::Result<()> {
        let listener = try_create_dualstack_tcplistener(self.addr)?;
        let sniff_slots = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_SNIFFS));

        loop {
            let (socket, _) = match listener.accept().await {
                Ok(s) => s,
                Err(e) => {
                    warn!("failed to accept socket on {}: {:?}", self.addr, e);
                    // Back off so a persistent error such as EMFILE does not
                    // spin the accept loop at 100% CPU.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let src_addr = match socket.peer_addr() {
                Ok(a) => a.to_canonical(),
                Err(e) => {
                    warn!("failed to get peer address: {:?}", e);
                    continue;
                }
            };
            if !self.allow_lan {
                let local_ip = match socket.local_addr() {
                    Ok(a) => a.ip().to_canonical(),
                    Err(e) => {
                        warn!("mixed local_addr failed: {e}");
                        continue;
                    }
                };
                if src_addr.ip() != local_ip {
                    warn!("Connection from {} is not allowed", src_addr);
                    continue;
                }
            }
            if let Err(e) = apply_tcp_options(&socket) {
                warn!("mixed apply_tcp_options failed: {e}");
                continue;
            }

            let Ok(sniff_permit) = sniff_slots.clone().try_acquire_owned() else {
                warn!(
                    "mixed listener {}: too many connections waiting to send data, \
                     dropping {}",
                    self.addr, src_addr
                );
                continue;
            };

            let dispatcher = self.dispatcher.clone();
            let authenticator = self.authenticator.clone();
            let fw_mark = self.fw_mark;
            let listen_addr = self.addr;

            // Sniff the protocol inside the per-connection task: a client
            // that connects and sends nothing must not stall the accept loop
            // for everyone else.
            tokio::spawn(async move {
                let mut p = [0; 1];
                let n = match tokio::time::timeout(
                    PROTOCOL_SNIFF_TIMEOUT,
                    socket.peek(&mut p),
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        warn!(
                            "failed to peek socket on mixed listener {}: {:?}",
                            listen_addr, e
                        );
                        return;
                    }
                    Err(_) => {
                        // Idle preconnects and port scanners hit this
                        // routinely, so keep it out of the warn log.
                        debug!(
                            "mixed listener {}: no data from {} within {:?}",
                            listen_addr, src_addr, PROTOCOL_SNIFF_TIMEOUT
                        );
                        return;
                    }
                };
                drop(sniff_permit);
                if n != 1 {
                    warn!("failed to peek socket on mixed listener {}", listen_addr);
                    return;
                }

                match p[0] {
                    socks::SOCKS5_VERSION => {
                        let mut sess = Session {
                            network: Network::Tcp,
                            source: src_addr,
                            so_mark: fw_mark,
                            ..Default::default()
                        };
                        let _ = socks::inbound::handle_tcp(
                            &mut sess,
                            socket,
                            dispatcher,
                            authenticator,
                        )
                        .await;
                    }
                    _ => {
                        http::handle_http(
                            TokioIo::new(Box::new(socket) as _),
                            src_addr,
                            dispatcher,
                            authenticator,
                            fw_mark,
                        )
                        .await;
                    }
                }
            });
        }
    }

    async fn listen_udp(&self) -> std::io::Result<()> {
        Err(new_io_error("UDP is not supported"))
    }
}

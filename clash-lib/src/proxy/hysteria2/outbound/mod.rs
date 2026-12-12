use super::{
    codec::{self, Fragments, Hy2TcpCodec},
    congestion::{Burtal, DynCongestion, DynController},
    datagram::{HysteriaDatagramOutbound, UdpSession},
    stream::HystStream,
};
use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedDatagramWrapper,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, PerBinding},
    },
    common::{
        singleflight::SingleFlight,
        tls::{DefaultTlsVerifier, build_tls_client_config},
    },
    proxy::{
        ConnectorType, DialWithConnector, OutboundHandler, OutboundType,
        PlainProxyAPIResponse,
        converters::hysteria2::PortGenerator,
        datagram::UdpPacket,
        quic_offload::{
            Deferral,
            quinn011::{DeferredClientConfig, OffloadSocket},
        },
        utils::new_udp_socket,
    },
    session::{Session, SocksAddr},
};
use anyhow::anyhow;
use bytes::{Bytes, BytesMut};
use erased_serde::Serialize as ErasedSerialize;
use futures::{SinkExt, StreamExt};
use h3::client::SendRequest;
use h3_quinn::{Connection as H3QuinnConnection, OpenStreams};

type H3ClientConnection = h3::client::Connection<H3QuinnConnection, Bytes>;
type H3ClientGuard = (H3ClientConnection, SendRequest<OpenStreams, Bytes>);
use quinn::{
    ClientConfig, Connection, TokioRuntime, crypto::rustls::QuicClientConfig,
};
use quinn_proto::TransportConfig;
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    net::SocketAddr,
    num::ParseIntError,
    path::PathBuf,
    str::FromStr,
    sync::{Arc, RwLock, atomic::AtomicU32},
};
use tokio::sync::{Mutex, mpsc::error::TrySendError};
use tracing::{debug, warn};

#[derive(Clone)]
pub struct SalamanderObfs {
    pub key: Vec<u8>,
}

#[derive(Clone)]
pub enum Obfs {
    Salamander(SalamanderObfs),
}

#[derive(Clone)]
pub struct HystOption {
    pub name: String,
    pub addr: SocksAddr,
    pub ports: Option<PortGenerator>,
    pub sni: Option<String>,
    pub passwd: String,
    pub obfs: Option<Obfs>,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub hop_interval: Option<std::time::Duration>,
    #[allow(dead_code)]
    /// Bytes per second.
    pub up_down: (Option<u64>, Option<u64>),
    pub fingerprint: Option<String>,
    pub ca: Option<PathBuf>,
    pub udp_mtu: Option<u32>,
    pub disable_mtu_discovery: bool,
    #[allow(dead_code)]
    pub ca_str: Option<String>,
    #[allow(dead_code)]
    pub cwnd: Option<u64>,
    /// File path or inline PEM client certificate for mTLS.
    pub tls_cert: Option<String>,
    /// File path or inline PEM client private key for mTLS.
    pub tls_key: Option<String>,
}

#[derive(Debug)]
enum CcRx {
    Auto,
    Fixed(#[allow(dead_code)] u64),
}

impl FromStr for CcRx {
    type Err = ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("auto") {
            Ok(Self::Auto)
        } else {
            let n = s.parse::<u64>()?;
            Ok(Self::Fixed(n))
        }
    }
}

pub struct Handler {
    opts: HystOption,
    ep_config: quinn::EndpointConfig,
    // Each connection wraps these in its own deferred-crypto client config.
    quic_config: Arc<QuicClientConfig>,
    transport: Arc<TransportConfig>,
    /// The connection and the interface it was made through.
    conn: std::sync::Mutex<PerBinding<Arc<HysteriaConnection>>>,
    /// The dial in flight for each binding, shared by its callers.
    dials: SingleFlight<BindingKey, Result<Arc<HysteriaConnection>, String>>,
    next_session_id: AtomicU32,
    // a send request guard to keep the connection alive
    guard: Mutex<Option<H3ClientGuard>>,
    // support udp is decided by server
    support_udp: RwLock<bool>,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HystClient").finish()
    }
}

impl Handler {
    const DEFAULT_MAX_IDLE_TIMEOUT: std::time::Duration =
        std::time::Duration::from_secs(300);

    pub fn new(opts: HystOption) -> std::io::Result<Self> {
        if opts.ca.is_some() {
            warn!("hysteria2 does not support ca yet");
        }
        let verify = Arc::new(DefaultTlsVerifier::new(
            opts.fingerprint.clone(),
            opts.skip_cert_verify,
        ));
        let mut tls_config = build_tls_client_config(
            verify,
            opts.tls_cert.as_deref(),
            opts.tls_key.as_deref(),
        )
        .map_err(|e| std::io::Error::new(e.kind(), format!("hysteria2 TLS: {e}")))?;

        // should set alpn_protocol `h3` default
        tls_config.alpn_protocols = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|x| x.as_bytes().to_vec()).collect()
        };

        let mut transport = TransportConfig::default();
        if opts.disable_mtu_discovery {
            tracing::debug!("disable mtu discovery");
            transport.mtu_discovery_config(None);
        }
        transport.congestion_controller_factory(Arc::new(DynCongestion));
        transport.max_idle_timeout(Some(
            Self::DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap(),
        ));
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
        // quinn's defaults (1.25 MB per stream) cap one stream at ~200 Mbit/s
        // at 50 ms RTT; match quic-go's larger windows.
        transport.stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(20 * 1024 * 1024));
        transport.send_window(20 * 1024 * 1024);

        let quic_config: Arc<QuicClientConfig> =
            Arc::new(tls_config.try_into().unwrap());
        let transport = Arc::new(transport);
        let ep_config = quinn::EndpointConfig::default();

        Ok(Self {
            opts,
            ep_config,
            quic_config,
            transport,
            next_session_id: AtomicU32::new(0),
            conn: Default::default(),
            dials: Default::default(),
            guard: Mutex::new(None),
            support_udp: RwLock::new(true),
        })
    }

    // connect and auth
    async fn new_authed_connection_inner(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> anyhow::Result<(Connection, H3ClientGuard)> {
        tracing::trace!(
            "hysteria2 new_authed_connection_inner: starting connection to {:?}",
            self.opts.addr
        );
        // Everytime we enstablish a new session, we should lookup the server
        // address. maybe it changed since it use ddns
        let server_socket_addr = match self.opts.addr.clone() {
            SocksAddr::Ip(ip) => ip,
            SocksAddr::Domain(d, port) => {
                // Not enhanced: the server must never resolve to a fake IP.
                let ip = resolver
                    .resolve(d.as_str(), false)
                    .await?
                    .ok_or_else(|| anyhow!("resolve domain {} failed", d))?;
                SocketAddr::new(ip, port)
            }
        };

        // Here maybe we should use a AsyncUdpSocket which implement salamander
        // obfs and port hopping
        let create_socket = || async {
            new_udp_socket(
                None,
                sess.iface.as_ref(),
                sess.so_mark,
                Some(server_socket_addr),
            )
            .await
        };

        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            match (self.opts.ports.as_ref(), self.opts.obfs.as_ref()) {
                (Some(port_gen), obfs) => {
                    let udp_hop = Arc::new(super::udp_hop::UdpHop::new(
                        server_socket_addr,
                        port_gen.clone(),
                        self.opts.hop_interval,
                        sess.iface.clone(),
                        sess.so_mark,
                    )?);
                    match obfs {
                        Some(Obfs::Salamander(salamander_obfs)) => {
                            Arc::new(super::salamander::Salamander::from_abstract(
                                udp_hop,
                                salamander_obfs.key.to_vec(),
                            ))
                        }
                        None => udp_hop,
                    }
                }
                (None, Some(Obfs::Salamander(salamander_obfs))) => {
                    let socket = create_socket().await?;
                    Arc::new(super::salamander::Salamander::new(
                        socket.into_std()?,
                        salamander_obfs.key.to_vec(),
                    )?)
                }
                (None, None) => {
                    use quinn::Runtime;
                    let socket = create_socket().await?;
                    TokioRuntime.wrap_udp_socket(socket.into_std()?)?
                }
            };
        // Sends and 1-RTT packet protection run on a dedicated thread, so the
        // connection driver only builds packets (see `quic_offload`).
        let deferral = Arc::new(Deferral::default());
        let socket = Arc::new(OffloadSocket::new(socket, deferral.clone())?);
        let mut ep = quinn::Endpoint::new_with_abstract_socket(
            self.ep_config.clone(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )?;

        let mut client_config = ClientConfig::new(Arc::new(DeferredClientConfig {
            inner: self.quic_config.clone(),
            deferral,
        }));
        client_config.transport_config(self.transport.clone());
        ep.set_default_client_config(client_config);

        tracing::trace!("hysteria2 connecting to server: {:?}", server_socket_addr);
        let session = ep
            .connect(server_socket_addr, self.opts.sni.as_deref().unwrap_or(""))?
            .await?;
        tracing::trace!("hysteria2 QUIC connection established");
        // Hysteria2 bandwidth negotiation, in bytes/sec like the protocol.
        let (up_bps, down_bps) = (
            self.opts.up_down.0.unwrap_or(0),
            self.opts.up_down.1.unwrap_or(0),
        );
        let (guard, cc_rx, udp) =
            Self::auth(&session, &self.opts.passwd, down_bps).await?;
        tracing::trace!("hysteria2 authentication successful, udp={}", udp);
        *self.support_udp.write().unwrap() = udp;

        // Mirror the reference (sing-quic) client: when the server
        // names a fixed receive rate and a local `up` is configured,
        // send with Brutal at min(server_rx, up); otherwise keep the
        // BBR controller that DynCongestion builds by default.
        let tx_bps = match &cc_rx {
            CcRx::Fixed(rx) if up_bps > 0 => {
                if *rx == 0 || *rx > up_bps {
                    up_bps
                } else {
                    *rx
                }
            }
            _ => 0,
        };
        match session
            .congestion_state()
            .into_any()
            .downcast::<DynController>()
        {
            Ok(any) => {
                if tx_bps > 0 {
                    tracing::info!(
                        "hysteria2 {}: brutal tx {} B/s (cc_rx={:?}, up={} B/s, \
                         down={} B/s)",
                        self.opts.name,
                        tx_bps,
                        cc_rx,
                        up_bps,
                        down_bps
                    );
                    any.set_controller(Box::new(Burtal::new(tx_bps)));
                } else {
                    tracing::info!(
                        "hysteria2 {}: keeping BBR (cc_rx={:?}, up={} B/s, down={} \
                         B/s)",
                        self.opts.name,
                        cc_rx,
                        up_bps,
                        down_bps
                    );
                }
            }
            Err(_) => {
                tracing::warn!(
                    "hysteria2 {}: congestion controller is not DynController; \
                     cannot set brutal",
                    self.opts.name
                );
            }
        }

        Ok((session, guard))
    }

    async fn auth(
        conn: &quinn::Connection,
        passwd: &str,
        rx_bps: u64,
    ) -> anyhow::Result<(H3ClientGuard, CcRx, bool)> {
        let h3_conn = H3QuinnConnection::new(conn.clone());

        let (driver, mut sender) =
            h3::client::builder().build::<_, _, Bytes>(h3_conn).await?;

        let req = http::Request::post("https://hysteria/auth")
            .header("Hysteria-Auth", passwd)
            .header("Hysteria-CC-RX", rx_bps.to_string())
            .header("Hysteria-Padding", codec::padding(64..=512))
            .body(())
            .unwrap();
        let mut r = sender.send_request(req).await?;
        r.finish().await?;

        let r = r.recv_response().await?;

        const HYSTERIA_STATUS_OK: u16 = 233;
        if r.status() != HYSTERIA_STATUS_OK {
            return Err(anyhow!("auth failed: response status code {}", r.status()));
        }

        // MUST have Hysteria-CC-RX and Hysteria-UDP headers according to
        // hysteria2 document
        let cc_rx = r
            .headers()
            .get("Hysteria-CC-RX")
            .ok_or_else(|| anyhow!("auth failed: missing Hysteria-CC-RX header"))?
            .to_str()?
            .parse()?;

        let support_udp = r
            .headers()
            .get("Hysteria-UDP")
            .ok_or_else(|| anyhow!("auth failed: missing Hysteria-UDP header"))?
            .to_str()?
            .parse()?;

        Ok(((driver, sender), cc_rx, support_udp))
    }

    pub async fn new_authed_connection(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<Arc<HysteriaConnection>> {
        let iface = sess.iface.as_ref();
        get_or_dial(
            &self.conn,
            &self.dials,
            iface,
            |c| match c.conn.close_reason() {
                Some(reason) => {
                    tracing::debug!("old connection closed: {:?}", reason);
                    false
                }
                None => true,
            },
            |retired| retired.conn.close(0u32.into(), b"outbound interface gone"),
            || async {
                let (session, (driver, guard)) = self
                    .new_authed_connection_inner(sess, resolver)
                    .await
                    .map_err(|e| {
                        format!("connect to {} failed: {}", self.opts.addr, e)
                    })?;
                let session = Arc::new(session);
                let hyst_conn = HysteriaConnection::new_with_task_loop(
                    session,
                    self.opts.udp_mtu,
                    Some(driver),
                    Some(guard),
                );
                *self.guard.lock().await = None;
                Ok(hyst_conn)
            },
        )
        .await
        .map_err(std::io::Error::other)
    }
}

/// What identifies a binding for `PerBinding`: explicit or detected, the
/// interface index and name.
type BindingKey = Option<(bool, u32, String)>;

fn binding_key(iface: Option<&OutboundInterface>) -> BindingKey {
    iface.map(|i| {
        (
            matches!(i, OutboundInterface::Explicit(_)),
            i.index,
            i.name.clone(),
        )
    })
}

/// Returns the live cached value for `iface`, or else joins the dial in
/// flight for its binding (starting one if there is none) and caches its
/// result. The cache lock is never held across an await.
async fn get_or_dial<T, F, Fut>(
    cache: &std::sync::Mutex<PerBinding<T>>,
    dials: &SingleFlight<BindingKey, Result<T, String>>,
    iface: Option<&OutboundInterface>,
    is_alive: impl Fn(&T) -> bool,
    retire: impl Fn(T),
    dial: F,
) -> Result<T, String>
where
    T: Clone,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let cached = || {
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(iface)
            .filter(|c| is_alive(c))
            .cloned()
    };
    if let Some(c) = cached() {
        return Ok(c);
    }
    dials
        .work(binding_key(iface), || async {
            // A dial that finished just before this one started may have
            // cached a connection already.
            if let Some(c) = cached() {
                return Ok(c);
            }
            let value = dial().await?;
            let retired = cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(iface.cloned(), value.clone());
            retired.into_iter().for_each(&retire);
            Ok(value)
        })
        .await
}

impl DialWithConnector for Handler {}

#[async_trait::async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        self.opts.addr.domain()
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Hysteria2
    }

    async fn support_udp(&self) -> bool {
        *self.support_udp.read().unwrap()
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedInstrumentedStream> {
        let authed_conn = self.new_authed_connection(sess, resolver.clone()).await?;
        let hy_stream = authed_conn.connect_tcp(sess).await?;
        Ok(Box::new(InstrumentedStreamWrapper::new(
            Box::new(hy_stream) as crate::proxy::AnyStream,
        )))
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedInstrumentedDatagram> {
        let authed_conn = self.new_authed_connection(sess, resolver.clone()).await?;
        let next_session_id = self
            .next_session_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let hy_datagram = authed_conn.connect_udp(sess, next_session_id).await;
        let s = InstrumentedDatagramWrapper::new(hy_datagram);
        s.append_to_chain(self.name()).await;
        Ok(Box::new(s))
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait::async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        let (server, port) = match &self.opts.addr {
            crate::session::SocksAddr::Ip(addr) => {
                (addr.ip().to_string(), addr.port())
            }
            crate::session::SocksAddr::Domain(host, port) => (host.clone(), *port),
        };
        m.insert("server".to_owned(), Box::new(server) as _);
        m.insert("port".to_owned(), Box::new(port) as _);
        if let Some(sni) = self.opts.sni.as_ref() {
            m.insert("sni".to_owned(), Box::new(sni.clone()) as _);
        }
        if self.opts.skip_cert_verify {
            m.insert("skip-cert-verify".to_owned(), Box::new(true) as _);
        }
        if let Some(obfs) = self.opts.obfs.as_ref() {
            m.insert(
                "obfs".to_owned(),
                Box::new(
                    match obfs {
                        Obfs::Salamander(_) => "salamander",
                    }
                    .to_owned(),
                ) as _,
            );
        }
        if !self.opts.alpn.is_empty() {
            m.insert("alpn".to_owned(), Box::new(self.opts.alpn.clone()) as _);
        }
        m
    }
}

pub struct HysteriaConnection {
    pub conn: Arc<quinn::Connection>,
    pub udp_sessions: Arc<tokio::sync::Mutex<HashMap<u32, UdpSession>>>,

    // config
    pub udp_mtu: Option<usize>,

    pub _h3_conn: tokio::sync::Mutex<Option<H3ClientConnection>>,
    pub _h3_guard: tokio::sync::Mutex<Option<SendRequest<OpenStreams, Bytes>>>,
}

impl HysteriaConnection {
    pub fn new_with_task_loop(
        conn: Arc<quinn::Connection>,
        udp_mtu: Option<u32>,
        h3_conn: Option<H3ClientConnection>,
        h3_guard: Option<SendRequest<OpenStreams, Bytes>>,
    ) -> Arc<Self> {
        let s = Arc::new(Self {
            conn,
            udp_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            udp_mtu: udp_mtu.map(|x| x as usize),
            _h3_conn: tokio::sync::Mutex::new(h3_conn),
            _h3_guard: tokio::sync::Mutex::new(h3_guard),
        });
        tokio::spawn(Self::spawn_tasks(s.clone()));

        s
    }

    async fn spawn_tasks(self: Arc<Self>) {
        tracing::trace!("hysteria2 spawn_tasks: starting datagram receive loop");
        let err = loop {
            tokio::select! {
                res = self.conn.read_datagram() => {
                    match res {
                        Ok(pkt) => {
                            tracing::trace!("hysteria2 received datagram: {} bytes", pkt.len());
                            self.clone().recv_packet(pkt).await
                        },
                        Err(e) => {
                            tracing::error!("hysteria2 read datagram error: {}", e);
                            break e;
                        }
                    }
                }
            }
        };
        tracing::warn!("hysteria2 connection error: {:?}", err);
    }

    pub async fn connect_tcp(&self, sess: &Session) -> std::io::Result<HystStream> {
        let (mut tx, rx) = self.conn.open_bi().await?;
        tokio_util::codec::FramedWrite::new(&mut tx, Hy2TcpCodec)
            .send(&sess.destination)
            .await?;

        let mut framed_rx = tokio_util::codec::FramedRead::new(rx, Hy2TcpCodec);
        match framed_rx.next().await {
            Some(Ok(resp)) => {
                if resp.status != 0x00 {
                    return Err(std::io::Error::other(format!(
                        "server response error, msg: {:?}",
                        resp.msg
                    )));
                } else {
                    debug!(
                        "hysteria2 tcp request success: status: {}, msg: {:?}",
                        resp.status, resp.msg
                    );
                }
            }
            Some(Err(e)) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("invalid hysteria2 response from server: {e}"),
                ));
            }
            None => {
                return Err(std::io::Error::other(
                    "not receive hysteria2 response from server",
                ));
            }
        };

        // Keep payload bytes read in the same chunk as the response.
        let parts = framed_rx.into_parts();
        Ok(HystStream::with_prefix(
            tx,
            parts.io,
            parts.read_buf.freeze(),
        ))
    }

    pub async fn connect_udp(
        self: Arc<Self>,
        sess: &Session,
        session_id: u32,
    ) -> HysteriaDatagramOutbound {
        tracing::trace!(
            "hysteria connect udp, sess: {:?}, session_id: {}",
            sess,
            session_id
        );
        super::datagram::new_datagram(
            session_id,
            self.clone(),
            sess.destination.clone(),
        )
        .await
    }

    pub fn send_packet(
        &self,
        pkt: Bytes,
        addr: SocksAddr,
        session_id: u32,
        pkt_id: u16,
    ) -> std::io::Result<()> {
        tracing::trace!(
            "hysteria2 send_packet: session_id={}, pkt_id={}, addr={:?}, \
             data_len={}",
            session_id,
            pkt_id,
            addr,
            pkt.len()
        );

        let max_frag_size = match self.udp_mtu.or(self.conn.max_datagram_size()) {
            Some(x) => {
                tracing::trace!("hysteria2 max_frag_size={}", x);
                x
            }
            None => {
                tracing::error!("hysteria2 udp mtu not set");
                return Err(std::io::Error::other(
                    "hysteria2 udp mtu not set, please check your \
                     disable_mtu_discovery and udp_mtu option",
                ));
            }
        };
        let fragments = Fragments::new(session_id, pkt_id, addr, max_frag_size, pkt);
        let mut frag_count = 0;
        for frag in fragments {
            frag_count += 1;
            tracing::trace!(
                "hysteria2 sending fragment #{} for session_id={}",
                frag_count,
                session_id
            );
            self.conn
                .send_datagram(frag)
                .map_err(std::io::Error::other)?;
        }
        tracing::trace!(
            "hysteria2 sent {} fragments for session_id={}",
            frag_count,
            session_id
        );
        Ok(())
    }

    pub async fn recv_packet(self: Arc<Self>, pkt: Bytes) {
        tracing::trace!("hysteria2 recv_packet: {} bytes", pkt.len());
        let mut buf: BytesMut = pkt.into();
        let pkt = match codec::HysUdpPacket::decode(&mut buf) {
            Ok(pkt) => pkt,
            Err(e) => {
                tracing::warn!("hysteria2 dropping malformed udp datagram: {e}");
                return;
            }
        };
        let session_id = pkt.session_id;
        let mut udp_sessions = self.udp_sessions.lock().await;
        match udp_sessions.get_mut(&session_id) {
            Some(session) => {
                tracing::trace!(
                    "hysteria2 found session {}, feeding packet",
                    session_id
                );
                if let Some(pkt) = session.feed(pkt) {
                    tracing::trace!(
                        "hysteria2 complete packet received for session {}: {} \
                         bytes to {:?}",
                        session_id,
                        pkt.data.len(),
                        session.local_addr
                    );
                    // try_send: awaiting a full channel here would hold the
                    // session lock and stall every session on this connection.
                    match session.incoming.try_send(UdpPacket {
                        data: pkt.data,
                        src_addr: pkt.addr,
                        dst_addr: session.local_addr.clone(),
                        inbound_user: None,
                    }) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            tracing::debug!(
                                "hysteria2 udp session {} queue full, dropping \
                                 packet",
                                session_id
                            );
                        }
                        // The session task removes its own entry when it ends.
                        Err(TrySendError::Closed(_)) => {
                            tracing::trace!(
                                "hysteria2 udp session {} closed, dropping packet",
                                session_id
                            );
                        }
                    }
                } else {
                    tracing::trace!(
                        "hysteria2 packet fragment buffered for session {}",
                        session_id
                    );
                }
            }
            _ => {
                tracing::warn!("hysteria2 udp session not found: {}", session_id);
            }
        }
    }
}

#[cfg(all(test, docker_test))]
mod tests {

    use std::{
        io::Write,
        net::{IpAddr, Ipv4Addr},
    };

    use crate::{
        proxy::utils::{
            GLOBAL_DIRECT_CONNECTOR,
            test_utils::{
                Suite,
                config_helper::test_config_base_dir,
                consts::*,
                docker_runner::{
                    DockerTestRunner, DockerTestRunnerBuilder, alloc_docker_port,
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    use super::*;

    const HYSTERIA_SERVER_CONFIG: &str = r#"{
    "listen": ":10002",
    "tls":{
        "cert": "/home/ubuntu/my.crt",
        "key": "/home/ubuntu/my.key"
    },
    "obfs": {
        "type": "salamander",
        "salamander": {
            "password": "beauty will save the world"
        }
    },
    "up_mbps": 100,
    "down_mbps": 100,
    "auth": {
        "type": "password",
        "password": "passwd"
    }
}"#;

    async fn get_hysteria_runner(
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(HYSTERIA_SERVER_CONFIG.as_bytes())?;
        let (_, path) = tmp.keep()?;

        DockerTestRunnerBuilder::new()
            .image(IMAGE_HYSTERIA)
            .mounts(&[
                (path.to_str().unwrap(), "/config.json"),
                (cert.to_str().unwrap(), "/home/ubuntu/my.crt"),
                (key.to_str().unwrap(), "/home/ubuntu/my.key"),
            ])
            .cmd(&["server", "-c", "/config.json"])
            .host_port(host_port, 10002)
            .build()
            .await
    }

    #[tokio::test]
    async fn test_hysteria() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();

        let container = get_hysteria_runner(host_port).await?;

        let container_ip =
            container.container_ip().unwrap_or("127.0.0.1".to_owned());

        let ip = IpAddr::from_str(&container_ip)
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let port = 10002;

        let obfs = Some(Obfs::Salamander(SalamanderObfs {
            key: "beauty will save the world".to_owned().into(),
        }));

        let ports_gen = Some(
            PortGenerator::new(port)
                .parse_ports_str("")
                .map_err(|_| crate::Error::InvalidConfig("".into()))?,
        );

        let opts = HystOption {
            name: "test-hysteria".to_owned(),
            sni: "example.org".to_owned().into(),
            addr: (ip, port).into(),
            alpn: vec![],
            ca: None,
            fingerprint: None,
            skip_cert_verify: true,
            passwd: "passwd".to_owned(),
            ports: ports_gen,
            hop_interval: None,
            obfs,
            up_down: (Some(12_500_000), Some(12_500_000)),
            ca_str: None,
            cwnd: None,
            udp_mtu: None,
            disable_mtu_discovery: false,
            tls_cert: None,
            tls_key: None,
        };

        let handler = Arc::new(
            Handler::new(opts).expect("failed to create hysteria2 handler"),
        );
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }
}

#[cfg(test)]
mod resolve_tests {
    use super::*;
    use crate::app::dns::MockClashResolver;

    #[test]
    fn bandwidth_reaches_the_handler_in_bytes() {
        crate::setup_default_crypto_provider();
        let config: crate::config::internal::proxy::OutboundHysteria2 =
            serde_yaml::from_str(
                "{name: hy2, server: hy2.test, port: 443, password: p, \
                 skip-cert-verify: false, up: 50 Mbps, down: 300}",
            )
            .unwrap();
        let handler = Handler::try_from(config).unwrap();
        assert_eq!(handler.opts.up_down, (Some(6_250_000), Some(37_500_000)));
    }

    #[tokio::test]
    async fn server_lookup_bypasses_fake_ip() {
        let handler = Handler::new(HystOption {
            name: "hy2".to_owned(),
            addr: SocksAddr::Domain("hy2.test".to_owned(), 443),
            ports: None,
            sni: None,
            passwd: String::new(),
            obfs: None,
            skip_cert_verify: true,
            alpn: vec![],
            hop_interval: None,
            up_down: (None, None),
            fingerprint: None,
            ca: None,
            udp_mtu: None,
            disable_mtu_discovery: false,
            ca_str: None,
            cwnd: None,
            tls_cert: None,
            tls_key: None,
        })
        .unwrap();
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .withf(|host, enhanced| host == "hy2.test" && !enhanced)
            .once()
            .returning(|_, _| Ok(None));
        let result = handler
            .new_authed_connection_inner(&Session::default(), Arc::new(resolver))
            .await;
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod dial_tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };

    use tokio::sync::Notify;

    use super::*;

    type Conn = Arc<AtomicBool>; // alive flag

    struct Fixture {
        cache: Mutex<PerBinding<Conn>>,
        dials: SingleFlight<BindingKey, Result<Conn, String>>,
        runs: AtomicUsize,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                cache: Default::default(),
                dials: Default::default(),
                runs: AtomicUsize::new(0),
            }
        }

        async fn get(
            &self,
            gate: Option<&Notify>,
            result: Result<(), &str>,
        ) -> Result<Conn, String> {
            get_or_dial(
                &self.cache,
                &self.dials,
                None,
                |c| c.load(SeqCst),
                |_| {},
                || async {
                    self.runs.fetch_add(1, SeqCst);
                    if let Some(gate) = gate {
                        gate.notified().await;
                    }
                    result
                        .map(|_| Arc::new(AtomicBool::new(true)))
                        .map_err(str::to_owned)
                },
            )
            .await
        }
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_dial() {
        let f = Fixture::new();
        let gate = Notify::new();
        let (a, b, c, _) = tokio::join!(
            f.get(Some(&gate), Ok(())),
            f.get(Some(&gate), Ok(())),
            f.get(Some(&gate), Ok(())),
            async {
                tokio::task::yield_now().await;
                gate.notify_one();
            }
        );
        assert_eq!(f.runs.load(SeqCst), 1);
        let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());
        assert!(Arc::ptr_eq(&a, &b) && Arc::ptr_eq(&b, &c));
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failure() {
        let f = Fixture::new();
        let gate = Notify::new();
        let (a, b, _) = tokio::join!(
            f.get(Some(&gate), Err("boom")),
            f.get(Some(&gate), Err("boom")),
            async {
                tokio::task::yield_now().await;
                gate.notify_one();
            }
        );
        assert_eq!(f.runs.load(SeqCst), 1);
        assert_eq!(a.unwrap_err(), "boom");
        assert_eq!(b.unwrap_err(), "boom");
    }

    #[tokio::test]
    async fn live_cached_connection_skips_the_dial() {
        let f = Fixture::new();
        let first = f.get(None, Ok(())).await.unwrap();
        // A pending dial would hang this call if it were joined.
        let gate = Notify::new();
        let again = f.get(Some(&gate), Ok(())).await.unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(f.runs.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn dead_cached_connection_is_redialed() {
        let f = Fixture::new();
        let first = f.get(None, Ok(())).await.unwrap();
        first.store(false, SeqCst);
        let second = f.get(None, Ok(())).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(f.runs.load(SeqCst), 2);
    }
}

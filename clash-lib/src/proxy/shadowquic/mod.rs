use erased_serde::Serialize as ErasedSerialize;
use std::{
    collections::HashMap, fmt::Debug, io, net::SocketAddr, str::FromStr, sync::Arc,
};

use async_trait::async_trait;

use compat::UdpSessionWrapper;
#[cfg(socket_mark)]
use shadowquic::utils::socket_opt::SocketFactory;
use shadowquic::{
    config,
    dns::ResolverManager,
    msgs::socks5::SocksAddr as SQAddr,
    quic::QuicClient,
    shadowquic::{EndClient, outbound::ShadowQuicClient},
};
use tokio::sync::RwLock;
use tokio_util::sync::PollSender;
mod compat;
use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedDatagramWrapper,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
    },
    common::errors::new_io_error,
    session::{Session, SocksAddr},
};

use super::{
    ConnectorType, DialWithConnector, OutboundHandler, OutboundType,
    PlainProxyAPIResponse,
};
use crate::app::dispatcher::InstrumentedStream;
// This is ugly, it may be exposed better by shadowquic in the future
type SQConn = shadowquic::squic::SQConn<<EndClient as QuicClient>::C>;
pub type HandlerOptions = config::ShadowQuicClientCfg;

#[cfg(socket_mark)]
struct MarkedSocketFactory {
    inner: Arc<dyn SocketFactory>,
    mark: crate::app::net::SocketMark,
}

#[cfg(socket_mark)]
#[async_trait]
impl SocketFactory for MarkedSocketFactory {
    async fn create_socket(&self) -> io::Result<socket2::Socket> {
        let socket = self.inner.create_socket().await?;
        self.mark.apply_to(&socket)?;
        Ok(socket)
    }
}

#[cfg(windows)]
struct WindowsDefaultSocket {
    iface: Option<crate::app::net::OutboundInterface>,
    peer: SocketAddr,
}

#[cfg(windows)]
#[async_trait]
impl shadowquic::utils::socket_opt::SocketFactory for WindowsDefaultSocket {
    async fn create_socket(&self) -> io::Result<socket2::Socket> {
        super::utils::new_udp_socket_blocking(
            None,
            self.iface.as_ref(),
            None,
            Some(self.peer),
        )
        .map(Into::into)
    }
}

struct CachedConnection {
    _endpoint: ShadowQuicClient,
    peer: SocketAddr,
    connection: SQConn,
    #[cfg(windows)]
    interface: Option<u32>,
}

#[cfg(windows)]
fn interface_index(sess: &Session, peer: SocketAddr) -> io::Result<Option<u32>> {
    sess.iface
        .as_ref()
        .filter(|iface| !(iface.follow_default_route && peer.ip().is_loopback()))
        .map(|iface| iface.index_for_family(socket2::Domain::for_address(peer)))
        .transpose()
}

impl CachedConnection {
    fn reusable(&self, _sess: &Session) -> Option<SQConn> {
        if self.connection.close_reason().is_some() {
            return None;
        }
        #[cfg(windows)]
        if interface_index(_sess, self.peer).ok()? != self.interface {
            return None;
        }
        Some(self.connection.clone())
    }
}

pub struct Handler {
    name: String,
    opts: HandlerOptions,
    conn: RwLock<Option<CachedConnection>>,
}
impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handler").field("opts", &self.opts).finish()
    }
}
impl Handler {
    pub fn new(name: String, opts: HandlerOptions) -> Self {
        Self {
            name,
            opts,
            conn: Default::default(),
        }
    }

    async fn resolve_peer(
        &self,
        resolver: ThreadSafeDNSResolver,
        last_peer: Option<SocketAddr>,
    ) -> io::Result<SocketAddr> {
        let addr = &self.opts.addr;
        let sock_addr = SocksAddr::from_str(&format!("{addr}:443"))
            .or_else(|_| SocksAddr::from_str(addr))
            .map_err(new_io_error)?;
        tracing::info!("resolving host:{:?}", sock_addr);
        match sock_addr {
            SocksAddr::Domain(host, port) => {
                match resolver.resolve(&host, false).await {
                    Ok(Some(ip)) => Ok(SocketAddr::new(ip, port)),
                    result => last_peer.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            result.err().unwrap_or_else(|| {
                                anyhow::anyhow!("no address for {host}")
                            }),
                        )
                    }),
                }
            }
            SocksAddr::Ip(addr) => Ok(addr),
        }
    }

    fn prepare_endpoint(
        &self,
        sess: &Session,
        addr: SocketAddr,
        #[cfg(windows)] interface: Option<u32>,
    ) -> ShadowQuicClient {
        let mut cfg = self.opts.clone();
        // ShadowQUIC writes fw_mark verbatim. Keep marking under
        // Clash's platform policy, after the socket has
        // been bound and protected.
        cfg.socket_opt.fw_mark = None;
        cfg.socket_opt.bind_interface = sess
            .iface
            .as_ref()
            .map(|iface| config::Interface::Device(iface.name.clone()));
        cfg.addr = addr.to_string();
        let mut ep = ShadowQuicClient::new(cfg, Arc::new(ResolverManager::new()));
        #[cfg(windows)]
        if let Some(iface) = &sess.iface
            && iface.follow_default_route
        {
            ep.socket_factory = Arc::new(WindowsDefaultSocket {
                iface: interface.map(|index| crate::app::net::OutboundInterface {
                    index,
                    ..Default::default()
                }),
                peer: addr,
            });
        }
        #[cfg(socket_mark)]
        if let Some(mark) = sess.so_mark {
            ep.socket_factory = Arc::new(MarkedSocketFactory {
                inner: ep.socket_factory,
                mark,
            });
        }
        ep
    }

    async fn prepare_conn(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<SQConn> {
        if let Some(conn) = self
            .conn
            .read()
            .await
            .as_ref()
            .and_then(|c| c.reusable(sess))
        {
            return Ok(conn);
        }
        let mut cached = self.conn.write().await;
        if let Some(conn) = cached.as_ref().and_then(|c| c.reusable(sess)) {
            return Ok(conn);
        }
        let addr = self
            .resolve_peer(resolver, cached.as_ref().map(|c| c.peer))
            .await?;
        #[cfg(windows)]
        let interface = interface_index(sess, addr)?;
        let ep = self.prepare_endpoint(
            sess,
            addr,
            #[cfg(windows)]
            interface,
        );
        let newconn = ep.get_conn().await.map_err(|x| {
            io::Error::other(format!("can't open shadowquic connection due to:{x}"))
        })?;
        *cached = Some(CachedConnection {
            _endpoint: ep,
            peer: addr,
            connection: newconn.clone(),
            #[cfg(windows)]
            interface,
        });
        Ok(newconn)
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    /// The name of the outbound handler
    fn name(&self) -> &str {
        &self.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.addr)
    }

    /// The protocol of the outbound handler
    /// only contains Type information, do not rely on the underlying value
    fn proto(&self) -> OutboundType {
        OutboundType::ShadowQuic
    }

    /// whether the outbound handler support UDP
    async fn support_udp(&self) -> bool {
        true
    }

    /// connect to remote target via TCP
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        let conn = self.prepare_conn(sess, resolver).await?;
        let conn = shadowquic::squic::outbound::connect_tcp(
            &conn,
            to_sq_socks_addr(sess.destination.clone()),
        )
        .await
        .map_err(|x| {
            io::Error::other(format!("can't open shadowquic stream due to:{x}"))
        })?;
        let s = InstrumentedStreamWrapper::new(conn);
        s.append_to_chain(self.name()).await;
        Ok(Box::new(s))
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let conn = self.prepare_conn(sess, resolver).await?;
        // clash-rs didn't expose udp associate address, so set to unspecified
        // address
        let addr = if sess.source.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = shadowquic::squic::outbound::associate_udp(
            &conn,
            addr.parse::<SocketAddr>().unwrap().into(),
            self.opts.over_stream,
        )
        .await
        .map_err(|x| {
            io::Error::other(format!("can't open shadowquic stream due to:{x}"))
        })?;
        let chain = InstrumentedDatagramWrapper::new(UdpSessionWrapper {
            s: PollSender::new(socket.0),
            r: socket.1,
            src_addr: sess.source.into(),
        });
        chain.append_to_chain(self.name()).await;
        Ok(Box::new(chain))
    }

    /// relay related
    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.addr.clone()) as _);
        m.insert(
            "server-name".to_owned(),
            Box::new(self.opts.server_name.clone()) as _,
        );
        m.insert(
            "username".to_owned(),
            Box::new(self.opts.username.clone()) as _,
        );
        m.insert(
            "password".to_owned(),
            Box::new(self.opts.password.clone()) as _,
        );
        if !self.opts.alpn.is_empty() {
            m.insert("alpn".to_owned(), Box::new(self.opts.alpn.clone()) as _);
        }
        m
    }
}

fn to_sq_socks_addr(x: SocksAddr) -> SQAddr {
    match x {
        SocksAddr::Ip(socket_addr) => SQAddr::from(socket_addr),
        SocksAddr::Domain(host, port) => SQAddr::from_domain(host, port),
    }
}
/// Returns `None` for a domain that isn't valid UTF-8; rewriting it lossily
/// would hand the client a different name than the peer sent.
fn to_clash_socks_addr(x: SQAddr) -> Option<SocksAddr> {
    Some(match x.addr {
        shadowquic::msgs::socks5::AddrOrDomain::V4(ip) => {
            SocksAddr::Ip(SocketAddr::new(ip.into(), x.port))
        }
        shadowquic::msgs::socks5::AddrOrDomain::V6(ip) => {
            SocksAddr::Ip(SocketAddr::new(ip.into(), x.port))
        }
        shadowquic::msgs::socks5::AddrOrDomain::Domain(domain) => {
            SocksAddr::try_from((String::from_utf8(domain.contents).ok()?, x.port))
                .ok()?
        }
    })
}

#[cfg(all(test, target_os = "android"))]
#[tokio::test]
async fn android_socket_factory_respects_mark_policy() -> anyhow::Result<()> {
    let handler = Handler::new(
        "test".into(),
        HandlerOptions {
            addr: "127.0.0.1:443".into(),
            ..Default::default()
        },
    );
    // A netId bit is ignored in VpnService builds and rejected with TPROXY.
    let sess = Session {
        so_mark: Some(1.into()),
        ..Default::default()
    };
    let ep = handler.prepare_endpoint(&sess, "127.0.0.1:443".parse()?);
    assert_eq!(ep.config.socket_opt.fw_mark, None);
    let socket = ep.socket_factory.create_socket().await;
    #[cfg(socket_mark)]
    assert_eq!(socket.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    #[cfg(not(socket_mark))]
    drop(socket?);
    Ok(())
}

#[cfg(all(test, docker_test))]
mod tests {

    use std::{io::Write, sync::Arc};

    use super::super::utils::test_utils::{
        consts::*, docker_runner::DockerTestRunner,
    };
    use crate::{
        proxy::utils::{
            GLOBAL_DIRECT_CONNECTOR,
            test_utils::{
                Suite,
                docker_runner::{DockerTestRunnerBuilder, alloc_docker_port},
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    use super::*;

    const SHADOWQUIC_SERVER_CONFIG: &str = r#"inbound:
    type: shadowquic
    bind-addr: 0.0.0.0:10002
    users:
      - password: "12345678"
        username: "87654321"
    jls-upstream:
        addr: "echo.free.beeceptor.com:443"
    alpn: ["h3"]
    congestion-control: bbr
    zero-rtt: true
outbound:
    type: direct
log-level: "trace"
"#;

    async fn get_shadowquic_runner(
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(SHADOWQUIC_SERVER_CONFIG.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_SHADOWQUIC)
            .mounts(&[(tmp.path().to_str().unwrap(), "/etc/shadowquic/config.yaml")])
            .host_port(host_port, 10002)
            .build()
            .await;
        drop(tmp);
        result
    }

    fn gen_options(
        opt_ip: Option<String>,
        host_port: u16,
        over_stream: bool,
    ) -> anyhow::Result<HandlerOptions> {
        let port = if opt_ip.is_some() { 10002 } else { host_port };
        Ok(HandlerOptions {
            addr: SocketAddr::new(
                opt_ip.unwrap_or(LOCAL_ADDR.to_owned()).parse().unwrap(),
                port,
            )
            .to_string(),
            password: "12345678".into(),
            username: "87654321".into(),
            server_name: "echo.free.beeceptor.com".into(),
            alpn: vec!["h3".into()],
            initial_mtu: 1400,
            zero_rtt: true,
            over_stream,
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn test_shadowquic_over_datagram() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();

        let container = get_shadowquic_runner(host_port).await?;

        let container_ip = container.container_ip();

        let opts = gen_options(container_ip, host_port, false)?;

        let handler = Arc::new(Handler::new("test-shadowquic".into(), opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }
    #[tokio::test]
    async fn test_shadowquic_over_stream() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        let container = get_shadowquic_runner(host_port).await?;

        let container_ip = container.container_ip();

        let mut opts = gen_options(container_ip, host_port, true)?;
        opts.over_stream = true;

        let handler = Arc::new(Handler::new("test-shadowquic".into(), opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;
        run_test_suites_and_cleanup(handler, container, Suite::all()).await
    }
}

impl<S: tokio::io::AsyncWrite + Unpin + Send, R: tokio::io::AsyncRead + Unpin + Send>
    crate::proxy::ProxyStream for shadowquic::squic::inbound::Unsplit<S, R>
{
}

#[cfg(test)]
mod connection_tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use shadowquic::{Inbound, shadowquic::inbound::ShadowQuicServer};

    async fn loopback_server() -> (ShadowQuicServer, HandlerOptions) {
        crate::setup_default_crypto_provider();
        #[cfg(all(feature = "aws-lc-rs", feature = "ring"))]
        let _ = rustls_jls::crypto::aws_lc_rs::default_provider().install_default();
        let user = config::AuthUser {
            username: "test".into(),
            password: uuid::Uuid::new_v4().to_string(),
        };
        let server = ShadowQuicServer::new(config::ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![user.clone()],
            jls_upstream: config::JlsUpstream {
                addr: "localhost:443".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            initial_mtu: 1200,
            ..Default::default()
        })
        .await
        .unwrap();
        server.init().await.unwrap();
        let opts = HandlerOptions {
            addr: server.endpoint.local_addr().unwrap().to_string(),
            username: user.username,
            password: user.password,
            server_name: "localhost".into(),
            alpn: vec!["h3".into()],
            initial_mtu: 1200,
            ..Default::default()
        };
        (server, opts)
    }

    #[tokio::test]
    async fn concurrent_dials_share_one_connection() {
        let (_server, opts) = loopback_server().await;
        let handler = Handler::new("test".into(), opts);
        let sess = Session::default();
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let mut first =
            std::pin::pin!(handler.prepare_conn(&sess, resolver.clone()));
        let mut second = std::pin::pin!(handler.prepare_conn(&sess, resolver));

        // Queue both readers so both observe the cold cache before either can
        // write.
        let guard = handler.conn.write().await;
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        drop(guard);
        let (a, b) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::try_join!(first, second)
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.stable_id(), b.stable_id());
    }

    #[tokio::test]
    async fn reconnect_resolves_again_and_keeps_the_last_working_peer() {
        use std::net::{IpAddr, Ipv6Addr};
        fn answer(ip: Option<IpAddr>) -> ThreadSafeDNSResolver {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .once()
                .return_once(move |_, _| Ok(ip));
            Arc::new(resolver)
        }

        let (server, mut opts) = loopback_server().await;
        let addr = server.endpoint.local_addr().unwrap();
        opts.addr = format!("endpoint.test:{}", addr.port());
        let handler = Handler::new("test".into(), opts);
        let sess = Session::default();
        assert_eq!(
            handler
                .prepare_conn(&sess, answer(None))
                .await
                .err()
                .expect("missing initial DNS answer")
                .kind(),
            io::ErrorKind::AddrNotAvailable
        );
        let conn = handler
            .prepare_conn(&sess, answer(Some(addr.ip())))
            .await
            .unwrap();
        conn.close(0u32.into(), b"reconnect");
        // An unspecified remote address fails immediately, without sending
        // traffic.
        assert!(
            handler
                .prepare_conn(&sess, answer(Some(Ipv6Addr::UNSPECIFIED.into())))
                .await
                .is_err()
        );
        let conn = handler.prepare_conn(&sess, answer(None)).await.unwrap();
        assert_eq!(conn.remote_address().ip().to_canonical(), addr.ip());
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use shadowquic::{Inbound, shadowquic::inbound::ShadowQuicServer};
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    async fn server(ip: IpAddr) -> (ShadowQuicServer, Handler) {
        crate::setup_default_crypto_provider();
        #[cfg(all(feature = "aws-lc-rs", feature = "ring"))]
        let _ = rustls_jls::crypto::aws_lc_rs::default_provider().install_default();
        let addr = std::net::UdpSocket::bind((ip, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let user = config::AuthUser {
            username: "test".into(),
            password: uuid::Uuid::new_v4().to_string(),
        };
        let server = ShadowQuicServer::new(config::ShadowQuicServerCfg {
            bind_addr: addr,
            users: vec![user.clone()],
            jls_upstream: config::JlsUpstream {
                addr: "localhost:443".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            initial_mtu: 1200,
            ..Default::default()
        })
        .await
        .unwrap();
        server.init().await.unwrap();
        let handler = Handler::new(
            "test".into(),
            HandlerOptions {
                addr: format!("endpoint.test:{}", addr.port()),
                username: user.username,
                password: user.password,
                server_name: "localhost".into(),
                alpn: vec!["h3".into()],
                initial_mtu: 1200,
                ..Default::default()
            },
        );
        (server, handler)
    }

    fn answer(ip: Option<IpAddr>) -> ThreadSafeDNSResolver {
        let mut resolver = MockClashResolver::new();
        resolver.expect_resolve().returning(move |_, _| Ok(ip));
        Arc::new(resolver)
    }

    #[tokio::test]
    async fn reconnect_after_temporary_dns_failure() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (_server, handler) = server(ip).await;
        let sess = Session::default();
        let connected = handler.prepare_conn(&sess, answer(Some(ip))).await.unwrap();
        connected.close(0u32.into(), b"reconnect");
        let undialable = std::net::Ipv6Addr::UNSPECIFIED.into();
        assert!(
            handler
                .prepare_conn(&sess, answer(Some(undialable)))
                .await
                .is_err()
        );
        let conn = tokio::time::timeout(
            Duration::from_secs(3),
            handler.prepare_conn(&sess, answer(None)),
        )
        .await
        .expect("lost the last working ShadowQUIC peer")
        .unwrap();
        assert_eq!(conn.remote_address().ip().to_canonical(), ip);
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires an IPv4-routed Windows guest with a local IPv6 address"]
    async fn shadowquic_rechecks_the_default_route() {
        use crate::app::net::{OutboundInterface, current_default_interface};
        let iface = current_default_interface(socket2::Domain::IPV4).unwrap();
        assert!(current_default_interface(socket2::Domain::IPV6).is_none());
        let added = crate::app::net::temporary_ipv6_default_route(iface.index);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let ip = IpAddr::V6(iface.addr_v6.unwrap());
        let (_server, handler) = server(ip).await;
        let sess = Session {
            iface: Some(OutboundInterface::auto_detect()),
            ..Default::default()
        };
        let resolver = answer(Some(ip));
        let conn = handler.prepare_conn(&sess, resolver.clone()).await.unwrap();
        assert_eq!(
            handler
                .prepare_conn(&sess, resolver.clone())
                .await
                .unwrap()
                .stable_id(),
            conn.stable_id()
        );
        drop(added);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(current_default_interface(socket2::Domain::IPV6).is_none());
        assert!(conn.close_reason().is_none());
        assert!(
            handler.prepare_conn(&sess, resolver).await.is_err(),
            "reused the old interface"
        );
    }
}

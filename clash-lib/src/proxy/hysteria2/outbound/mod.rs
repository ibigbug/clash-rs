use super::datagram::HysteriaDatagramOutbound;
use crate::{
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedDatagramWrapper,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
    },
    common::tls::{DefaultTlsVerifier, build_tls_client_config},
    proxy::{
        ConnectorType, DialWithConnector, OutboundHandler, OutboundType,
        PlainProxyAPIResponse, converters::hysteria2::PortGenerator,
        utils::new_udp_socket,
    },
    session::{Session, SocksAddr},
};
use erased_serde::Serialize as ErasedSerialize;
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tracing::warn;
use wind_hysteria2::{Hysteria2Options, Hysteria2Outbound, Hysteria2Session};
use wind_quic::quinn::QuinnConnection;
use wind_quinn::{
    ClientConfig, EndpointConfig, TokioRuntime, TransportConfig,
    crypto::rustls::QuicClientConfig,
};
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
    /// Upload and download in decimal Mbps. Zero selects automatic control per
    /// direction.
    pub up_down: Option<(u64, u64)>,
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

pub struct Handler {
    opts: HystOption,
    crypto: Arc<QuicClientConfig>,
    ctx: Arc<wind_core::AppContext>,
    outbound: Hysteria2Outbound,
    support_udp: AtomicBool,
}

impl Drop for Handler {
    fn drop(&mut self) {
        self.ctx.token.cancel();
    }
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

        // Set ALPN to `h3` default
        tls_config.alpn_protocols = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|x| x.as_bytes().to_vec()).collect()
        };

        let crypto = Arc::new(
            QuicClientConfig::try_from(tls_config).map_err(io::Error::other)?,
        );
        let ctx = Arc::new(wind_core::AppContext::default());
        let bandwidth = |mbps: u64| {
            mbps.checked_mul(125_000).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Hysteria 2 bandwidth exceeds u64 bytes per second",
                )
            })
        };
        let (upload, download) = opts.up_down.unwrap_or_default();
        let options = Hysteria2Options::new(
            opts.addr.clone().into(),
            opts.passwd.clone(),
            opts.sni.clone(),
            opts.skip_cert_verify,
        )
        .map_err(io::Error::other)?
        .with_bandwidth(bandwidth(upload)?, bandwidth(download)?, false);
        let outbound = Hysteria2Outbound::new(ctx.clone(), options);
        Ok(Self {
            opts,
            crypto,
            ctx,
            outbound,
            support_udp: AtomicBool::new(true),
        })
    }

    async fn endpoint(
        &self,
        sess: &Session,
        peer: SocketAddr,
    ) -> io::Result<wind_quinn::Endpoint> {
        use quinn::Runtime;
        let socket: Arc<dyn quinn::AsyncUdpSocket> = if let Some(ports) =
            &self.opts.ports
        {
            Arc::new(super::udp_hop::UdpHop::new(
                peer,
                ports.clone(),
                self.opts.hop_interval,
                sess.iface.clone(),
                sess.so_mark,
            )?)
        } else {
            let socket =
                new_udp_socket(None, sess.iface.as_ref(), sess.so_mark, Some(peer))
                    .await?
                    .into_std()?;
            if self.opts.obfs.is_none() {
                return wind_quinn::Endpoint::new(
                    EndpointConfig::default(),
                    None,
                    socket,
                    Arc::new(TokioRuntime),
                );
            }
            quinn::TokioRuntime.wrap_udp_socket(socket)?
        };
        let socket = match &self.opts.obfs {
            Some(Obfs::Salamander(obfs)) => {
                Arc::new(super::salamander::Salamander::from_abstract(
                    socket,
                    obfs.key.clone(),
                )) as Arc<dyn quinn::AsyncUdpSocket>
            }
            None => socket,
        };
        wind_quinn::Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            super::socket::adapt(socket),
            Arc::new(TokioRuntime),
        )
    }

    async fn session(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<Arc<Hysteria2Session>> {
        let session = self
            .outbound
            .session_with(|brutal| async move {
                let server_socket_addr = match self.opts.addr.clone() {
                    SocksAddr::Ip(ip) => ip,
                    SocksAddr::Domain(d, port) => {
                        // Not enhanced: the server must never resolve to a fake
                        // IP.
                        let ip = resolver
                            .resolve(d.as_str(), false)
                            .await
                            .map_err(io::Error::other)?
                            .ok_or_else(|| {
                                io::Error::other(format!(
                                    "resolve domain {d} failed"
                                ))
                            })?;
                        SocketAddr::new(ip, port)
                    }
                };

                let ep = self.endpoint(sess, server_socket_addr).await?;
                let mut transport = TransportConfig::default();
                if self.opts.disable_mtu_discovery {
                    transport.mtu_discovery_config(None);
                }
                transport.max_idle_timeout(Some(
                    Self::DEFAULT_MAX_IDLE_TIMEOUT
                        .try_into()
                        .map_err(io::Error::other)?,
                ));
                transport
                    .keep_alive_interval(Some(std::time::Duration::from_secs(10)));
                if let Some(factory) = brutal {
                    transport.congestion_controller_factory(factory);
                }
                let mut config = ClientConfig::new(self.crypto.clone());
                config.transport_config(Arc::new(transport));
                ep.set_default_client_config(config);
                let host = self
                    .opts
                    .sni
                    .clone()
                    .unwrap_or_else(|| server_socket_addr.ip().to_string());
                let conn = ep
                    .connect(server_socket_addr, &host)
                    .map_err(io::Error::other)?
                    .await
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(QuinnConnection::with_endpoint(conn, ep))
            })
            .await
            .map_err(io::Error::other)?;
        self.support_udp
            .store(session.supports_udp(), Ordering::Relaxed);
        Ok(session)
    }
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
        self.support_udp.load(Ordering::Relaxed)
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedInstrumentedStream> {
        let authed_conn = self.session(sess, resolver).await?;
        let hy_stream = authed_conn
            .open_tcp(&sess.destination.clone().into())
            .await
            .map_err(io::Error::other)?;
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
        let authed_conn = self.session(sess, resolver).await?;
        if !authed_conn.supports_udp() {
            return Err(io::Error::other(
                "Hysteria 2 server does not support UDP relay",
            ));
        }
        let hy_datagram = HysteriaDatagramOutbound::new(
            authed_conn,
            sess,
            self.opts.udp_mtu.map_or(usize::MAX, |m| m as usize),
        );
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

#[cfg(all(test, docker_test))]
mod tests {

    use std::{
        io::Write,
        net::{IpAddr, Ipv4Addr},
        str::FromStr,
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
            up_down: Some((100, 100)),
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

    #[tokio::test]
    async fn server_lookup_bypasses_fake_ip() {
        crate::setup_default_crypto_provider();
        let handler = Handler::new(HystOption {
            name: "hy2".to_owned(),
            addr: SocksAddr::Domain("hy2.test".to_owned(), 443),
            ports: None,
            sni: None,
            passwd: "test".into(),
            obfs: None,
            skip_cert_verify: true,
            alpn: vec![],
            hop_interval: None,
            up_down: None,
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
            .session(&Session::default(), Arc::new(resolver))
            .await;
        assert!(result.is_err());
    }
}

use super::{ClashResolver, Client, EdnsClientSubnet, runtime::DnsRuntimeProvider};
use crate::app::net::SocketMark;
use std::{
    fmt::{Debug, Display, Formatter},
    net::{self, IpAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;

use hickory_net::{
    DnsHandle, client, h2::HttpsClientStream, tcp::TcpClientStream,
    tls::tls_client_connect, udp::UdpClientStream, xfer::FirstAnswer,
};
use hickory_proto::{
    op::{self, DnsRequest, DnsRequestOptions, Message},
    rr::{
        RecordType,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{sync::RwLock, task::JoinHandle};
use tracing::{info, instrument, warn};

use crate::{
    Error,
    app::{
        dns::{self, RuleDispatch},
        net::{OutboundBinding, OutboundInterface, SharedOutboundInterface},
    },
    common::tls::{self, GLOBAL_ROOT_STORE},
    dns::{ThreadSafeDNSClient, dhcp::DhcpClient},
    proxy::OutboundHandler,
};
use anyhow::anyhow;

#[derive(Clone, Debug, PartialEq)]
pub enum DNSNetMode {
    Udp,
    Tcp,
    DoT,
    DoH,
    Dhcp,
}

impl Display for DNSNetMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp => write!(f, "UDP"),
            Self::Tcp => write!(f, "TCP"),
            Self::DoT => write!(f, "DoT"),
            Self::DoH => write!(f, "DoH"),
            Self::Dhcp => write!(f, "DHCP"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy;
    use hickory_proto::{
        op,
        rr::{Name, rdata::opt::EdnsOption},
    };
    fn client_with_ecs(ecs: Option<EdnsClientSubnet>) -> DnsClient {
        let proxy = Arc::new(proxy::direct::Handler::new("test-proxy"));
        let addr = net::SocketAddr::new(net::IpAddr::from([127, 0, 0, 1]), 53);
        DnsClient {
            inner: Arc::new(RwLock::new(Inner {
                c: None,
                bg_handle: None,
                generation: 0,
            })),
            rebuild_lock: Default::default(),
            cfg: DnsConfig::Udp(addr, None, proxy.clone(), None),
            proxy,
            host: url::Host::Domain("example.org".to_string()),
            port: 53,
            net: DNSNetMode::Udp,
            iface: None,
            default_iface: None,
            ecs,
            rule_dispatch: None,
        }
    }

    fn interface(name: &str, index: u32) -> OutboundInterface {
        OutboundInterface::from(network_interface::NetworkInterface {
            name: name.to_owned(),
            addr: vec![],
            mac_addr: None,
            index,
            internal: false,
        })
    }

    #[tokio::test]
    async fn clients_follow_the_shared_interface_unless_pinned() {
        let shared: SharedOutboundInterface = Arc::new(RwLock::new(Some(
            OutboundBinding::Fixed(interface("en0", 4)),
        )));
        let mut client = client_with_ecs(None);
        client.default_iface = Some(shared.clone());
        assert_eq!(
            client
                .effective_iface()
                .await
                .unwrap()
                .fixed()
                .unwrap()
                .name,
            "en0"
        );

        *shared.write().await = Some(OutboundBinding::Fixed(interface("en7", 9)));
        assert_eq!(
            client
                .effective_iface()
                .await
                .unwrap()
                .fixed()
                .unwrap()
                .index,
            9
        );

        client.iface = Some(interface("utun9", 30));
        assert_eq!(
            client
                .effective_iface()
                .await
                .unwrap()
                .fixed()
                .unwrap()
                .name,
            "utun9"
        );
    }

    #[tokio::test]
    async fn reset_drops_the_connection() {
        let client = client_with_ecs(None);
        let bg = tokio::spawn(std::future::pending::<()>());
        client.inner.write().await.bg_handle = Some(bg);
        client.reset().await;
        let inner = client.inner.read().await;
        assert!(inner.c.is_none() && inner.bg_handle.is_none());
    }

    #[tokio::test]
    async fn a_connection_overtaken_by_a_reset_is_not_kept() {
        let client = client_with_ecs(None);
        let generation = client.inner.read().await.generation;
        let (c, bg) = client.rebuild_with_retries().await.unwrap();
        client.reset().await;
        assert!(client.publish(generation, c, bg).await.is_none());
        assert!(client.live_client().await.is_none());

        let generation = client.inner.read().await.generation;
        let (c, bg) = client.rebuild_with_retries().await.unwrap();
        assert!(client.publish(generation, c, bg).await.is_some());
        assert!(client.live_client().await.is_some());
    }

    fn build_message(record_type: RecordType) -> Message {
        let mut msg = Message::new(
            0,
            hickory_proto::op::MessageType::Query,
            hickory_proto::op::OpCode::Query,
        );
        let mut query = op::Query::new();
        query.set_name(Name::from_ascii("example.org").expect("valid name"));
        query.set_query_type(record_type);
        msg.add_query(query);
        msg
    }

    #[test]
    fn apply_edns_client_subnet_adds_ipv4_option() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: None,
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::A);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should exist");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([1, 2, 3, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 24);
            }
            _ => panic!("unexpected edns option"),
        }
    }

    #[test]
    fn apply_edns_client_subnet_prefers_ipv6_for_aaaa() {
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: Some("2001:db8::/48".parse().unwrap()),
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::AAAA);

        client.apply_edns_client_subnet(&mut msg);

        let _edns = msg.edns.as_ref().expect("edns should exist");
        let ecs = EdnsClientSubnet {
            ipv4: Some("1.2.3.4/24".parse().unwrap()),
            ipv6: None,
        };
        let client = client_with_ecs(Some(ecs));
        let mut msg = build_message(RecordType::A);

        let mut edns = hickory_proto::op::Edns::new();
        {
            let opts = edns.options_mut();
            opts.insert(EdnsOption::Subnet(ClientSubnet::new(
                net::IpAddr::from([9, 8, 7, 0]),
                24,
                24,
            )));
        }
        msg.set_edns(edns);

        client.apply_edns_client_subnet(&mut msg);

        let edns = msg.edns.as_ref().expect("edns should remain");
        let option = edns
            .option(EdnsCode::Subnet)
            .expect("subnet option missing");
        match option {
            EdnsOption::Subnet(subnet) => {
                assert_eq!(subnet.addr(), net::IpAddr::from([9, 8, 7, 0]));
                assert_eq!(subnet.source_prefix(), 24);
                assert_eq!(subnet.scope_prefix(), 24);
            }
            _ => panic!("unexpected edns option"),
        }
    }
}

impl FromStr for DNSNetMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "UDP" => Ok(Self::Udp),
            "TCP" => Ok(Self::Tcp),
            "DoH" => Ok(Self::DoH),
            "DoT" => Ok(Self::DoT),
            "DHCP" => Ok(Self::Dhcp),
            _ => Err(Error::DNSError("unsupported protocol".into())),
        }
    }
}

#[derive(Clone)]
pub struct Opts {
    pub father: Option<Arc<dyn ClashResolver>>,
    pub host: url::Host<String>,
    pub port: u16,
    pub net: DNSNetMode,
    /// Interface the nameserver config pins this client to.
    pub iface: Option<OutboundInterface>,
    /// Interface to follow when `iface` is unset; read on every reconnect.
    pub default_iface: Option<SharedOutboundInterface>,
    pub proxy: Arc<dyn OutboundHandler>,
    pub ecs: Option<EdnsClientSubnet>,
    pub fw_mark: Option<SocketMark>,
    /// When set, upstream dials consult the rule engine (see
    /// `DnsRuntimeProvider::pick_outbound`). Only populated for `nameserver`,
    /// `fallback`, and `nameserver-policy` clients when `dns.respect-rules`
    /// is true; bootstrap clients (`default-nameserver`,
    /// `proxy-server-nameserver`) leave this `None`.
    pub rule_dispatch: Option<Arc<RuleDispatch>>,
}

enum DnsConfig {
    Udp(
        net::SocketAddr,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        Option<SocketMark>,
    ),
    Tcp(
        net::SocketAddr,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        Option<SocketMark>,
    ),
    Tls(
        net::SocketAddr,
        url::Host<String>,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        Option<SocketMark>,
    ),
    Https(
        net::SocketAddr,
        url::Host<String>,
        Option<OutboundInterface>,
        Arc<dyn OutboundHandler>,
        Option<SocketMark>,
    ),
}

impl Display for DnsConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self {
            DnsConfig::Udp(addr, iface, proxy, _) => {
                write!(f, "UDP: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "via proxy: {}", proxy.name())?;
                Ok(())
            }
            DnsConfig::Tcp(addr, iface, proxy, _) => {
                write!(f, "TCP: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "via proxy: {}", proxy.name())?;
                Ok(())
            }
            DnsConfig::Tls(addr, host, iface, proxy, _) => {
                write!(f, "TLS: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "host: {host}")?;
                write!(f, "via proxy: {}", proxy.name())
            }
            DnsConfig::Https(addr, host, iface, proxy, _) => {
                write!(f, "HTTPS: {}:{} ", addr.ip(), addr.port())?;
                if let Some(iface) = iface {
                    write!(f, "bind: {iface} ")?;
                }
                write!(f, "host: {host}")?;
                write!(f, "via proxy: {}", proxy.name())
            }
        }
    }
}

struct Inner {
    c: Option<client::Client<DnsRuntimeProvider>>,
    bg_handle: Option<JoinHandle<()>>,
    /// Bumped by `reset`: a connection set up before it may use the old
    /// interface, and is not kept.
    generation: u64,
}

/// DnsClient
pub struct DnsClient {
    inner: Arc<RwLock<Inner>>,
    /// Serializes (re)connects so concurrent queries don't each rebuild the
    /// stream, without holding `inner` across the connect and its retries.
    rebuild_lock: tokio::sync::Mutex<()>,

    cfg: DnsConfig,
    proxy: Arc<dyn OutboundHandler>,

    // debug purpose
    host: url::Host<String>,
    port: u16,
    net: DNSNetMode,
    iface: Option<OutboundInterface>,
    default_iface: Option<SharedOutboundInterface>,
    ecs: Option<EdnsClientSubnet>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
}

impl DnsClient {
    async fn effective_iface(&self) -> Option<OutboundBinding> {
        match (&self.iface, &self.default_iface) {
            (Some(iface), _) => Some(OutboundBinding::Fixed(iface.clone())),
            (None, Some(default)) => default.read().await.clone(),
            (None, None) => None,
        }
    }

    /// The current client handle, if its background task is still running.
    async fn live_client(&self) -> Option<client::Client<DnsRuntimeProvider>> {
        let inner = self.inner.read().await;
        match (&inner.c, &inner.bg_handle) {
            (Some(c), Some(bg)) if !bg.is_finished() => Some(c.clone()),
            _ => None,
        }
    }

    /// Connects and publishes the new client. A connection that a reset
    /// overtook may use the interface from before it: it is dropped, and
    /// the connect repeated with the current one. Run under `rebuild_lock`.
    async fn connect(&self) -> anyhow::Result<client::Client<DnsRuntimeProvider>> {
        loop {
            let generation = self.inner.read().await.generation;
            let (client, bg) = self.rebuild_with_retries().await?;
            if let Some(client) = self.publish(generation, client, bg).await {
                return Ok(client);
            }
            info!(
                "network changed while connecting, reconnecting: {}",
                &self.cfg
            );
        }
    }

    /// Stores the client unless a reset happened since `generation`.
    async fn publish(
        &self,
        generation: u64,
        client: client::Client<DnsRuntimeProvider>,
        bg: JoinHandle<()>,
    ) -> Option<client::Client<DnsRuntimeProvider>> {
        let mut inner = self.inner.write().await;
        if inner.generation != generation {
            bg.abort();
            return None;
        }
        inner.c = Some(client.clone());
        inner.bg_handle = Some(bg);
        Some(client)
    }

    /// Rebuild the DNS stream with retries, waiting between attempts.
    /// Observed on iOS: EADDRNOTAVAIL during network transitions can break
    /// DNS client connections; retrying gives the OS time to settle.
    async fn rebuild_with_retries(
        &self,
    ) -> anyhow::Result<(client::Client<DnsRuntimeProvider>, JoinHandle<()>)> {
        const MAX_RETRIES: u32 = 3;
        const RETRY_DELAY: Duration = Duration::from_millis(200);

        for attempt in 0..=MAX_RETRIES {
            let iface = self.effective_iface().await;
            match dns_stream_builder(&self.cfg, iface, self.rule_dispatch.clone())
                .await
            {
                Ok(result) => {
                    if attempt > 0 {
                        info!(
                            "{}: dns client rebuild succeeded on attempt {}/{}",
                            self.id(),
                            attempt + 1,
                            MAX_RETRIES + 1
                        );
                    }
                    return Ok(result);
                }
                Err(e) if attempt < MAX_RETRIES => {
                    warn!(
                        "{}: dns client rebuild attempt {}/{} failed: {e:#}, \
                         retrying in {}ms",
                        self.id(),
                        attempt + 1,
                        MAX_RETRIES + 1,
                        RETRY_DELAY.as_millis()
                    );
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                Err(e) => {
                    warn!(
                        "{}: dns client rebuild failed after {} attempts: {e:#}",
                        self.id(),
                        MAX_RETRIES + 1
                    );
                    return Err(e.into());
                }
            }
        }
        unreachable!()
    }
}

impl DnsClient {
    pub async fn new_client(opts: Opts) -> anyhow::Result<ThreadSafeDNSClient> {
        // TODO: use proxy to connect?

        if matches!(opts.net, DNSNetMode::Dhcp) {
            let host = opts.host.to_string();
            return Ok(Arc::new(
                DhcpClient::new(&host, opts.iface, opts.default_iface, opts.fw_mark)
                    .await,
            ));
        }

        let mut ip: Option<IpAddr> = None;
        let need_resolve = match &opts.host {
            url::Host::Domain(v) => Some(v),
            url::Host::Ipv4(v) => {
                ip = Some(net::IpAddr::V4(*v));
                None
            }
            url::Host::Ipv6(v) => {
                ip = Some(net::IpAddr::V6(*v));
                None
            }
        };

        let resolved_ip = match need_resolve {
            Some(domain) => match opts.father {
                Some(father) => match father.resolve(domain, false).await? {
                    Some(ip) => Some(ip),
                    _ => {
                        return Err(Error::InvalidConfig(format!(
                            "can't resolve default DNS: {}",
                            domain
                        ))
                        .into());
                    }
                },
                _ => {
                    return Err(Error::DNSError(format!(
                        "unable to resolve DNS hostname {} without a default \
                         resolver",
                        domain
                    ))
                    .into());
                }
            },
            None => None,
        };
        let ip = ip.or(resolved_ip).ok_or_else(|| {
            anyhow!(
                "invalid DNS host: {}, unable to parse as IP and no default \
                 resolver",
                opts.host
            )
        })?;
        match opts.net {
            DNSNetMode::Udp => {
                let cfg = DnsConfig::Udp(
                    net::SocketAddr::new(ip, opts.port),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        generation: 0,
                    })),
                    rebuild_lock: Default::default(),
                    cfg,
                    proxy: opts.proxy,
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    default_iface: opts.default_iface.clone(),
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                }))
            }
            DNSNetMode::Tcp => {
                let cfg = DnsConfig::Tcp(
                    net::SocketAddr::new(ip, opts.port),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        generation: 0,
                    })),
                    rebuild_lock: Default::default(),

                    cfg,
                    proxy: opts.proxy,
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    default_iface: opts.default_iface.clone(),
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                }))
            }
            DNSNetMode::DoT => {
                let cfg = DnsConfig::Tls(
                    net::SocketAddr::new(ip, opts.port),
                    opts.host.clone(),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        generation: 0,
                    })),
                    rebuild_lock: Default::default(),
                    cfg,
                    proxy: opts.proxy,
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    default_iface: opts.default_iface.clone(),
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                }))
            }
            DNSNetMode::DoH => {
                let cfg = DnsConfig::Https(
                    net::SocketAddr::new(ip, opts.port),
                    opts.host.clone(),
                    opts.iface.clone(),
                    opts.proxy.clone(),
                    opts.fw_mark,
                );
                Ok(Arc::new(Self {
                    inner: Arc::new(RwLock::new(Inner {
                        c: None,
                        bg_handle: None,
                        generation: 0,
                    })),
                    rebuild_lock: Default::default(),

                    cfg,
                    proxy: opts.proxy,
                    host: opts.host,
                    port: opts.port,
                    net: opts.net,
                    iface: opts.iface,
                    default_iface: opts.default_iface.clone(),
                    ecs: opts.ecs.clone(),
                    rule_dispatch: opts.rule_dispatch.clone(),
                }))
            }
            DNSNetMode::Dhcp => unreachable!("."),
        }
    }

    fn apply_edns_client_subnet(&self, message: &mut Message) {
        let Some(ecs) = &self.ecs else {
            return;
        };

        if ecs.ipv4.is_none() && ecs.ipv6.is_none() {
            return;
        }

        if message
            .edns
            .as_ref()
            .is_some_and(|edns| edns.option(EdnsCode::Subnet).is_some())
        {
            return;
        }

        let prefer_ipv6 = matches!(
            message.queries.first().map(|q| q.query_type()),
            Some(RecordType::AAAA)
        );

        let candidate = if prefer_ipv6 {
            ecs.ipv6
                .map(|ipv6| (net::IpAddr::from(ipv6.network()), ipv6.prefix_len()))
                .or_else(|| {
                    ecs.ipv4.map(|ipv4| {
                        (net::IpAddr::from(ipv4.network()), ipv4.prefix_len())
                    })
                })
        } else {
            ecs.ipv4
                .map(|ipv4| (net::IpAddr::from(ipv4.network()), ipv4.prefix_len()))
                .or_else(|| {
                    ecs.ipv6.map(|ipv6| {
                        (net::IpAddr::from(ipv6.network()), ipv6.prefix_len())
                    })
                })
        };

        let Some((addr, prefix)) = candidate else {
            return;
        };

        let edns = message
            .edns
            .get_or_insert_with(hickory_proto::op::Edns::new);

        let options = edns.options_mut();
        options.remove(EdnsCode::Subnet);
        options.insert(EdnsOption::Subnet(ClientSubnet::new(addr, prefix, prefix)));
    }
}

impl Debug for DnsClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsClient")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("net", &self.net)
            .field("iface", &self.iface)
            .field("proxy", &self.proxy.name())
            .finish()
    }
}

#[async_trait]
impl Client for DnsClient {
    fn id(&self) -> String {
        format!("{}#{}:{}", self.net, self.host, self.port)
    }

    async fn reset(&self) {
        let mut inner = self.inner.write().await;
        inner.generation += 1;
        if let Some(bg) = inner.bg_handle.take() {
            bg.abort();
        }
        inner.c = None;
    }

    #[instrument(skip(msg), level = "trace")]
    async fn exchange(&self, msg: &Message) -> anyhow::Result<Message> {
        // Neither lock is held across the upstream query: the client handle
        // is cloned out, and (re)connects run under `rebuild_lock` only.
        let client = match self.live_client().await {
            Some(client) => client,
            None => {
                let _rebuild = self.rebuild_lock.lock().await;
                // Another query may have rebuilt the stream while we waited.
                match self.live_client().await {
                    Some(client) => client,
                    None => {
                        if self.inner.read().await.bg_handle.is_some() {
                            warn!(
                                "dns client background task is finished, likely \
                                 connection closed, restarting a new one"
                            );
                        } else {
                            info!("initializing dns client: {}", &self.cfg);
                        }
                        self.connect().await?
                    }
                }
            }
        };

        let mut outbound = msg.clone();
        self.apply_edns_client_subnet(&mut outbound);

        let mut req = DnsRequest::new(outbound, DnsRequestOptions::default());
        if req.metadata.id == 0 {
            req.metadata.id = rand::random::<u16>();
        }
        client
            .send(req)
            .first_answer()
            .await
            .map_err(|x| Error::DNSError(x.to_string()).into())
            .map(|x: op::DnsResponse| x.into_message())
    }
}

async fn dns_stream_builder(
    cfg: &DnsConfig,
    iface: Option<OutboundBinding>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
) -> Result<(client::Client<DnsRuntimeProvider>, JoinHandle<()>), Error> {
    let dns_resolver = Arc::new(dns::SystemResolver::new(false)?);
    match cfg {
        DnsConfig::Udp(addr, _, proxy, fw_mark) => {
            let stream = UdpClientStream::builder(
                *addr,
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                ),
            )
            .with_timeout(Some(Duration::from_secs(5)))
            .build();

            let (x, y) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
            Ok((x, tokio::spawn(y)))
        }
        DnsConfig::Tcp(addr, _, proxy, fw_mark) => {
            let (stream_future, sender) = TcpClientStream::new(
                *addr,
                None,
                Some(Duration::from_secs(5)),
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                ),
            );

            let stream = stream_future
                .await
                .map_err(|x| Error::DNSError(x.to_string()))?;
            let (x, y) = client::Client::<DnsRuntimeProvider>::new(stream, sender);
            Ok((x, tokio::spawn(y)))
        }
        DnsConfig::Tls(addr, host, _, proxy, fw_mark) => {
            let mut tls_config = ClientConfig::builder()
                .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                .with_no_client_auth();
            tls_config.alpn_protocols = vec!["dot".into(), "h2".into()];

            let addr = *addr;
            let host = host.clone();

            let server_name = ServerName::try_from(host.to_string())
                .map_err(|e| Error::DNSError(e.to_string()))?;
            let (stream_future, sender) = tls_client_connect(
                addr,
                server_name,
                Arc::new(tls_config),
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                ),
            );

            let stream = stream_future
                .await
                .map_err(|x| Error::DNSError(x.to_string()))?;
            let (x, y) = client::Client::<DnsRuntimeProvider>::with_timeout(
                stream,
                sender,
                Duration::from_secs(5),
            );
            Ok((x, tokio::spawn(y)))
        }
        DnsConfig::Https(addr, host, _, proxy, fw_mark) => {
            let mut tls_config = ClientConfig::builder()
                .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                .with_no_client_auth();
            tls_config.alpn_protocols = vec!["h2".into()];

            let host_ip = match host {
                url::Host::Ipv4(ip) => Some(IpAddr::V4(*ip)),
                url::Host::Ipv6(ip) => Some(IpAddr::V6(*ip)),
                _ => None,
            };
            if host_ip == Some(addr.ip()) {
                tls_config.dangerous().set_certificate_verifier(Arc::new(
                    tls::NoHostnameTlsVerifier::new(),
                ));
            }
            let stream = HttpsClientStream::builder(
                Arc::new(tls_config),
                DnsRuntimeProvider::new(
                    proxy.clone(),
                    dns_resolver,
                    iface.clone(),
                    *fw_mark,
                    rule_dispatch.clone(),
                ),
            )
            .build(*addr, host.to_string().into(), "/dns-query".into())
            .await
            .map_err(|x| Error::DNSError(x.to_string()))?;

            let (x, y) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
            Ok((x, tokio::spawn(y)))
        }
    }
}

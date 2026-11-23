use crate::{
    Error,
    app::{
        dns::helper::build_dns_response_message,
        net::{DEFAULT_OUTBOUND_INTERFACE, OutboundInterface},
        profile::ThreadSafeCacheFile,
    },
    common::trie,
    config::def::DNSMode,
    dns::{
        ClashResolver, Config, ResolverKind, RuleDispatch, ThreadSafeDNSClient,
        fakeip::{FakeDns, FileStore, InMemStore, Pool, Store},
        filters::{
            DomainFilter, FallbackDomainFilter, FallbackIPFilter, GeoIPFilter,
            IPNetFilter, PendingMmdb,
        },
        helper::make_clients,
        parse_ip_literal,
    },
};
use anyhow::anyhow;
use async_trait::async_trait;
use futures::{FutureExt, TryFutureExt};
use hickory_proto::{op, rr};
use rand::seq::IndexedRandom;
use std::{
    collections::{HashMap, hash_map::Entry},
    net,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::{RwLock, broadcast};
use tracing::{debug, error, instrument, trace, warn};

struct ResponseCacheState {
    entries: hickory_resolver::ResponseCache,
    capacity: u64,
    generation: u64,
}

impl ResponseCacheState {
    fn new(capacity: u64) -> Self {
        Self {
            entries: hickory_resolver::ResponseCache::new(
                capacity,
                Default::default(),
            ),
            capacity,
            generation: 0,
        }
    }
}

type LookupResult =
    Result<Vec<net::IpAddr>, Arc<dyn std::error::Error + Send + Sync>>;
type LookupKey = (op::Query, Option<u64>);

pub struct EnhancedResolver {
    ipv6: AtomicBool,
    hosts: Option<trie::StringTrie<net::IpAddr>>,
    main: Vec<ThreadSafeDNSClient>,
    pending_lookups: Mutex<HashMap<LookupKey, broadcast::Sender<LookupResult>>>,

    fallback: Option<Vec<ThreadSafeDNSClient>>,
    fallback_domain_filters: Option<Vec<Box<dyn FallbackDomainFilter>>>,
    fallback_ip_filters: Option<Vec<Box<dyn FallbackIPFilter>>>,

    lru_cache: Option<std::sync::RwLock<ResponseCacheState>>,
    policy: Option<trie::StringTrie<Vec<ThreadSafeDNSClient>>>,

    proxy_resolver: Option<Vec<ThreadSafeDNSClient>>,
    /// Upstream proxy names must bypass fake-IP resolution.
    proxy_server_domains: Option<trie::StringTrie<bool>>,

    fake_dns: Option<FakeDns>,

    reverse_lookup_cache:
        Option<Arc<RwLock<lru_time_cache::LruCache<net::IpAddr, String>>>>,
}

impl EnhancedResolver {
    /// For testing purpose
    #[cfg(test)]
    pub async fn new_default() -> Self {
        use std::net::Ipv4Addr;

        use crate::app::dns::dns_client::DNSNetMode;

        use crate::app::dns::config::NameServer;

        EnhancedResolver {
            pending_lookups: Mutex::default(),
            ipv6: AtomicBool::new(false),
            hosts: None,
            main: make_clients(
                vec![NameServer {
                    net: DNSNetMode::Udp,
                    host: url::Host::Ipv4(Ipv4Addr::from_octets([8, 8, 8, 8])),
                    port: 53,
                    interface: None,
                    proxy: None,
                }],
                None,
                std::sync::Arc::new(tokio::sync::RwLock::new(
                    std::collections::HashMap::new(),
                )),
                None,
                None,
                None,
            )
            .await,
            fallback: None,
            fallback_domain_filters: None,
            fallback_ip_filters: None,
            lru_cache: None,
            policy: None,

            proxy_resolver: None,
            proxy_server_domains: None,

            fake_dns: None,

            reverse_lookup_cache: None,
        }
    }

    pub async fn new(
        cfg: Config,
        store: ThreadSafeCacheFile,
        mmdb: Option<PendingMmdb>,
        outbounds: crate::proxy::utils::OutboundHandlerRegistry,
        rule_dispatch: Option<Arc<RuleDispatch>>,
    ) -> Self {
        let interface = DEFAULT_OUTBOUND_INTERFACE.read().await.clone();
        Self::new_with_interface(
            cfg,
            store,
            mmdb,
            outbounds,
            rule_dispatch,
            interface.as_ref(),
        )
        .await
    }

    pub(super) async fn new_with_interface(
        mut cfg: Config,
        store: ThreadSafeCacheFile,
        mmdb: Option<PendingMmdb>,
        outbounds: crate::proxy::utils::OutboundHandlerRegistry,
        rule_dispatch: Option<Arc<RuleDispatch>>,
        interface: Option<&OutboundInterface>,
    ) -> Self {
        cfg.inherit_interface(interface);
        let edns_client_subnet = cfg.edns_client_subnet.clone();

        let default_resolver = Arc::new(EnhancedResolver {
            pending_lookups: Mutex::default(),
            ipv6: AtomicBool::new(false),
            hosts: None,
            main: make_clients(
                cfg.default_nameserver.clone(),
                None,
                Arc::new(RwLock::new(std::collections::HashMap::new())),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                // default-nameserver is the bootstrap path used to resolve
                // DoH/DoT hostnames — it MUST NOT go through the rule engine.
                None,
            )
            .await,
            fallback: None,
            fallback_domain_filters: None,
            fallback_ip_filters: None,
            lru_cache: None,
            policy: None,

            proxy_resolver: None,
            proxy_server_domains: None,

            fake_dns: None,

            reverse_lookup_cache: None,
        });

        let proxy_resolver =
            if let Some(proxy_resolver) = cfg.proxy_server_nameserver {
                let clients = make_clients(
                    proxy_resolver,
                    Some(default_resolver.clone()),
                    Arc::new(RwLock::new(std::collections::HashMap::new())),
                    edns_client_subnet.clone(),
                    cfg.fw_mark,
                    // proxy-server-nameserver resolves the proxies themselves;
                    // routing it through rules would create a bootstrap cycle.
                    None,
                )
                .await;
                if clients.is_empty() {
                    warn!(
                        "no usable proxy-server-nameserver clients were \
                         initialized; proxy server domain resolution will fall \
                         back to the main nameservers"
                    );
                    None
                } else {
                    Some(clients)
                }
            } else {
                None
            };

        // Only plain outbounds are available before the manager finishes
        // initialization.
        let plain_outbounds = outbounds.read().await;
        let proxy_server_domains = plain_outbounds
            .values()
            .filter_map(|x| x.server_name())
            .collect::<Vec<_>>();

        let proxy_server_domains_trie = if !proxy_server_domains.is_empty() {
            let mut domains = trie::StringTrie::new();
            for server in proxy_server_domains {
                domains.insert(&Self::proxy_domain_key(server), Arc::new(true));
                debug!("added proxy server domain: {}", server);
            }
            Some(domains)
        } else {
            None
        };

        Self {
            pending_lookups: Mutex::default(),
            ipv6: AtomicBool::new(cfg.ipv6),
            main: make_clients(
                cfg.nameserver.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
            )
            .await,
            hosts: cfg.hosts,
            fallback: if !cfg.fallback.is_empty() {
                Some(
                    make_clients(
                        cfg.fallback.clone(),
                        Some(default_resolver.clone()),
                        outbounds.clone(),
                        edns_client_subnet.clone(),
                        cfg.fw_mark,
                        rule_dispatch.clone(),
                    )
                    .await,
                )
            } else {
                None
            },
            fallback_domain_filters: if !cfg.fallback_filter.domain.is_empty() {
                Some(vec![Box::new(DomainFilter::new(
                    cfg.fallback_filter
                        .domain
                        .iter()
                        .map(|x| x.as_str())
                        .collect(),
                )) as Box<dyn FallbackDomainFilter>])
            } else {
                None
            },
            fallback_ip_filters: if cfg.fallback_filter.ip_cidr.is_some()
                || cfg.fallback_filter.geo_ip
            {
                let mut filters = vec![];

                if cfg.fallback_filter.geo_ip {
                    filters.push(Box::new(GeoIPFilter::new(
                        &cfg.fallback_filter.geo_ip_code,
                        mmdb,
                    ))
                        as Box<dyn FallbackIPFilter>);
                }

                if let Some(ipcidr) = &cfg.fallback_filter.ip_cidr {
                    for subnet in ipcidr {
                        filters.push(Box::new(IPNetFilter::new(*subnet))
                            as Box<dyn FallbackIPFilter>)
                    }
                }

                Some(filters)
            } else {
                None
            },
            lru_cache: Some(std::sync::RwLock::new(ResponseCacheState::new(1024))),
            policy: if !cfg.nameserver_policy.is_empty() {
                let mut p = trie::StringTrie::new();
                for (domain, ns) in &cfg.nameserver_policy {
                    p.insert(
                        domain.as_str(),
                        Arc::new(
                            make_clients(
                                vec![ns.to_owned()],
                                Some(default_resolver.clone()),
                                outbounds.clone(),
                                edns_client_subnet.clone(),
                                cfg.fw_mark,
                                rule_dispatch.clone(),
                            )
                            .await,
                        ),
                    );
                }
                Some(p)
            } else {
                None
            },
            fake_dns: match cfg.enhance_mode {
                DNSMode::FakeIp => {
                    let build_pool = |net: ipnet::IpNet| {
                        let cache: Box<dyn Store> = if cfg.store_fake_ip {
                            Box::new(FileStore::new(
                                store.clone(),
                                net.network().is_ipv6(),
                            ))
                        } else {
                            Box::new(InMemStore::new(1000))
                        };
                        RwLock::new(Pool::new(net, cache))
                    };
                    let mut skipped = trie::StringTrie::new();
                    for host in &cfg.fake_ip_filter {
                        skipped.insert(host, Arc::new(true));
                    }
                    Some(FakeDns {
                        ipv4: cfg.fake_ip_range.0.map(|net| build_pool(net.into())),
                        ipv6: cfg.fake_ip_range6.0.map(|net| build_pool(net.into())),
                        skipped_hostnames: skipped,
                    })
                }
                DNSMode::RedirHost => {
                    warn!(
                        "dns redir-host is not supported and will not do anything"
                    );
                    None
                }
                _ => None,
            },

            proxy_resolver,
            proxy_server_domains: proxy_server_domains_trie,

            reverse_lookup_cache: Some(Arc::new(RwLock::new(
                lru_time_cache::LruCache::with_expiry_duration_and_capacity(
                    Duration::from_secs(3), /* should be shorter than TTL so
                                             * client won't be connecting to a
                                             * different server after the ip is
                                             * reverse mapped to hostname and
                                             * being resolved again */
                    1024,
                ),
            ))),
        }
    }

    #[instrument(skip(message), level = "trace")]
    pub async fn batch_exchange(
        clients: &Vec<ThreadSafeDNSClient>,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        if clients.is_empty() {
            return Err(Error::DNSError(
                "no DNS clients available for query".into(),
            )
            .into());
        }
        let mut queries = Vec::new();
        for c in clients {
            queries.push(
                async move {
                    c.exchange(message)
                        .inspect_err(|x| {
                            error!(
                                client = c.id(),
                                err = ?x,
                                "resolve error");
                        })
                        .await
                }
                .boxed(),
            )
        }

        let timeout = tokio::time::sleep(Duration::from_secs(10));

        tokio::select! {
            result = futures::future::select_ok(queries) => match result {
                Ok(r) => Ok(r.0),
                Err(e) => Err(e),
            },
            _ = timeout => Err(Error::DNSError("DNS query timeout".into()).into())
        }
    }

    /// guaranteed to return at least 1 IP address when Ok
    async fn lookup_ip(
        &self,
        host: &str,
        record_type: rr::RecordType,
    ) -> anyhow::Result<Vec<net::IpAddr>> {
        let mut m = op::Message::query();
        let mut q = op::Query::new();
        let name = rr::Name::from_str_relaxed(host)
            .map_err(|_x| anyhow!("invalid domain: {}", host))?
            .append_domain(&rr::Name::root())?; // makes it FQDN
        q.set_name(name);
        q.set_query_type(record_type);
        // Concurrent connections often need the same A or AAAA record before
        // the response cache has it. Share only resolver-generated questions:
        // requests forwarded by the DNS server can carry client-specific EDNS.
        let (key, sender) = loop {
            // After a cache clear, start a new lookup instead of joining a
            // request from before the clear.
            let generation = self
                .lru_cache
                .as_ref()
                .and_then(|cache| cache.read().ok().map(|state| state.generation));
            let key = (q.clone(), generation);
            let mut receiver =
                match self.pending_lookups.lock().unwrap().entry(key.clone()) {
                    Entry::Vacant(entry) => {
                        break (key, entry.insert(broadcast::channel(1).0).clone());
                    }
                    Entry::Occupied(entry) => entry.get().subscribe(),
                };
            if let Ok(result) = receiver.recv().await {
                return Ok(result?);
            }
            // The leader was cancelled. Elect one remaining caller to retry.
        };
        crate::defer! { self.pending_lookups.lock().unwrap().remove(&key); }
        m.add_query(q);
        m.metadata.recursion_desired = true;

        let result = self.exchange(&m).await.and_then(|reply| {
            let ips = Self::ip_list_of_message(&reply);
            anyhow::ensure!(!ips.is_empty(), "no record for hostname: {}", host);
            Ok(ips)
        });
        let result: LookupResult =
            result.map_err(|e| e.into_boxed_dyn_error().into());
        let _ = sender.send(result.clone());
        Ok(result?)
    }

    #[instrument(skip_all, level = "trace")]
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message> {
        let q = message
            .queries
            .first()
            .ok_or_else(|| anyhow!("invalid query"))?;

        trace!(q = q.to_string(), "start");

        let cache_generation = if let Some(lru_lock) = &self.lru_cache
            && let Ok(guard) = lru_lock.read()
        {
            if let Some(Ok(cached)) = guard.entries.get(q, Instant::now()).map(|c| {
                c.inspect_err(|x| warn!("failed to get cached message: {}", x))
            }) {
                trace!(
                    q = q.to_string(),
                    "cache hit for DNS query, returning cached response",
                );
                let mut reply = build_dns_response_message(message, true, false);
                reply.add_answers(cached.answers.iter().cloned());
                return Ok(reply);
            }
            Some(guard.generation)
        } else {
            None
        };

        trace!(q = q.to_string(), "querying resolver");
        let res =
            self.exchange_no_cache(message, cache_generation)
                .await
                .map(|mut r| {
                    if let Some(edns) = r.edns.as_mut() {
                        // Remove only padding options, keep everything else
                        edns.options_mut().remove(rr::rdata::opt::EdnsCode::Padding);
                    }
                    r
                });
        trace!(q = q.to_string(), "query completed");
        res
    }

    async fn exchange_no_cache(
        &self,
        message: &op::Message,
        cache_generation: Option<u64>,
    ) -> anyhow::Result<op::Message> {
        let q = message.queries.first().unwrap();

        let query = async move {
            if EnhancedResolver::is_ip_request(q) {
                return self.ip_exchange(message).await;
            }

            if let Some(matched) = self.match_policy(message) {
                return EnhancedResolver::batch_exchange(matched, message).await;
            }

            EnhancedResolver::batch_exchange(&self.main, message).await
        };

        let rv = query.await;

        if let Ok(msg) = &rv
            && let Some(generation) = cache_generation
            && let Some(lru_lock) = &self.lru_cache
            && !(q.query_type() == rr::RecordType::TXT
                && q.name().to_ascii().starts_with("_acme-challenge."))
            && !matches!(
                msg.metadata.response_code,
                op::ResponseCode::NXDomain | op::ResponseCode::ServFail
            )
            && {
                let ips = EnhancedResolver::ip_list_of_message(msg);
                ips.is_empty() || ips.iter().any(|ip| !ip.is_unspecified())
            }
            && let Ok(guard) = lru_lock.read()
            && guard.generation == generation
        {
            guard
                .entries
                .insert(q.clone(), Ok(msg.clone()), Instant::now());
        }

        rv
    }

    fn proxy_domain_key(host: &str) -> String {
        host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
    }

    fn is_proxy_server_domain(&self, host: &str) -> bool {
        self.proxy_server_domains.as_ref().is_some_and(|domains| {
            domains.search(&Self::proxy_domain_key(host)).is_some()
        })
    }

    fn fake_dns_for(&self, host: &str) -> Option<&FakeDns> {
        self.fake_dns.as_ref().filter(|pool| {
            !self.is_proxy_server_domain(host) && !pool.should_skip(host)
        })
    }

    fn match_policy(&self, m: &op::Message) -> Option<&Vec<ThreadSafeDNSClient>> {
        if let Some(policy) = &self.policy
            && let Some(domain) = EnhancedResolver::domain_name_of_message(m)
        {
            return policy.search(&domain).map(|n| n.get_data().unwrap());
        }
        None
    }

    #[instrument(skip_all, level = "trace")]
    async fn ip_exchange(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        // Check if this is a proxy server domain, use proxy-server-nameserver
        // if configured
        if let Some(proxy_resolver) = &self.proxy_resolver
            && let Some(domain) = EnhancedResolver::domain_name_of_message(message)
            && self.is_proxy_server_domain(&domain)
        {
            debug!(
                "using proxy-server-nameserver for proxy server domain: {}",
                domain
            );
            return EnhancedResolver::batch_exchange(proxy_resolver, message).await;
        }

        if let Some(matched) = self.match_policy(message) {
            return EnhancedResolver::batch_exchange(matched, message).await;
        }

        if self.should_only_query_fallback(message) {
            return EnhancedResolver::batch_exchange(
                self.fallback.as_ref().unwrap(),
                message,
            )
            .await;
        }

        let main_query = EnhancedResolver::batch_exchange(&self.main, message);

        if self.fallback.is_none() {
            return main_query.await;
        }

        let fallback_query = EnhancedResolver::batch_exchange(
            self.fallback.as_ref().unwrap(),
            message,
        );

        if let Ok(main_result) = main_query.await {
            let ip_list = EnhancedResolver::ip_list_of_message(&main_result);
            if !ip_list.is_empty() && !self.should_ip_fallback(&ip_list[0]) {
                return Ok(main_result);
            }
        }

        fallback_query.await
    }

    fn should_only_query_fallback(&self, message: &op::Message) -> bool {
        if let (Some(_), Some(fallback_domain_filters)) =
            (&self.fallback, &self.fallback_domain_filters)
            && let Some(domain) = EnhancedResolver::domain_name_of_message(message)
        {
            for f in fallback_domain_filters.iter() {
                if f.apply(domain.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    fn should_ip_fallback(&self, ip: &net::IpAddr) -> bool {
        if let Some(filers) = &self.fallback_ip_filters {
            for f in filers.iter() {
                if f.apply(ip) {
                    return true;
                }
            }
        }
        false
    }

    // helpers
    fn is_ip_request(q: &op::Query) -> bool {
        q.query_class() == rr::DNSClass::IN
            && (q.query_type() == rr::RecordType::A
                || q.query_type() == rr::RecordType::AAAA)
    }

    fn domain_name_of_message(m: &op::Message) -> Option<String> {
        m.queries
            .first()
            .map(|x| x.name().to_ascii().trim_end_matches('.').to_owned())
    }

    pub(crate) fn ip_list_of_message(m: &op::Message) -> Vec<net::IpAddr> {
        m.answers
            .iter()
            .filter(|r| {
                r.record_type() == rr::RecordType::A
                    || r.record_type() == rr::RecordType::AAAA
            })
            .map(|r| match &r.data {
                rr::RData::A(v4) => net::IpAddr::V4(**v4),
                rr::RData::AAAA(v6) => net::IpAddr::V6(**v6),
                _ => unreachable!("should be only A/AAAA"),
            })
            .collect()
    }

    async fn save_reverse_lookup(&self, ip: net::IpAddr, domain: String) {
        if let Some(lru) = &self.reverse_lookup_cache {
            trace!("reverse lookup cache insert: {} -> {}", ip, domain);
            lru.write().await.insert(ip, domain);
        }
    }
}

#[async_trait]
impl ClashResolver for EnhancedResolver {
    #[instrument(skip(self), level = "trace")]
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        match self.ipv6.load(Relaxed) {
            true => {
                let fut1 = self
                    .resolve_v6(host, enhanced)
                    .map(|x| x.map(|v6| v6.map(net::IpAddr::from)));
                let fut2 = self
                    .resolve_v4(host, enhanced)
                    .map(|x| x.map(|v4| v4.map(net::IpAddr::from)));

                let futs = vec![fut1.boxed(), fut2.boxed()];
                let r = futures::future::select_ok(futs).await?;
                if r.0.is_some() || r.1.is_empty() {
                    return Ok(r.0);
                }
                let r = futures::future::select_all(r.1).await;
                r.0
            }
            false => self
                .resolve_v4(host, enhanced)
                .await
                .map(|ip| ip.map(net::IpAddr::from)),
        }
    }

    #[instrument(skip(self), level = "trace")]
    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv4Addr>> {
        if enhanced
            && let Some(hosts) = &self.hosts
            && let Some(v) = hosts.search(host)
        {
            return Ok(v.get_data().and_then(|v| match v {
                net::IpAddr::V4(v4) => Some(*v4),
                net::IpAddr::V6(_) => None,
            }));
        }

        if let Ok(ip) = host.parse::<net::Ipv4Addr>() {
            return Ok(Some(ip));
        }

        if enhanced && let Some(fake) = self.fake_dns_for(host) {
            return Ok(fake.lookup_v4(host).await);
        }

        match self.lookup_ip(host, rr::RecordType::A).await {
            Ok(result) => match result.choose(&mut rand::rng()).unwrap() {
                net::IpAddr::V4(v4) => Ok(Some(*v4)),
                _ => unreachable!("invalid IP family"),
            },
            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self), level = "trace")]
    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<net::Ipv6Addr>> {
        if let Some(std::net::IpAddr::V6(ip)) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        if !self.ipv6.load(Relaxed) {
            return Err(Error::DNSError("ipv6 disabled".into()).into());
        }

        if enhanced
            && let Some(hosts) = &self.hosts
            && let Some(v) = hosts.search(host)
        {
            return Ok(v.get_data().and_then(|v| match v {
                net::IpAddr::V6(v6) => Some(*v6),
                net::IpAddr::V4(_) => None,
            }));
        }

        if enhanced && let Some(fake) = self.fake_dns_for(host) {
            return Ok(fake.lookup_v6(host).await);
        }

        match self.lookup_ip(host, rr::RecordType::AAAA).await {
            Ok(result) => match result.choose(&mut rand::rng()).unwrap() {
                net::IpAddr::V6(v6) => Ok(Some(*v6)),
                _ => unreachable!("invalid IP family"),
            },

            Err(e) => Err(e),
        }
    }

    #[instrument(skip(self))]
    async fn cached_for(&self, ip: net::IpAddr) -> Option<String> {
        if let Some(lru) = &self.reverse_lookup_cache
            && let Some(cached) = lru.read().await.peek(&ip)
        {
            trace!("reverse lookup cache hit: {cached} -> {ip}");
            return Some(cached.clone());
        }

        None
    }

    #[instrument(skip(self), level = "trace")]
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message> {
        let rv = self.exchange(message).await?;
        let hostname = message
            .queries
            .first()
            .unwrap()
            .name()
            .to_utf8()
            .trim_end_matches('.')
            .to_owned();
        let ip_list = EnhancedResolver::ip_list_of_message(&rv);
        if !ip_list.is_empty() {
            for ip in ip_list {
                self.save_reverse_lookup(ip, hostname.clone()).await;
            }
        }
        Ok(rv)
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(Relaxed)
    }

    fn set_ipv6(&self, enable: bool) {
        self.ipv6.store(enable, Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::Clash
    }

    /// Clear DNS caches under memory pressure.
    /// - reverse_lookup_cache: cleared immediately (Arc<RwLock<LruCache>>)
    /// - lru_cache: ResponseCache replaced with a clean instance.
    async fn clear_cache(&self) {
        if let Some(lru) = &self.reverse_lookup_cache {
            let mut guard = lru.write().await;
            guard.clear();
            trace!("reverse_lookup_cache cleared due to memory pressure");
        }
        if let Some(lru_lock) = &self.lru_cache
            && let Ok(mut guard) = lru_lock.write()
        {
            guard.entries = hickory_resolver::ResponseCache::new(
                guard.capacity,
                Default::default(),
            );
            guard.generation = guard.generation.wrapping_add(1);
            trace!("lru_cache cleared due to memory pressure");
        }
    }

    async fn answers_with_fake_ip(&self, host: &str) -> bool {
        if self
            .hosts
            .as_ref()
            .is_some_and(|hosts| hosts.search(host).is_some())
        {
            return false;
        }
        self.fake_dns_for(host).is_some()
    }

    fn fake_ip_enabled(&self) -> bool {
        self.fake_dns.is_some()
    }

    async fn fake_ip_ipv6_response(
        &self,
        request: &op::Message,
    ) -> Option<op::Message> {
        let pool = self.fake_dns.as_ref()?;
        let query = request.queries.first()?;
        let fqdn = query.name().to_ascii();
        let host = fqdn.trim_end_matches('.');
        let mut response = build_dns_response_message(request, true, false);
        if self.ipv6() {
            let hosts = self.hosts.as_ref().and_then(|hosts| hosts.search(host));
            if hosts.is_none() && self.fake_dns_for(host).is_none() {
                return None;
            }
            if query.query_type() == rr::RecordType::AAAA {
                let ip = match hosts {
                    Some(record) => record.get_data().and_then(|ip| match ip {
                        net::IpAddr::V6(ip) => Some(*ip),
                        net::IpAddr::V4(_) => None,
                    }),
                    None => pool.lookup_v6(host).await,
                };
                if let Some(ip) = ip {
                    response.add_answer(rr::Record::from_rdata(
                        query.name().clone(),
                        super::super::server::DEFAULT_DNS_SERVER_TTL,
                        rr::RData::AAAA(rr::rdata::AAAA(ip)),
                    ));
                }
            }
        }
        Some(response)
    }

    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool {
        let Some(pool) = self.fake_dns.as_ref().and_then(|fake| fake.pool(ip))
        else {
            return false;
        };
        pool.write().await.is_fake_ip(ip).await
    }

    async fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        debug!("reverse lookup: {}", ip);
        let pool = self.fake_dns.as_ref()?.pool(ip)?;
        pool.write().await.reverse_lookup(ip).await
    }

    async fn flush_fakeip(&self) {
        if let Some(fake) = &self.fake_dns {
            for pool in [&fake.ipv4, &fake.ipv6].into_iter().flatten() {
                pool.write().await.flush().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {

    use hickory_net::{DnsHandle, client, udp::UdpClientStream, xfer::FirstAnswer};
    use hickory_proto::{
        op::{self, DnsRequest, DnsRequestOptions},
        rr,
    };
    use std::{net::Ipv4Addr, sync::Arc, time::Instant};

    use crate::{
        app::dns::{
            ClashResolver, ThreadSafeDNSClient,
            config::{Config, NameServer},
            dns_client::{DNSNetMode, DnsClient, Opts},
            resolver::enhanced::EnhancedResolver,
            runtime::DnsRuntimeProvider,
        },
        proxy,
    };

    fn query(host: &str, ty: rr::RecordType) -> op::Message {
        let mut msg = op::Message::query();
        msg.add_query(op::Query::query(
            rr::Name::from_str_relaxed(host).unwrap(),
            ty,
        ));
        msg
    }

    #[tokio::test]
    async fn concurrent_lookup_survives_leader_cancellation_and_shares_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        #[derive(Debug, Default)]
        struct Upstream {
            calls: AtomicUsize,
            release: Notify,
        }

        #[async_trait::async_trait]
        impl crate::app::dns::Client for Upstream {
            fn id(&self) -> String {
                "test".into()
            }

            async fn exchange(
                &self,
                _: &op::Message,
            ) -> anyhow::Result<op::Message> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.release.notified().await;
                anyhow::bail!("upstream unavailable")
            }
        }

        let upstream = Arc::new(Upstream::default());
        let mut resolver = EnhancedResolver::new_default().await;
        resolver.main = vec![upstream.clone()];
        let lookup = || Box::pin(resolver.resolve_v4("example.test", false));
        let mut first = lookup();
        let mut second = lookup();
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        drop(first);
        assert!(futures::poll!(&mut second).is_pending());
        let mut third = lookup();
        assert!(futures::poll!(&mut third).is_pending());
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
        upstream.release.notify_one();
        for result in [second.await, third.await] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("upstream unavailable")
            );
        }
        assert!(resolver.pending_lookups.lock().unwrap().is_empty());
        upstream.release.notify_one();
        assert!(lookup().await.is_err());
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn fake_ip_aaaa_uses_the_ipv4_pool_without_querying_upstream() {
        use crate::{
            app::dns::{fakeip, server::exchange_with_resolver},
            common::trie::StringTrie,
        };

        let mut resolver = EnhancedResolver::new_default().await;
        resolver.set_ipv6(true);
        let mut skipped = StringTrie::new();
        skipped.insert("+.lan", Arc::new(true));
        resolver.fake_dns = Some(fakeip::FakeDns {
            ipv4: Some(tokio::sync::RwLock::new(fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Box::new(fakeip::InMemStore::new(8)),
            ))),
            ipv6: None,
            skipped_hostnames: skipped,
        });
        let mut hosts = StringTrie::new();
        hosts.insert("local.test", Arc::new("2001:db8::7".parse().unwrap()));
        resolver.hosts = Some(hosts);
        let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(resolver);

        for ty in [
            rr::RecordType::AAAA,
            rr::RecordType::HTTPS,
            rr::RecordType::SVCB,
        ] {
            let req = query("youtubei.googleapis.com.", ty);
            let ans = exchange_with_resolver(&resolver, &req, true).await.unwrap();
            assert_eq!(ans.metadata.id, req.metadata.id);
            assert_eq!(ans.queries, req.queries);
            assert_eq!(ans.metadata.response_code, op::ResponseCode::NoError);
            assert!(ans.answers.is_empty());
        }

        let ans = exchange_with_resolver(
            &resolver,
            &query("youtubei.googleapis.com.", rr::RecordType::A),
            true,
        )
        .await
        .unwrap();
        let rr::RData::A(ip) = &ans.answers[0].data else {
            panic!("expected fake A")
        };
        assert_eq!(
            resolver.reverse_lookup(ip.0.into()).await.as_deref(),
            Some("youtubei.googleapis.com")
        );
        let ans = exchange_with_resolver(
            &resolver,
            &query("local.test.", rr::RecordType::AAAA),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            ans.answers[0].data,
            rr::RData::AAAA(rr::rdata::AAAA("2001:db8::7".parse().unwrap()))
        );
        assert!(
            resolver
                .fake_ip_ipv6_response(&query("router.lan.", rr::RecordType::AAAA))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn fake_ip_range6_dns_and_reverse_lookup() {
        use crate::app::{
            dns::server::exchange_with_resolver, profile::ThreadSafeCacheFile,
        };
        use rr::{RData, RecordType};

        let dir = tempfile::tempdir().unwrap();
        let cache = ThreadSafeCacheFile::new(
            dir.path().join("cache.yaml").to_str().unwrap(),
            false,
        );
        for ipv4_range in ["198.18.0.1/16", ""] {
            let yaml = format!(
                r#"
ipv6: true
profile: {{store-fake-ip: true}}
dns:
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: '{ipv4_range}'
  fake-ip-range6: 'fdfe:dcba:9876::1/64'
  fake-ip-filter: ['+.lan']
"#
            );
            let raw: crate::config::def::Config =
                serde_yaml::from_str(&yaml).unwrap();
            let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(
                EnhancedResolver::new(
                    Config::try_from(raw).unwrap(),
                    cache.clone(),
                    None,
                    Default::default(),
                    None,
                )
                .await,
            );
            let host = "video.example";
            let aaaa = query(host, RecordType::AAAA);
            let answer = exchange_with_resolver(&resolver, &aaaa, true)
                .await
                .unwrap();
            let RData::AAAA(addr) = answer.answers[0].data else {
                panic!("expected AAAA");
            };
            let ip = std::net::IpAddr::V6(addr.0);
            assert_eq!(ip.to_string(), "fdfe:dcba:9876::4");
            assert!(resolver.is_fake_ip(ip).await);
            assert_eq!(resolver.reverse_lookup(ip).await.as_deref(), Some(host));
            assert_eq!(resolver.resolve_v6(host, true).await.unwrap(), Some(addr.0));

            let a =
                exchange_with_resolver(&resolver, &query(host, RecordType::A), true)
                    .await
                    .unwrap();
            if ipv4_range.is_empty() {
                assert_eq!(a.metadata.response_code, op::ResponseCode::NoError);
                assert!(a.answers.is_empty());
            } else {
                let RData::A(v4) = a.answers[0].data else {
                    panic!("expected A");
                };
                assert_eq!(
                    resolver.reverse_lookup(v4.0.into()).await.as_deref(),
                    Some(host)
                );
                assert_eq!(resolver.reverse_lookup(ip).await.as_deref(), Some(host));
            }
            for ty in [RecordType::HTTPS, RecordType::SVCB] {
                assert!(
                    exchange_with_resolver(&resolver, &query(host, ty), true)
                        .await
                        .unwrap()
                        .answers
                        .is_empty()
                );
            }
            assert!(
                resolver
                    .fake_ip_ipv6_response(&query("router.lan", RecordType::AAAA))
                    .await
                    .is_none()
            );
            resolver.set_ipv6(false);
            assert!(
                exchange_with_resolver(&resolver, &aaaa, true)
                    .await
                    .unwrap()
                    .answers
                    .is_empty()
            );
            resolver.flush_fakeip().await;
            assert!(!resolver.is_fake_ip(ip).await);
            assert!(resolver.reverse_lookup(ip).await.is_none());
        }
    }

    /// Regression test for https://github.com/Watfaq/clash-rs/issues/976
    /// IPv6 literal addresses must be returned directly even when dns.ipv6 is
    /// disabled, because they do not require DNS resolution.
    #[tokio::test]
    async fn test_resolve_ipv6_literal_when_ipv6_disabled() {
        let resolver = EnhancedResolver::new_default().await;
        // Ensure ipv6 is disabled, mirroring `dns.ipv6 = false`.
        resolver.set_ipv6(false);
        assert!(!resolver.ipv6(), "ipv6 should be disabled");

        // Resolving an IPv6 literal must succeed even with ipv6 disabled.
        let result = resolver
            .resolve("::1", false)
            .await
            .expect("resolve should not error for IPv6 literal");
        assert_eq!(
            result,
            Some(std::net::IpAddr::V6("::1".parse().unwrap())),
            "IPv6 literal should be returned as-is"
        );
    }

    /// Resolving a plain IPv4 literal must still work when ipv6 is disabled.
    #[tokio::test]
    async fn test_resolve_ipv4_literal_when_ipv6_disabled() {
        let resolver = EnhancedResolver::new_default().await;
        resolver.set_ipv6(false);

        let result = resolver
            .resolve("127.0.0.1", false)
            .await
            .expect("resolve should not error for IPv4 literal");
        assert_eq!(
            result,
            Some(std::net::IpAddr::V4("127.0.0.1".parse().unwrap())),
            "IPv4 literal should be returned as-is"
        );
    }

    /// resolve_v6 must return an IPv6 literal directly even when ipv6 is
    /// disabled (no DNS lookup needed for a literal).
    #[tokio::test]
    async fn test_resolve_v6_literal_when_ipv6_disabled() {
        let resolver = EnhancedResolver::new_default().await;
        resolver.set_ipv6(false);

        let result = resolver.resolve_v6("::1", false).await.expect(
            "resolve_v6 should not error for IPv6 literal when ipv6 disabled",
        );
        assert_eq!(
            result,
            Some("::1".parse::<std::net::Ipv6Addr>().unwrap()),
            "IPv6 literal should be returned directly"
        );
    }

    #[tokio::test]
    async fn test_lru_cache_hit_with_recursion_desired() {
        use hickory_proto::op;

        let mut resolver = EnhancedResolver::new_default().await;
        resolver.main.clear(); // ensure cache miss would fail deterministically
        resolver.lru_cache =
            Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));

        let mut request = op::Message::query();
        let mut query = op::Query::new();
        let name = rr::Name::from_str_relaxed("example.com")
            .unwrap()
            .append_domain(&rr::Name::root())
            .unwrap();
        query.set_name(name.clone());
        query.set_query_type(rr::RecordType::A);
        request.add_query(query);
        request.metadata.recursion_desired = true;

        let mut cached = op::Message::response(0, op::OpCode::Query);
        let ip = std::net::Ipv4Addr::new(127, 0, 0, 1);
        cached.add_answer(rr::Record::from_rdata(
            name,
            300,
            rr::RData::A(rr::rdata::A(ip)),
        ));

        let lru_lock = resolver.lru_cache.as_ref().unwrap();
        let q = request.queries.first().unwrap().clone();
        lru_lock
            .read()
            .unwrap()
            .entries
            .insert(q, Ok(cached), Instant::now());

        let response = resolver
            .exchange(&request)
            .await
            .expect("should be served from cache");
        assert_eq!(response.answers.len(), 1);
        match &response.answers[0].data {
            rr::RData::A(a) => assert_eq!(a.0, ip),
            other => panic!("expected A record, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn clear_cache_during_exchange_preserves_new_response() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        #[derive(Debug, Default)]
        struct Upstream {
            calls: AtomicUsize,
            release_first: Notify,
        }

        const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
        const NEW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
        #[async_trait::async_trait]
        impl crate::dns::Client for Upstream {
            fn id(&self) -> String {
                "test".into()
            }

            async fn exchange(
                &self,
                msg: &op::Message,
            ) -> anyhow::Result<op::Message> {
                let ip = if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    self.release_first.notified().await;
                    OLD
                } else {
                    NEW
                };
                let mut response =
                    op::Message::response(msg.metadata.id, op::OpCode::Query);
                response.add_answer(rr::Record::from_rdata(
                    msg.queries[0].name().clone(),
                    60,
                    rr::RData::A(rr::rdata::A(ip)),
                ));
                Ok(response)
            }
        }

        let mut resolver = EnhancedResolver::new_default().await;
        let upstream = Arc::new(Upstream::default());
        resolver.main = vec![upstream.clone()];
        resolver.lru_cache =
            Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));

        let lookup = || resolver.resolve_v4("cache.test.", false);
        let mut old_query = std::pin::pin!(lookup());
        assert!(futures::poll!(&mut old_query).is_pending());
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        resolver.clear_cache().await;
        assert_eq!(lookup().await.unwrap(), Some(NEW));
        upstream.release_first.notify_one();
        assert_eq!(old_query.await.unwrap(), Some(OLD));
        assert_eq!(lookup().await.unwrap(), Some(NEW));
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn test_bad_labels_with_custom_resolver() {
        use hickory_net::proto::{op, rr};

        let name = rr::Name::from_str_relaxed("some_domain.understore")
            .unwrap()
            .append_domain(&rr::Name::root())
            .unwrap();
        assert_eq!(name.to_string(), "some_domain.understore.");

        let mut m = op::Message::query();
        let mut q = op::Query::new();

        q.set_name(name);
        q.set_query_type(rr::RecordType::A);
        m.add_query(q);
        m.metadata.recursion_desired = true;

        let stream = UdpClientStream::builder(
            "1.1.1.1:53".parse().unwrap(),
            DnsRuntimeProvider::new_direct(None, None),
        )
        .build();
        let (client, bg) = client::Client::<DnsRuntimeProvider>::from_sender(stream);
        tokio::spawn(bg);

        let mut req = DnsRequest::new(m, DnsRequestOptions::default());
        req.metadata.id = rand::random::<u16>();
        let res = client.send(req).first_answer().await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    #[ignore = "network unstable on CI"]
    async fn test_udp_resolve() {
        let c = DnsClient::new_client(Opts {
            father: None,
            host: url::Host::Ipv4(Ipv4Addr::from([114, 114, 114, 114])),
            port: 53,
            net: DNSNetMode::Udp,
            iface: None,
            proxy: get_default_outbound(),
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        })
        .await
        .expect("build client");

        test_client(c).await;
    }

    #[tokio::test]
    #[ignore = "network unstable on CI"]
    async fn test_tcp_resolve() {
        let c = DnsClient::new_client(Opts {
            father: None,
            host: url::Host::Ipv4(Ipv4Addr::from([1, 1, 1, 1])),
            port: 53,
            net: DNSNetMode::Tcp,
            iface: None,
            proxy: get_default_outbound(),
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        })
        .await
        .expect("build client");

        test_client(c).await;
    }

    #[tokio::test]
    #[ignore = "network unstable on CI"]
    async fn test_dot_resolve() {
        let c = DnsClient::new_client(Opts {
            father: Some(Arc::new(EnhancedResolver::new_default().await)),
            host: url::Host::Domain("dns.google".to_string()),
            port: 853,
            net: DNSNetMode::DoT,
            iface: None,
            proxy: get_default_outbound(),
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        })
        .await
        .expect("build client");

        test_client(c).await;
    }

    #[tokio::test]
    #[ignore = "network unstable on CI"]
    async fn test_doh_resolve() {
        let default_resolver = Arc::new(EnhancedResolver::new_default().await);

        let c = DnsClient::new_client(Opts {
            father: Some(default_resolver.clone()),
            host: url::Host::Domain("cloudflare-dns.com".to_string()),
            port: 443,
            net: DNSNetMode::DoH,
            iface: None,
            proxy: get_default_outbound(),
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        })
        .await
        .expect("build client");

        test_client(c).await;
    }

    #[tokio::test]
    #[ignore = "network unstable on CI"]
    async fn test_dhcp_client() {
        let c = DnsClient::new_client(Opts {
            father: None,
            host: url::Host::Domain("en0".to_string()),
            port: 0,
            net: DNSNetMode::Dhcp,
            iface: None,
            proxy: get_default_outbound(),
            ecs: None,
            fw_mark: None,
            rule_dispatch: None,
        })
        .await
        .expect("build client");

        test_client(c).await;
    }

    async fn test_client(c: ThreadSafeDNSClient) {
        let mut m = op::Message::query();
        let mut q = op::Query::new();
        q.set_name(rr::Name::from_utf8("www.google.com").unwrap());
        q.set_query_type(rr::RecordType::A);
        m.add_query(q);

        let r = EnhancedResolver::batch_exchange(&vec![c.clone()], &m)
            .await
            .expect("should exchange");

        let ips = EnhancedResolver::ip_list_of_message(&r);

        assert!(!ips.is_empty());
        assert!(!ips[0].is_unspecified());
        assert!(ips[0].is_ipv4());

        let mut m = op::Message::query();
        let mut q = op::Query::new();
        q.set_name(rr::Name::from_utf8("www.google.com").unwrap());
        q.set_query_type(rr::RecordType::AAAA);
        m.add_query(q);

        let r = EnhancedResolver::batch_exchange(&vec![c.clone()], &m)
            .await
            .expect("should exchange");

        let ips = EnhancedResolver::ip_list_of_message(&r);

        assert!(!ips.is_empty());
        assert!(!ips[0].is_unspecified());
        assert!(ips[0].is_ipv6());
    }
    fn get_default_outbound() -> Arc<dyn crate::proxy::OutboundHandler> {
        Arc::new(proxy::direct::Handler::new("default_direct"))
    }

    #[tokio::test]
    async fn test_proxy_server_nameserver_initialization() {
        use crate::app::{
            dns::{
                config::{Config, NameServer},
                dns_client::DNSNetMode,
            },
            profile::ThreadSafeCacheFile,
        };
        use std::collections::HashMap;
        use tempfile::tempdir;

        let temp_dir = tempdir().unwrap();
        let cache_store = ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let config = Config {
            enable: true,
            ipv6: false,
            proxy_server_nameserver: Some(vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }]),
            default_nameserver: vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("114.114.114.114".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }],
            nameserver: vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("223.5.5.5".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }],
            ..Default::default()
        };

        let resolver = EnhancedResolver::new(
            config,
            cache_store,
            None,
            Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            None,
        )
        .await;

        // proxy_resolver is set from config; proxy_server_domains is None
        // because no outbound handlers are registered (domains come
        // from server_name()).
        assert!(resolver.proxy_resolver.is_some());
        assert!(resolver.proxy_server_domains.is_none());
    }

    #[tokio::test]
    async fn test_proxy_server_nameserver_without_config() {
        use crate::app::{
            dns::{
                config::{Config, NameServer},
                dns_client::DNSNetMode,
            },
            profile::ThreadSafeCacheFile,
        };
        use std::collections::HashMap;
        use tempfile::tempdir;

        let temp_dir = tempdir().unwrap();
        let cache_store = ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let config = Config {
            enable: true,
            ipv6: false,
            proxy_server_nameserver: None,
            default_nameserver: vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("114.114.114.114".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }],
            nameserver: vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("223.5.5.5".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }],
            ..Default::default()
        };

        let resolver = EnhancedResolver::new(
            config,
            cache_store,
            None,
            Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            None,
        )
        .await;

        // Should not have proxy_resolver when proxy_server_nameserver is empty
        assert!(resolver.proxy_resolver.is_none());
        assert!(resolver.proxy_server_domains.is_none());
    }

    /// Build a test outbound registry containing socks5 handlers whose
    /// server fields are the given (name, server) pairs.
    fn make_outbound_registry(
        entries: &[(&str, &str)],
    ) -> Arc<
        tokio::sync::RwLock<
            std::collections::HashMap<
                String,
                Arc<dyn crate::proxy::OutboundHandler>,
            >,
        >,
    > {
        use crate::proxy::{
            HandlerCommonOptions,
            socks::outbound::{
                Handler as SocksHandler, HandlerOptions as SocksHandlerOptions,
            },
        };
        let mut map = std::collections::HashMap::new();
        for (name, server) in entries {
            let h: Arc<dyn crate::proxy::OutboundHandler> =
                Arc::new(SocksHandler::new(SocksHandlerOptions {
                    name: name.to_string(),
                    common_opts: HandlerCommonOptions::default(),
                    server: server.to_string(),
                    port: 1080,
                    user: None,
                    password: None,
                    udp: false,
                    tls_client: None,
                }));
            map.insert(name.to_string(), h);
        }
        Arc::new(tokio::sync::RwLock::new(map))
    }

    fn make_proxy_nameserver_config() -> (
        crate::app::dns::config::Config,
        crate::app::dns::config::NameServer,
    ) {
        let ns = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
            port: 53,
            interface: None,
            proxy: None,
        };
        let config = Config {
            enable: true,
            ipv6: false,
            proxy_server_nameserver: Some(vec![ns.clone()]),
            default_nameserver: vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("114.114.114.114".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }],
            nameserver: vec![NameServer {
                net: DNSNetMode::Udp,
                host: url::Host::Ipv4("223.5.5.5".parse().unwrap()),
                port: 53,
                interface: None,
                proxy: None,
            }],
            ..Default::default()
        };
        (config, ns)
    }

    #[tokio::test]
    async fn test_proxy_server_domains_populated_from_outbounds() {
        use tempfile::tempdir;
        let temp_dir = tempdir().unwrap();
        let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let (config, _) = make_proxy_nameserver_config();
        // Two domain-based proxies and one IP-based — IP should not appear in
        // trie.
        let outbounds = make_outbound_registry(&[
            ("proxy-a", "proxy.example.com"),
            ("proxy-b", "vpn.example.net"),
            ("proxy-ip", "1.2.3.4"),
        ]);

        let resolver =
            EnhancedResolver::new(config, cache_store, None, outbounds, None).await;

        assert!(resolver.proxy_resolver.is_some());
        let domains = resolver.proxy_server_domains.as_ref().expect(
            "proxy_server_domains should be Some when domain-named outbounds exist",
        );
        assert!(domains.search("proxy.example.com").is_some());
        assert!(domains.search("vpn.example.net").is_some());
        // IP entries are inserted but DNS queries will never match them
        assert!(domains.search("1.2.3.4").is_some());
    }

    #[tokio::test]
    async fn test_proxy_server_domain_resolved_via_proxy_nameserver() {
        use crate::dns::ClashResolver;
        use tempfile::tempdir;
        let temp_dir = tempdir().unwrap();
        let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let (config, _) = make_proxy_nameserver_config();
        // Register "one.one.one.one" as a proxy server domain.
        let outbounds = make_outbound_registry(&[("cf-proxy", "one.one.one.one")]);

        let resolver =
            EnhancedResolver::new(config, cache_store, None, outbounds, None).await;

        // Sanity: the trie was built
        assert!(resolver.proxy_server_domains.is_some());
        assert!(
            resolver
                .proxy_server_domains
                .as_ref()
                .unwrap()
                .search("one.one.one.one")
                .is_some()
        );

        // The domain should resolve successfully through the proxy nameserver
        // path.
        let ip = resolver
            .resolve("one.one.one.one", false)
            .await
            .expect("should resolve one.one.one.one")
            .expect("should return an IP for one.one.one.one");
        // one.one.one.one always resolves to 1.1.1.1 or 1.0.0.1
        assert!(
            ip.to_string() == "1.1.1.1" || ip.to_string() == "1.0.0.1",
            "unexpected IP: {}",
            ip
        );
    }

    #[tokio::test]
    async fn test_proxy_server_domains_tracked_without_proxy_nameserver() {
        use tempfile::tempdir;
        let temp_dir = tempdir().unwrap();
        let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let (mut config, _) = make_proxy_nameserver_config();
        config.proxy_server_nameserver = None;
        let outbounds = make_outbound_registry(&[("proxy", "proxy.example.com")]);

        let resolver =
            EnhancedResolver::new(config, cache_store, None, outbounds, None).await;

        assert!(resolver.is_proxy_server_domain("proxy.example.com"));
        assert!(!resolver.is_proxy_server_domain("target.example.com"));
    }

    #[tokio::test]
    async fn test_proxy_server_domain_never_uses_fake_ip() {
        use crate::config::def::DNSMode;
        use tempfile::tempdir;
        let temp_dir = tempdir().unwrap();
        let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let (mut config, _) = make_proxy_nameserver_config();
        config.proxy_server_nameserver = None;
        config.enhance_mode = DNSMode::FakeIp;
        config.fake_ip_range = "198.18.0.1/16".parse().unwrap();
        config.fake_ip_range6 = "fd00::/64".parse().unwrap();
        config.ipv6 = true;
        let outbounds = make_outbound_registry(&[("proxy", "Proxy.Example.COM.")]);

        let resolver =
            EnhancedResolver::new(config, cache_store, None, outbounds, None).await;

        assert!(resolver.fake_ip_enabled());
        assert!(resolver.fake_dns_for("proxy.example.com").is_none());
        assert!(resolver.fake_dns_for("PROXY.example.com.").is_none());
        assert!(resolver.fake_dns_for("target.example.com").is_some());
        for ty in [
            rr::RecordType::AAAA,
            rr::RecordType::HTTPS,
            rr::RecordType::SVCB,
        ] {
            assert!(
                resolver
                    .fake_ip_ipv6_response(&query("PROXY.example.com.", ty))
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn test_geoip_fallback_filter_can_be_disabled() {
        let temp_dir = tempfile::tempdir().unwrap();
        for (geo_ip, expected) in [(false, 1), (true, 2)] {
            let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
                temp_dir.path().join("cache.db").to_str().unwrap(),
                false,
            );
            let mut config = Config::default();
            config.fallback_filter.geo_ip = geo_ip;
            config.fallback_filter.ip_cidr =
                Some(vec!["240.0.0.0/4".parse().unwrap()]);
            let resolver = EnhancedResolver::new(
                config,
                cache_store,
                None,
                make_outbound_registry(&[]),
                None,
            )
            .await;
            assert_eq!(resolver.fallback_ip_filters.unwrap().len(), expected);
        }
    }

    #[tokio::test]
    async fn test_fake_ip_lookup_skipped_for_proxy_server_domain() {
        use crate::config::def::DNSMode;
        use std::time::Duration;
        use tempfile::tempdir;
        let temp_dir = tempdir().unwrap();
        let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        // Port 1 on loopback rejects or drops the query, so an unfixed
        // resolver would return the fake IP immediately instead of reaching
        // the nameserver at all.
        let unreachable = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("127.0.0.1".parse().unwrap()),
            port: 1,
            interface: None,
            proxy: None,
        };
        let config = Config {
            enable: true,
            ipv6: false,
            enhance_mode: DNSMode::FakeIp,
            fake_ip_range: "198.18.0.1/16".parse().unwrap(),
            default_nameserver: vec![unreachable.clone()],
            nameserver: vec![unreachable],
            ..Default::default()
        };
        let outbounds = make_outbound_registry(&[("proxy", "proxy.example.com")]);

        let resolver =
            EnhancedResolver::new(config, cache_store, None, outbounds, None).await;

        let result = tokio::time::timeout(
            Duration::from_millis(500),
            resolver.resolve_v4("proxy.example.com", true),
        )
        .await;

        // A real lookup may fail or still be in flight; what must never
        // happen is a fabricated address for a proxy server name.
        if let Ok(Ok(Some(ip))) = result {
            assert!(
                !resolver.is_fake_ip(std::net::IpAddr::V4(ip)).await,
                "proxy server domain must bypass the fake-IP pool"
            );
        }
    }

    #[tokio::test]
    async fn test_hosts_entry_of_the_other_family_has_no_address() {
        let mut hosts = crate::common::trie::StringTrie::new();
        hosts.insert("v4.test", Arc::new("192.0.2.1".parse().unwrap()));
        hosts.insert("v6.test", Arc::new("2001:db8::1".parse().unwrap()));
        let mut resolver = EnhancedResolver::new_default().await;
        resolver.hosts = Some(hosts);
        resolver.set_ipv6(true);

        assert_eq!(resolver.resolve_v4("v6.test", true).await.unwrap(), None);
        assert_eq!(resolver.resolve_v6("v4.test", true).await.unwrap(), None);
        for (host, ip) in [("v4.test", "192.0.2.1"), ("v6.test", "2001:db8::1")] {
            assert_eq!(
                resolver.resolve(host, true).await.unwrap(),
                Some(ip.parse().unwrap())
            );
        }
    }

    #[tokio::test]
    async fn test_nameserver_policy_without_fallback_matches_policy() {
        use crate::app::dns::config::{Config, DNSNetMode, NameServer};
        use std::collections::HashMap;
        use tempfile::tempdir;
        let temp_dir = tempdir().unwrap();
        let cache_store = crate::app::profile::ThreadSafeCacheFile::new(
            temp_dir.path().join("cache.db").to_str().unwrap(),
            false,
        );

        let ns_main = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("1.1.1.1".parse().unwrap()),
            port: 53,
            interface: None,
            proxy: None,
        };
        let ns_policy = NameServer {
            net: DNSNetMode::Udp,
            host: url::Host::Ipv4("8.8.8.8".parse().unwrap()),
            port: 53,
            interface: None,
            proxy: None,
        };

        let mut nameserver_policy = HashMap::new();
        nameserver_policy.insert("policy.example.com".to_string(), ns_policy);

        let config = Config {
            enable: true,
            default_nameserver: vec![ns_main.clone()],
            nameserver: vec![ns_main],
            fallback: vec![],
            nameserver_policy,
            ..Default::default()
        };

        let resolver = EnhancedResolver::new(
            config,
            cache_store,
            None,
            Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            None,
        )
        .await;

        assert!(resolver.fallback.is_none());
        assert!(resolver.policy.is_some());

        let mut req = hickory_proto::op::Message::query();
        let mut query = hickory_proto::op::Query::new();
        let name = rr::Name::from_str_relaxed("policy.example.com")
            .unwrap()
            .append_domain(&rr::Name::root())
            .unwrap();
        query.set_name(name);
        query.set_query_type(rr::RecordType::A);
        req.add_query(query);

        let matched = resolver.match_policy(&req);
        assert!(matched.is_some(), "should match policy nameserver");
    }
}

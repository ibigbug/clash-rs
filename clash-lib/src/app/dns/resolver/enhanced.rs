use crate::{
    Error,
    app::{
        dns::helper::build_dns_response_message,
        net::{DEFAULT_OUTBOUND_INTERFACE, SharedOutboundInterface},
        profile::ThreadSafeCacheFile,
    },
    common::{singleflight::SingleFlight, trie},
    config::def::DNSMode,
    dns::{
        ClashResolver, Config, ResolverKind, RuleDispatch, RuleSets,
        ThreadSafeDNSClient,
        config::PolicyMatcher,
        fakeip::{FakeDns, FileStore, InMemStore, Pool, Store},
        filters::{
            DomainFilter, FallbackDomainFilter, FallbackIPFilter, GeoIPFilter,
            IPNetFilter, PendingMmdb,
        },
        helper::make_clients,
        normalize_domain, parse_ip_literal,
    },
};
use anyhow::anyhow;
use async_trait::async_trait;
use futures::{FutureExt, StreamExt};
use hickory_proto::{op, rr};
use rand::seq::IteratorRandom;
use std::{
    net,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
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

enum Policy {
    /// Adjacent domain entries share a trie, so the most specific one applies.
    Domains(trie::StringTrie<Vec<ThreadSafeDNSClient>>),
    RuleSets(Vec<String>, Vec<ThreadSafeDNSClient>),
}

fn pick_v4(ips: &[net::IpAddr]) -> Option<net::Ipv4Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            net::IpAddr::V4(ip) => Some(*ip),
            net::IpAddr::V6(_) => None,
        })
        .choose(&mut rand::rng())
}

fn pick_v6(ips: &[net::IpAddr]) -> Option<net::Ipv6Addr> {
    ips.iter()
        .filter_map(|ip| match ip {
            net::IpAddr::V6(ip) => Some(*ip),
            net::IpAddr::V4(_) => None,
        })
        .choose(&mut rand::rng())
}

pub struct EnhancedResolver {
    ipv6: AtomicBool,
    hosts: Option<trie::StringTrie<Vec<net::IpAddr>>>,
    main: Vec<ThreadSafeDNSClient>,
    pending_lookups: SingleFlight<op::Query, LookupResult>,

    fallback: Option<Vec<ThreadSafeDNSClient>>,
    fallback_domain_filters: Option<Vec<Box<dyn FallbackDomainFilter>>>,
    fallback_ip_filters: Option<Vec<Box<dyn FallbackIPFilter>>>,

    lru_cache: Option<std::sync::RwLock<ResponseCacheState>>,
    /// In config order; the first match applies.
    policy: Vec<Policy>,
    rule_sets: RuleSets,

    proxy_resolver: Option<Vec<ThreadSafeDNSClient>>,
    /// Upstream proxy names must bypass fake-IP resolution.
    proxy_server_domains: Option<trie::StringTrie<bool>>,

    fake_dns: Option<FakeDns>,

    reverse_lookup_cache:
        Option<Arc<RwLock<lru_time_cache::LruCache<net::IpAddr, String>>>>,

    /// Resolves the hostnames of encrypted nameservers.
    bootstrap: Option<Arc<EnhancedResolver>>,
}

impl EnhancedResolver {
    /// For testing purpose
    #[cfg(test)]
    pub async fn new_default() -> Self {
        use std::net::Ipv4Addr;

        use crate::app::dns::dns_client::DNSNetMode;

        use crate::app::dns::config::NameServer;

        EnhancedResolver {
            pending_lookups: Default::default(),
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
                None,
            )
            .await,
            fallback: None,
            fallback_domain_filters: None,
            fallback_ip_filters: None,
            lru_cache: None,
            policy: vec![],
            rule_sets: Default::default(),

            proxy_resolver: None,
            proxy_server_domains: None,

            fake_dns: None,

            reverse_lookup_cache: None,
            bootstrap: None,
        }
    }

    pub async fn new(
        cfg: Config,
        store: ThreadSafeCacheFile,
        mmdb: Option<PendingMmdb>,
        outbounds: crate::proxy::utils::OutboundHandlerRegistry,
        rule_dispatch: Option<Arc<RuleDispatch>>,
    ) -> Self {
        Self::new_with_interface(
            cfg,
            store,
            mmdb,
            outbounds,
            rule_dispatch,
            // A copy of the process default as it is now, like before.
            Some(std::sync::Arc::new(tokio::sync::RwLock::new(
                DEFAULT_OUTBOUND_INTERFACE.read().await.clone(),
            ))),
        )
        .await
    }

    pub(super) async fn new_with_interface(
        cfg: Config,
        store: ThreadSafeCacheFile,
        mmdb: Option<PendingMmdb>,
        outbounds: crate::proxy::utils::OutboundHandlerRegistry,
        rule_dispatch: Option<Arc<RuleDispatch>>,
        interface: Option<SharedOutboundInterface>,
    ) -> Self {
        let edns_client_subnet = cfg.edns_client_subnet.clone();
        // Bootstrap must keep the instance's DIRECT socket settings without
        // seeing any proxies whose own names might need resolution.
        let direct = outbounds
            .read()
            .await
            .get(crate::config::internal::proxy::PROXY_DIRECT)
            .cloned();
        let bootstrap = crate::proxy::utils::direct_only_registry(direct);

        let default_resolver = Arc::new(EnhancedResolver {
            pending_lookups: Default::default(),
            ipv6: AtomicBool::new(false),
            hosts: None,
            main: make_clients(
                cfg.default_nameserver.clone(),
                None,
                bootstrap.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                // default-nameserver is the bootstrap path used to resolve
                // DoH/DoT hostnames — it MUST NOT go through the rule engine.
                None,
                interface.clone(),
            )
            .await,
            fallback: None,
            fallback_domain_filters: None,
            fallback_ip_filters: None,
            lru_cache: None,
            policy: vec![],
            rule_sets: Default::default(),

            proxy_resolver: None,
            proxy_server_domains: None,

            fake_dns: None,

            reverse_lookup_cache: None,
            bootstrap: None,
        });

        let proxy_resolver =
            if let Some(proxy_resolver) = cfg.proxy_server_nameserver {
                let clients = make_clients(
                    proxy_resolver,
                    Some(default_resolver.clone()),
                    bootstrap,
                    edns_client_subnet.clone(),
                    cfg.fw_mark,
                    // proxy-server-nameserver resolves the proxies themselves;
                    // routing it through rules would create a bootstrap cycle.
                    None,
                    interface.clone(),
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

        let mut policy = Vec::new();
        for entry in &cfg.nameserver_policy {
            let clients = make_clients(
                entry.nameservers.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
                interface.clone(),
            )
            .await;
            match &entry.matcher {
                PolicyMatcher::RuleSets(names) => {
                    policy.push(Policy::RuleSets(names.clone(), clients));
                }
                PolicyMatcher::Domains(domains) => {
                    if !matches!(policy.last(), Some(Policy::Domains(_))) {
                        policy.push(Policy::Domains(trie::StringTrie::new()));
                    }
                    let Some(Policy::Domains(trie)) = policy.last_mut() else {
                        unreachable!()
                    };
                    let clients = Arc::new(clients);
                    for domain in domains {
                        trie.insert(domain, clients.clone());
                    }
                }
            }
        }

        Self {
            pending_lookups: Default::default(),
            ipv6: AtomicBool::new(cfg.ipv6),
            main: make_clients(
                cfg.nameserver.clone(),
                Some(default_resolver.clone()),
                outbounds.clone(),
                edns_client_subnet.clone(),
                cfg.fw_mark,
                rule_dispatch.clone(),
                interface.clone(),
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
                        interface.clone(),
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
            policy,
            rule_sets: cfg.rule_sets.clone(),
            fake_dns: match cfg.enhance_mode {
                DNSMode::FakeIp => {
                    let build_pool = |net: ipnet::IpNet| {
                        let cache: Box<dyn Store> = if cfg.store_fake_ip {
                            Box::new(FileStore::new(
                                store.clone(),
                                net.network().is_ipv6(),
                            ))
                        } else {
                            Box::new(InMemStore::new(InMemStore::size_for(net)))
                        };
                        Pool::new(net, cache)
                            .with_reserved(&cfg.tun_reserved_ips)
                            .map(RwLock::new)
                    };
                    let mut skipped = trie::StringTrie::new();
                    for host in &cfg.fake_ip_filter {
                        skipped.insert(&normalize_domain(host), Arc::new(true));
                    }
                    Some(FakeDns {
                        ipv4: cfg
                            .fake_ip_range
                            .0
                            .and_then(|net| build_pool(net.into())),
                        // The TUN may have no IPv6 address if IPv6 is only
                        // enabled at runtime.
                        ipv6: cfg
                            .fake_ip_range6
                            .0
                            .filter(|_| cfg.ipv6)
                            .and_then(|net| build_pool(net.into())),
                        skipped_hostnames: skipped,
                        skipped_rule_sets: cfg.fake_ip_filter_rule_sets,
                        rule_sets: cfg.rule_sets,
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
            bootstrap: Some(default_resolver),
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
        let mut queries: futures::stream::FuturesUnordered<_> = clients
            .iter()
            .map(|c| async move { (c, c.exchange(message).await) })
            .collect();

        // The first usable answer wins. A server-failure reply (SERVFAIL,
        // REFUSED) counts as a failure so another upstream's answer can still
        // be used; if every upstream fails, the last such reply is returned
        // (so the client sees the real rcode), else the last transport error.
        let race = async move {
            let mut failed_reply = None;
            let mut last_err = None;
            while let Some((c, res)) = queries.next().await {
                match res {
                    Ok(msg) if Self::is_server_failure(&msg) => {
                        debug!(
                            client = c.id(),
                            rcode = ?msg.metadata.response_code,
                            "upstream returned a server failure"
                        );
                        failed_reply = Some(msg);
                    }
                    Ok(msg) => return Ok(msg),
                    Err(e) => {
                        error!(client = c.id(), err = ?e, "resolve error");
                        last_err = Some(e);
                    }
                }
            }
            match (failed_reply, last_err) {
                (Some(msg), _) => Ok(msg),
                (None, Some(e)) => Err(e),
                (None, None) => {
                    Err(Error::DNSError("no DNS response".into()).into())
                }
            }
        };

        let timeout = tokio::time::sleep(Duration::from_secs(10));

        tokio::select! {
            result = race => result,
            _ = timeout => Err(Error::DNSError("DNS query timeout".into()).into())
        }
    }

    /// Upstream replies that mean "this server could not answer", as opposed
    /// to a real answer such as NOERROR or NXDOMAIN.
    fn is_server_failure(msg: &op::Message) -> bool {
        matches!(
            msg.metadata.response_code,
            op::ResponseCode::ServFail | op::ResponseCode::Refused
        )
    }

    /// guaranteed to return at least 1 IP address when Ok
    async fn lookup_ip(
        &self,
        host: &str,
        record_type: rr::RecordType,
    ) -> anyhow::Result<Vec<net::IpAddr>> {
        let mut q = op::Query::new();
        let name = rr::Name::from_str_relaxed(host)
            .map_err(|_x| anyhow!("invalid domain: {}", host))?
            .append_domain(&rr::Name::root())?; // makes it FQDN
        q.set_name(name);
        q.set_query_type(record_type);
        // Concurrent connections often need the same A or AAAA record before
        // the response cache has it. Share only resolver-generated questions:
        // requests forwarded by the DNS server can carry client-specific EDNS.
        let result = self
            .pending_lookups
            .work(q.clone(), || async move {
                let mut m = op::Message::query();
                m.add_query(q);
                m.metadata.recursion_desired = true;

                let result = self.exchange(&m).await.and_then(|reply| {
                    let mut ips = Self::ip_list_of_message(&reply);
                    // An upstream may put records of the other family in the
                    // answer section; only keep the family that was asked for.
                    match record_type {
                        rr::RecordType::A => ips.retain(|ip| ip.is_ipv4()),
                        rr::RecordType::AAAA => ips.retain(|ip| ip.is_ipv6()),
                        _ => {}
                    }
                    anyhow::ensure!(
                        !ips.is_empty(),
                        "no record for hostname: {}",
                        host
                    );
                    Ok(ips)
                });
                result.map_err(|e| e.into_boxed_dyn_error().into())
            })
            .await;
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
            && msg.metadata.response_code != op::ResponseCode::NXDomain
            && !EnhancedResolver::is_server_failure(msg)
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

    fn clear_answers(&self) {
        if let Some(lru_lock) = &self.lru_cache
            && let Ok(mut guard) = lru_lock.write()
        {
            guard.entries = hickory_resolver::ResponseCache::new(
                guard.capacity,
                Default::default(),
            );
            guard.generation = guard.generation.wrapping_add(1);
            trace!("lru_cache cleared");
        }
        self.pending_lookups.clear();
    }

    fn proxy_domain_key(host: &str) -> String {
        host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
    }

    fn is_proxy_server_domain(&self, host: &str) -> bool {
        self.proxy_server_domains.as_ref().is_some_and(|domains| {
            domains.search(&Self::proxy_domain_key(host)).is_some()
        })
    }

    fn hosts_entry(&self, host: &str) -> Option<&[net::IpAddr]> {
        let node = self.hosts.as_ref()?.search(&normalize_domain(host))?;
        node.get_data().map(Vec::as_slice)
    }

    fn fake_dns_for(&self, host: &str) -> Option<&FakeDns> {
        self.fake_dns.as_ref().filter(|pool| {
            !self.is_proxy_server_domain(host) && !pool.should_skip(host)
        })
    }

    fn match_policy(&self, m: &op::Message) -> Option<&Vec<ThreadSafeDNSClient>> {
        if self.policy.is_empty() {
            return None;
        }
        let domain = EnhancedResolver::domain_name_of_message(m)?;
        self.policy.iter().find_map(|policy| match policy {
            Policy::Domains(trie) => trie.search(&domain)?.get_data(),
            Policy::RuleSets(names, clients) => {
                self.rule_sets.matches(names, &domain).then_some(clients)
            }
        })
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

        let Some(fallback) = &self.fallback else {
            return main_query.await;
        };

        // Query main and fallback concurrently so a polluted or failed main
        // answer doesn't add a second round trip. The fallback future is
        // driven while main is pending and its result kept if it finishes
        // first; it is dropped if main's answer is accepted.
        let mut main_query = std::pin::pin!(main_query);
        let mut fallback_query =
            std::pin::pin!(EnhancedResolver::batch_exchange(fallback, message));
        let mut fallback_result = None;
        let main_result = loop {
            tokio::select! {
                r = &mut main_query => break r,
                r = &mut fallback_query, if fallback_result.is_none() => {
                    fallback_result = Some(r);
                }
            }
        };

        if let Ok(main_result) = main_result {
            let ip_list = EnhancedResolver::ip_list_of_message(&main_result);
            if !ip_list.is_empty() && !self.should_ip_fallback(&ip_list[0]) {
                return Ok(main_result);
            }
        }

        match fallback_result {
            Some(r) => r,
            None => fallback_query.await,
        }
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
            .map(|x| normalize_domain(&x.name().to_ascii()))
    }

    pub(crate) fn ip_list_of_message(m: &op::Message) -> Vec<net::IpAddr> {
        // Match on the decoded RData rather than `record_type()`: a record
        // with an empty RDATA decodes as `RData::Update0(A)` and still
        // reports type A, so filtering on the type alone lets malformed
        // upstream answers through.
        m.answers
            .iter()
            .filter_map(|r| match &r.data {
                rr::RData::A(v4) => Some(net::IpAddr::V4(**v4)),
                rr::RData::AAAA(v6) => Some(net::IpAddr::V6(**v6)),
                _ => None,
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

impl EnhancedResolver {
    fn clients(&self) -> Vec<ThreadSafeDNSClient> {
        let mut clients = self.main.clone();
        clients.extend(self.fallback.iter().flatten().cloned());
        clients.extend(self.proxy_resolver.iter().flatten().cloned());
        for policy in &self.policy {
            match policy {
                Policy::Domains(trie) => trie.traverse(|_, group| {
                    clients.extend(group.iter().cloned());
                    true
                }),
                Policy::RuleSets(_, group) => {
                    clients.extend(group.iter().cloned());
                }
            }
        }
        if let Some(bootstrap) = &self.bootstrap {
            clients.extend(bootstrap.clients());
        }
        clients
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
        if enhanced && let Some(v) = self.hosts_entry(host) {
            return Ok(pick_v4(v));
        }

        if let Ok(ip) = host.parse::<net::Ipv4Addr>() {
            return Ok(Some(ip));
        }

        if enhanced && let Some(fake) = self.fake_dns_for(host) {
            return Ok(fake.lookup_v4(host).await);
        }

        match self.lookup_ip(host, rr::RecordType::A).await {
            Ok(result) => Ok(result
                .iter()
                .filter_map(|ip| match ip {
                    net::IpAddr::V4(v4) => Some(*v4),
                    _ => None,
                })
                .choose(&mut rand::rng())),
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

        if enhanced && let Some(v) = self.hosts_entry(host) {
            return Ok(pick_v6(v));
        }

        if enhanced && let Some(fake) = self.fake_dns_for(host) {
            return Ok(fake.lookup_v6(host).await);
        }

        match self.lookup_ip(host, rr::RecordType::AAAA).await {
            Ok(result) => Ok(result
                .iter()
                .filter_map(|ip| match ip {
                    net::IpAddr::V6(v6) => Some(*v6),
                    _ => None,
                })
                .choose(&mut rand::rng())),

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

    async fn exchange_uncached(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        anyhow::ensure!(!message.queries.is_empty(), "invalid query");
        self.exchange_no_cache(message, None).await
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
    async fn reset_connections(&self) {
        futures::future::join_all(self.clients().iter().map(|c| c.reset())).await;
    }

    async fn clear_cache(&self) {
        if let Some(lru) = &self.reverse_lookup_cache {
            let mut guard = lru.write().await;
            guard.clear();
            trace!("reverse_lookup_cache cleared due to memory pressure");
        }
        self.clear_answers();
    }

    async fn rule_set_loaded(&self, name: &str) {
        if self.policy.iter().any(|policy| {
            matches!(policy, Policy::RuleSets(names, _) if names.iter().any(|x| x == name))
        }) {
            self.clear_answers();
        }
    }

    async fn answers_with_fake_ip(&self, host: &str) -> bool {
        if self.hosts_entry(host).is_some() {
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
        let hosts = self.hosts_entry(host);
        if hosts.is_none() && self.fake_dns_for(host).is_none() {
            return None;
        }
        let mut response = build_dns_response_message(request, true, false);
        if self.ipv6() {
            let ip = match hosts {
                Some(ips) => pick_v6(ips),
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
        Some(response)
    }

    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool {
        let Some(pool) = self.fake_dns.as_ref().and_then(|fake| fake.pool(ip))
        else {
            return false;
        };
        pool.read().await.is_fake_ip(ip).await
    }

    async fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        debug!("reverse lookup: {}", ip);
        let pool = self.fake_dns.as_ref()?.pool(ip)?;
        pool.read().await.reverse_lookup(ip).await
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
    use std::{
        net::{self, Ipv4Addr},
        sync::Arc,
        time::Instant,
    };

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
        use std::{
            sync::atomic::{AtomicBool, AtomicUsize, Ordering},
            task::{Context, Wake, Waker},
        };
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
        let resolver = Arc::new(resolver);
        let lookup = || Box::pin(resolver.resolve_v4("example.test", false));
        let mut first = lookup();
        let mut second = lookup();
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 1);
        drop(first);
        assert!(futures::poll!(&mut second).is_pending());
        let mut third = lookup();
        // Inspect the table synchronously when the completed lookup wakes a
        // follower.
        struct OnCompletion {
            resolver: Arc<EnhancedResolver>,
            removed: AtomicBool,
        }
        impl Wake for OnCompletion {
            fn wake(self: Arc<Self>) {
                self.removed.store(
                    self.resolver.pending_lookups.is_empty(),
                    Ordering::Relaxed,
                );
            }
        }
        let observed = Arc::new(OnCompletion {
            resolver: resolver.clone(),
            removed: AtomicBool::new(false),
        });
        let waker = Waker::from(observed.clone());
        assert!(
            third
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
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
        assert!(resolver.pending_lookups.is_empty());
        assert!(observed.removed.load(Ordering::Relaxed));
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
            skipped_rule_sets: vec![],
            rule_sets: Default::default(),
        });
        let mut hosts = StringTrie::new();
        hosts.insert("local.test", Arc::new(vec!["2001:db8::7".parse().unwrap()]));
        resolver.hosts = Some(hosts);
        let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(resolver);

        assert!(!resolver.answers_with_fake_ip("local.test").await);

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
            assert!(!resolver.answers_with_fake_ip("Router.LAN").await);
            assert!(
                resolver
                    .fake_ip_ipv6_response(&query("Router.LAN", RecordType::AAAA))
                    .await
                    .is_none()
            );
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

    /// Regression test for https://github.com/oxi-proxy/clash-rs/issues/976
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
            default_iface: None,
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
            default_iface: None,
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
            default_iface: None,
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
            default_iface: None,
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
            default_iface: None,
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
        hosts.insert("v4.test", Arc::new(vec!["192.0.2.1".parse().unwrap()]));
        hosts.insert("v6.test", Arc::new(vec!["2001:db8::1".parse().unwrap()]));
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
        use crate::app::dns::config::{
            Config, DNSNetMode, NameServer, NameServerPolicy, PolicyMatcher,
        };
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

        let nameserver_policy = [
            PolicyMatcher::Domains(vec!["policy.example.com".to_string()]),
            PolicyMatcher::Domains(vec!["+.other.test".to_string()]),
            PolicyMatcher::RuleSets(vec!["set".to_string()]),
            PolicyMatcher::Domains(vec!["last.test".to_string()]),
        ]
        .map(|matcher| NameServerPolicy {
            matcher,
            nameservers: vec![ns_policy.clone()],
        })
        .to_vec();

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
        assert!(matches!(
            resolver.policy.as_slice(),
            [
                super::Policy::Domains(_),
                super::Policy::RuleSets(..),
                super::Policy::Domains(_)
            ]
        ));
        for host in ["a.other.test.", "last.test."] {
            assert!(resolver.match_policy(&a_query(host)).is_some(), "{host}");
        }
        assert!(resolver.match_policy(&a_query("none.test.")).is_none());
        // Network changes reset every client, including those of rule sets.
        let clients = resolver.clients();
        let super::Policy::RuleSets(_, group) = &resolver.policy[1] else {
            unreachable!()
        };
        assert!(clients.iter().any(|c| Arc::ptr_eq(c, &group[0])));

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

    #[test]
    fn ip_list_of_message_skips_malformed_records() {
        // A record whose RDATA failed to decode (e.g. RDLENGTH 0) still
        // reports type A. It must be skipped, not hit `unreachable!`.
        let name = rr::Name::from_ascii("example.com.").unwrap();
        let mut m = op::Message::query();
        m.add_answer(rr::Record::from_rdata(
            name.clone(),
            60,
            rr::RData::Update0(rr::RecordType::A),
        ));
        m.add_answer(rr::Record::from_rdata(
            name.clone(),
            60,
            rr::RData::A(rr::rdata::A(Ipv4Addr::new(1, 2, 3, 4))),
        ));
        m.add_answer(rr::Record::from_rdata(
            name,
            60,
            rr::RData::AAAA(rr::rdata::AAAA(std::net::Ipv6Addr::LOCALHOST)),
        ));

        let ips = EnhancedResolver::ip_list_of_message(&m);
        assert_eq!(
            ips,
            vec![
                std::net::IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ]
        );
    }

    /// Scripted upstream for the tests below.
    #[derive(Debug)]
    struct FakeUpstream {
        /// `None` = transport error
        reply: Option<(op::ResponseCode, Option<Ipv4Addr>)>,
        delay: std::time::Duration,
        calls: std::sync::atomic::AtomicUsize,
        /// When set, the number of calls `watch` had received by the time
        /// this upstream finished is stored in `watched_calls`.
        watch: Option<Arc<FakeUpstream>>,
        watched_calls: std::sync::atomic::AtomicUsize,
    }

    impl FakeUpstream {
        fn new(
            reply: Option<(op::ResponseCode, Option<Ipv4Addr>)>,
            delay_ms: u64,
        ) -> Self {
            Self {
                reply,
                delay: std::time::Duration::from_millis(delay_ms),
                calls: Default::default(),
                watch: None,
                watched_calls: Default::default(),
            }
        }

        fn answer(ip: Ipv4Addr, delay_ms: u64) -> Arc<Self> {
            Arc::new(Self::new(
                Some((op::ResponseCode::NoError, Some(ip))),
                delay_ms,
            ))
        }

        fn rcode(rcode: op::ResponseCode, delay_ms: u64) -> Arc<Self> {
            Arc::new(Self::new(Some((rcode, None)), delay_ms))
        }
    }

    #[async_trait::async_trait]
    impl crate::dns::Client for FakeUpstream {
        fn id(&self) -> String {
            "fake".into()
        }

        async fn exchange(&self, msg: &op::Message) -> anyhow::Result<op::Message> {
            use std::sync::atomic::Ordering;
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            if let Some(w) = &self.watch {
                self.watched_calls
                    .store(w.calls.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            let Some((rcode, ip)) = self.reply else {
                anyhow::bail!("transport error");
            };
            let mut response =
                op::Message::response(msg.metadata.id, op::OpCode::Query);
            response.metadata.response_code = rcode;
            if let Some(ip) = ip {
                response.add_answer(rr::Record::from_rdata(
                    msg.queries[0].name().clone(),
                    60,
                    rr::RData::A(rr::rdata::A(ip)),
                ));
            }
            Ok(response)
        }
    }

    fn a_query(name: &str) -> op::Message {
        let mut m = op::Message::query();
        let mut q = op::Query::new();
        q.set_name(rr::Name::from_ascii(name).unwrap());
        q.set_query_type(rr::RecordType::A);
        m.add_query(q);
        m
    }

    #[tokio::test]
    async fn batch_exchange_skips_server_failure_replies() {
        const GOOD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
        let msg = a_query("example.com.");
        let ips = |m: &op::Message| EnhancedResolver::ip_list_of_message(m);

        // a fast SERVFAIL / REFUSED must not beat a slower good answer
        for rcode in [op::ResponseCode::ServFail, op::ResponseCode::Refused] {
            let clients: Vec<ThreadSafeDNSClient> = vec![
                FakeUpstream::rcode(rcode, 0),
                FakeUpstream::answer(GOOD, 50),
            ];
            let r = EnhancedResolver::batch_exchange(&clients, &msg)
                .await
                .unwrap();
            assert_eq!(r.metadata.response_code, op::ResponseCode::NoError);
            assert_eq!(ips(&r), vec![net::IpAddr::V4(GOOD)]);
        }

        // NXDOMAIN is a real answer and still wins the race
        let clients: Vec<ThreadSafeDNSClient> = vec![
            FakeUpstream::rcode(op::ResponseCode::NXDomain, 0),
            FakeUpstream::answer(GOOD, 50),
        ];
        let r = EnhancedResolver::batch_exchange(&clients, &msg)
            .await
            .unwrap();
        assert_eq!(r.metadata.response_code, op::ResponseCode::NXDomain);

        // all upstreams failed: the failure reply is passed through
        let clients: Vec<ThreadSafeDNSClient> = vec![
            FakeUpstream::rcode(op::ResponseCode::Refused, 0),
            Arc::new(FakeUpstream::new(None, 10)),
        ];
        let r = EnhancedResolver::batch_exchange(&clients, &msg)
            .await
            .unwrap();
        assert_eq!(r.metadata.response_code, op::ResponseCode::Refused);

        let clients: Vec<ThreadSafeDNSClient> =
            vec![Arc::new(FakeUpstream::new(None, 0))];
        assert!(
            EnhancedResolver::batch_exchange(&clients, &msg)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn main_and_fallback_are_queried_concurrently() {
        use std::sync::atomic::Ordering;
        const MAIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
        const FALLBACK: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);

        for polluted in [false, true] {
            let fallback = FakeUpstream::answer(FALLBACK, 0);
            let main = Arc::new(FakeUpstream {
                watch: Some(fallback.clone()),
                ..FakeUpstream::new(
                    Some((op::ResponseCode::NoError, Some(MAIN))),
                    100,
                )
            });

            let mut resolver = EnhancedResolver::new_default().await;
            resolver.main = vec![main.clone()];
            resolver.fallback = Some(vec![fallback.clone()]);
            if polluted {
                resolver.fallback_ip_filters = Some(vec![Box::new(
                    crate::app::dns::filters::IPNetFilter::new(
                        "192.0.2.0/24".parse().unwrap(),
                    ),
                )]);
            }

            let r = resolver
                .ip_exchange(&a_query("example.com."))
                .await
                .unwrap();
            let expected = if polluted { FALLBACK } else { MAIN };
            assert_eq!(
                EnhancedResolver::ip_list_of_message(&r),
                vec![net::IpAddr::V4(expected)]
            );
            assert_eq!(
                main.watched_calls.load(Ordering::SeqCst),
                1,
                "fallback must be queried before main answers"
            );
            assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn domain_matching_is_case_insensitive() {
        let mut resolver = EnhancedResolver::new_default().await;
        resolver.hosts = Some(
            crate::app::dns::config::Config::parse_hosts(
                &std::collections::HashMap::from([(
                    "MyHost.LAN".to_owned(),
                    crate::config::utils::OneOrMany::One("192.168.1.2".to_owned()),
                )]),
            )
            .unwrap(),
        );
        assert_eq!(
            resolver.resolve_v4("myhost.LAN", true).await.unwrap(),
            Some(Ipv4Addr::new(192, 168, 1, 2))
        );

        let mut policy = crate::common::trie::StringTrie::new();
        policy.insert(
            "policy.example.com",
            Arc::new(vec![
                FakeUpstream::answer(Ipv4Addr::LOCALHOST, 0) as ThreadSafeDNSClient
            ]),
        );
        resolver.policy = vec![super::Policy::Domains(policy)];
        assert!(
            resolver
                .match_policy(&a_query("Policy.EXAMPLE.com."))
                .is_some()
        );

        resolver.fallback = Some(vec![]);
        resolver.fallback_domain_filters = Some(vec![Box::new(
            crate::app::dns::filters::DomainFilter::new(vec!["+.google.com"]),
        )]);
        assert!(resolver.should_only_query_fallback(&a_query("WWW.Google.COM.")));
    }

    #[tokio::test]
    async fn rule_sets_select_nameservers_and_skip_fake_ip() {
        use crate::app::remote_content_manager::providers::{
            Provider,
            rule_provider::{
                RuleProviderImpl, RuleSetBehavior, RuleSetFormat,
                ThreadSafeRuleProvider,
            },
        };
        use std::collections::HashMap;

        let mut resolver = EnhancedResolver::new_default().await;
        let upstream = |last| {
            vec![FakeUpstream::answer(Ipv4Addr::new(192, 0, 2, last), 0)
                as ThreadSafeDNSClient]
        };
        let mut domains = crate::common::trie::StringTrie::new();
        domains.insert("+.example.com", Arc::new(upstream(2)));
        resolver.policy = vec![
            super::Policy::RuleSets(vec!["set".to_owned()], upstream(1)),
            super::Policy::Domains(domains),
        ];
        let fake_dns = crate::app::dns::fakeip::FakeDns {
            ipv4: None,
            ipv6: None,
            skipped_hostnames: Default::default(),
            skipped_rule_sets: vec!["set".to_owned()],
            rule_sets: resolver.rule_sets.clone(),
        };
        let answer = async |resolver: &EnhancedResolver, host: &str| {
            let query = a_query(host);
            let clients = resolver.match_policy(&query)?;
            let reply = clients[0].exchange(&query).await.unwrap();
            EnhancedResolver::ip_list_of_message(&reply)
                .first()
                .copied()
        };
        let ip = |last| Some(net::IpAddr::from([192, 0, 2, last]));

        resolver.lru_cache =
            Some(std::sync::RwLock::new(super::ResponseCacheState::new(16)));
        let cached = async |resolver: &EnhancedResolver| {
            let reply = resolver.exchange(&a_query("a.example.com.")).await.unwrap();
            EnhancedResolver::ip_list_of_message(&reply)
                .first()
                .copied()
        };

        assert_eq!(cached(&resolver).await, ip(2));
        assert_eq!(answer(&resolver, "a.example.com.").await, ip(2));
        assert!(!fake_dns.should_skip("a.example.com"));

        let provider = RuleProviderImpl::new(
            "set".to_owned(),
            RuleSetBehavior::Domain,
            RuleSetFormat::Yaml,
            None,
            None,
            None,
            None,
            Some(vec!["a.example.com".to_owned()]),
            None,
        );
        provider.initialize().await.unwrap();
        let providers = HashMap::from([(
            "set".to_owned(),
            Arc::new(provider) as ThreadSafeRuleProvider,
        )]);
        resolver.rule_sets.bind(&providers);

        // Answers from before the rules were known must not outlive them.
        resolver.rule_set_loaded("unrelated").await;
        assert_eq!(cached(&resolver).await, ip(2));
        resolver.rule_set_loaded("set").await;
        assert_eq!(cached(&resolver).await, ip(1));

        assert_eq!(answer(&resolver, "A.example.com.").await, ip(1));
        assert_eq!(answer(&resolver, "b.example.com.").await, ip(2));
        assert_eq!(answer(&resolver, "other.test.").await, None);
        assert!(fake_dns.should_skip("a.example.com"));
        assert!(!fake_dns.should_skip("b.example.com"));
    }
}

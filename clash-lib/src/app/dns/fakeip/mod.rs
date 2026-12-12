use std::net;

use crate::common::trie;

use async_trait::async_trait;
use tokio::sync::RwLock;

mod file_store;
mod mem_store;

pub use file_store::FileStore;
pub use mem_store::InMemStore;

#[async_trait]
pub trait Store: Sync + Send {
    async fn get_by_host(&mut self, host: &str) -> Option<net::IpAddr>;
    async fn get_by_ip(&self, ip: net::IpAddr) -> Option<String>;
    async fn put_by_ip(&mut self, ip: net::IpAddr, host: &str);
    async fn exist(&self, ip: net::IpAddr) -> bool;
    #[allow(dead_code)]
    async fn copy_to(&self, store: &mut Box<dyn Store>);
    async fn flush(&mut self);
}

pub struct FakeDns {
    pub ipv4: Option<RwLock<Pool>>,
    pub ipv6: Option<RwLock<Pool>>,
    pub skipped_hostnames: trie::StringTrie<bool>,
    pub skipped_rule_sets: Vec<String>,
    pub rule_sets: crate::app::dns::RuleSets,
}

impl FakeDns {
    pub fn should_skip(&self, domain: &str) -> bool {
        // Entries are stored normalized; clients may randomize the case.
        let domain = crate::app::dns::normalize_domain(domain);
        self.skipped_hostnames.search(&domain).is_some()
            || self.rule_sets.matches(&self.skipped_rule_sets, &domain)
    }

    pub async fn lookup_v4(&self, host: &str) -> Option<net::Ipv4Addr> {
        match self.ipv4.as_ref()?.write().await.lookup(host).await {
            net::IpAddr::V4(ip) => Some(ip),
            _ => unreachable!("IPv4 pool"),
        }
    }

    pub async fn lookup_v6(&self, host: &str) -> Option<net::Ipv6Addr> {
        match self.ipv6.as_ref()?.write().await.lookup(host).await {
            net::IpAddr::V6(ip) => Some(ip),
            _ => unreachable!("IPv6 pool"),
        }
    }

    pub fn pool(&self, ip: net::IpAddr) -> Option<&RwLock<Pool>> {
        if ip.is_ipv4() {
            self.ipv4.as_ref()
        } else {
            self.ipv6.as_ref()
        }
    }
}

pub struct Pool {
    ipnet: ipnet::IpNet,
    first: u128,
    last: u128,
    next: u128,
    /// Set once a scan finds no free lease; new hosts then recycle `next`.
    full: bool,
    reserved: Vec<net::IpAddr>,
    store: Box<dyn Store>,
}

impl Pool {
    /// Addresses handed out from `ipnet`, as integers. IPv4 keeps its
    /// existing .2 start; IPv6 reserves ::0 through ::3 and the last address,
    /// leaving these addresses available for the TUN gateway and DNS.
    pub(crate) fn leases(ipnet: ipnet::IpNet) -> std::ops::RangeInclusive<u128> {
        match ipnet {
            ipnet::IpNet::V4(net) => {
                u128::from(net.network().to_bits()) + 2
                    ..=u128::from(net.broadcast().to_bits())
            }
            ipnet::IpNet::V6(net) => {
                net.network().to_bits() + 4..=net.broadcast().to_bits() - 1
            }
        }
    }

    /// Prefix sizes are validated by FakeIpRange before pool construction.
    pub fn new(ipnet: ipnet::IpNet, store: Box<dyn Store>) -> Self {
        let (first, last) = Self::leases(ipnet).into_inner();
        Self {
            ipnet,
            first,
            last,
            next: first,
            full: false,
            reserved: Vec::new(),
            store,
        }
    }

    fn ip_at(net: ipnet::IpNet, addr: u128) -> net::IpAddr {
        match net {
            ipnet::IpNet::V4(_) => net::Ipv4Addr::from_bits(addr as u32).into(),
            ipnet::IpNet::V6(_) => net::Ipv6Addr::from_bits(addr).into(),
        }
    }

    pub(super) fn available_leases(
        net: ipnet::IpNet,
        reserved: &[net::IpAddr],
    ) -> impl DoubleEndedIterator<Item = u128> + '_ {
        Self::leases(net)
            .filter(move |&addr| !reserved.contains(&Self::ip_at(net, addr)))
    }

    pub(super) fn with_reserved(mut self, reserved: &[net::IpAddr]) -> Option<Self> {
        let mut leases = Self::available_leases(self.ipnet, reserved);
        self.first = leases.next()?;
        self.last = leases.next_back().unwrap_or(self.first);
        self.next = self.first;
        self.reserved = reserved.to_vec();
        Some(self)
    }

    fn take_next(&mut self) -> net::IpAddr {
        let ip = Self::ip_at(self.ipnet, self.next);
        loop {
            self.next = if self.next == self.last {
                self.first
            } else {
                self.next + 1
            };
            if !self.reserved.contains(&Self::ip_at(self.ipnet, self.next)) {
                return ip;
            }
        }
    }

    fn allocatable(&self, ip: net::IpAddr) -> bool {
        let addr = match (self.ipnet, ip) {
            (ipnet::IpNet::V4(_), net::IpAddr::V4(ip)) => u128::from(ip.to_bits()),
            (ipnet::IpNet::V6(_), net::IpAddr::V6(ip)) => ip.to_bits(),
            _ => return false,
        };
        (self.first..=self.last).contains(&addr) && !self.reserved.contains(&ip)
    }

    pub async fn lookup(&mut self, host: &str) -> net::IpAddr {
        let host = &crate::app::dns::normalize_domain(host);
        if let Some(ip) = self.store.get_by_host(host).await
            && self.allocatable(ip)
        {
            return ip;
        }

        if !self.full {
            let start = self.next;
            loop {
                let ip = self.take_next();
                if !self.store.exist(ip).await {
                    self.store.put_by_ip(ip, host).await;
                    return ip;
                }
                if self.next == start {
                    self.full = true;
                    break;
                }
            }
        }
        // The pool is full. Reuse the oldest address in allocation order.
        let ip = self.take_next();
        self.store.put_by_ip(ip, host).await;
        ip
    }

    pub async fn reverse_lookup(&self, ip: net::IpAddr) -> Option<String> {
        if self.allocatable(ip) {
            self.store.get_by_ip(ip).await
        } else {
            None
        }
    }

    pub async fn flush(&mut self) {
        self.next = self.first;
        self.full = false;
        self.store.flush().await;
    }

    pub async fn is_fake_ip(&self, ip: net::IpAddr) -> bool {
        if ip.is_multicast()
            || matches!(ip, net::IpAddr::V4(ip) if ip.is_broadcast())
        {
            return false;
        }
        self.allocatable(ip) && self.store.exist(ip).await
    }
}

#[cfg(test)]
mod tests {
    use std::{net, sync::Arc};

    use crate::{app::dns::fakeip::mem_store::InMemStore, common::trie};

    use super::{FakeDns, Pool};

    #[tokio::test]
    async fn tun_broadcast_is_skipped_for_cached_new_and_recycled_leases() {
        use super::Store;
        for prefix in [29, 30] {
            let config = crate::Config::Str(format!(
                "tun: {{enable: true, stack: mixed}}\ndns: {{fake-ip-range: \
                 198.19.0.1/{prefix}}}"
            ))
            .try_parse_strict()
            .unwrap();
            let broadcast = config.tun.gateway.broadcast();
            assert_eq!(broadcast, net::Ipv4Addr::new(198, 19, 0, 3));
            let mut store = InMemStore::new(16);
            store.put_by_ip(broadcast.into(), "old.test").await;
            let mut pool = Pool::new(
                config.dns.fake_ip_range.0.unwrap().into(),
                Box::new(store),
            )
            .with_reserved(&config.dns.tun_reserved_ips)
            .unwrap();
            assert_eq!(pool.reverse_lookup(broadcast.into()).await, None);
            assert!(!pool.is_fake_ip(broadcast.into()).await);
            assert_eq!(
                pool.lookup("old.test").await,
                net::Ipv4Addr::new(198, 19, 0, 2)
            );
            for i in 0..12 {
                assert_ne!(pool.lookup(&format!("{i}.test")).await, broadcast);
            }
        }
    }

    #[tokio::test]
    async fn adapter_dns_and_broadcast_are_excluded_from_cached_and_recycled_leases()
    {
        use super::Store;
        let yaml = "ipv6: true\ndns: {enable: true, ipv6: true, enhanced-mode: \
                    fake-ip, fake-ip-range: '198.18.0.1/29', fake-ip-range6: \
                    'fd00::/125', nameserver: [192.0.2.53]}\ntun: {enable: true, \
                    stack: mixed, gateway-v6: 'fd00::3/125', dns-hijack: \
                    ['192.0.2.53:53']}";
        let config = crate::Config::Str(yaml.into()).try_parse_strict().unwrap();
        let reserved = &config.dns.tun_reserved_ips;
        for (net, dns) in [
            (config.dns.fake_ip_range.0.unwrap().into(), "198.18.0.2"),
            (config.dns.fake_ip_range6.0.unwrap().into(), "fd00::4"),
        ] {
            let dns = dns.parse::<net::IpAddr>().unwrap();
            assert!(
                config
                    .tun
                    .dns_interception
                    .matches((dns, 53).into(), crate::session::Network::Tcp)
            );
            let mut store = InMemStore::new(16);
            store.put_by_ip(dns, "cached.test").await;
            let mut pool = Pool::new(net, Box::new(store))
                .with_reserved(reserved)
                .unwrap();
            assert_eq!(pool.reverse_lookup(dns).await, None);
            assert!(!pool.is_fake_ip(dns).await);
            assert!(!reserved.contains(&pool.lookup("cached.test").await));
            for i in 0..12 {
                assert!(
                    !reserved.contains(&pool.lookup(&format!("{i}.test")).await)
                );
            }
        }

        let exhausted =
            crate::Config::Str(yaml.replace("198.18.0.1/29", "198.18.0.1/30"))
                .try_parse_strict()
                .err()
                .unwrap();
        assert!(
            exhausted
                .to_string()
                .contains("no addresses available for fake IP leases")
        );
    }

    #[tokio::test]
    async fn test_ipv6_pool_recycles_at_prefix_boundary() {
        let net = "fdff:ffff:ffff:ffff:ffff:ffff:ffff:fff9/125"
            .parse()
            .unwrap();
        let mut pool = Pool::new(net, Box::new(InMemStore::new(8)));
        let first = pool.lookup("first.test").await;
        assert_eq!(
            first,
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:fffc"
                .parse::<net::IpAddr>()
                .unwrap()
        );
        pool.lookup("second.test").await;
        let last = pool.lookup("third.test").await;
        assert_eq!(
            last,
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"
                .parse::<net::IpAddr>()
                .unwrap()
        );
        assert_eq!(pool.lookup("fourth.test").await, first);
        assert_eq!(
            pool.reverse_lookup(first).await.as_deref(),
            Some("fourth.test")
        );
        assert_ne!(pool.lookup("first.test").await, first);
    }

    #[tokio::test]
    async fn test_inmem_basic() {
        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let store = Box::new(InMemStore::new(10));
        let mut pool = Pool::new(ipnet, store);

        let first = pool.lookup("foo.com").await;
        let last = pool.lookup("bar.com").await;

        let bar = pool.reverse_lookup(last).await;

        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(
            pool.lookup("foo.com").await,
            net::IpAddr::from([192, 168, 0, 2])
        );
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));
        assert!(bar.is_some());
        assert_eq!(bar, Some("bar.com".into()));
        assert_eq!(pool.ipnet.to_string(), ipnet.to_string());
        assert!(pool.is_fake_ip(net::IpAddr::from([192, 168, 0, 3])).await);
        assert!(!pool.is_fake_ip(net::IpAddr::from([192, 168, 0, 4])).await);
        assert!(!pool.is_fake_ip("::1".parse().unwrap()).await);
    }

    #[tokio::test]
    async fn test_inmem_cycle_used() {
        let store = Box::new(InMemStore::new(10));

        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, store);

        let foo = pool.lookup("foo.com").await;
        let bar = pool.lookup("bar.com").await;

        // Fill all 6 IPs in the /29 pool (min=192.168.0.2, max=192.168.0.7).
        // foo and bar already use 2, so 4 more are needed to fill the pool.
        for i in 0..4 {
            pool.lookup(&format!("{}.com", i)).await;
        }

        // Pool is now full — baz must recycle foo's IP (oldest entry).
        let baz = pool.lookup("baz.com").await;
        // foo.com's forward mapping was cleaned up by put_by_ip, so the next
        // lookup allocates a fresh IP (bar's recycled IP).
        let next = pool.lookup("foo.com").await;
        assert_eq!(foo, baz);
        assert_eq!(next, bar);
    }

    #[tokio::test]
    async fn lookup_is_case_insensitive() {
        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, Box::new(InMemStore::new(10)));
        let ip = pool.lookup("Example.COM").await;
        assert_eq!(pool.lookup("example.com.").await, ip);
        assert_eq!(pool.lookup("EXAMPLE.com").await, ip);
        assert_eq!(
            pool.reverse_lookup(ip).await.as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn full_pool_recycles_without_rescanning() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use async_trait::async_trait;

        struct Counting(InMemStore, Arc<AtomicUsize>);
        #[async_trait]
        impl super::Store for Counting {
            async fn get_by_host(&mut self, host: &str) -> Option<net::IpAddr> {
                self.0.get_by_host(host).await
            }

            async fn get_by_ip(&self, ip: net::IpAddr) -> Option<String> {
                self.0.get_by_ip(ip).await
            }

            async fn put_by_ip(&mut self, ip: net::IpAddr, host: &str) {
                self.0.put_by_ip(ip, host).await
            }

            async fn exist(&self, ip: net::IpAddr) -> bool {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.exist(ip).await
            }

            async fn copy_to(&self, _: &mut Box<dyn super::Store>) {}

            async fn flush(&mut self) {
                self.0.flush().await
            }
        }

        let probes = Arc::new(AtomicUsize::new(0));
        let ipnet = "192.168.0.0/28".parse::<ipnet::IpNet>().unwrap();
        let store = Counting(InMemStore::new(64), probes.clone());
        let mut pool = Pool::new(ipnet, Box::new(store));
        // 14 leases: .2 through .15.
        let mut first = Vec::new();
        for i in 0..14 {
            first.push(pool.lookup(&format!("{i}.test")).await);
        }
        // The first lookup on a full pool scans it once.
        assert_eq!(pool.lookup("a.test").await, first[0]);
        let before = probes.load(Ordering::Relaxed);
        for (i, ip) in first.iter().enumerate().skip(1).take(5) {
            assert_eq!(pool.lookup(&format!("new{i}.test")).await, *ip);
        }
        assert_eq!(probes.load(Ordering::Relaxed), before);

        pool.flush().await;
        assert_eq!(pool.lookup("after.test").await, first[0]);
        assert!(probes.load(Ordering::Relaxed) > before);
    }

    #[tokio::test]
    async fn reverse_lookup_keeps_a_mapping_recent() {
        // A pool far larger than the store, as with IPv6 ranges.
        let ipnet = "fd00::/64".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, Box::new(InMemStore::new(3)));
        let used = pool.lookup("used.test").await;
        pool.lookup("a.test").await;
        pool.lookup("b.test").await;
        // Connections to the fake IP keep it in use without a new DNS query.
        assert_eq!(
            pool.reverse_lookup(used).await.as_deref(),
            Some("used.test")
        );
        pool.lookup("c.test").await;
        assert_eq!(
            pool.reverse_lookup(used).await.as_deref(),
            Some("used.test")
        );
    }

    #[test]
    fn inmem_store_covers_the_pool() {
        let size = |net: &str| InMemStore::size_for(net.parse().unwrap());
        assert_eq!(size("198.18.0.1/16"), 65534);
        assert_eq!(size("192.168.0.0/29"), 6);
        assert_eq!(size("fd00::/64"), 1 << 18);
    }

    #[tokio::test]
    async fn test_pool_skip() {
        let mut tree = trie::StringTrie::new();
        tree.insert("example.com", Arc::new(false));

        let pool = FakeDns {
            ipv4: None,
            ipv6: None,
            skipped_hostnames: tree,
            skipped_rule_sets: vec![],
            rule_sets: Default::default(),
        };

        assert!(pool.should_skip("example.com"));
        assert!(pool.should_skip("ExAmPle.com"));
        assert!(!pool.should_skip("foo.com"));
    }

    #[tokio::test]
    async fn test_pool_max_cache_size() {
        let store = Box::new(InMemStore::new(2));

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, store);

        let first = pool.lookup("foo.com").await;

        pool.lookup("bar.com").await;
        pool.lookup("baz.com").await;
        let next = pool.lookup("foo.com").await;

        assert_ne!(first, next);
    }

    #[tokio::test]
    #[ignore = "copy not implemented"]
    async fn test_pool_clone() {
        let store = Box::new(InMemStore::new(2));

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, store);

        let first = pool.lookup("foo.com").await;
        let last = pool.lookup("bar.com").await;
        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));

        let store = Box::new(InMemStore::new(2));

        let mut new_pool = Pool::new(ipnet, store);

        pool.store.copy_to(&mut new_pool.store).await;

        assert!(new_pool.reverse_lookup(first).await.is_some());
        assert!(new_pool.reverse_lookup(last).await.is_some());
    }

    #[tokio::test]
    async fn test_is_fake_ip_excludes_broadcast_and_unallocated() {
        let store = Box::new(InMemStore::new(10));

        // Use 198.18.0.0/16 (the default fake-ip-range) to mirror the real
        // production setup described in the bug report, where the TUN gateway
        // is 198.18.0.1/24 and its subnet broadcast 198.18.0.255 fell inside
        // the wider /16 fake-ip range.
        let ipnet = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, store);

        // Allocate one real fake IP.
        let allocated = pool.lookup("foo.com").await;
        assert!(
            pool.is_fake_ip(allocated).await,
            "allocated IP must be fake"
        );

        // Directed broadcast for the /24 TUN subnet (198.18.0.0/24) – never
        // allocated, yet it falls inside the /16 range.
        let directed_broadcast: net::IpAddr = "198.18.0.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(directed_broadcast).await,
            "directed broadcast must not be treated as a fake IP"
        );

        // Global broadcast must never be a fake IP.
        let global_broadcast: net::IpAddr = "255.255.255.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(global_broadcast).await,
            "255.255.255.255 must not be a fake IP"
        );

        // A multicast address must never be a fake IP.
        let multicast: net::IpAddr = "224.0.0.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(multicast).await,
            "multicast must not be a fake IP"
        );

        // An IP in the range that was never allocated must not be fake.
        let unallocated: net::IpAddr = "198.18.1.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(unallocated).await,
            "unallocated in-range IP must not be treated as a fake IP"
        );
    }

    #[tokio::test]
    async fn test_fake_ip_flush() {
        let store = Box::new(InMemStore::new(10));
        let ipnet = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        let mut pool = Pool::new(ipnet, store);

        let ip1 = pool.lookup("foo.com").await;
        assert!(pool.is_fake_ip(ip1).await);
        assert_eq!(pool.reverse_lookup(ip1).await, Some("foo.com".to_string()));

        pool.flush().await;

        assert!(!pool.is_fake_ip(ip1).await);
        assert_eq!(pool.reverse_lookup(ip1).await, None);

        // After flush, offset resets so lookup allocates from beginning
        let ip2 = pool.lookup("bar.com").await;
        assert_eq!(ip1, ip2);
        assert_eq!(pool.reverse_lookup(ip2).await, Some("bar.com".to_string()));
    }
}

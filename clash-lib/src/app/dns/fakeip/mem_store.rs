use std::net::IpAddr;

use async_trait::async_trait;

use super::Store;

pub struct InMemStore {
    itoh: hashlink::LruCache<IpAddr, String>,
    htoi: hashlink::LruCache<String, IpAddr>,
}

impl InMemStore {
    pub fn new(size: usize) -> Self {
        Self {
            itoh: hashlink::LruCache::new(size),
            htoi: hashlink::LruCache::new(size),
        }
    }

    /// Enough entries to map every lease of `net`, bounded for huge ranges.
    pub fn size_for(net: ipnet::IpNet) -> usize {
        const MAX: usize = 1 << 18;
        let leases = super::Pool::leases(net);
        usize::try_from((leases.end() + 1).saturating_sub(*leases.start()))
            .map_or(MAX, |n| n.min(MAX))
    }

    /// Insert or update a bidirectional mapping `host <-> ip`, ensuring that
    /// any old conflicting associations for either the host or the IP are
    /// purged.
    fn insert_pair(&mut self, host: &str, ip: IpAddr) {
        if let Some(old_host) = self.itoh.remove(&ip)
            && old_host != host
        {
            self.htoi.remove(&old_host);
        }
        if let Some(old_ip) = self.htoi.remove(host)
            && old_ip != ip
        {
            self.itoh.remove(&old_ip);
        }
        self.itoh.insert(ip, host.to_string());
        self.htoi.insert(host.to_string(), ip);
    }
}

#[async_trait]
impl Store for InMemStore {
    async fn get_by_host(&mut self, host: &str) -> Option<IpAddr> {
        let ip = *self.htoi.get_mut(host)?;
        // Cross-check: if itoh doesn't map this IP back to the same host,
        // the entry is stale (e.g. htoi survived but itoh was evicted and
        // the IP was reassigned). Treat as a miss and clean up.
        if self.itoh.peek(&ip).map(|h| h.as_str()) != Some(host) {
            self.htoi.remove(host);
            return None;
        }
        // Touch itoh LRU to keep access ordering in sync.
        self.itoh.get_mut(&ip);
        Some(ip)
    }

    async fn get_by_ip(&self, ip: IpAddr) -> Option<String> {
        let host = self.itoh.peek(&ip)?;
        // Cross-check: if htoi doesn't map this host back to the same IP,
        // the entry is stale.
        (self.htoi.peek(host).copied() == Some(ip)).then(|| host.clone())
    }

    async fn put_by_ip(&mut self, ip: IpAddr, host: &str) {
        self.insert_pair(host, ip);
    }

    async fn exist(&self, ip: IpAddr) -> bool {
        // An IP exists only if both forward and reverse mappings agree.
        self.itoh
            .peek(&ip)
            .is_some_and(|host| self.htoi.peek(host).copied() == Some(ip))
    }

    async fn copy_to(&self, #[allow(unused)] store: &mut Box<dyn Store>) {
        // TODO: copy
        // NOTE: use file based persistence store
    }

    async fn flush(&mut self) {
        self.itoh.clear();
        self.htoi.clear();
    }
}

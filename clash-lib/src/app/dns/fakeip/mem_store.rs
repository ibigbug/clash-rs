use std::{
    net::IpAddr,
    sync::{Mutex, MutexGuard, PoisonError},
};

use async_trait::async_trait;

use super::Store;

/// Behind a sync mutex so reverse lookups, which run under the pool's read
/// lock, still refresh recency. Never held across an await.
pub struct InMemStore(Mutex<Maps>);

struct Maps {
    itoh: hashlink::LruCache<IpAddr, String>,
    htoi: hashlink::LruCache<String, IpAddr>,
}

impl InMemStore {
    pub fn new(size: usize) -> Self {
        Self(Mutex::new(Maps {
            itoh: hashlink::LruCache::new(size),
            htoi: hashlink::LruCache::new(size),
        }))
    }

    fn maps(&self) -> MutexGuard<'_, Maps> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enough entries to map every lease of `net`, bounded for huge ranges.
    pub fn size_for(net: ipnet::IpNet) -> usize {
        const MAX: usize = 1 << 18;
        let leases = super::Pool::leases(net);
        usize::try_from((leases.end() + 1).saturating_sub(*leases.start()))
            .map_or(MAX, |n| n.min(MAX))
    }
}

impl Maps {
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
        let mut maps = self.maps();
        let maps = &mut *maps;
        let ip = *maps.htoi.get_mut(host)?;
        // Cross-check: if itoh doesn't map this IP back to the same host,
        // the entry is stale (e.g. htoi survived but itoh was evicted and
        // the IP was reassigned). Treat as a miss and clean up.
        if maps.itoh.peek(&ip).map(|h| h.as_str()) != Some(host) {
            maps.htoi.remove(host);
            return None;
        }
        // Touch itoh LRU to keep access ordering in sync.
        maps.itoh.get_mut(&ip);
        Some(ip)
    }

    async fn get_by_ip(&self, ip: IpAddr) -> Option<String> {
        let mut maps = self.maps();
        let maps = &mut *maps;
        let host = maps.itoh.get(&ip)?;
        // Cross-check: if htoi doesn't map this host back to the same IP,
        // the entry is stale.
        if maps.htoi.get(host).copied() != Some(ip) {
            return None;
        }
        Some(host.clone())
    }

    async fn put_by_ip(&mut self, ip: IpAddr, host: &str) {
        self.maps().insert_pair(host, ip);
    }

    async fn exist(&self, ip: IpAddr) -> bool {
        let maps = self.maps();
        // An IP exists only if both forward and reverse mappings agree.
        maps.itoh
            .peek(&ip)
            .is_some_and(|host| maps.htoi.peek(host).copied() == Some(ip))
    }

    async fn copy_to(&self, #[allow(unused)] store: &mut Box<dyn Store>) {
        // TODO: copy
        // NOTE: use file based persistence store
    }

    async fn flush(&mut self) {
        let mut maps = self.maps();
        maps.itoh.clear();
        maps.htoi.clear();
    }
}

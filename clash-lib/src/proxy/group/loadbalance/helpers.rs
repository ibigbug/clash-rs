use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use futures::future::BoxFuture;
use murmur3::murmur3_32;
use public_suffix::{DEFAULT_PROVIDER, EffectiveTLDProvider};
use tokio::sync::Mutex;

use crate::{
    app::remote_content_manager::ProxyManager, proxy::AnyOutboundHandler,
    session::Session,
};

/// Picks a proxy for a session. Strategies prefer alive proxies and fall back
/// to the whole list when none is alive. The returned future borrows nothing,
/// so no lock is held while it runs.
pub type StrategyFn = Box<
    dyn Fn(
            Vec<AnyOutboundHandler>,
            &Session,
        ) -> BoxFuture<'static, std::io::Result<AnyOutboundHandler>>
        + Send
        + Sync,
>;

/// How many alternative hash slots to try before scanning for any alive proxy.
const MAX_RETRY: u64 = 5;

fn no_proxy() -> std::io::Error {
    std::io::Error::other("no proxy found")
}

fn get_key(sess: &Session) -> String {
    match &sess.destination {
        crate::session::SocksAddr::Ip(addr) => addr.ip().to_string(),
        crate::session::SocksAddr::Domain(host, _) => DEFAULT_PROVIDER
            .effective_tld_plus_one(host)
            .map(|s| s.to_string())
            .unwrap_or_default(),
    }
}

fn get_key_src_and_dst(sess: &Session) -> String {
    let dst = get_key(sess);
    let src = match &sess.source {
        std::net::SocketAddr::V4(socket_addr_v4) => socket_addr_v4.ip().to_string(),
        std::net::SocketAddr::V6(socket_addr_v6) => socket_addr_v6.ip().to_string(),
    };
    format!("{src}-{dst}")
}

fn hash_key(key: &str) -> u64 {
    // Reading from an in-memory cursor cannot fail.
    murmur3_32(&mut Cursor::new(key), 0).unwrap_or_default() as u64
}

fn jump_hash(key: u64, buckets: i32) -> i32 {
    let mut key = key;
    let mut b = -1i64;
    let mut j = 0i64;
    while j < buckets as i64 {
        b = j;
        key = key.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b + 1) as f64 * (1i64 << 31) as f64 / ((key >> 33) + 1) as f64) as i64;
    }
    b as i32
}

/// Index of the first alive proxy, if any.
async fn first_alive(
    proxy_manager: &ProxyManager,
    proxies: &[AnyOutboundHandler],
) -> Option<usize> {
    for (index, proxy) in proxies.iter().enumerate() {
        if proxy_manager.alive(proxy.name()).await {
            return Some(index);
        }
    }
    None
}

pub fn strategy_rr(proxy_manager: ProxyManager) -> StrategyFn {
    let next = Arc::new(AtomicUsize::new(1));
    Box::new(move |proxies: Vec<AnyOutboundHandler>, _: &Session| {
        let next = next.clone();
        let proxy_manager = proxy_manager.clone();
        Box::pin(async move {
            let len = proxies.len();
            if len == 0 {
                return Err(no_proxy());
            }
            let start = next.fetch_add(1, Ordering::Relaxed);
            for offset in 0..len {
                let index = start.wrapping_add(offset) % len;
                if proxy_manager.alive(proxies[index].name()).await {
                    if offset > 0 {
                        // Continue after the proxy we skipped to.
                        next.store(
                            start.wrapping_add(offset).wrapping_add(1),
                            Ordering::Relaxed,
                        );
                    }
                    return Ok(proxies[index].clone());
                }
            }
            // None alive: plain round robin over all of them.
            Ok(proxies[start % len].clone())
        })
    })
}

pub fn strategy_consistent_hashring(proxy_manager: ProxyManager) -> StrategyFn {
    Box::new(move |proxies, sess| {
        let key = hash_key(&get_key(sess));
        let proxy_manager = proxy_manager.clone();
        Box::pin(async move {
            if proxies.is_empty() {
                return Err(no_proxy());
            }
            let buckets = proxies.len() as i32;
            // jump_hash with buckets > 0 returns an index in [0, buckets).
            // Try a few slots derived from the key, so a dead proxy only
            // moves its own keys.
            for attempt in 0..MAX_RETRY {
                let index = jump_hash(key.wrapping_add(attempt), buckets) as usize;
                if let Some(proxy) = proxies.get(index)
                    && proxy_manager.alive(proxy.name()).await
                {
                    return Ok(proxy.clone());
                }
            }
            let index = match first_alive(&proxy_manager, &proxies).await {
                Some(index) => index,
                // None alive: use the hashed proxy anyway.
                None => jump_hash(key, buckets) as usize,
            };
            proxies.get(index).cloned().ok_or_else(no_proxy)
        })
    })
}

#[cfg(test)]
static TEST_LRU_STATE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(CACHE_MISS);
#[cfg(test)]
const CACHE_MISS: usize = 0;
#[cfg(test)]
const CACHE_HIT: usize = 1;
#[cfg(test)]
const CACHE_UPDATE: usize = 2;

pub fn strategy_sticky_session(proxy_manager: ProxyManager) -> StrategyFn {
    // 10 minutes, 1024 entries
    let lru_cache: lru_time_cache::LruCache<u64, usize> =
        lru_time_cache::LruCache::with_expiry_duration_and_capacity(
            std::time::Duration::from_secs(60 * 10),
            1024,
        );
    let lru_cache = Arc::new(Mutex::new(lru_cache));
    Box::new(move |proxies, sess| {
        let key = hash_key(&get_key_src_and_dst(sess));
        let proxy_manager_clone = proxy_manager.clone();
        let lru_cache_clone = lru_cache.clone();
        let timestamp = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or_default()
        };

        Box::pin(async move {
            if proxies.is_empty() {
                return Err(no_proxy());
            }
            let buckets = proxies.len() as i32;
            let cached = lru_cache_clone.lock().await.get(&key).copied();
            let (start_index, hit) = match cached {
                Some(index) => {
                    #[cfg(test)]
                    {
                        TEST_LRU_STATE
                            .store(CACHE_HIT, std::sync::atomic::Ordering::Relaxed);
                    }
                    (index, true)
                }
                None => (
                    jump_hash(key.wrapping_add(timestamp()), buckets) as usize,
                    false,
                ),
            };

            // use `do - while` since we have the cached result
            let mut index = start_index;
            for _ in 0..MAX_RETRY {
                if let Some(proxy) = proxies.get(index)
                    && proxy_manager_clone.alive(proxy.name()).await
                {
                    // now it's a valid proxy
                    // check if it's the same as the last one(likely)
                    // update the cache if:
                    //   1. the index is not the same as the start_index
                    //   2. the start_index is not fetched from the cache
                    if index != start_index || !hit {
                        lru_cache_clone.lock().await.insert(key, index);
                        #[cfg(test)]
                        {
                            TEST_LRU_STATE.store(
                                CACHE_UPDATE,
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        }
                    }
                    return Ok(proxy.clone());
                }
                // the cached proxy is dead, change the key by a new timestamp
                // and try again
                index = jump_hash(key.wrapping_add(timestamp()), buckets) as usize;
            }

            if let Some(index) = first_alive(&proxy_manager_clone, &proxies).await {
                lru_cache_clone.lock().await.insert(key, index);
                #[cfg(test)]
                {
                    TEST_LRU_STATE
                        .store(CACHE_UPDATE, std::sync::atomic::Ordering::Relaxed);
                }
                return Ok(proxies[index].clone());
            }

            // None alive: don't pin the session to a dead proxy; pick by hash.
            lru_cache_clone.lock().await.remove(&key);
            #[cfg(test)]
            {
                TEST_LRU_STATE
                    .store(CACHE_MISS, std::sync::atomic::Ordering::Relaxed);
            }
            proxies
                .get(jump_hash(key, buckets) as usize)
                .cloned()
                .ok_or_else(no_proxy)
        })
    })
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        sync::Arc,
    };

    use super::*;
    use crate::{
        app::remote_content_manager::ProxyManager,
        proxy::utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        session::SocksAddr,
    };

    macro_rules! assert_cache_state {
        ($state:expr_2021) => {
            assert_eq!(
                TEST_LRU_STATE.load(std::sync::atomic::Ordering::Relaxed),
                $state
            );
        };
    }

    fn proxies(names: &[&str]) -> Vec<AnyOutboundHandler> {
        names
            .iter()
            .map(|n| {
                Arc::new(NoopOutboundHandler {
                    name: n.to_string(),
                }) as _
            })
            .collect()
    }

    fn session_to(dst: Ipv4Addr) -> Session {
        Session {
            destination: SocksAddr::Ip(SocketAddr::V4(SocketAddrV4::new(dst, 80))),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn round_robin_skips_dead_proxies() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let proxies = proxies(&["a", "b", "c"]);
        manager.report_alive("b", false, None).await;

        let strategy_fn = strategy_rr(manager.clone());
        for _ in 0..10 {
            let p = strategy_fn(proxies.clone(), &Session::default())
                .await
                .unwrap();
            assert_ne!(p.name(), "b");
        }

        // None alive: still hands out proxies instead of failing.
        manager.report_alive("a", false, None).await;
        manager.report_alive("c", false, None).await;
        assert!(
            strategy_fn(proxies.clone(), &Session::default())
                .await
                .is_ok()
        );
        assert!(strategy_fn(vec![], &Session::default()).await.is_err());
    }

    #[tokio::test]
    async fn consistent_hashing_skips_dead_proxies() {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let proxies = proxies(&["a", "b", "c", "d"]);
        let strategy_fn = strategy_consistent_hashring(manager.clone());

        for i in 1..50 {
            let sess = session_to(Ipv4Addr::new(10, 0, 0, i));
            for p in &proxies {
                manager.report_alive(p.name(), true, None).await;
            }
            let first = strategy_fn(proxies.clone(), &sess).await.unwrap();
            // Stable while alive.
            let again = strategy_fn(proxies.clone(), &sess).await.unwrap();
            assert_eq!(first.name(), again.name());

            manager.report_alive(first.name(), false, None).await;
            let moved = strategy_fn(proxies.clone(), &sess).await.unwrap();
            assert_ne!(moved.name(), first.name());
            assert!(manager.alive(moved.name()).await);
        }

        // None alive: falls back to the hashed proxy.
        for p in &proxies {
            manager.report_alive(p.name(), false, None).await;
        }
        let sess = session_to(Ipv4Addr::new(1, 1, 1, 1));
        assert!(strategy_fn(proxies.clone(), &sess).await.is_ok());
    }

    #[tokio::test]
    async fn test_sticky_session() {
        let resolver = Arc::new(NoopResolver);
        let proxies = proxies(&["a", "b", "c"]);
        let manager = ProxyManager::new(resolver, None);
        // if the proxy alive state isn't set, will return true by default
        // so we need to clear the alive states first
        manager.report_alive("a", false, None).await;
        manager.report_alive("b", false, None).await;
        manager.report_alive("c", false, None).await;

        let strategy_fn = strategy_sticky_session(manager.clone());

        // No proxy is alive: fall back to one of them without caching it.
        let res = strategy_fn(proxies.clone(), &Session::default()).await;
        assert!(res.is_ok());
        assert_cache_state!(CACHE_MISS);

        // Only "b" alive: retries end on the alive one.
        manager.report_alive("b", true, None).await;
        let res = strategy_fn(proxies.clone(), &Session::default()).await;
        assert_eq!(res.unwrap().name(), "b");
        assert_cache_state!(CACHE_UPDATE);

        manager.report_alive("a", true, None).await;
        manager.report_alive("c", true, None).await;

        let mut session1 = Session::default();
        let src1 = Ipv4Addr::new(127, 0, 0, 1);
        let dst1 = Ipv4Addr::new(1, 1, 1, 1);
        session1.source = SocketAddr::V4(SocketAddrV4::new(src1, 8964));
        session1.destination =
            SocksAddr::Ip(SocketAddr::V4(SocketAddrV4::new(dst1, 80)));

        // 1.1 first time, cache miss & update
        let res = strategy_fn(proxies.clone(), &session1).await;
        assert_cache_state!(CACHE_UPDATE);
        let session1_outbound_name_1 = res.unwrap().name().to_owned();

        // 1.2 second time, cache hit
        let res = strategy_fn(proxies.clone(), &session1).await;
        assert_eq!(res.unwrap().name(), session1_outbound_name_1);
        assert_cache_state!(CACHE_HIT);
        // 1.3 third time, cache hit
        let res = strategy_fn(proxies.clone(), &session1).await;
        assert_eq!(res.unwrap().name(), session1_outbound_name_1);
        assert_cache_state!(CACHE_HIT);

        // 1.4 change the source address, cache miss & update
        let dst1_2 = Ipv4Addr::new(8, 8, 8, 8);
        session1.destination =
            SocksAddr::Ip(SocketAddr::V4(SocketAddrV4::new(dst1_2, 80)));
        let res = strategy_fn(proxies.clone(), &session1).await;
        assert_cache_state!(CACHE_UPDATE);
        let session1_outbound_name_2 = res.unwrap().name().to_owned();

        // 1.5 cache hit
        let res = strategy_fn(proxies.clone(), &session1).await;
        assert_eq!(res.unwrap().name(), session1_outbound_name_2);
        assert_cache_state!(CACHE_HIT);

        for i in 1..100 {
            // 1.6 change the src address, cache miss & update
            let src1_new = Ipv4Addr::new(192, 168, 2, i);
            session1.source = SocketAddr::V4(SocketAddrV4::new(src1_new, 8964));
            let res = strategy_fn(proxies.clone(), &session1).await;
            assert_cache_state!(CACHE_UPDATE);
            let session1_outbound_name_new = res.unwrap().name().to_owned();

            // 1.6 cache hit
            let res = strategy_fn(proxies.clone(), &session1).await;
            assert_eq!(res.unwrap().name(), session1_outbound_name_new);
            assert_cache_state!(CACHE_HIT);
        }
    }
}

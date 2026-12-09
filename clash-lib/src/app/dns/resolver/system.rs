use std::sync::atomic::AtomicBool;

use crate::{
    Error,
    app::dns::{ClashResolver, ResolverKind, parse_ip_literal},
};
use async_trait::async_trait;
use futures::{
    FutureExt,
    future::{BoxFuture, Shared},
};
use rand::seq::IteratorRandom;
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
};
use tracing::{debug, warn};

type Lookup =
    Shared<BoxFuture<'static, Result<Arc<[IpAddr]>, (io::ErrorKind, String)>>>;

pub struct SystemResolver {
    ipv6: AtomicBool,
    /// getaddrinfo calls in flight, joined by concurrent lookups of a host.
    lookups: Arc<Mutex<HashMap<String, Lookup>>>,
}

/// SystemResolver is a resolver that uses libc getaddrinfo to resolve
/// hostnames.
impl SystemResolver {
    pub fn new(ipv6: bool) -> anyhow::Result<Self> {
        debug!("creating system resolver with ipv6={}", ipv6);
        Ok(Self {
            ipv6: AtomicBool::new(ipv6),
            lookups: Default::default(),
        })
    }

    async fn lookup_host(&self, host: &str) -> io::Result<Arc<[IpAddr]>> {
        let lookup = {
            let mut lookups = self.lookups.lock().expect("lookups poisoned");
            match lookups.get(host) {
                Some(lookup) => lookup.clone(),
                None => {
                    let host = host.to_owned();
                    let map = self.lookups.clone();
                    let key = host.clone();
                    let task = tokio::spawn(async move {
                        let result = tokio::net::lookup_host(format!("{host}:0"))
                            .await
                            .map(|addrs| addrs.map(|a| a.ip()).collect())
                            .map_err(|e| (e.kind(), e.to_string()));
                        map.lock().expect("lookups poisoned").remove(&host);
                        result
                    });
                    let lookup = async move {
                        task.await.unwrap_or_else(|e| {
                            Err((io::ErrorKind::Other, e.to_string()))
                        })
                    }
                    .boxed()
                    .shared();
                    lookups.insert(key, lookup.clone());
                    lookup
                }
            }
        };
        lookup
            .await
            .map_err(|(kind, msg)| io::Error::new(kind, msg))
    }
}

#[async_trait]
impl ClashResolver for SystemResolver {
    async fn resolve(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }

        let response = self
            .lookup_host(host)
            .await?
            .iter()
            .filter_map(|&ip| {
                if self.ipv6() || ip.is_ipv4() {
                    Some(ip)
                } else {
                    warn!(
                        "resolved v6 address {} for {} but ipv6 is disabled",
                        ip, host
                    );
                    None
                }
            })
            .collect::<Vec<_>>();
        Ok(response.into_iter().choose(&mut rand::rng()))
    }

    async fn resolve_v4(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::Ipv4Addr>> {
        if let Some(std::net::IpAddr::V4(ip)) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }
        let response = self
            .lookup_host(host)
            .await?
            .iter()
            .filter_map(|ip| match *ip {
                std::net::IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .collect::<Vec<_>>();
        Ok(response.into_iter().choose(&mut rand::rng()))
    }

    async fn resolve_v6(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Option<std::net::Ipv6Addr>> {
        if !self.ipv6() {
            return Err(Error::DNSError("ipv6 disabled".into()).into());
        }
        if let Some(std::net::IpAddr::V6(ip)) = parse_ip_literal(host) {
            return Ok(Some(ip));
        }
        let response = self
            .lookup_host(host)
            .await?
            .iter()
            .filter_map(|ip| match *ip {
                std::net::IpAddr::V6(ip) => Some(ip),
                _ => None,
            })
            .collect::<Vec<_>>();
        Ok(response.into_iter().choose(&mut rand::rng()))
    }

    async fn resolve_all(
        &self,
        host: &str,
        _: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(vec![ip]);
        }
        let response = self
            .lookup_host(host)
            .await?
            .iter()
            .copied()
            .filter(|ip| self.ipv6() || ip.is_ipv4())
            .collect::<Vec<_>>();
        Ok(response)
    }

    async fn cached_for(&self, _: std::net::IpAddr) -> Option<String> {
        None
    }

    async fn exchange(
        &self,
        _: &hickory_proto::op::Message,
    ) -> anyhow::Result<hickory_proto::op::Message> {
        Err(anyhow::anyhow!(
            "system resolver does not support advanced dns features, please enable \
             the dns server in your config"
        ))
    }

    fn ipv6(&self) -> bool {
        self.ipv6.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_ipv6(&self, val: bool) {
        self.ipv6.store(val, std::sync::atomic::Ordering::Relaxed);
    }

    fn kind(&self) -> ResolverKind {
        ResolverKind::System
    }

    fn fake_ip_enabled(&self) -> bool {
        false
    }

    async fn is_fake_ip(&self, _: std::net::IpAddr) -> bool {
        false
    }

    async fn reverse_lookup(&self, _: std::net::IpAddr) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::app::dns::{ClashResolver, resolver::SystemResolver};

    #[tokio::test]
    async fn test_system_resolver_default_config() {
        let resolver = SystemResolver::new(false).unwrap();
        let response = resolver.resolve("www.google.com", false).await.unwrap();
        assert!(response.is_some());
    }

    #[tokio::test]
    async fn concurrent_lookups_of_a_host_share_one_call() {
        let resolver = SystemResolver::new(false).unwrap();
        let mut a = Box::pin(resolver.resolve_all("localhost", false));
        let mut b = Box::pin(resolver.resolve_v4("localhost", false));
        let _ = futures::poll!(&mut a);
        let _ = futures::poll!(&mut b);
        assert_eq!(resolver.lookups.lock().unwrap().len(), 1);
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        assert!(a.contains(&std::net::IpAddr::V4(b.unwrap())));
        assert!(resolver.lookups.lock().unwrap().is_empty());
    }
}

use async_trait::async_trait;

use std::fmt::Debug;

use hickory_proto::op;
use std::sync::Arc;

#[cfg(test)]
use mockall::automock;

pub mod config;
mod dhcp;
mod dns_client;
mod fakeip;
mod filters;
mod helper;
pub mod resolver;
mod rule_dispatch;
mod runtime;
mod server;

pub use config::{Config, EdnsClientSubnet};

pub use filters::PendingMmdb;
pub use rule_dispatch::{PendingOutboundManager, PendingRouter, RuleDispatch};

pub use resolver::{EnhancedResolver, SystemResolver, new as new_resolver};

pub use server::DnsRunner;
#[cfg(any(
    feature = "tun",
    all(feature = "tproxy", any(target_os = "linux", target_os = "android"))
))]
pub use server::exchange_with_resolver;

#[async_trait]
pub trait Client: Sync + Send + Debug {
    /// used to identify the client for logging
    fn id(&self) -> String;
    async fn exchange(&self, msg: &op::Message) -> anyhow::Result<op::Message>;

    /// Drop any established upstream connection so the next exchange opens
    /// a new one.
    async fn reset(&self) {}
}

type ThreadSafeDNSClient = Arc<dyn Client>;

pub enum ResolverKind {
    Clash,
    System,
}

pub type ThreadSafeDNSResolver = Arc<dyn ClashResolver>;

/// A implementation of "anti-poisoning" Resolver
/// it can hold multiple clients in different protocols
/// each client can also hold a "default_resolver"
/// in case they need to resolve DoH in domain names etc.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ClashResolver: Sync + Send {
    async fn resolve(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::IpAddr>>;
    async fn resolve_v4(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::Ipv4Addr>>;
    async fn resolve_v6(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Option<std::net::Ipv6Addr>>;

    /// Resolve all IPv4 and IPv6 addresses for Happy Eyeballs dual-stack racing
    /// (RFC 8305).
    async fn resolve_all(
        &self,
        host: &str,
        enhanced: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        if let Some(ip) = parse_ip_literal(host) {
            return Ok(vec![ip]);
        }
        if self.ipv6() {
            let (v6, v4) = tokio::join!(
                self.resolve_v6(host, enhanced),
                self.resolve_v4(host, enhanced),
            );
            // Preserve a failed dual-stack lookup. Returning an empty success
            // makes DIRECT issue the same two timed-out questions again.
            let (v6, v4) = match (v6, v4) {
                (Err(_), Err(err)) => return Err(err),
                results => results,
            };
            let mut addrs = Vec::new();
            if let Ok(Some(v6)) = v6 {
                addrs.push(std::net::IpAddr::V6(v6));
            }
            if let Ok(Some(v4)) = v4 {
                addrs.push(std::net::IpAddr::V4(v4));
            }
            Ok(addrs)
        } else {
            match self.resolve_v4(host, enhanced).await? {
                Some(v4) => Ok(vec![std::net::IpAddr::V4(v4)]),
                None => Ok(Vec::new()),
            }
        }
    }

    async fn cached_for(&self, ip: std::net::IpAddr) -> Option<String>;

    /// Used for DNS Server
    async fn exchange(&self, message: &op::Message) -> anyhow::Result<op::Message>;

    /// Like `exchange`, but never answers from the response cache.
    async fn exchange_uncached(
        &self,
        message: &op::Message,
    ) -> anyhow::Result<op::Message> {
        self.exchange(message).await
    }

    /// Only used for look up fake IP
    async fn reverse_lookup(&self, ip: std::net::IpAddr) -> Option<String>;
    async fn is_fake_ip(&self, ip: std::net::IpAddr) -> bool;
    /// Whether `ip` falls within the resolver's allocatable fake-IP lease
    /// range, even if its mapping has been evicted or flushed from the store.
    async fn is_fake_ip_range(&self, _ip: std::net::IpAddr) -> bool {
        false
    }
    fn fake_ip_enabled(&self) -> bool;
    /// Whether `host` is eligible for a fake IP. This includes names set in
    /// `hosts`: their upstream service records could bypass that override.
    async fn answers_with_fake_ip(&self, _host: &str) -> bool {
        false
    }

    /// The local reply to an AAAA query from a fake-IP client. `None` means the
    /// query has to be forwarded upstream.
    async fn fake_ip_ipv6_response(
        &self,
        _request: &op::Message,
    ) -> Option<op::Message> {
        None
    }

    fn ipv6(&self) -> bool;
    fn set_ipv6(&self, enable: bool);

    fn kind(&self) -> ResolverKind;

    /// Clear all in-memory caches (DNS response cache, reverse lookup cache).
    /// Called under memory pressure to free RSS.  Default no-op for resolvers
    /// that don't cache (e.g. SystemResolver).
    async fn clear_cache(&self) {}

    /// Drop established upstream connections, e.g. after the network changed.
    async fn reset_connections(&self) {}

    /// Clear all fake-ip mappings. Default no-op for resolvers without fake-ip.
    async fn flush_fakeip(&self) {}
}

/// Returns the IP address if `host` is a valid IP literal, otherwise `None`.
/// Used by resolvers to short-circuit DNS resolution for IP literals.
pub(crate) fn parse_ip_literal(host: &str) -> Option<std::net::IpAddr> {
    host.parse().ok()
}

/// Canonical form for every domain key the DNS module matches on (hosts,
/// nameserver-policy, fallback-filter domains, fake-ip filters): ASCII
/// lowercase with one trailing root dot removed. DNS names are
/// case-insensitive and clients may randomize case (0x20 encoding).
pub(crate) fn normalize_domain(domain: &str) -> String {
    domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase()
}

#[cfg(test)]
mod normalize_domain_tests {
    use super::normalize_domain;

    #[test]
    fn lowercases_and_strips_root_dot() {
        assert_eq!(normalize_domain("WwW.Example.COM."), "www.example.com");
        assert_eq!(normalize_domain("+.Example.com"), "+.example.com");
        assert_eq!(normalize_domain("example.com"), "example.com");
    }
}

use std::{
    net,
    sync::{Arc, OnceLock},
};

use super::normalize_domain;
use crate::common::{mmdb::MmdbLookup, trie};

pub trait FallbackIPFilter: Sync + Send {
    fn apply(&self, ip: &net::IpAddr) -> bool;
}

/// A shared, lazily-populated MMDB handle.  The `OnceLock` starts empty and is
/// filled in after the `OutboundManager` (and its full outbound registry) is
/// ready, so that any MMDB download can use proxy groups if needed.
pub type PendingMmdb = Arc<OnceLock<MmdbLookup>>;

pub struct GeoIPFilter(String, Option<PendingMmdb>);

impl GeoIPFilter {
    pub fn new(code: &str, mmdb: Option<PendingMmdb>) -> Self {
        Self(code.to_owned(), mmdb)
    }
}

impl FallbackIPFilter for GeoIPFilter {
    /// Returns `true` when the main resolver's answer `ip` should be treated
    /// as polluted. As in mihomo, only a public IP whose country is known and
    /// differs from the configured code counts; private (LAN/intranet)
    /// addresses and IPs the MMDB has no country for are trusted.
    fn apply(&self, ip: &net::IpAddr) -> bool {
        if is_private_ip(ip) {
            return false;
        }
        // When the OnceLock is not yet populated (e.g. during startup before
        // the MMDB is loaded) nothing can be judged, so keep the permissive
        // default that lets public IPs through to the fallback resolver.
        let Some(mmdb) = self.1.as_ref().and_then(|lock| lock.get()) else {
            return true;
        };
        match mmdb.lookup_country(*ip) {
            Ok(country) => {
                !country.country_code.is_empty()
                    && !country.country_code.eq_ignore_ascii_case(&self.0)
            }
            Err(_) => false,
        }
    }
}

/// Private-use ranges: RFC 1918, CGNAT (RFC 6598), link-local and IPv6 ULA.
fn is_private_ip(ip: &net::IpAddr) -> bool {
    match ip {
        net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_link_local() || (a == 100 && (b & 0xc0) == 64)
        }
        net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_ip(&net::IpAddr::V4(v4)),
            None => {
                let first = v6.segments()[0];
                (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
            }
        },
    }
}

pub struct IPNetFilter(ipnet::IpNet);

impl IPNetFilter {
    pub fn new(ipnet: ipnet::IpNet) -> Self {
        Self(ipnet)
    }
}

impl FallbackIPFilter for IPNetFilter {
    fn apply(&self, ip: &net::IpAddr) -> bool {
        self.0.contains(ip)
    }
}

pub trait FallbackDomainFilter: Sync + Send {
    fn apply(&self, domain: &str) -> bool;
}

pub struct DomainFilter(trie::StringTrie<Option<String>>);

impl DomainFilter {
    pub fn new(domains: Vec<&str>) -> Self {
        let mut f = DomainFilter(trie::StringTrie::new());
        for d in domains {
            f.0.insert(&normalize_domain(d), Arc::new(None));
        }
        f
    }
}

impl FallbackDomainFilter for DomainFilter {
    fn apply(&self, domain: &str) -> bool {
        self.0.search(&normalize_domain(domain)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::mmdb::{MmdbLookupCountry, MockMmdbLookupTrait};

    fn geoip_filter() -> GeoIPFilter {
        let mut mmdb = MockMmdbLookupTrait::new();
        mmdb.expect_lookup_country().returning(|ip| {
            let code = match ip.to_string().as_str() {
                "1.2.4.8" => "CN",
                "8.8.8.8" => "US",
                // the MMDB has a record but no ISO code
                "203.0.113.1" => "",
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "country not found",
                    ));
                }
            };
            Ok(MmdbLookupCountry {
                country_code: code.to_owned(),
            })
        });
        let lock = Arc::new(OnceLock::new());
        let _ = lock.set(Arc::new(mmdb) as MmdbLookup);
        GeoIPFilter::new("CN", Some(lock))
    }

    #[test]
    fn geoip_filter_only_flags_known_foreign_public_ips() {
        let f = geoip_filter();
        let polluted = |ip: &str| f.apply(&ip.parse().unwrap());

        assert!(polluted("8.8.8.8"));
        assert!(!polluted("1.2.4.8"));
        // unknown country / no ISO code
        assert!(!polluted("198.51.100.1"));
        assert!(!polluted("203.0.113.1"));
        // LAN / intranet answers
        for ip in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!polluted(ip), "{ip}");
        }
    }

    #[test]
    fn geoip_filter_without_mmdb_still_trusts_private_ips() {
        let f = GeoIPFilter::new("CN", Some(Arc::new(OnceLock::new())));
        assert!(f.apply(&"8.8.8.8".parse().unwrap()));
        assert!(!f.apply(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn domain_filter_is_case_insensitive() {
        let f = DomainFilter::new(vec!["+.Google.com"]);
        assert!(f.apply("WWW.GOOGLE.COM"));
        assert!(f.apply("google.com."));
        assert!(!f.apply("example.com"));
    }
}

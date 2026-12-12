use super::{
    dns::ThreadSafeDNSResolver,
    remote_content_manager::providers::{
        file_vehicle, http_vehicle,
        rule_provider::{RuleProviderImpl, ThreadSafeRuleProvider},
    },
};
use crate::{
    Error,
    app::router::rules::{
        domain::Domain, domain_keyword::DomainKeyword, domain_suffix::DomainSuffix,
        final_::Final, ipcidr::IpCidr, ruleset::RuleSet,
    },
    config::internal::{
        config::RuleProviderDef,
        rule::{RuleKind, RuleType},
    },
    print_and_exit,
    session::Session,
};

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

use hyper::Uri;
use rules::domain_regex::DomainRegex;
use tracing::{error, info, trace, warn};

pub(crate) mod rules;

use crate::common::{geodata::GeoDataLookup, mmdb::MmdbLookup};
pub use rules::RuleMatcher;

pub struct Router {
    rules: Vec<RuleEntry>,
    dns_resolver: ThreadSafeDNSResolver,

    country_mmdb: Option<MmdbLookup>,
    asn_mmdb: Option<MmdbLookup>,
    rule_providers: HashMap<String, ThreadSafeRuleProvider>,
}

pub type ArcRouter = Arc<Router>;

#[deprecated(
    note = "ThreadSafeRouter has been renamed to ArcRouter; use ArcRouter instead"
)]
pub type ThreadSafeRouter = ArcRouter;

const MATCH: &str = "MATCH";

impl Router {
    pub async fn new(
        rules: Vec<RuleType>,
        rule_providers: HashMap<String, RuleProviderDef>,
        dns_resolver: ThreadSafeDNSResolver,
        country_mmdb: Option<MmdbLookup>,
        asn_mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
    ) -> Self {
        if asn_mmdb.is_none()
            && rules.iter().any(|rule| match rule.kind() {
                RuleKind::IpAsn { .. } => true,
                RuleKind::Composite { expression, .. } => {
                    expression.contains("IP-ASN")
                }
                _ => false,
            })
        {
            warn!("IP-ASN rules never match because `asn-mmdb` is not set");
        }

        let mut rule_provider_registry = HashMap::new();

        Self::load_rule_providers(
            rule_providers,
            &mut rule_provider_registry,
            dns_resolver.clone(),
            country_mmdb.clone(),
            geodata.clone(),
            cwd,
        )
        .await
        .ok();

        Self {
            rules: rules
                .into_iter()
                .map(|r| {
                    map_rule_entry(
                        r,
                        country_mmdb.clone(),
                        geodata.clone(),
                        Some(&rule_provider_registry),
                    )
                })
                .collect(),
            dns_resolver,

            country_mmdb,
            asn_mmdb,
            rule_providers: rule_provider_registry,
        }
    }

    pub fn get_rule_providers(&self) -> &HashMap<String, ThreadSafeRuleProvider> {
        &self.rule_providers
    }

    /// Position of `rule` in this router, so a caller can refer to it
    /// without borrowing the router.
    pub(crate) fn rule_index(&self, rule: &RuleEntry) -> Option<usize> {
        self.rules.iter().position(|r| std::ptr::eq(r, rule))
    }

    pub(crate) fn rule_at(&self, index: usize) -> Option<&RuleEntry> {
        self.rules.get(index)
    }

    /// this mutates the session, attaching resolved IP and ASN
    pub async fn match_route(
        &self,
        sess: &mut Session,
    ) -> (&str, Option<&RuleEntry>) {
        // Resolve at most once per call: after a failure, later IP rules
        // must not retry, or a DNS outage costs one timeout per rule.
        let mut resolve_attempted = false;
        let mut process_attempted = false;
        self.populate_geo(sess);

        for r in self.rules.iter() {
            // Resolve IP when needed
            if !resolve_attempted
                && r.matcher.should_resolve_ip()
                && let Some(domain) = sess.destination.domain()
            {
                resolve_attempted = true;
                if let Ok(Some(ip)) = self.dns_resolver.resolve(domain, false).await
                    && sess.resolved_ip.replace(ip) != Some(ip)
                {
                    // Geo info set so far no longer describes the address.
                    sess.country = None;
                    sess.asn = None;
                    sess.asn_number = None;
                }
                self.populate_geo(sess);
            }

            if !process_attempted && r.matcher.should_find_process() {
                process_attempted = true;
                sess.process = rules::process::find_process(sess);
            }

            if r.matcher.apply(sess) {
                info!(
                    "matched {} to target {}[{}]",
                    &sess,
                    r.matcher.target(),
                    r.matcher.type_name()
                );
                return (r.matcher.target(), Some(r));
            }
        }

        (MATCH, None)
    }

    /// Attach the country and ASN of the session's IP, if it has one.
    pub(crate) fn populate_geo(&self, sess: &mut Session) {
        if let Some(ip) = sess.resolved_ip.or(sess.destination.ip()) {
            Self::populate_geo_for_ip(ip, &self.country_mmdb, &self.asn_mmdb, sess);
        }
    }

    /// Look up country code and ASN for an IP address.
    /// Uses `country_mmdb` for the ISO 3166-1 alpha-2 country code.
    /// For ASN, preserves the original strategy: try
    /// `asn_mmdb.lookup_country()` first (simplified/fast path, e.g.
    /// Country.mmdb), fall back to `asn_mmdb.lookup_asn()` for the org
    /// name.
    fn populate_geo_for_ip(
        ip: std::net::IpAddr,
        country_mmdb: &Option<MmdbLookup>,
        asn_mmdb: &Option<MmdbLookup>,
        sess: &mut Session,
    ) {
        // Preserve existing geo metadata — avoids overriding prior enrichment
        if sess.country.is_some() && sess.asn.is_some() {
            return;
        }

        if sess.country.is_none()
            && let Some(country_mmdb) = country_mmdb
        {
            match country_mmdb.lookup_country(ip) {
                Ok(country) => {
                    trace!("country for {} is {:?}", ip, country.country_code);
                    sess.country = Some(country.country_code);
                }
                Err(e) => {
                    trace!("failed to lookup country for {}: {}", ip, e);
                }
            }
        }

        if sess.asn.is_none()
            && let Some(asn_mmdb) = asn_mmdb
        {
            let asn = asn_mmdb.lookup_asn(ip);
            sess.asn_number = asn.as_ref().ok().and_then(|asn| asn.number);
            // try simplified mmdb first (e.g. Country.mmdb doubles as a fast
            // country-code lookup on the asn_mmdb slot)
            if let Ok(country) = asn_mmdb.lookup_country(ip) {
                sess.asn = Some(country.country_code);
                return;
            }
            // fall back to full ASN lookup
            match asn {
                Ok(asn) => {
                    trace!("asn for {} is {:?}", ip, asn);
                    sess.asn = Some(asn.asn_name);
                }
                Err(e) => {
                    trace!("failed to lookup ASN for {}: {}", ip, e);
                }
            }
        }
    }

    async fn load_rule_providers(
        rule_providers: HashMap<String, RuleProviderDef>,
        rule_provider_registry: &mut HashMap<String, ThreadSafeRuleProvider>,
        resolver: ThreadSafeDNSResolver,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        cwd: String,
    ) -> Result<(), Error> {
        for (name, provider) in rule_providers.into_iter() {
            match provider {
                RuleProviderDef::Http(http) => {
                    let vehicle = http_vehicle::Vehicle::new(
                        http.url.parse::<Uri>().unwrap_or_else(|_| {
                            print_and_exit!("invalid provider url: {}", http.url)
                        }),
                        http.path,
                        Some(cwd.clone()),
                        http.header,
                        resolver.clone(),
                    );

                    // Default to yaml if not specified
                    let format = http.format.unwrap_or_default();
                    let provider = RuleProviderImpl::new(
                        name.clone(),
                        http.behavior,
                        format,
                        Some(Duration::from_secs(http.interval)),
                        Some(Arc::new(vehicle)),
                        mmdb.clone(),
                        geodata.clone(),
                        http.inline_rules,
                        Some(resolver.clone()),
                    );

                    rule_provider_registry.insert(name, Arc::new(provider));
                }
                RuleProviderDef::File(file) => {
                    let vehicle = file_vehicle::Vehicle::new(
                        PathBuf::from(cwd.clone())
                            .join(&file.path)
                            .to_str()
                            .unwrap(),
                    );

                    // Default to yaml if not specified
                    let format = file.format.unwrap_or_default();
                    // `interval` is optional for file providers: content is
                    // loaded at startup and live-reloaded via an OS file
                    // watcher, so polling is only an occasional fallback.
                    let interval = file.interval.map(Duration::from_secs);
                    let provider = RuleProviderImpl::new(
                        name.clone(),
                        file.behavior,
                        format,
                        interval,
                        Some(Arc::new(vehicle)),
                        mmdb.clone(),
                        geodata.clone(),
                        file.inline_rules,
                        Some(resolver.clone()),
                    );

                    rule_provider_registry.insert(name, Arc::new(provider));
                }
                RuleProviderDef::Inline(inline) => {
                    let provider = RuleProviderImpl::new(
                        name.clone(),
                        inline.behavior,
                        Default::default(), /* format really doesn't matter for
                                             * inline rules */
                        None,
                        None,
                        mmdb.clone(),
                        geodata.clone(),
                        Some(inline.inline_rules),
                        Some(resolver.clone()),
                    );

                    rule_provider_registry.insert(name, Arc::new(provider));
                }
            }
        }

        for p in rule_provider_registry.values() {
            let p = p.clone();
            tokio::spawn(async move {
                info!("initializing rule provider {}", p.name());
                match p.initialize().await {
                    Ok(_) => {
                        info!("rule provider {} initialized", p.name());
                    }
                    Err(err) => {
                        error!(
                            "failed to initialize rule provider {}: {}",
                            p.name(),
                            err
                        );
                    }
                }
            });
        }

        Ok(())
    }

    /// API handlers
    pub fn get_all_rules(&self) -> &Vec<RuleEntry> {
        &self.rules
    }
}

pub struct RuleEntry {
    matcher: Box<dyn RuleMatcher>,
    interface: Option<String>,
}

impl RuleEntry {
    pub fn matcher(&self) -> &dyn RuleMatcher {
        self.matcher.as_ref()
    }

    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    pub fn as_map(
        &self,
    ) -> HashMap<String, Box<dyn erased_serde::Serialize + Send>> {
        let mut map = self.matcher.as_map();
        if let Some(interface) = &self.interface {
            map.insert("interface".to_string(), Box::new(interface.clone()));
        }
        map
    }
}

fn map_rule_entry(
    rule_type: RuleType,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
) -> RuleEntry {
    let interface = rule_type.interface().map(str::to_owned);
    RuleEntry {
        matcher: map_rule_type(rule_type, mmdb, geodata, rule_provider_registry),
        interface,
    }
}

pub fn map_rule_type(
    rule_type: RuleType,
    mmdb: Option<MmdbLookup>,
    geodata: Option<GeoDataLookup>,
    rule_provider_registry: Option<&HashMap<String, ThreadSafeRuleProvider>>,
) -> Box<dyn RuleMatcher> {
    let (rule_kind, options) = rule_type.into_parts();
    let matcher: Box<dyn RuleMatcher> = match rule_kind {
        RuleKind::Domain { domain, target, .. } => {
            Box::new(Domain { domain, target }) as Box<dyn RuleMatcher>
        }
        RuleKind::DomainRegex { regex, target, .. } => {
            Box::new(DomainRegex { regex, target })
        }
        RuleKind::DomainSuffix {
            domain_suffix,
            target,
            ..
        } => Box::new(DomainSuffix {
            suffix: domain_suffix,
            target,
        }),
        RuleKind::DomainKeyword {
            domain_keyword,
            target,
            ..
        } => Box::new(DomainKeyword {
            keyword: domain_keyword,
            target,
        }),
        RuleKind::IpCidr { ipnet, target, .. } => Box::new(IpCidr {
            ipnet,
            target,
            no_resolve: options.no_resolve,
            match_src: false,
        }),
        RuleKind::IpAsn { asn, target } => Box::new(rules::ip_asn::IpAsn {
            asn,
            target,
            no_resolve: options.no_resolve,
        }),
        RuleKind::SrcCidr { ipnet, target, .. } => Box::new(IpCidr {
            ipnet,
            target,
            no_resolve: options.no_resolve,
            match_src: true,
        }),

        RuleKind::GeoIP {
            target,
            country_code,
            ..
        } => Box::new(rules::geoip::GeoIP {
            target,
            country_code,
            no_resolve: options.no_resolve,
            mmdb: mmdb.clone(),
        }),
        RuleKind::GeoSite {
            target,
            country_code,
            ..
        } => {
            let res = rules::geodata::GeoSiteMatcher::new(
                country_code,
                target,
                geodata.as_ref(),
            )
            .unwrap();
            Box::new(res) as _
        }
        RuleKind::SRCPort {
            target,
            ports,
            raw_ports,
            ..
        } => Box::new(rules::port::Port {
            ports,
            raw: raw_ports,
            target,
            is_src: true,
        }),
        RuleKind::DSTPort {
            target,
            ports,
            raw_ports,
            ..
        } => Box::new(rules::port::Port {
            ports,
            raw: raw_ports,
            target,
            is_src: false,
        }),
        RuleKind::InType { in_type, target } => {
            Box::new(rules::in_type::InType { in_type, target })
        }
        RuleKind::InUser { user, target } => {
            Box::new(rules::in_user::InUser { user, target })
        }
        RuleKind::ProcessName {
            process_name,
            target,
            ..
        } => Box::new(rules::process::Process {
            name: process_name,
            target,
            name_only: true,
        }),
        RuleKind::ProcessPath {
            process_path,
            target,
            ..
        } => Box::new(rules::process::Process {
            name: process_path,
            target,
            name_only: false,
        }),
        RuleKind::RuleSet {
            rule_set, target, ..
        } => match rule_provider_registry {
            Some(rule_provider_registry) => Box::new(RuleSet::new(
                rule_set.clone(),
                target,
                rule_provider_registry
                    .get(&rule_set)
                    .unwrap_or_else(|| {
                        print_and_exit!("rule provider {} not found", rule_set)
                    })
                    .clone(),
                options.no_resolve,
            )),
            None => {
                // this is called in remote rule provider with no rule provider
                // registry, in this case, we should panic
                unreachable!("you shouldn't nest rule-set within another rule-set")
            }
        },
        RuleKind::Network {
            network, target, ..
        } => Box::new(rules::network::NetworkRule { network, target }),
        RuleKind::Composite {
            operator,
            expression,
            target,
            ..
        } => {
            match rules::composite::CompositeRule::new(
                &operator,
                &expression,
                &target,
                mmdb,
                geodata,
                rule_provider_registry,
            ) {
                Ok(rule) => Box::new(rule),
                Err(e) => {
                    error!(
                        "failed to create composite rule: {}, expression: {}. \
                         Using REJECT as fallback.",
                        e, expression
                    );
                    Box::new(Final {
                        target: "REJECT".to_string(),
                    })
                }
            }
        }
        RuleKind::Match { target, .. } => Box::new(Final { target }),
    };

    matcher
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Ok;

    use crate::{
        app::dns::{MockClashResolver, SystemResolver},
        common::{
            geodata::{DEFAULT_GEOSITE_DOWNLOAD_URLS, GeoData},
            http::new_http_client,
            mmdb::{DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL, Mmdb},
        },
        config::internal::rule::{RuleKind, RuleType},
        session::Session,
        tests::initialize,
    };

    #[test]
    fn test_interface_metadata_is_mapped() {
        let entry = super::map_rule_entry(
            RuleType::try_from("DOMAIN,example.com,PROXY,interface=en0".to_string())
                .unwrap(),
            None,
            None,
            None,
        );

        assert_eq!(entry.matcher().target(), "PROXY");
        assert_eq!(entry.interface(), Some("en0"));
    }

    #[test]
    fn test_rule_set_should_resolve_ip() {
        use crate::app::remote_content_manager::providers::rule_provider::{
            RuleProviderImpl, RuleSetBehavior, RuleSetFormat, ThreadSafeRuleProvider,
        };
        use std::collections::HashMap;

        let mut registry: HashMap<String, ThreadSafeRuleProvider> = HashMap::new();
        for (name, behavior) in [
            ("cidr", RuleSetBehavior::Ipcidr),
            ("classical", RuleSetBehavior::Classical),
            ("domains", RuleSetBehavior::Domain),
        ] {
            registry.insert(
                name.to_owned(),
                Arc::new(RuleProviderImpl::new(
                    name.to_owned(),
                    behavior,
                    RuleSetFormat::Text,
                    None,
                    None,
                    None,
                    None,
                    Some(vec![]),
                    None,
                )),
            );
        }

        let should_resolve = |line: &str| {
            super::map_rule_type(
                RuleType::try_from(line.to_string()).unwrap(),
                None,
                None,
                Some(&registry),
            )
            .should_resolve_ip()
        };

        assert!(should_resolve("RULE-SET,cidr,DIRECT"));
        assert!(!should_resolve("RULE-SET,cidr,DIRECT,no-resolve"));
        assert!(should_resolve("RULE-SET,classical,DIRECT"));
        assert!(!should_resolve("RULE-SET,classical,DIRECT,no-resolve"));
        assert!(!should_resolve("RULE-SET,domains,DIRECT"));
    }

    #[tokio::test]
    async fn test_ip_asn_in_match_route() {
        use crate::{
            common::mmdb::{MmdbLookup, MmdbLookupAsn, MockMmdbLookupTrait},
            session::SocksAddr,
        };
        use std::collections::HashMap;

        async fn route_from(
            resolved_ip: Option<std::net::IpAddr>,
            rule: &str,
            host: &str,
            has_mmdb: bool,
        ) -> String {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .returning(|_, _| Ok(Some("192.0.2.1".parse().unwrap())));
            let mut mmdb = MockMmdbLookupTrait::new();
            mmdb.expect_lookup_country()
                .returning(|_| Err(std::io::ErrorKind::NotFound.into()));
            mmdb.expect_lookup_asn().returning(|ip| {
                Result::Ok(MmdbLookupAsn {
                    number: (ip.to_string() == "192.0.2.1").then_some(62041),
                    asn_name: "test".to_owned(),
                })
            });
            let router = super::Router::new(
                vec![
                    "DOMAIN,other.test,OTHER".parse().unwrap(),
                    rule.parse().unwrap(),
                    "MATCH,DIRECT".parse().unwrap(),
                ],
                HashMap::new(),
                Arc::new(resolver),
                None,
                has_mmdb.then(|| Arc::new(mmdb) as MmdbLookup),
                None,
                String::new(),
            )
            .await;
            let mut sess = Session {
                destination: SocksAddr::try_from((host.to_owned(), 443)).unwrap(),
                resolved_ip,
                ..Default::default()
            };
            router.match_route(&mut sess).await.0.to_owned()
        }
        async fn route(rule: &str, host: &str, has_mmdb: bool) -> String {
            route_from(None, rule, host, has_mmdb).await
        }

        let rule = "IP-ASN,62041,PROXY";
        // The ASN follows the address when the domain resolves to another one.
        let packet_ip = "192.0.2.2".parse().ok();
        assert_eq!(route_from(packet_ip, rule, "a.test", true).await, "PROXY");
        assert_eq!(route(rule, "192.0.2.1", true).await, "PROXY");
        assert_eq!(route(rule, "192.0.2.2", true).await, "DIRECT");
        assert_eq!(route(rule, "192.0.2.1", false).await, "DIRECT");
        assert_eq!(route(rule, "a.test", true).await, "PROXY");
        let rule = "IP-ASN,62041,PROXY,no-resolve";
        assert_eq!(route(rule, "a.test", true).await, "DIRECT");
        let rule = "AND,((IP-ASN,62041),(NETWORK,TCP)),PROXY";
        assert_eq!(route(rule, "192.0.2.1", true).await, "PROXY");
        assert_eq!(route(rule, "192.0.2.1", false).await, "DIRECT");
    }

    #[tokio::test]
    async fn test_rule_set_resolution_in_match_route() {
        use crate::{
            app::remote_content_manager::providers::rule_provider::RuleSetBehavior,
            config::internal::config::{InlineRuleProvider, RuleProviderDef},
        };
        use std::collections::HashMap;

        async fn route(rule: &str, expected_resolves: usize) -> String {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .times(expected_resolves)
                .returning(|_, _| Ok(Some("10.1.2.3".parse().unwrap())));
            resolver.expect_rule_set_loaded().return_const(());

            let providers = HashMap::from([
                (
                    "cidr".to_owned(),
                    RuleProviderDef::Inline(InlineRuleProvider {
                        path: String::new(),
                        behavior: RuleSetBehavior::Ipcidr,
                        inline_rules: vec!["10.0.0.0/8".to_owned()],
                    }),
                ),
                (
                    "domains".to_owned(),
                    RuleProviderDef::Inline(InlineRuleProvider {
                        path: String::new(),
                        behavior: RuleSetBehavior::Domain,
                        inline_rules: vec!["+.other.example".to_owned()],
                    }),
                ),
            ]);

            let router = super::Router::new(
                vec![RuleType::try_from(rule.to_owned()).unwrap()],
                providers,
                Arc::new(resolver),
                None,
                None,
                None,
                String::new(),
            )
            .await;
            // providers are initialized in the background; make sure they are
            // loaded before matching
            for p in router.get_rule_providers().values() {
                p.initialize().await.unwrap();
            }

            router
                .match_route(&mut Session {
                    destination: crate::session::SocksAddr::Domain(
                        "internal.example".to_owned(),
                        443,
                    ),
                    ..Default::default()
                })
                .await
                .0
                .to_owned()
        }

        // resolves the domain and matches the resolved IP
        assert_eq!(route("RULE-SET,cidr,PROXY", 1).await, "PROXY");
        // no-resolve: no DNS lookup, so the domain cannot match
        assert_eq!(route("RULE-SET,cidr,PROXY,no-resolve", 0).await, "MATCH");
        // domain rule-sets never trigger a lookup
        assert_eq!(route("RULE-SET,domains,PROXY", 0).await, "MATCH");
    }

    #[tokio::test]
    async fn test_should_find_process() {
        use crate::{
            app::remote_content_manager::providers::rule_provider::RuleSetBehavior,
            config::internal::config::{InlineRuleProvider, RuleProviderDef},
        };
        use std::collections::HashMap;

        let provider = |rules: &[&str]| {
            RuleProviderDef::Inline(InlineRuleProvider {
                path: String::new(),
                behavior: RuleSetBehavior::Classical,
                inline_rules: rules.iter().map(|r| r.to_string()).collect(),
            })
        };
        let mut resolver = MockClashResolver::new();
        resolver.expect_rule_set_loaded().return_const(());
        let router = super::Router::new(
            [
                "DOMAIN,example.com,A",
                "AND,((NETWORK,TCP),(PROCESS-NAME,curl)),B",
                "RULE-SET,apps,C",
                "RULE-SET,sites,D",
            ]
            .into_iter()
            .map(|r| RuleType::try_from(r.to_owned()).unwrap())
            .collect(),
            HashMap::from([
                ("apps".to_owned(), provider(&["PROCESS-NAME,curl"])),
                ("sites".to_owned(), provider(&["DOMAIN,example.org"])),
            ]),
            Arc::new(resolver),
            None,
            None,
            None,
            String::new(),
        )
        .await;
        for p in router.get_rule_providers().values() {
            p.initialize().await.unwrap();
        }

        let found: Vec<_> = router
            .rules
            .iter()
            .map(|r| r.matcher.should_find_process())
            .collect();
        assert_eq!(found, [false, true, true, false]);
    }

    /// With DNS down, a connection must pay for one failed lookup, not one
    /// per IP rule.
    #[tokio::test]
    async fn failed_resolution_is_not_retried_per_ip_rule() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .times(1)
            .returning(|_, _| Err(anyhow::anyhow!("dns down")));

        let router = super::Router::new(
            [
                "IP-CIDR,10.0.0.0/8,A",
                "IP-CIDR,172.16.0.0/12,B",
                "GEOIP,CN,C",
            ]
            .into_iter()
            .map(|r| RuleType::try_from(r.to_owned()).unwrap())
            .collect(),
            Default::default(),
            Arc::new(resolver),
            None,
            None,
            None,
            String::new(),
        )
        .await;

        let mut sess = Session {
            destination: crate::session::SocksAddr::Domain(
                "internal.example".to_owned(),
                443,
            ),
            ..Default::default()
        };
        assert_eq!(router.match_route(&mut sess).await.0, "MATCH");
        assert_eq!(sess.resolved_ip, None);
    }

    /// The country is looked up once per IP and shared by every GEOIP rule.
    #[tokio::test]
    async fn geoip_rules_share_one_country_lookup() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .times(1)
            .returning(|_, _| Ok(Some("10.1.2.3".parse().unwrap())));
        let mut mmdb = crate::common::mmdb::MockMmdbLookupTrait::new();
        mmdb.expect_lookup_country().times(1).returning(|_| {
            std::result::Result::Ok(crate::common::mmdb::MmdbLookupCountry {
                country_code: "CN".to_owned(),
            })
        });

        let router = super::Router::new(
            vec![
                RuleType::try_from("GEOIP,JP,JAPAN".to_owned()).unwrap(),
                RuleType::try_from("DOMAIN,other.example,OTHER".to_owned()).unwrap(),
                RuleType::try_from("GEOIP,CN,DIRECT".to_owned()).unwrap(),
            ],
            Default::default(),
            Arc::new(resolver),
            Some(Arc::new(mmdb)),
            None,
            None,
            String::new(),
        )
        .await;

        let mut sess = Session {
            destination: crate::session::SocksAddr::Domain(
                "internal.example".to_owned(),
                443,
            ),
            ..Default::default()
        };
        assert_eq!(router.match_route(&mut sess).await.0, "DIRECT");
        assert_eq!(sess.country.as_deref(), Some("CN"));
    }

    #[tokio::test]
    async fn geoip_ignores_a_country_set_before_resolving() {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some("10.1.2.3".parse().unwrap())));
        let mut mmdb = crate::common::mmdb::MockMmdbLookupTrait::new();
        mmdb.expect_lookup_country().returning(|_| {
            std::result::Result::Ok(crate::common::mmdb::MmdbLookupCountry {
                country_code: "CN".to_owned(),
            })
        });

        let router = super::Router::new(
            vec![RuleType::try_from("GEOIP,CN,DIRECT".to_owned()).unwrap()],
            Default::default(),
            Arc::new(resolver),
            Some(Arc::new(mmdb)),
            None,
            None,
            String::new(),
        )
        .await;

        let mut sess = Session {
            destination: crate::session::SocksAddr::Domain(
                "internal.example".to_owned(),
                443,
            ),
            country: Some("US".to_owned()),
            ..Default::default()
        };
        assert_eq!(router.match_route(&mut sess).await.0, "DIRECT");
    }

    #[tokio::test]
    async fn test_composite_resolution_in_match_route() {
        async fn route(rule: &str, expected_resolves: usize) -> String {
            let mut resolver = MockClashResolver::new();
            resolver
                .expect_resolve()
                .times(expected_resolves)
                .returning(|_, _| Ok(Some("10.1.2.3".parse().unwrap())));

            let router = super::Router::new(
                vec![RuleType::try_from(rule.to_owned()).unwrap()],
                Default::default(),
                Arc::new(resolver),
                None,
                None,
                None,
                String::new(),
            )
            .await;

            router
                .match_route(&mut Session {
                    destination: crate::session::SocksAddr::Domain(
                        "internal.example".to_owned(),
                        53,
                    ),
                    network: crate::session::Network::Udp,
                    ..Default::default()
                })
                .await
                .0
                .to_owned()
        }

        // resolves the domain and matches the IP sub-rule
        assert_eq!(
            route("AND,((IP-CIDR,10.0.0.0/8),(NETWORK,UDP)),PROXY", 1).await,
            "PROXY"
        );
        // no-resolve: no DNS lookup, so the IP sub-rule cannot match
        assert_eq!(
            route(
                "AND,((IP-CIDR,10.0.0.0/8,no-resolve),(NETWORK,UDP)),PROXY",
                0
            )
            .await,
            "MATCH"
        );
        // source-address sub-rules never trigger a lookup
        assert_eq!(
            route("AND,((SRC-IP-CIDR,10.0.0.0/8),(NETWORK,UDP)),PROXY", 0).await,
            "MATCH"
        );
    }

    #[tokio::test]
    async fn test_route_match() {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|host, _| {
            if host == "china.com" {
                Ok(Some("114.114.114.114".parse().unwrap()))
            } else if host == "t.me" {
                Ok(Some("149.154.0.1".parse().unwrap()))
            } else if host == "git.io" {
                Ok(Some("8.8.8.8".parse().unwrap()))
            } else {
                Ok(None)
            }
        });
        let mock_resolver = Arc::new(mock_resolver);

        let real_resolver = Arc::new(SystemResolver::new(false).unwrap());

        let client = new_http_client(real_resolver.clone(), None).unwrap();

        let temp_dir = tempfile::tempdir().unwrap();

        let mmdb = Mmdb::new(
            temp_dir.path().join("mmdb.mmdb"),
            DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL.to_string(),
            client,
        )
        .await
        .unwrap();

        let client = new_http_client(real_resolver.clone(), None).unwrap();

        let geodata = GeoData::new(
            &temp_dir.path().join("geodata.geodata"),
            DEFAULT_GEOSITE_DOWNLOAD_URLS,
            &client,
        )
        .await
        .unwrap();

        let router = super::Router::new(
            vec![
                RuleKind::GeoIP {
                    target: "DIRECT".to_string(),
                    country_code: "CN".to_string(),
                }
                .into(),
                RuleKind::DomainRegex {
                    regex: regex::Regex::new(r"^regex").unwrap(),
                    target: "regex-match".to_string(),
                }
                .into(),
                RuleKind::DomainSuffix {
                    domain_suffix: "t.me".to_string(),
                    target: "DS".to_string(),
                }
                .into(),
                RuleKind::IpCidr {
                    ipnet: "149.154.0.0/16".parse().unwrap(),
                    target: "IC".to_string(),
                }
                .into(),
                RuleKind::DomainSuffix {
                    domain_suffix: "git.io".to_string(),
                    target: "DS2".to_string(),
                }
                .into(),
            ],
            Default::default(),
            mock_resolver,
            Some(Arc::new(mmdb)),
            None,
            Some(Arc::new(geodata)),
            temp_dir.path().to_str().unwrap().to_string(),
        )
        .await;

        let cases = vec![
            ("china.com", "DIRECT", "should resolve and match IP"),
            ("regex", "regex-match", "should match regex"),
            ("t.me", "DS", "should match domain"),
            (
                "git.io",
                "DS2",
                "should still match domain after previous rule resolved IP and non \
                 match",
            ),
            (
                "no-match",
                "MATCH",
                "should fallback to MATCH when nothing matched",
            ),
            ("149.154.0.1", "IC", "should match CIDR"),
        ];

        for (domain, target, desc) in cases {
            assert_eq!(
                router
                    .match_route(&mut Session {
                        destination: crate::session::SocksAddr::Domain(
                            domain.to_string(),
                            1111
                        ),
                        ..Default::default()
                    })
                    .await
                    .0,
                target,
                "{}",
                desc
            );
        }
    }

    #[tokio::test]
    async fn test_network_rule() {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|_, _| Ok(None));
        let mock_resolver = Arc::new(mock_resolver);

        let router = super::Router::new(
            vec![
                RuleKind::Network {
                    network: crate::session::Network::Tcp,
                    target: "TCP-PROXY".to_string(),
                }
                .into(),
                RuleKind::Network {
                    network: crate::session::Network::Udp,
                    target: "UDP-PROXY".to_string(),
                }
                .into(),
            ],
            Default::default(),
            mock_resolver,
            None,
            None,
            None,
            std::env::temp_dir().to_str().unwrap().to_string(),
        )
        .await;

        // Test TCP network rule
        let mut tcp_session = Session {
            network: crate::session::Network::Tcp,
            destination: crate::session::SocksAddr::Domain(
                "example.com".to_string(),
                443,
            ),
            ..Default::default()
        };
        assert_eq!(
            router.match_route(&mut tcp_session).await.0,
            "TCP-PROXY",
            "should match TCP network rule"
        );

        // Test UDP network rule
        let mut udp_session = Session {
            network: crate::session::Network::Udp,
            destination: crate::session::SocksAddr::Domain(
                "example.com".to_string(),
                53,
            ),
            ..Default::default()
        };
        assert_eq!(
            router.match_route(&mut udp_session).await.0,
            "UDP-PROXY",
            "should match UDP network rule"
        );
    }
}

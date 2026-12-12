use crate::{Error, app::router::RuleMatcher, session::Session};
use std::fmt::{Display, Formatter};

use crate::common::geodata::{GeoData, GeoDataLookup};
use attribute::{AndAttrMatcher, AttrMatcher};

pub(crate) use matcher_group::{DomainGroupMatcher, SuccinctMatcherGroup};

mod attribute;
mod matcher_group;
mod str_matcher;

// if country_code is empty, return None
// or will return the parsed **real** code and the attr list and if the code is
// negated
fn parse(country_code: &str) -> Option<(bool, String, Box<dyn AttrMatcher>)> {
    let country_code = country_code.trim().to_lowercase();
    let mut country_code = country_code.as_str();
    let mut not = false;

    if country_code.is_empty() {
        return None;
    }

    if country_code.as_bytes()[0] == b'!' {
        not = true;
        country_code = &country_code[1..];
    }
    let parts = country_code.split('@').collect::<Vec<&str>>();
    let code = parts[0].to_owned();
    let attrs = if parts.len() > 1 {
        parts[1].split(',').map(|x| x.to_owned()).collect()
    } else {
        Vec::new()
    };
    let attr_matcher = Box::new(AndAttrMatcher::from(attrs)) as _;

    Some((not, code, attr_matcher))
}

struct EmptyDomainGroup;

impl DomainGroupMatcher for EmptyDomainGroup {
    fn apply(&self, _domain: &str) -> bool {
        false
    }
}

pub struct GeoSiteMatcher {
    pub country_code: String,
    pub target: String,
    pub matcher: Box<dyn DomainGroupMatcher>,
}

impl GeoSiteMatcher {
    pub fn empty(country_code: String, target: String) -> Self {
        Self {
            country_code,
            target,
            matcher: Box::new(EmptyDomainGroup),
        }
    }

    pub fn new(
        country_code: String,
        target: String,
        loader: Option<&GeoDataLookup>,
    ) -> anyhow::Result<Self> {
        let matcher_group = loader
            .ok_or_else(|| {
                Error::InvalidConfig(
                    "GeoDataLookup is not available. Maybe config.geosite is not \
                     set?"
                        .into(),
                )
            })?
            .matcher(&country_code)?;
        Ok(Self {
            country_code,
            target,
            matcher: matcher_group,
        })
    }
}

impl GeoData {
    pub(crate) fn compile(
        &self,
        country_code: &str,
    ) -> crate::Result<SuccinctMatcherGroup> {
        let (not, code, attrs) = parse(country_code).ok_or_else(|| {
            Error::InvalidConfig(
                "invalid geosite matcher, country code is empty".into(),
            )
        })?;
        let list = self.get(&code).ok_or_else(|| {
            Error::InvalidConfig(format!(
                "geosite matcher, country code {code} not found"
            ))
        })?;
        let domains = list
            .domain
            .iter()
            .filter(|d| attrs.matches(d))
            .cloned()
            .collect();
        SuccinctMatcherGroup::try_new(domains, not)
    }
}

impl Display for GeoSiteMatcher {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeoSite({})", self.country_code)
    }
}

impl RuleMatcher for GeoSiteMatcher {
    fn apply(&self, sess: &Session) -> bool {
        match &sess.destination {
            crate::session::SocksAddr::Ip(_) => false,
            crate::session::SocksAddr::Domain(domain, _) => {
                self.matcher.apply(domain.as_str())
            }
        }
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.country_code.clone()
    }

    fn type_name(&self) -> &str {
        "GeoSite"
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        Error,
        app::dns::SystemResolver,
        common::{
            geodata::geodata_proto::{
                Domain, GeoSite, GeoSiteList,
                domain::{Attribute, Type},
            },
            http::new_http_client,
        },
        tests::initialize,
    };
    use httpmock::MockServer;
    use prost::Message;

    struct TestSuite<'a> {
        country_code: &'a str,
        expected_results: Vec<(&'a str, bool)>,
    }

    #[tokio::test]
    async fn test_download_and_apply() -> anyhow::Result<()> {
        initialize();
        let system_resolver = Arc::new(
            SystemResolver::new(false)
                .map_err(|x| Error::DNSError(x.to_string()))
                .unwrap(),
        );
        let client = new_http_client(system_resolver, None)
            .map_err(|x| Error::DNSError(x.to_string()))
            .unwrap();
        let dir = tempfile::tempdir()?;
        let out_path = dir.path().join("geosite.dat");
        // Domain membership changes in the daily release. Exercise the matcher
        // against a known database served through the normal download path.
        let group = |country_code: &str, entries: &[(&str, &[&str])]| GeoSite {
            country_code: country_code.into(),
            domain: entries
                .iter()
                .map(|(name, attrs)| Domain {
                    r#type: Type::Domain.into(),
                    value: (*name).into(),
                    attribute: attrs
                        .iter()
                        .map(|&key| Attribute {
                            key: key.into(),
                            ..Default::default()
                        })
                        .collect(),
                })
                .collect(),
        };
        let bytes = GeoSiteList {
            entry: vec![
                group("CN", &[("bilibili.com", &[]), ("baidu.com", &[])]),
                group(
                    "MICROSOFT",
                    &[("microsoft.com", &["cn"]), ("bing.com", &[])],
                ),
                group("YOUTUBE", &[("youtube.com", &[])]),
            ],
        }
        .encode_to_vec();
        let server = MockServer::start();
        server.mock(|when, then| {
            when.path("/geosite.dat");
            then.status(200).body(bytes);
        });
        let loader =
            GeoData::new(&out_path, &[server.url("/geosite.dat")], &client).await?;

        let suites = [
            TestSuite {
                country_code: "CN",
                expected_results: vec![
                    ("www.bilibili.com", true),
                    ("www.baidu.com", true),
                    ("www.youtube.com", false),
                    ("www.google.com", false),
                ],
            },
            TestSuite {
                country_code: "microsoft@cn",
                expected_results: vec![
                    ("www.microsoft.com", true),
                    ("dcg.microsoft.com", true),
                    ("www.bing.com", false),
                    ("www.bilibili.com", false),
                ],
            },
            TestSuite {
                country_code: "youtube",
                expected_results: vec![
                    ("www.youtube.com", true),
                    ("www.bilibili.com", false),
                ],
            },
            TestSuite {
                country_code: "!youtube",
                expected_results: vec![
                    ("www.youtube.com", false),
                    ("www.bilibili.com", true),
                ],
            },
        ];

        for suite in suites.iter() {
            let matcher_group = loader.compile(suite.country_code).unwrap();

            for (domain, expected) in suite.expected_results.iter() {
                assert_eq!(
                    matcher_group.apply(domain),
                    *expected,
                    "{}: {domain}",
                    suite.country_code
                );
            }
        }

        Ok(())
    }
}

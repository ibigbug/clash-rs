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

pub struct GeoSiteMatcher {
    pub country_code: String,
    pub target: String,
    pub matcher: Box<dyn DomainGroupMatcher>,
}

impl GeoSiteMatcher {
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
            geodata::{DEFAULT_GEOSITE_DOWNLOAD_URL, GeoData},
            http::new_http_client,
            utils::download,
        },
        tests::initialize,
    };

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
        download(DEFAULT_GEOSITE_DOWNLOAD_URL, &out_path, &client).await?;

        let loader = GeoData::from_file(&out_path).await?;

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
                assert_eq!(matcher_group.apply(domain), *expected);
            }
        }

        Ok(())
    }
}

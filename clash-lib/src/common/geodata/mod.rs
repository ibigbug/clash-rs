use super::http::HttpClient;
use crate::{
    Error, app::router::rules::geodata::DomainGroupMatcher,
    common::utils::download_to_temp,
};
use geodata_proto::domain::Type;
use prost::Message;
use std::{path::Path, time::Duration};
use tempfile::NamedTempFile;
use tracing::{debug, warn};

pub const DEFAULT_GEOSITE_DOWNLOAD_URLS: &[&str] = &[
    "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
];

pub(crate) mod geodata_proto {
    include!(concat!(env!("OUT_DIR"), "/geodata.rs"));
}

pub(crate) fn compile_domain_regex(pattern: &str) -> crate::Result<regex::Regex> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map_err(|e| Error::InvalidConfig(format!("invalid regex: {e}")))
}

pub struct GeoData {
    cache: geodata_proto::GeoSiteList,
}

pub type GeoDataLookup = std::sync::Arc<dyn GeoDataLookupTrait + Send + Sync>;

#[cfg_attr(test, mockall::automock)]
pub trait GeoDataLookupTrait {
    fn matcher(&self, code: &str) -> crate::Result<Box<dyn DomainGroupMatcher>>;
}

impl GeoDataLookupTrait for GeoData {
    fn matcher(&self, code: &str) -> crate::Result<Box<dyn DomainGroupMatcher>> {
        Ok(Box::new(self.compile(code)?))
    }
}

impl GeoData {
    pub(crate) fn get(&self, list: &str) -> Option<&geodata_proto::GeoSite> {
        self.cache
            .entry
            .iter()
            .find(|x| x.country_code.eq_ignore_ascii_case(list))
    }

    pub async fn new(
        path: &Path,
        urls: &[impl AsRef<str>],
        client: &HttpClient,
    ) -> Result<Self, Error> {
        debug!("geosite path: {}", path.display());
        if path.exists()
            && !urls.iter().any(|url| url.as_ref().contains("force=true"))
        {
            return Self::from_file(path).await;
        }
        let parent = path.parent().unwrap_or(Path::new("."));
        let (file, sites) =
            Self::download(urls, parent, client).await.map_err(|e| {
                Error::InvalidConfig(format!("geosite download failed: {e}"))
            })?;
        file.persist(path).map_err(|e| e.error)?;
        Ok(sites)
    }

    pub(crate) async fn download(
        urls: &[impl AsRef<str>],
        parent: &Path,
        client: &HttpClient,
    ) -> anyhow::Result<(NamedTempFile, Self)> {
        let mut mirrors = urls.iter().peekable();
        while let Some(url) = mirrors.next() {
            let attempt = async {
                let file = download_to_temp(url.as_ref(), parent, client).await?;
                tokio::task::spawn_blocking(move || {
                    let sites = Self::open_verified(file.path())?;
                    Ok((file, sites))
                })
                .await?
            };
            if mirrors.peek().is_none() {
                return attempt.await;
            }
            // Leave time for the fallback within the updater's overall
            // deadline.
            match tokio::time::timeout(Duration::from_secs(20), attempt).await {
                Ok(Ok(candidate)) => return Ok(candidate),
                Ok(Err(e)) => {
                    warn!("GeoSite mirror failed, trying the next URL: {e}")
                }
                Err(_) => warn!("GeoSite mirror timed out, trying the next URL"),
            }
        }
        anyhow::bail!("no GeoSite download URLs configured")
    }

    pub(crate) fn open_verified(path: &Path) -> Result<Self, Error> {
        let sites = Self::decode(&std::fs::read(path)?)?;
        sites.validate()?;
        Ok(sites)
    }

    pub async fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let bytes = tokio::fs::read(path).await?;
        Self::decode(&bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let cache = geodata_proto::GeoSiteList::decode(bytes).map_err(|x| {
            Error::InvalidConfig(format!("geosite decode failed: {x}"))
        })?;
        Ok(Self { cache })
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.cache.entry.is_empty() {
            return Err(Error::InvalidConfig("empty geosite database".into()));
        }
        for site in &self.cache.entry {
            if site.country_code.trim().is_empty() {
                return Err(Error::InvalidConfig("invalid geosite entry".into()));
            }
            for domain in &site.domain {
                let kind = Type::try_from(domain.r#type).map_err(|_| {
                    Error::InvalidConfig("invalid geosite entry".into())
                })?;
                if domain.value.is_empty() {
                    return Err(Error::InvalidConfig(
                        "invalid geosite entry".into(),
                    ));
                }
                if kind == Type::Regex {
                    compile_domain_regex(&domain.value)?;
                }
            }
        }
        Ok(())
    }
}

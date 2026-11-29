use super::http::HttpClient;
use crate::{
    Error, app::router::rules::geodata::DomainGroupMatcher, common::utils::download,
};
use geodata_proto::domain::Type;
use prost::Message;
use std::path::Path;
use tracing::{debug, info};

pub static DEFAULT_GEOSITE_DOWNLOAD_URL: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202406182210/geosite.dat";

pub const DEFAULT_GEOSITE_UPDATE_URL: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";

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

    pub async fn new<P: AsRef<Path>>(
        path: P,
        download_url: String,
        http_client: HttpClient,
    ) -> Result<Self, Error> {
        debug!("geosite path: {}", path.as_ref().to_string_lossy());

        let geosite_file = path.as_ref().to_path_buf();

        if !geosite_file.exists() || download_url.contains("force=true") {
            info!("downloading geodata from {}", download_url);
            download(&download_url, &geosite_file, &http_client)
                .await
                .map_err(|x| {
                    Error::InvalidConfig(format!("geosite download failed: {x}"))
                })?;
        }
        Self::from_file(path).await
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

use super::{
    geodata::{
        DEFAULT_GEOSITE_DOWNLOAD_URLS, GeoData, GeoDataLookup, GeoDataLookupTrait,
    },
    http::HttpClient,
    mmdb::{
        DEFAULT_ASN_MMDB_DOWNLOAD_URL, DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL, Mmdb,
        MmdbLookup, MmdbLookupAsn, MmdbLookupCountry, MmdbLookupTrait,
    },
    utils::download_to_temp,
};
use crate::{
    app::router::rules::geodata::{DomainGroupMatcher, SuccinctMatcherGroup},
    config::internal::config::General,
};
use anyhow::{Context, bail};
use std::{
    collections::HashMap,
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use tempfile::NamedTempFile;

const GEODATA_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Database {
    Country,
    Asn,
    GeoSite,
}

struct Source {
    kind: Database,
    path: PathBuf,
    urls: Vec<String>,
}

#[derive(Default)]
struct Snapshot {
    mmdb: HashMap<Database, Mmdb>,
    sites: Option<GeoData>,
    groups: HashMap<Arc<str>, SuccinctMatcherGroup>,
}

type Shared = Arc<RwLock<Snapshot>>;

pub(crate) struct GeoDatabases {
    sources: Vec<Source>,
    live: Shared,
}

impl GeoDatabases {
    pub(crate) async fn load(
        cwd: &Path,
        config: &General,
        client: &HttpClient,
    ) -> crate::Result<Self> {
        tokio::time::timeout(
            GEODATA_DOWNLOAD_TIMEOUT,
            Self::load_initial(cwd, config, client),
        )
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "initial GeoData load timed out")
        })?
    }

    async fn load_initial(
        cwd: &Path,
        config: &General,
        client: &HttpClient,
    ) -> crate::Result<Self> {
        let mut snapshot = Snapshot::default();
        let mut sources = Vec::new();
        for (kind, path, url, default_url) in [
            (
                Database::Country,
                &config.mmdb,
                &config.mmdb_download_url,
                DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL,
            ),
            (
                Database::Asn,
                &config.asn_mmdb,
                &config.asn_mmdb_download_url,
                DEFAULT_ASN_MMDB_DOWNLOAD_URL,
            ),
        ] {
            let Some(path) = path else { continue };
            let path = cwd.join(path);
            let download_url = url.as_deref().unwrap_or(default_url).to_owned();
            snapshot.mmdb.insert(
                kind,
                Mmdb::new(&path, download_url.clone(), client.clone()).await?,
            );
            sources.push(Source {
                kind,
                path,
                urls: vec![download_url],
            });
        }
        if let Some(path) = &config.geosite {
            let path = cwd.join(path);
            let urls = config.geosite_download_url.clone().unwrap_or_else(|| {
                DEFAULT_GEOSITE_DOWNLOAD_URLS
                    .iter()
                    .map(|&url| url.to_owned())
                    .collect()
            });
            snapshot.sites = Some(GeoData::new(&path, &urls, client).await?);
            sources.push(Source {
                kind: Database::GeoSite,
                path,
                urls,
            });
        }
        Ok(Self {
            sources,
            live: Arc::new(RwLock::new(snapshot)),
        })
    }

    pub fn mmdb(&self, kind: Database) -> Option<MmdbLookup> {
        self.live.read().unwrap().mmdb.contains_key(&kind).then(|| {
            Arc::new(LiveMmdb {
                live: self.live.clone(),
                kind,
            }) as MmdbLookup
        })
    }

    pub fn sites(&self) -> Option<GeoDataLookup> {
        self.live
            .read()
            .unwrap()
            .sites
            .as_ref()
            .map(|_| Arc::new(LiveSites(self.live.clone())) as GeoDataLookup)
    }

    /// Frees the decoded GeoSite database and keeps the compiled groups. Only
    /// call this when no more groups will be compiled.
    pub fn release_sites(&self) {
        self.live.write().unwrap().sites = None;
    }

    pub fn is_configured(&self) -> bool {
        !self.sources.is_empty()
    }

    pub async fn update(&self, client: &HttpClient) -> anyhow::Result<()> {
        let mut files = tokio::time::timeout(
            GEODATA_DOWNLOAD_TIMEOUT,
            self.stage_downloads(client),
        )
        .await
        .context("GeoData download timed out")??;

        let live = self.live.clone();
        tokio::task::spawn_blocking(move || {
            let mut next = Snapshot::default();
            for file in &mut files {
                for &kind in &file.kinds {
                    let candidate = file.data.path();
                    match kind {
                        Database::GeoSite => {
                            next.sites = Some(match file.sites.take() {
                                Some(sites) => sites,
                                None => GeoData::open_verified(candidate)?,
                            });
                        }
                        _ => {
                            let mmdb = Mmdb::open_verified(candidate).with_context(
                                || format!("validating {kind:?} MMDB"),
                            )?;
                            next.mmdb.insert(kind, mmdb);
                        }
                    }
                }
            }
            // Build the active rule groups while lookups can still read the old
            // snapshot.
            next.compile_active_groups(&live.read().unwrap())?;
            let backups = files
                .iter()
                .map(StagedFile::backup)
                .collect::<io::Result<Vec<_>>>()?;
            let mut current = live.write().unwrap();
            // A rule provider can register another selector during staging.
            next.compile_active_groups(&current)?;
            persist_batch(files, backups)?;
            if current.sites.is_none() {
                next.sites = None;
            }
            std::mem::swap(&mut *current, &mut next);
            drop(current);
            Ok(())
        })
        .await?
    }

    async fn stage_downloads(
        &self,
        client: &HttpClient,
    ) -> anyhow::Result<Vec<StagedFile>> {
        let mut files = Vec::<StagedFile>::new();
        for source in &self.sources {
            let path = match fs::canonicalize(&source.path) {
                Ok(path) => path,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let name = source.path.file_name().ok_or(e)?;
                    fs::canonicalize(source.path.with_file_name("."))?.join(name)
                }
                Err(e) => return Err(e.into()),
            };
            if let Some(existing) = files.iter_mut().find(|f| f.path == path) {
                if existing.urls != source.urls {
                    bail!(
                        "conflicting GeoData download URLs for {}",
                        path.display()
                    );
                }
                existing.kinds.push(source.kind);
            } else {
                let parent = path.parent().context("GeoData path has no parent")?;
                let (data, sites) = if source.kind == Database::GeoSite {
                    let (data, sites) =
                        GeoData::download(&source.urls, parent, client)
                            .await
                            .context("downloading GeoSite")?;
                    (data, Some(sites))
                } else {
                    let data = download_to_temp(&source.urls[0], parent, client)
                        .await
                        .with_context(|| format!("downloading {:?}", source.kind))?;
                    (data, None)
                };
                files.push(StagedFile {
                    path,
                    urls: source.urls.clone(),
                    sites,
                    kinds: vec![source.kind],
                    data,
                });
            }
        }
        Ok(files)
    }
}

impl Snapshot {
    fn compile_active_groups(&mut self, old: &Self) -> crate::Result<()> {
        if let Some(sites) = &self.sites {
            for code in old.groups.keys() {
                // Only active rules retain an extra copy of the key.
                if Arc::strong_count(code) > 1 && !self.groups.contains_key(code) {
                    self.groups.insert(code.clone(), sites.compile(code)?);
                }
            }
        }
        Ok(())
    }
}

struct LiveMmdb {
    live: Shared,
    kind: Database,
}

impl MmdbLookupTrait for LiveMmdb {
    fn lookup_country(&self, ip: IpAddr) -> io::Result<MmdbLookupCountry> {
        self.live.read().unwrap().mmdb[&self.kind].lookup_country(ip)
    }

    fn lookup_asn(&self, ip: IpAddr) -> io::Result<MmdbLookupAsn> {
        self.live.read().unwrap().mmdb[&self.kind].lookup_asn(ip)
    }
}

struct LiveSites(Shared);

impl GeoDataLookupTrait for LiveSites {
    fn matcher(&self, code: &str) -> crate::Result<Box<dyn DomainGroupMatcher>> {
        let mut snapshot = self.0.write().unwrap();
        let key = if let Some((key, _)) = snapshot.groups.get_key_value(code) {
            key.clone()
        } else {
            let group = snapshot
                .sites
                .as_ref()
                .ok_or_else(|| {
                    crate::Error::Operation("geosite database released".into())
                })?
                .compile(code)?;
            let key: Arc<str> = code.into();
            snapshot.groups.retain(|key, _| Arc::strong_count(key) > 1);
            snapshot.groups.insert(key.clone(), group);
            key
        };
        Ok(Box::new(LiveGroup {
            live: self.0.clone(),
            key,
        }))
    }
}

struct LiveGroup {
    live: Shared,
    key: Arc<str>,
}

impl DomainGroupMatcher for LiveGroup {
    fn apply(&self, domain: &str) -> bool {
        self.live.read().unwrap().groups[&self.key].apply(domain)
    }
}

struct StagedFile {
    kinds: Vec<Database>,
    path: PathBuf,
    urls: Vec<String>,
    sites: Option<GeoData>,
    data: NamedTempFile,
}

impl StagedFile {
    fn backup(&self) -> io::Result<Option<NamedTempFile>> {
        match fs::File::open(&self.path) {
            Ok(mut old) => {
                let mut backup =
                    NamedTempFile::new_in(self.data.path().parent().unwrap())?;
                io::copy(&mut old, &mut backup)?;
                #[cfg(unix)]
                {
                    let permissions = old.metadata()?.permissions();
                    self.data.as_file().set_permissions(permissions.clone())?;
                    backup.as_file().set_permissions(permissions)?;
                }
                Ok(Some(backup))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

fn persist_batch(
    files: Vec<StagedFile>,
    backups: Vec<Option<NamedTempFile>>,
) -> anyhow::Result<()> {
    let mut installed = Vec::<(PathBuf, Option<NamedTempFile>)>::new();
    for (file, backup) in files.into_iter().zip(backups) {
        if let Err(error) = file.data.persist(&file.path) {
            let mut failures = Vec::new();
            for (path, backup) in installed.into_iter().rev() {
                let result = match backup {
                    Some(old) => old.persist(&path).map(|_| ()).map_err(|e| {
                        // Preserve a recoverable copy if even rollback is
                        // denied.
                        let location = e.file.path().to_owned();
                        let _ = e.file.keep();
                        format!(
                            "{} (backup {}): {}",
                            path.display(),
                            location.display(),
                            e.error
                        )
                    }),
                    None => fs::remove_file(&path)
                        .map_err(|e| format!("{}: {e}", path.display())),
                };
                if let Err(e) = result {
                    failures.push(e);
                }
            }
            if !failures.is_empty() {
                bail!(
                    "install failed: {error}; rollback failed: {}",
                    failures.join(", ")
                );
            }
            return Err(error.error)
                .with_context(|| format!("installing {}", file.path.display()));
        }
        installed.push((file.path, backup));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn initial_geodata_load_times_out_during_mmdb_body() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::{advance, pause, timeout},
        };

        crate::setup_default_crypto_provider();
        let resolver =
            Arc::new(crate::app::dns::SystemResolver::new(false).unwrap());
        let client = HttpClient::new(resolver, None, None).unwrap();
        let cwd = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = crate::Config::Str(format!(
            "mmdb: missing.mmdb\nmmdb-download-url: 'http://{}/country'",
            listener.local_addr().unwrap(),
        ))
        .try_parse()
        .unwrap();
        let mut load =
            std::pin::pin!(GeoDatabases::load(cwd.path(), &config.general, &client));
        let stall = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            assert_ne!(peer.read(&mut [0; 1024]).await.unwrap(), 0);
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\npartial")
                .await
                .unwrap();
            while cwd.path().read_dir().unwrap().next().is_none() {
                tokio::task::yield_now().await;
            }
            peer
        };
        let _peer = tokio::select! {
            peer = timeout(Duration::from_secs(5), stall) => peer.unwrap(),
            _ = &mut load => panic!("initial load finished before the body stalled"),
        };

        pause();
        advance(GEODATA_DOWNLOAD_TIMEOUT).await;
        let result = timeout(Duration::from_secs(1), &mut load).await;
        assert!(
            matches!(result, Ok(Err(crate::Error::Io(e))) if e.kind() == io::ErrorKind::TimedOut)
        );
        assert!(cwd.path().read_dir().unwrap().next().is_none());
    }

    #[test]
    fn released_sites_keep_compiled_groups() {
        // GeoSiteList { GeoSite { "TEST", [Domain { Full, "a.test" }] } }
        let domain = b"\x08\x03\x12\x06a.test";
        let mut site = b"\x0a\x04TEST\x12".to_vec();
        site.push(domain.len() as u8);
        site.extend_from_slice(domain);
        let mut list = vec![0x0a, site.len() as u8];
        list.extend(site);

        let databases = GeoDatabases {
            sources: vec![],
            live: Arc::new(RwLock::new(Snapshot {
                sites: Some(GeoData::decode(&list).unwrap()),
                ..Default::default()
            })),
        };
        let lookup = databases.sites().unwrap();
        let group = lookup.matcher("test").unwrap();
        databases.release_sites();
        assert!(group.apply("a.test"));
        assert!(!group.apply("b.test"));
        assert!(lookup.matcher("other").is_err());
    }

    #[test]
    fn failed_install_restores_earlier_files() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("Country.mmdb");
        fs::write(&path, b"previous")?;
        let staged = |path| -> io::Result<StagedFile> {
            let data = NamedTempFile::new_in(dir.path())?;
            fs::write(data.path(), b"replacement")?;
            Ok(StagedFile {
                path,
                data,
                kinds: vec![],
                urls: vec![],
                sites: None,
            })
        };
        let first = staged(path.clone())?;
        let backup = first.backup()?;
        let missing = dir.path().join("absent.mmdb");
        let files = vec![
            first,
            staged(missing.clone())?,
            staged(dir.path().join("missing-parent/file"))?,
        ];
        assert!(persist_batch(files, vec![backup, None, None]).is_err());
        assert_eq!(fs::read(path)?, b"previous");
        assert!(!missing.exists());
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }
}

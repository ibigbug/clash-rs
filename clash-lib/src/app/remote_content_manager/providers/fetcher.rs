use std::{
    fs::{self, metadata},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{info, trace, warn};

use crate::common::utils;

use super::{ProviderVehicleType, ThreadSafeProviderVehicle};

struct Inner {
    updated_at: SystemTime,
    hash: [u8; 16],
    /// The content loaded by `initial()` came from a cache older than the
    /// interval, so polling should refresh right away.
    stale: bool,
}

struct State {
    inner: RwLock<Inner>,
    /// Serializes updates without blocking readers during a download.
    updating: Mutex<()>,
}

pub struct Fetcher<U, P> {
    name: String,
    interval: Duration,
    vehicle: ThreadSafeProviderVehicle,
    ticker_interval: Duration,
    state: Arc<State>,
    parser: Arc<P>,
    pub on_update: Option<Arc<U>>,
    /// Aborts the polling and file-watch tasks on drop so config reloads don't
    /// leak tasks or OS watches.
    cancel_token: CancellationToken,
}

impl<U, P> Drop for Fetcher<U, P> {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Atomically replaces an http provider's cache file off the async runtime.
async fn save_cache(path: String, content: Vec<u8>) -> std::io::Result<()> {
    tokio::task::spawn_blocking(move || {
        let path = Path::new(&path);
        if let Some(prefix) = path.parent()
            && !prefix.as_os_str().is_empty()
        {
            fs::create_dir_all(prefix)?;
        }
        utils::write_atomic(path, &content)
    })
    .await?
}

impl<T, U, P> Fetcher<U, P>
where
    T: Send + Sync + 'static,
    U: Fn(T) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    P: Fn(&[u8]) -> anyhow::Result<T> + Send + Sync + 'static,
{
    pub fn new(
        name: String,
        interval: Duration,
        vehicle: ThreadSafeProviderVehicle,
        parser: P,
        on_update: Option<U>,
    ) -> Self {
        Self {
            name,
            interval,
            vehicle,
            ticker_interval: interval,
            state: Arc::new(State {
                inner: RwLock::new(Inner {
                    updated_at: SystemTime::UNIX_EPOCH,
                    hash: [0; 16],
                    stale: false,
                }),
                updating: Mutex::new(()),
            }),
            parser: Arc::new(parser),
            on_update: on_update.map(|f| Arc::new(f)),
            cancel_token: CancellationToken::new(),
        }
    }

    /// Also stop the polling and file-watch tasks when `parent` is
    /// cancelled, even if this fetcher is still referenced.
    pub fn with_cancel_token(mut self, parent: &CancellationToken) -> Self {
        self.cancel_token = parent.child_token();
        self
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub fn vehicle_type(&self) -> ProviderVehicleType {
        self.vehicle.typ()
    }

    pub async fn updated_at(&self) -> DateTime<Utc> {
        self.state.inner.read().await.updated_at.into()
    }

    pub async fn initial(&self) -> anyhow::Result<T> {
        let mut is_local = false;
        let mut immediately_update = false;

        let vehicle_path = self.vehicle.path().to_owned();

        let mut inner = self.state.inner.write().await;

        // Whether `content` came from the network rather than the cache.
        let mut downloaded = false;
        let mut content = match metadata(&vehicle_path) {
            Ok(meta) => {
                let content = fs::read(&vehicle_path)?;
                is_local = true;
                // Clamp future mtimes: `updated_at()` converts to chrono,
                // which panics on far-future times (possible on tmpfs).
                inner.updated_at = meta.modified()?.min(SystemTime::now());
                // A cache file dated in the future (no RTC before NTP sync,
                // or a file copied from another machine) makes
                // `duration_since` fail. Treat it as fresh: the regular
                // update interval refreshes it, and we avoid racing an
                // immediate refresh against the caller installing the cache.
                immediately_update = SystemTime::now()
                    .duration_since(inner.updated_at)
                    .is_ok_and(|age| age > self.interval);
                content
            }
            Err(_) => {
                downloaded = true;
                self.vehicle.read().await?
            }
        };

        let parser_guard = &self.parser;

        let items = match (parser_guard)(&content) {
            Ok(proxies) => proxies,
            Err(e) => {
                if !is_local {
                    return Err(e);
                }
                // The cache is unreadable: replace it with a fresh copy.
                content = self.vehicle.read().await?;
                downloaded = true;
                (parser_guard)(&content)?
            }
        };

        let hash = utils::md5(&content)[..16]
            .try_into()
            .expect("md5 must be 16 bytes");

        if downloaded {
            // Fresh content: record when we got it and skip the immediate
            // refresh meant for a stale cache.
            inner.updated_at = SystemTime::now();
            immediately_update = false;
            if self.vehicle_type() != ProviderVehicleType::File {
                save_cache(self.vehicle.path().to_owned(), content).await?;
            }
        }

        // Commit only once the cache write succeeded.
        inner.hash = hash;
        inner.stale = immediately_update;

        Ok(items)
    }

    /// Start periodic refreshes. Call after installing the items returned by
    /// [`Fetcher::initial`]: when the cache was stale the first refresh runs
    /// right away, and its `on_update` must not be overwritten by the older
    /// initial items.
    pub async fn start_polling(&self) {
        if self.ticker_interval.is_zero() {
            return;
        }
        let stale = self.state.inner.read().await.stale;
        // The first tick is one interval out: `initial` just loaded the
        // content, and a stale cache is refreshed by `pull_loop` directly.
        let ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + self.ticker_interval,
            self.ticker_interval,
        );
        self.pull_loop(stale, ticker).await;
    }

    pub async fn update(&self) -> anyhow::Result<(T, bool)> {
        Fetcher::<U, P>::update_inner(
            self.state.clone(),
            self.vehicle.clone(),
            self.parser.clone(),
        )
        .await
    }

    async fn update_inner(
        state: Arc<State>,
        vehicle: ThreadSafeProviderVehicle,
        parser: Arc<P>,
    ) -> anyhow::Result<(T, bool)> {
        let _updating = state.updating.lock().await;
        let content = vehicle.read().await?;
        let proxies = parser(&content)?;

        let now = SystemTime::now();
        let hash = utils::md5(&content)[..16]
            .try_into()
            .expect("md5 must be 16 bytes");

        let mut this = state.inner.write().await;
        if hash == this.hash {
            this.updated_at = now;
            // Only bump the mtime of an http cache file (for the staleness
            // check). Doing it to a watched `File` vehicle would re-trigger the
            // watcher in an endless read→touch→event loop.
            if vehicle.typ() != ProviderVehicleType::File {
                let path = vehicle.path().to_owned();
                tokio::task::spawn_blocking(move || {
                    fs::set_times(
                        path,
                        fs::FileTimes::new().set_accessed(now).set_modified(now),
                    )
                })
                .await??;
            }
            return Ok((proxies, true));
        }

        if vehicle.typ() != ProviderVehicleType::File {
            save_cache(vehicle.path().to_owned(), content).await?;
        }

        this.hash = hash;
        this.updated_at = now;

        Ok((proxies, false))
    }

    #[cfg(test)]
    pub async fn destroy(&mut self) {
        self.cancel_token.cancel();
    }

    /// Run one update cycle, invoking `on_update` when the content changed.
    /// Shared by the polling loop and the file watcher so they can't diverge.
    async fn run_update(
        state: Arc<State>,
        vehicle: ThreadSafeProviderVehicle,
        parser: Arc<P>,
        on_update: Option<Arc<U>>,
        name: &str,
    ) {
        let (elm, same) =
            match Fetcher::<U, P>::update_inner(state, vehicle, parser).await {
                Ok(result) => result,
                Err(e) => {
                    warn!("{} update failed: {}", name, e);
                    return;
                }
            };

        if same {
            trace!("fetcher {} no update", name);
            return;
        }

        if let Some(on_update) = on_update {
            info!("fetcher {} updated", name);
            on_update(elm).await;
        }
    }

    /// Watch the provider's local file and reload its content on change.
    ///
    /// Watches the parent directory (not the file itself) so atomic-save
    /// editors that replace the inode — vim, VS Code, `sed -i` — keep working,
    /// filtering events down to the target file name. No-op for non-`File`
    /// vehicles.
    pub async fn start_watch(&self) -> anyhow::Result<()> {
        use notify::{EventKind, RecursiveMode, Watcher, recommended_watcher};

        if self.vehicle_type() != ProviderVehicleType::File {
            return Ok(());
        }

        let file_path = PathBuf::from(self.vehicle.path());
        // Watch the parent dir so the watch survives inode replacement; fall
        // back to the file itself if it has no parent.
        let watch_dir = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| file_path.clone());
        let watch_name = file_path.file_name().map(ToOwned::to_owned);

        let state = self.state.clone();
        let vehicle = self.vehicle.clone();
        let parser = self.parser.clone();
        let on_update = self.on_update.clone();
        let name = self.name.clone();
        let cancel_token = self.cancel_token.clone();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);

        let mut watcher =
            recommended_watcher(move |result: notify::Result<notify::Event>| {
                let Ok(event) = result else { return };
                // Accept any non-access event: macOS/Windows backends report
                // ordinary writes as `Modify(Any)`/`Modify(Metadata)`, so a
                // narrow filter would miss them. Over-triggering is harmless —
                // a same-hash reload is a no-op and no longer touches the
                // mtime.
                if matches!(event.kind, EventKind::Access(_)) {
                    return;
                }
                // Filter to our file, but accept directory-scoped events that
                // carry no path rather than miss a change.
                if let Some(want) = &watch_name
                    && !event.paths.is_empty()
                    && !event.paths.iter().any(|p| p.file_name() == Some(want))
                {
                    return;
                }
                let _ = tx.try_send(());
            })
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to create file watcher for {}: {}",
                    file_path.display(),
                    e
                )
            })?;

        watcher
            .watch(&watch_dir, RecursiveMode::NonRecursive)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to watch directory {}: {}",
                    watch_dir.display(),
                    e
                )
            })?;

        tokio::spawn(async move {
            // Keep the watcher alive in the task so events keep flowing.
            let _watcher = watcher;

            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => break,
                    recv = rx.recv() => {
                        if recv.is_none() {
                            break;
                        }
                        // Debounce a burst of writes into a single reload.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        while rx.try_recv().is_ok() {}

                        Fetcher::<U, P>::run_update(
                            state.clone(),
                            vehicle.clone(),
                            parser.clone(),
                            on_update.clone(),
                            &name,
                        )
                        .await;
                    }
                }
            }
        });

        Ok(())
    }

    async fn pull_loop(
        &self,
        immediately_update: bool,
        mut ticker: tokio::time::Interval,
    ) {
        let state = self.state.clone();
        let vehicle = self.vehicle.clone();
        let parser = self.parser.clone();
        let on_update = self.on_update.clone();
        let name = self.name.clone();
        let cancel_token = self.cancel_token.clone();
        let fire_immediately = immediately_update;

        tokio::spawn(async move {
            let run = |()| {
                Fetcher::<U, P>::run_update(
                    state.clone(),
                    vehicle.clone(),
                    parser.clone(),
                    on_update.clone(),
                    &name,
                )
            };

            if fire_immediately {
                run(()).await;
            }
            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => break,
                    _ = ticker.tick() => run(()).await,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc, time::Duration};

    use futures::future::BoxFuture;
    use tokio::time::sleep;

    use crate::app::remote_content_manager::providers::{
        MockProviderVehicle, ProviderVehicleType,
    };

    use super::Fetcher;

    #[tokio::test]
    async fn test_fetcher() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let tx1 = tx.clone();

        let mut mock_vehicle = MockProviderVehicle::new();
        let mock_file = std::env::temp_dir().join(format!(
            "{}-{}",
            "mock_provider_vehicle",
            uuid::Uuid::new_v4()
        ));
        if Path::new(mock_file.to_str().unwrap()).exists() {
            std::fs::remove_file(&mock_file).unwrap();
        }
        std::fs::write(&mock_file, vec![1, 2, 3]).unwrap();

        mock_vehicle
            .expect_path()
            .return_const(mock_file.to_str().unwrap().to_owned());
        mock_vehicle.expect_read().returning(|| Ok(vec![4, 5, 6]));
        mock_vehicle
            .expect_typ()
            .return_const(ProviderVehicleType::File);

        let parser = move |i: &[u8]| -> anyhow::Result<String> {
            let copy = i.to_owned();
            tx1.try_send(copy).unwrap();
            Ok("parsed".to_owned())
        };

        let updater = move |input: String| -> BoxFuture<'static, ()> {
            Box::pin(async move {
                assert_eq!(input, "parsed".to_owned());
            })
        };

        let mut f = Fetcher::new(
            "test_fetcher".to_string(),
            Duration::from_secs(1),
            Arc::new(mock_vehicle),
            parser,
            Some(updater),
        );

        let _ = f.initial().await;
        f.start_polling().await;

        sleep(Duration::from_secs_f64(5.5)).await;
        f.destroy().await;

        drop(tx);
        drop(f);

        let mut parsed = vec![];

        while let Some(message) = rx.recv().await {
            parsed.push(message);
        }

        assert!(parsed.len() > 5);
        assert_eq!(parsed[0], vec![1, 2, 3]);
        assert_eq!(parsed[1], vec![4, 5, 6]);
    }

    fn http_vehicle(path: &Path, body: &'static [u8]) -> MockProviderVehicle {
        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(path.to_str().unwrap().to_owned());
        vehicle.expect_read().returning(move || Ok(body.to_vec()));
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);
        vehicle
    }

    /// A download at startup (no cache, or a cache that fails to parse) is
    /// saved to the cache and timestamped now, not left at the epoch or at
    /// the bad file's age until the first poll.
    #[tokio::test]
    async fn initial_download_is_timestamped_and_cached() {
        let parser = |i: &[u8]| -> anyhow::Result<String> {
            anyhow::ensure!(i != b"bad", "bad cache");
            Ok(String::from_utf8_lossy(i).into_owned())
        };
        let recent = chrono::Utc::now() - chrono::Duration::seconds(60);

        // No cache yet.
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("sub").join("cache.yaml");
        let f = Fetcher::<_, _>::new(
            "fresh".to_string(),
            Duration::from_secs(60),
            Arc::new(http_vehicle(&cache, b"good")),
            parser,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        assert_eq!(f.initial().await.unwrap(), "good");
        assert_eq!(std::fs::read(&cache).unwrap(), b"good");
        assert!(f.updated_at().await > recent);

        // An old cache that no longer parses.
        std::fs::write(&cache, "bad").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let f = Fetcher::<_, _>::new(
            "recovered".to_string(),
            Duration::from_secs(60),
            Arc::new(http_vehicle(&cache, b"good")),
            parser,
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        assert_eq!(f.initial().await.unwrap(), "good");
        assert_eq!(std::fs::read(&cache).unwrap(), b"good");
        assert!(f.updated_at().await > recent);
        assert!(!f.state.inner.read().await.stale);
    }

    /// With a stale cache, the immediate refresh must not run before the
    /// caller installs the cached items, or they would overwrite the fresh
    /// content.
    #[tokio::test]
    async fn stale_cache_refreshes_after_initial_items_are_installed() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache.yaml");
        std::fs::write(&cache, "old").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        let mut vehicle = MockProviderVehicle::new();
        vehicle
            .expect_path()
            .return_const(cache.to_str().unwrap().to_owned());
        vehicle.expect_read().returning(|| Ok(b"new".to_vec()));
        vehicle.expect_typ().return_const(ProviderVehicleType::Http);

        let installed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let updater = {
            let installed = installed.clone();
            move |input: String| -> BoxFuture<'static, ()> {
                installed.lock().unwrap().push(input);
                Box::pin(async {})
            }
        };
        let parser = |i: &[u8]| -> anyhow::Result<String> {
            Ok(String::from_utf8_lossy(i).into_owned())
        };

        let f = Fetcher::new(
            "stale".to_string(),
            Duration::from_secs(60),
            Arc::new(vehicle),
            parser,
            Some(updater),
        );

        let items = f.initial().await.unwrap();
        assert_eq!(items, "old");
        sleep(Duration::from_millis(200)).await;
        assert!(
            installed.lock().unwrap().is_empty(),
            "refresh ran before the initial items were installed"
        );

        // What a provider's `initialize` does: install, then start polling.
        (f.on_update.as_ref().unwrap())(items).await;
        f.start_polling().await;
        for _ in 0..50 {
            if installed.lock().unwrap().len() == 2 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(*installed.lock().unwrap(), ["old", "new"]);
    }

    /// Polling must not download again right after `initial`: once for a
    /// fresh cache would be wasted, and a stale cache already refreshes
    /// immediately.
    #[tokio::test]
    async fn first_poll_waits_one_interval() {
        for stale in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache.yaml");
            std::fs::write(&cache, "old").unwrap();
            if stale {
                std::fs::File::options()
                    .write(true)
                    .open(&cache)
                    .unwrap()
                    .set_modified(
                        std::time::SystemTime::now() - Duration::from_secs(3600),
                    )
                    .unwrap();
            }
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut vehicle = MockProviderVehicle::new();
            vehicle
                .expect_path()
                .return_const(cache.to_str().unwrap().to_owned());
            let r = reads.clone();
            vehicle.expect_read().returning(move || {
                r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(b"new".to_vec())
            });
            vehicle.expect_typ().return_const(ProviderVehicleType::Http);
            let f = Fetcher::new(
                "poll".to_string(),
                Duration::from_secs(1),
                Arc::new(vehicle),
                |i: &[u8]| -> anyhow::Result<String> {
                    Ok(String::from_utf8_lossy(i).into_owned())
                },
                None::<fn(String) -> BoxFuture<'static, ()>>,
            );
            f.initial().await.unwrap();
            f.start_polling().await;
            sleep(Duration::from_millis(500)).await;
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                usize::from(stale)
            );
            sleep(Duration::from_millis(1000)).await;
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                usize::from(stale) + 1
            );
        }
    }

    /// An http cache is replaced atomically, leaving no temp file behind.
    #[tokio::test]
    async fn update_replaces_http_cache_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache.yaml");
        std::fs::write(&cache, "old").unwrap();
        let f = Fetcher::new(
            "atomic".to_string(),
            Duration::from_secs(60),
            Arc::new(http_vehicle(&cache, b"new")),
            |i: &[u8]| -> anyhow::Result<String> {
                Ok(String::from_utf8_lossy(i).into_owned())
            },
            None::<fn(String) -> BoxFuture<'static, ()>>,
        );
        assert_eq!(f.initial().await.unwrap(), "old");
        assert!(!f.update().await.unwrap().1);
        assert_eq!(std::fs::read(&cache).unwrap(), b"new");
        assert!(f.update().await.unwrap().1);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn updated_at_does_not_wait_for_a_download() {
        use crate::app::remote_content_manager::providers::ProviderVehicle;

        struct SlowVehicle(String, Arc<tokio::sync::Notify>);

        #[async_trait::async_trait]
        impl ProviderVehicle for SlowVehicle {
            async fn read(&self) -> std::io::Result<Vec<u8>> {
                self.1.notified().await;
                Ok(b"x".to_vec())
            }

            fn path(&self) -> &str {
                &self.0
            }

            fn typ(&self) -> ProviderVehicleType {
                ProviderVehicleType::Http
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml").to_str().unwrap().to_owned();
        let release = Arc::new(tokio::sync::Notify::new());
        let f = Fetcher::new(
            "p".into(),
            Duration::ZERO,
            Arc::new(SlowVehicle(path, release.clone())),
            |_: &[u8]| Ok(()),
            None::<fn(()) -> BoxFuture<'static, ()>>,
        );

        let mut update = Box::pin(f.update());
        assert!(futures::poll!(&mut update).is_pending());
        tokio::time::timeout(Duration::from_secs(1), f.updated_at())
            .await
            .expect("updated_at blocked by the download");
        release.notify_one();
        update.await.unwrap();
    }
}

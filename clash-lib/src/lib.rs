#![feature(ip)]
#![feature(duration_millis_float)]

#[cfg(feature = "tun")]
use crate::proxy::tun;
use crate::{
    app::{
        dispatcher::{Dispatcher, StatisticsManager},
        dns::{self, SystemResolver, ThreadSafeDNSResolver, config::DNSListenAddr},
        inbound::manager::InboundManager,
        logging::{self, LogEvent},
        net::{get_outbound_interface, set_net_config},
        outbound::manager::OutboundManager,
        profile,
        remote_content_manager::ProxyManager,
        router::Router,
    },
    common::{
        auth, dashboard,
        geodata::{DEFAULT_GEOSITE_DOWNLOAD_URL, GeoDataLookup},
        http::new_http_client,
        mmdb::{
            self, DEFAULT_ASN_MMDB_DOWNLOAD_URL, DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL,
        },
    },
    config::{InternalConfig, def, internal::proxy::OutboundProxy},
    runner::Runner,
};

use std::{
    io,
    path::PathBuf,
    sync::{Arc, OnceLock, RwLock},
};
use thiserror::Error;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};
use tracing::{debug, error, info, warn};

pub mod app;
pub mod config;

mod common;
mod proxy;
mod runner;
mod session;

use crate::common::{geodata, mmdb::MmdbLookup};
pub use config::{
    DNSListen as ClashDNSListen, RuntimeConfig as ClashRuntimeConfig,
    def::{Config as ClashConfigDef, DNS as ClashDNSConfigDef},
};

#[derive(Error, Debug)]
pub enum Error {
    #[error(transparent)]
    IpNet(#[from] ipnet::AddrParseError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("profile error: {0}")]
    ProfileError(String),
    #[error("dns error: {0}")]
    DNSError(String),
    #[error(transparent)]
    DNSServerError(#[from] watfaq_dns::DNSError),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("operation error: {0}")]
    Operation(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

type ArcRunner = Arc<dyn Runner>;

pub struct Options {
    pub config: Config,
    pub cwd: Option<String>,
    pub rt: Option<TokioRuntime>,
    pub log_file: Option<String>,
    /// The original config file path, used to support "reload current config"
    /// from the dashboard. Set this when starting from a file; leave `None`
    /// for string/inline configs (e.g. FFI).
    pub config_path: Option<String>,
}

pub enum TokioRuntime {
    MultiThread,
    SingleThread,
}

/// Process-level settings that also apply to replacement configurations.
#[derive(Default)]
pub struct StartupOverrides {
    pub controller_ipc: Option<String>,
    #[cfg(windows)]
    pub controller_pipe_sddl: Option<String>,
    pub compatibility: bool,
}

impl StartupOverrides {
    fn apply(&self, config: &mut InternalConfig) {
        let general = &mut config.general;
        if let Some(ipc) = &self.controller_ipc {
            general.controller.external_controller_ipc = Some(ipc.clone());
        }
        #[cfg(windows)]
        general
            .controller
            .pipe_sddl
            .clone_from(&self.controller_pipe_sddl);
        if self.compatibility {
            general.mmdb.get_or_insert_with(|| "Country.mmdb".into());
            general.geosite.get_or_insert_with(|| "geosite.dat".into());
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Config {
    Def(ClashConfigDef),
    Internal(InternalConfig),
    File(String),
    Str(String),
}

impl Config {
    pub fn try_parse(self) -> Result<InternalConfig> {
        match self {
            Config::Def(c) => c.try_into(),
            Config::Internal(c) => Ok(c),
            Config::File(file) => {
                TryInto::<def::Config>::try_into(PathBuf::from(file))?.try_into()
            }
            Config::Str(s) => s.parse::<def::Config>()?.try_into(),
        }
    }

    /// Like [`try_parse`] but additionally validates that the YAML source
    /// contains no unknown top-level or `dns`-section fields, returning an
    /// error when any unrecognised key is found.
    ///
    /// Enable this via the `--strict-config` CLI flag.
    pub fn try_parse_strict(self) -> Result<InternalConfig> {
        let yaml = match self {
            Config::File(file) => std::fs::read_to_string(file)?,
            Config::Str(s) => s,
            // Def/Internal are already structured Rust values — no YAML to
            // check for unknown fields.
            other => return other.try_parse(),
        };
        def::check_unknown_fields(&yaml)?.try_into()
    }
}

pub struct GlobalState {
    #[cfg(feature = "tun")]
    tunnel_runner: ArcRunner,
    dns_listener: ArcRunner,
    reload_tx: mpsc::Sender<(Config, oneshot::Sender<()>)>,
    cwd: String,
    /// Path to the config file used at startup. Used by the dashboard "Reload"
    /// button which sends an empty path to mean "reload current config".
    config_path: Option<String>,
}

pub fn start_scaffold(opts: Options) -> Result<()> {
    start_scaffold_with_overrides(opts, StartupOverrides::default())
}

pub fn start_scaffold_with_overrides(
    opts: Options,
    overrides: StartupOverrides,
) -> Result<()> {
    let rt = match opts.rt.as_ref().unwrap_or(&TokioRuntime::MultiThread) {
        TokioRuntime::MultiThread => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
        TokioRuntime::SingleThread => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?,
    };
    let config_path = opts.config_path.or_else(|| {
        if let Config::File(ref p) = opts.config {
            Some(p.clone())
        } else {
            None
        }
    });
    let config: InternalConfig = opts.config.try_parse()?;
    let cwd = opts.cwd.unwrap_or_else(|| ".".to_string());
    let (log_tx, _) = broadcast::channel(100);

    let log_collector = app::logging::EventCollector::new(vec![log_tx.clone()]);

    app::logging::setup_logging(
        config.general.log_level,
        log_collector,
        &cwd,
        opts.log_file,
    );

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    {
        let mut token_guard = SHUTDOWN_TOKEN.lock().unwrap();
        token_guard.push(shutdown_token.clone());
    }
    rt.block_on(async {
        match start_with_overrides(
            config,
            cwd,
            config_path,
            log_tx,
            shutdown_token,
            overrides,
        )
        .await
        {
            Err(e) => {
                eprintln!("start error: {e}");
                Err(e)
            }
            Ok(_) => Ok(()),
        }
    })
}

/// Start a Clash instance in a background thread with independent lifecycle.
/// Returns the thread handle and a CancellationToken to shut it down.
/// Unlike `start_scaffold`, this does NOT register in the global
/// SHUTDOWN_TOKEN.
pub fn start_scaffold_instance(
    opts: Options,
) -> Result<(
    std::thread::JoinHandle<()>,
    tokio_util::sync::CancellationToken,
)> {
    let config_path = opts.config_path.or_else(|| {
        if let Config::File(ref p) = opts.config {
            Some(p.clone())
        } else {
            None
        }
    });
    let config: InternalConfig = opts.config.try_parse()?;
    let cwd = opts.cwd.unwrap_or_else(|| ".".to_string());
    let rt_kind = opts.rt.unwrap_or(TokioRuntime::MultiThread);

    let token = tokio_util::sync::CancellationToken::new();
    let token_clone = token.clone();

    let handle = std::thread::spawn(move || {
        let rt = match rt_kind {
            TokioRuntime::MultiThread => tokio::runtime::Builder::new_multi_thread(),
            TokioRuntime::SingleThread => {
                tokio::runtime::Builder::new_current_thread()
            }
        }
        .enable_all()
        .build()
        .expect("Failed to build runtime");

        let (log_tx, _) = tokio::sync::broadcast::channel(100);

        if let Err(e) =
            rt.block_on(start(config, cwd, config_path, log_tx, token_clone))
        {
            eprintln!("Clash instance error: {}", e);
        }
    });

    Ok((handle, token))
}

static SHUTDOWN_TOKEN: std::sync::Mutex<Vec<tokio_util::sync::CancellationToken>> =
    std::sync::Mutex::new(Vec::new());

pub fn shutdown() -> bool {
    let mut token_guard = SHUTDOWN_TOKEN.lock().unwrap();
    if !token_guard.is_empty() {
        for token in token_guard.drain(..) {
            token.cancel();
        }
        warn!("Shutdown signal sent, waiting for shutdown to complete...");
        true
    } else {
        warn!("Shutdown token not initialized, cannot shutdown");
        false
    }
}

static CRYPTO_PROVIDER_LOCK: OnceLock<()> = OnceLock::new();

pub fn setup_default_crypto_provider() {
    CRYPTO_PROVIDER_LOCK.get_or_init(|| {
        #[cfg(feature = "aws-lc-rs")]
        {
            _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        {
            _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
}

pub async fn start(
    config: InternalConfig,
    cwd: String,
    config_path: Option<String>,
    log_tx: broadcast::Sender<LogEvent>,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> Result<()> {
    start_with_overrides(
        config,
        cwd,
        config_path,
        log_tx,
        shutdown_token,
        StartupOverrides::default(),
    )
    .await
}

async fn start_with_overrides(
    mut config: InternalConfig,
    cwd: String,
    config_path: Option<String>,
    log_tx: broadcast::Sender<LogEvent>,
    shutdown_token: tokio_util::sync::CancellationToken,
    overrides: StartupOverrides,
) -> Result<()> {
    setup_default_crypto_provider();

    let cwd = PathBuf::from(cwd);

    #[cfg(windows)]
    let overrides = StartupOverrides {
        controller_pipe_sddl: overrides
            .controller_pipe_sddl
            .or_else(|| config.general.controller.pipe_sddl.take()),
        ..overrides
    };
    overrides.apply(&mut config);
    // things we need to clone before consuming config
    let controller_cfg = config.general.controller.clone();

    let components = create_components(cwd.clone(), config).await?;

    let (reload_tx, mut reload_rx) = mpsc::channel(1);

    let global_state = Arc::new(Mutex::new(GlobalState {
        #[cfg(feature = "tun")]
        tunnel_runner: components.tun_runner.clone(),
        dns_listener: components.dns_listener.clone(),
        reload_tx,
        cwd: cwd.to_string_lossy().to_string(),
        config_path,
    }));

    let shared_components = Arc::new(RwLock::new(Arc::new(components)));

    let mut api_runner = Arc::new(app::api::ApiRunner::new(
        controller_cfg.clone(),
        log_tx.clone(),
        shared_components.clone(),
        global_state.clone(),
        cwd.to_string_lossy().to_string(),
        Some(shutdown_token.child_token()),
    ));

    // api_runner is not part of components because it requires components to be
    // initialized before it can be initialized. start it manually.
    api_runner.run_async();

    {
        let mut g = global_state.lock().await;
        let c = shared_components.read().unwrap();
        #[cfg(feature = "tun")]
        {
            g.tunnel_runner = c.tun_runner.clone();
        }
        g.dns_listener = c.dns_listener.clone();
    }

    shared_components.read().unwrap().start_all();

    let cwd_clone = cwd.clone();

    let reload_token = shutdown_token.child_token();
    tokio::spawn(async move {
        let mut current_controller_cfg = controller_cfg;
        // Listen for config reload signal and reload config
        while let Some((config, done)) = reload_rx.recv().await {
            info!("reloading config");
            let mut config = match config.try_parse() {
                Ok(c) => c,
                Err(e) => {
                    error!("failed to reload config: {}", e);
                    continue;
                }
            };

            overrides.apply(&mut config);
            let new_controller_cfg = config.general.controller.clone();
            let log_level = config.general.log_level;

            let new_components =
                match create_components(cwd_clone.clone(), config).await {
                    Ok(c) => Arc::new(c),
                    Err(e) => {
                        error!("failed to reload config: {}", e);
                        continue;
                    }
                };

            // An embedded runtime can leave logging entirely to its host.
            if logging::manages_log_level()
                && let Err(e) = logging::set_log_level(log_level)
            {
                error!("failed to reload log filter: {e}");
                continue;
            }

            let old_components = shared_components.read().unwrap().clone();

            old_components.stop_all().await;
            new_components.start_all();
            tokio::task::yield_now().await;
            *shared_components.write().unwrap() = new_components.clone();
            {
                let mut g = global_state.lock().await;
                #[cfg(feature = "tun")]
                {
                    g.tunnel_runner = new_components.tun_runner.clone();
                }
                g.dns_listener = new_components.dns_listener.clone();
            }

            if new_controller_cfg != current_controller_cfg {
                info!("controller config changed, restarting API server");
                api_runner.shutdown();
                let _ = api_runner.join().await;
                let new_api_runner = Arc::new(app::api::ApiRunner::new(
                    new_controller_cfg.clone(),
                    log_tx.clone(),
                    shared_components.clone(),
                    global_state.clone(),
                    cwd_clone.to_string_lossy().to_string(),
                    Some(reload_token.child_token()),
                ));
                new_api_runner.run_async();
                api_runner = new_api_runner;
                current_controller_cfg = new_controller_cfg;
            }

            let _ = done.send(());
        }
        Ok::<(), Error>(())
    });

    tokio::select! {
        result = tokio::signal::ctrl_c() => { result.map_err(Error::Io)?; }
        _ = shutdown_token.cancelled() => {}
    }
    Ok(())
}

pub struct RuntimeComponents {
    pub cache_store: profile::ThreadSafeCacheFile,
    pub dns_resolver: ThreadSafeDNSResolver,
    pub outbound_manager: Arc<OutboundManager>,
    pub router: Arc<Router>,
    pub dispatcher: Arc<Dispatcher>,
    pub statistics_manager: Arc<StatisticsManager>,

    #[cfg(feature = "tun")]
    pub tun_runner: ArcRunner,
    pub dns_listener: ArcRunner,
    pub inbound_manager: Arc<InboundManager>,
    pub dns_listen: DNSListenAddr,
    pub dns_enabled: bool,
}

impl RuntimeComponents {
    pub fn start_all(&self) {
        #[cfg(feature = "tun")]
        self.tun_runner.run_async();
        self.dns_listener.run_async();
        self.inbound_manager.run_async();
    }

    pub async fn stop_all(&self) {
        #[cfg(feature = "tun")]
        {
            self.tun_runner.shutdown();
            let _ = self.tun_runner.join().await;
        }
        self.dns_listener.shutdown();
        let _ = self.dns_listener.join().await;
        self.inbound_manager.shutdown();
        let _ = self.inbound_manager.join().await;
        self.statistics_manager.stop().await;
    }
}

async fn create_components(
    cwd: PathBuf,
    config: InternalConfig,
) -> Result<RuntimeComponents> {
    let (default_interface, tun_mark) = if config.tun.enable {
        (get_outbound_interface(), config.tun.so_mark)
    } else {
        (None, None)
    };

    let cancellation_token = tokio_util::sync::CancellationToken::new();

    debug!("initializing cache store");
    let cache_store = profile::ThreadSafeCacheFile::new(
        cwd.join("cache.db").as_path().to_str().unwrap(),
        config.profile.store_selected,
    );

    let system_resolver = Arc::new(
        SystemResolver::new(config.dns.ipv6)
            .map_err(|x| Error::DNSError(x.to_string()))?,
    );

    debug!("initializing bootstrap outbounds");

    let plain_outbounds = OutboundManager::load_plain_outbounds(
        config
            .proxies
            .into_values()
            .filter_map(|x| match x {
                OutboundProxy::ProxyServer(s) => Some(s),
                _ => None,
            })
            .collect(),
        &cwd,
    );

    // Create a shared outbound registry seeded with plain outbounds.
    // After OutboundManager is initialized it will be extended with all
    // handlers (plain + proxy groups + provider proxies), so DNS clients
    // and the HTTP client can use any of them for bootstrap traffic.
    let outbound_registry = Arc::new(tokio::sync::RwLock::new(
        plain_outbounds
            .iter()
            .map(|x| (x.name().to_string(), x.clone()))
            .collect(),
    ));

    let client =
        new_http_client(system_resolver.clone(), Some(outbound_registry.clone()))
            .map_err(|x| Error::DNSError(x.to_string()))?;

    // Download the dashboard if both `external-ui` and `external-ui-url` are
    // configured and the directory is absent or empty. This is done here so
    // it can use the proxy-aware HTTP client (plain outbound handlers are
    // already loaded into the registry at this point).
    if let (Some(ui_path), Some(download_url)) = (
        &config.general.controller.external_ui,
        &config.general.controller.external_ui_download_url,
    ) {
        let dir = cwd.join(ui_path);
        let url = download_url.clone();
        dashboard::download_dashboard(dir, &url, &client)
            .await
            .unwrap_or_else(|e| warn!("dashboard download failed: {}", e));
    }

    debug!("initializing dns resolver");
    // Clone the dns.listen for the DNS Server later before we consume the
    // config TODO: we should separate the DNS resolver and DNS server
    // config here
    let dns_listen = config.dns.listen.clone();
    let dns_enable = config.dns.enable;

    // Extract the country MMDB file/url config early so they can be consumed
    // here, while the actual MMDB loading happens after OutboundManager (like
    // geodata and asn_mmdb) so it benefits from the fully-populated outbound
    // registry when downloading the file.
    let country_mmdb_file = config.general.mmdb;
    let country_mmdb_download_url = config.general.mmdb_download_url;

    // Create a shared pending handle that the DNS resolver's GeoIPFilter holds.
    // It starts empty and is populated once the MMDB is loaded below.
    let pending_country_mmdb: Option<dns::PendingMmdb> = country_mmdb_file
        .as_ref()
        .map(|_| Arc::new(OnceLock::new()));

    // When `dns.respect-rules` is true, share a `RuleDispatch` between the
    // resolver and the (later-built) router + outbound manager. The DNS
    // runtime provider consults the OnceLocks at dial time and falls back to
    // DIRECT until they are populated.
    let rule_dispatch: Option<Arc<dns::RuleDispatch>> = if config.dns.respect_rules {
        Some(dns::RuleDispatch::new())
    } else {
        None
    };

    let dns_resolver = dns::resolver::new_with_interface(
        config.dns,
        Some(cache_store.clone()),
        pending_country_mmdb.clone(),
        outbound_registry.clone(),
        rule_dispatch.clone(),
        default_interface.as_ref(),
    )
    .await;

    debug!("initializing outbound manager");
    let outbound_manager = Arc::new(
        OutboundManager::new_with_proxy_manager(
            plain_outbounds,
            config
                .proxy_groups
                .into_values()
                .filter_map(|x| match x {
                    OutboundProxy::ProxyGroup(g) => Some(g),
                    _ => None,
                })
                .collect(),
            config.proxy_providers,
            config.proxy_names,
            dns_resolver.clone(),
            cache_store.clone(),
            cwd.to_string_lossy().to_string(),
            ProxyManager::with_interface(
                dns_resolver.clone(),
                config.general.routing_mask,
                config.general.unified_delay,
                Arc::new(tokio::sync::RwLock::new(default_interface.clone())),
            ),
            outbound_registry.clone(),
        )
        .await?,
    );

    if let Some(rd) = &rule_dispatch
        && rd.outbound_manager.set(outbound_manager.clone()).is_err()
    {
        warn!(
            "RuleDispatch outbound_manager OnceLock was already set — this is \
             unexpected and indicates a double-initialization bug"
        );
    }

    debug!("initializing mmdb");
    let country_mmdb = if let Some(ref mmdb_file) = country_mmdb_file {
        let mmdb = Arc::new(
            mmdb::Mmdb::new(
                cwd.join(mmdb_file),
                country_mmdb_download_url
                    .unwrap_or(DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL.to_string()),
                client.clone(),
            )
            .await?,
        ) as MmdbLookup;
        // Populate the shared handle so the DNS resolver's GeoIPFilter can use
        // it. Any inflight DNS fallback-IP filtering that ran before this point
        // will have been permissive (MMDB absent = pass-through), which is the
        // safe default during startup.
        if let Some(pending) = &pending_country_mmdb
            && pending.set(mmdb.clone()).is_err()
        {
            warn!(
                "country MMDB OnceLock was already set — this is unexpected and \
                 indicates a double-initialization bug"
            );
        }
        Some(mmdb)
    } else {
        debug!("country mmdb not set, skipping");
        None
    };

    debug!("initializing geosite");
    let geodata = if let Some(geosite_file) = config.general.geosite {
        Some(Arc::new(
            geodata::GeoData::new(
                cwd.join(&geosite_file),
                config
                    .general
                    .geosite_download_url
                    .unwrap_or(DEFAULT_GEOSITE_DOWNLOAD_URL.to_string()),
                client.clone(),
            )
            .await?,
        ) as GeoDataLookup)
    } else {
        debug!("geosite not set, skipping");
        None
    };

    debug!("initializing country asn mmdb");
    let asn_mmdb = if let Some(asn_mmdb_name) = config.general.asn_mmdb {
        Some(Arc::new(
            mmdb::Mmdb::new(
                cwd.join(&asn_mmdb_name),
                config
                    .general
                    .asn_mmdb_download_url
                    .unwrap_or(DEFAULT_ASN_MMDB_DOWNLOAD_URL.to_string()),
                client.clone(),
            )
            .await?,
        ) as MmdbLookup)
    } else {
        debug!("ASN mmdb not found and not configured for download, skipping");
        None
    };

    debug!("initializing router");
    let router = Arc::new(
        Router::new(
            config.rules,
            config.rule_providers,
            dns_resolver.clone(),
            country_mmdb,
            asn_mmdb,
            geodata,
            cwd.to_string_lossy().to_string(),
        )
        .await,
    );

    if let Some(rd) = &rule_dispatch
        && rd.router.set(router.clone()).is_err()
    {
        warn!(
            "RuleDispatch router OnceLock was already set — this is unexpected and \
             indicates a double-initialization bug"
        );
    }

    let statistics_manager = StatisticsManager::new();

    // Inject the DNS resolver so statistics_manager can clear DNS caches
    // under memory pressure (see check_memory_pressure).
    statistics_manager
        .set_dns_resolver(dns_resolver.clone())
        .await;

    debug!("initializing dispatcher");
    let dispatcher = Arc::new(Dispatcher::new(
        outbound_manager.clone(),
        router.clone(),
        dns_resolver.clone(),
        config.general.mode,
        statistics_manager.clone(),
        config.experimental.as_ref().and_then(|e| e.tcp_buffer_size),
    ));

    let closed_flows_cap = config
        .experimental
        .as_ref()
        .and_then(|e| e.closed_flows_cap)
        .unwrap_or(crate::app::dispatcher::DEFAULT_CLOSED_FLOWS_CAP);
    crate::app::dispatcher::set_closed_flows_cap(closed_flows_cap);

    // Set AnyTLS buffer sizes from experimental config (or reset to defaults)
    let duplex = config
        .experimental
        .as_ref()
        .and_then(|exp| exp.anytls_duplex_buffer_size)
        .unwrap_or(16 * 1024);
    let relay = config
        .experimental
        .as_ref()
        .and_then(|exp| exp.anytls_relay_buffer_size)
        .unwrap_or(4 * 1024);
    crate::proxy::anytls::set_buffer_config(duplex, relay);

    debug!("initializing authenticator");
    let authenticator = Arc::new(auth::PlainAuthenticator::new(config.users));

    debug!("initializing inbound manager");
    let inbound_manager = Arc::new(
        InboundManager::new(
            dispatcher.clone(),
            authenticator,
            config.listeners,
            Some(cancellation_token.child_token()),
            Some(dns_resolver.clone()),
        )
        .await,
    );
    if !config.inbound_providers.is_empty() {
        debug!("loading inbound providers");
        inbound_manager
            .load_inbound_providers(
                cwd.to_string_lossy().to_string(),
                config.inbound_providers,
                dns_resolver.clone(),
            )
            .await;
    }

    #[cfg(feature = "tun")]
    debug!("initializing tun runner");
    #[cfg(feature = "tun")]
    let tun_runner: ArcRunner = Arc::new(tun::TunRunner::new(
        config.tun,
        default_interface.clone(),
        dispatcher.clone(),
        dns_resolver.clone(),
        Some(cancellation_token.child_token()),
    )?);

    debug!("initializing dns listener");
    let dns_listener: ArcRunner = Arc::new(dns::DnsRunner::new(
        dns_enable,
        dns_listen.clone(),
        dns_resolver.clone(),
        &cwd,
        Some(cancellation_token.child_token()),
    ));

    // Publish the process defaults only once the replacement is usable.
    set_net_config(default_interface, tun_mark).await;
    info!("all components initialized");
    Ok(RuntimeComponents {
        cache_store,
        dns_resolver,
        outbound_manager,
        router,
        dispatcher,
        statistics_manager,
        inbound_manager,
        #[cfg(feature = "tun")]
        tun_runner,
        dns_listener,
        dns_listen,
        dns_enabled: dns_enable,
    })
}

#[cfg(test)]
mod tests {
    use crate::{Config, Options, StartupOverrides, shutdown, start_scaffold};
    use std::{sync::Once, thread, time::Duration};

    static INIT: Once = Once::new();

    #[test]
    fn startup_overrides_respect_each_new_configuration() -> crate::Result<()> {
        let overrides = StartupOverrides {
            controller_ipc: Some("from-cli".into()),
            #[cfg(windows)]
            controller_pipe_sddl: None,
            compatibility: true,
        };
        let mut custom = Config::Str(
            "external-controller: ''\nexternal-controller-ipc: from-yaml\nmmdb: \
             custom.mmdb\ngeosite: custom.dat"
                .into(),
        )
        .try_parse()?;
        StartupOverrides::default().apply(&mut custom);
        assert_eq!(
            custom.general.controller.external_controller_ipc.as_deref(),
            Some("from-yaml")
        );
        assert!(custom.general.controller.external_controller.is_none());
        overrides.apply(&mut custom);
        assert_eq!(
            custom.general.controller.external_controller_ipc.as_deref(),
            Some("from-cli")
        );
        assert_eq!(custom.general.mmdb.as_deref(), Some("custom.mmdb"));
        assert_eq!(custom.general.geosite.as_deref(), Some("custom.dat"));

        let mut fresh = Config::Str("{}".into()).try_parse()?;
        StartupOverrides::default().apply(&mut fresh);
        assert!(fresh.general.controller.external_controller_ipc.is_none());
        assert!(fresh.general.mmdb.is_none() && fresh.general.geosite.is_none());
        overrides.apply(&mut fresh);
        assert_eq!(
            fresh.general.controller.external_controller_ipc.as_deref(),
            Some("from-cli")
        );
        assert_eq!(fresh.general.mmdb.as_deref(), Some("Country.mmdb"));
        assert_eq!(fresh.general.geosite.as_deref(), Some("geosite.dat"));
        Ok(())
    }

    pub fn initialize() {
        INIT.call_once(|| {
            env_logger::init();
            crate::setup_default_crypto_provider();
        });
    }

    #[test]
    fn start_and_stop() {
        let conf = r#"
        socks-port: 7891
        bind-address: 127.0.0.1
        mmdb: "tests/data/Country.mmdb"
        proxies:
          - {name: DIRECT_alias, type: direct}
          - {name: REJECT_alias, type: reject}
        "#;

        let handle = thread::spawn(|| {
            start_scaffold(Options {
                config: Config::Str(conf.to_string()),
                cwd: None,
                rt: None,
                log_file: None,
                config_path: None,
            })
            .unwrap()
        });

        thread::spawn(|| {
            thread::sleep(Duration::from_secs(3));
            assert!(shutdown());
        });

        handle.join().unwrap();
    }
}

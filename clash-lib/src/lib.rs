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
        net::{
            InterfaceSelection, OutboundInterface, SharedOutboundInterface,
            set_net_config,
        },
        outbound::manager::OutboundManager,
        profile,
        remote_content_manager::ProxyManager,
        router::Router,
    },
    common::{
        auth, dashboard,
        geo_update::{Database, GeoDatabases},
        http::{HttpClient, new_http_client},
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
    /// The process is the clash-rs binary itself rather than an application
    /// that embeds the library. Only then may `/restart` and `/upgrade`
    /// re-run or replace the executable.
    pub standalone: bool,
    /// Directory the process was launched from, when it has since changed its
    /// working directory. A restart returns there, as relative command-line
    /// arguments refer to it.
    pub launch_dir: Option<PathBuf>,
}

impl StartupOverrides {
    const COMPAT_CACHE: &str = "clash-rs-cache.db";
    const COMPAT_GEOSITE: &str = "geosite.dat";
    const COMPAT_MMDB: &str = "Country.mmdb";

    fn profile_cache_name(&self) -> &'static str {
        if self.compatibility {
            Self::COMPAT_CACHE
        } else {
            "cache.db"
        }
    }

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
            general.mmdb.get_or_insert_with(|| Self::COMPAT_MMDB.into());
            general
                .geosite
                .get_or_insert_with(|| Self::COMPAT_GEOSITE.into());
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
    fn checked(mut config: InternalConfig) -> Result<InternalConfig> {
        #[cfg(feature = "tun")]
        if config.tun.enable {
            tun::validate_device_id(&config.tun.device_id)?;
        }
        if let Some(root) = config::safe_paths::SafePaths::current() {
            root.validate(&mut config)?;
        }
        Ok(config)
    }

    pub fn try_parse(self) -> Result<InternalConfig> {
        let config = match self {
            Config::Def(c) => c.try_into(),
            Config::Internal(c) => Ok(c),
            Config::File(file) => {
                TryInto::<def::Config>::try_into(PathBuf::from(file))?.try_into()
            }
            Config::Str(s) => s.parse::<def::Config>()?.try_into(),
        }?;
        Self::checked(config)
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
        Self::checked(def::check_unknown_fields(&yaml)?.try_into()?)
    }
}

enum ConfigCommand {
    Reload(Box<Config>, oneshot::Sender<Result<()>>),
    /// Answers whether any GeoData source is configured (and so updated).
    UpdateGeo(oneshot::Sender<anyhow::Result<bool>>),
}

pub struct GlobalState {
    reload_tx: mpsc::Sender<ConfigCommand>,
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
    #[cfg(windows)]
    if overrides.standalone {
        app::process::wait_for_previous_process();
    }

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
    let result = rt.block_on(async {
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
    });
    // Dropping the runtime would wait for any blocking task, such as a route
    // command that hangs, without limit.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    result
}

/// How long to wait for leftover tasks once an instance has stopped.
const RUNTIME_SHUTDOWN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(1);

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
        rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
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
        _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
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

    let cache_name = overrides.profile_cache_name();
    let components =
        create_components(cwd.clone(), cache_name, config, None).await?;

    #[cfg(feature = "tun")]
    {
        let activation = components.tun_runner.start().await;
        components.stop_on_failed_activation(activation).await?;
    }
    components.apply_runtime_settings().await;

    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let process = app::process::ProcessControl::new(
        overrides.standalone,
        overrides.launch_dir.clone(),
    );

    let global_state = Arc::new(Mutex::new(GlobalState {
        reload_tx,
        cwd: cwd.to_string_lossy().to_string(),
        config_path,
    }));

    let shared_components = Arc::new(RwLock::new(Arc::new(components)));

    // Stops the API server and the reload loop, on shutdown and on restart.
    // `shutdown_token` itself is only cancelled from outside.
    let stop_token = shutdown_token.child_token();

    let mut api_runner = Arc::new(app::api::ApiRunner::new(
        controller_cfg.clone(),
        log_tx.clone(),
        shared_components.clone(),
        global_state.clone(),
        process.clone(),
        cwd.to_string_lossy().to_string(),
        Some(stop_token.child_token()),
    ));

    // api_runner is not part of components because it requires components to be
    // initialized before it can be initialized. start it manually.
    api_runner.run_async();

    shared_components.read().unwrap().start_listeners();

    let cwd_clone = cwd.clone();
    let final_components = shared_components.clone();

    let reload_token = stop_token.child_token();
    let reload_process = process.clone();
    let reload_task = tokio::spawn(async move {
        let mut current_controller_cfg = controller_cfg;
        // Listen for config reload signal and reload config. A reload under
        // way is finished before shutting down, so that the components
        // left running are the ones stopped.
        loop {
            let command = tokio::select! {
                biased;
                () = reload_token.cancelled() => break,
                command = reload_rx.recv() => match command {
                    Some(command) => command,
                    None => break,
                },
            };
            let (config, done) = match command {
                ConfigCommand::Reload(config, done) => (*config, done),
                ConfigCommand::UpdateGeo(done) => {
                    let components = shared_components.read().unwrap().clone();
                    // May download for a while: do not hold up shutting down.
                    tokio::select! {
                        biased;
                        () = reload_token.cancelled() => break,
                        result = components.update_geo() => {
                            let _ = done.send(result);
                        }
                    }
                    continue;
                }
            };
            info!("reloading config");
            let mut config = match config.try_parse() {
                Ok(c) => c,
                Err(e) => {
                    error!("failed to reload config: {}", e);
                    let _ = done.send(Err(e));
                    continue;
                }
            };

            overrides.apply(&mut config);
            let new_controller_cfg = config.general.controller.clone();
            let log_level = config.general.log_level;

            let old_components = shared_components.read().unwrap().clone();
            #[cfg(feature = "tun")]
            let tun_reload = tun::TunReload::before_bootstrap(
                &old_components.tun_runner,
                config.tun.enable,
            )
            .await;
            // Finished even when shutting down: it may already have started
            // provider listeners, which only stopping the components ends.
            let new_components = match create_components(
                cwd_clone.clone(),
                cache_name,
                config,
                Some(old_components.dispatcher.clone()),
            )
            .await
            {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    // Shutting down meanwhile: no TUN to bring back.
                    #[cfg(feature = "tun")]
                    if !reload_token.is_cancelled() {
                        tun_reload.bootstrap_failed().await;
                    }
                    error!("failed to reload config: {}", e);
                    let _ = done.send(Err(e));
                    continue;
                }
            };
            #[cfg(feature = "tun")]
            let previous_tun = tun_reload.suspend().await;
            // Shutting down meanwhile (stopping the previous TUN may take a
            // while): activate nothing. Shutdown stops the previous
            // components, whose TUN is suspended.
            if reload_token.is_cancelled() {
                new_components.stop_listeners().await;
                let _ = done.send(Err(Error::Operation("shutting down".into())));
                break;
            }
            let activation = async {
                #[cfg(feature = "tun")]
                previous_tun
                    .start_replacement(&new_components.tun_runner)
                    .await?;
                if logging::manages_log_level() {
                    logging::set_log_level(log_level)?;
                }
                Ok::<(), Error>(())
            }
            .await;
            if let Err(e) =
                new_components.stop_on_failed_activation(activation).await
            {
                #[cfg(feature = "tun")]
                if reload_token.is_cancelled() {
                    new_components.tun_runner.stop().await;
                } else {
                    previous_tun
                        .activation_failed(&new_components.tun_runner)
                        .await;
                }
                error!("failed to activate reloaded config: {e}");
                let _ = done.send(Err(e));
                continue;
            }
            // Shutting down while the new TUN started: stop it rather than
            // switch over.
            if reload_token.is_cancelled() {
                #[cfg(feature = "tun")]
                new_components.tun_runner.stop().await;
                new_components.stop_listeners().await;
                let _ = done.send(Err(Error::Operation("shutting down".into())));
                break;
            }
            old_components.stop_listeners().await;
            new_components.apply_runtime_settings().await;
            new_components.start_listeners();
            tokio::task::yield_now().await;
            *shared_components.write().unwrap() = new_components.clone();

            if new_controller_cfg != current_controller_cfg {
                info!("controller config changed, restarting API server");
                api_runner.shutdown();
                let _ = api_runner.join().await;
                let new_api_runner = Arc::new(app::api::ApiRunner::new(
                    new_controller_cfg.clone(),
                    log_tx.clone(),
                    shared_components.clone(),
                    global_state.clone(),
                    reload_process.clone(),
                    cwd_clone.to_string_lossy().to_string(),
                    Some(reload_token.child_token()),
                ));
                new_api_runner.run_async();
                api_runner = new_api_runner;
                current_controller_cfg = new_controller_cfg;
            }

            let _ = done.send(Ok(()));
        }
        // Release the API listener before the process restarts or `start`
        // returns.
        api_runner.shutdown();
        let _ = api_runner.join().await;
        Ok::<(), Error>(())
    });

    // Signals are the host's to handle: clash-bin cancels the token on
    // Ctrl-C and SIGTERM.
    let restarting = tokio::select! {
        () = shutdown_token.cancelled() => false,
        () = process.restart_requested() => true,
    };

    info!("shutting down");
    stop_token.cancel();
    // Owns all that is left to stop: a reload under way stops what it built
    // once it sees the shutdown, then the components in use are stopped.
    let mut stop = Box::pin(async move {
        let _ = reload_task.await;
        let components = final_components.read().unwrap().clone();
        #[cfg(feature = "tun")]
        components.tun_runner.stop().await;
        components.stop_listeners().await;
    });
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut stop)
        .await
        .is_err()
    {
        let msg = format!("shutdown did not finish in {SHUTDOWN_TIMEOUT:?}");
        error!("{msg}, exiting anyway");
        // Clean-up goes on for as long as the runtime runs: a host process
        // that keeps it gets everything stopped once the stuck call returns.
        // Do not start another instance on top of it.
        tokio::spawn(stop);
        return Err(Error::Operation(msg));
    }
    // A shutdown asked for while cleaning up for a restart wins over it.
    if restarting && !shutdown_token.is_cancelled() {
        let e = process.exec_self();
        error!("failed to restart: {e}");
        return Err(Error::Io(e));
    }
    Ok(())
}

/// How long shutting down may take before the process exits regardless. Only
/// a stuck route command, device or download could take this long.
const SHUTDOWN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 2 } else { 30 });

pub struct RuntimeComponents {
    geo_databases: GeoDatabases,
    geo_client: HttpClient,
    pub cache_store: profile::ThreadSafeCacheFile,
    pub dns_resolver: ThreadSafeDNSResolver,
    pub outbound_manager: Arc<OutboundManager>,
    pub router: Arc<Router>,
    pub dispatcher: Arc<Dispatcher>,
    pub statistics_manager: Arc<StatisticsManager>,

    #[cfg(feature = "tun")]
    tun_runner: tun::TunRunner,
    default_interface: SharedOutboundInterface,
    experimental: config::def::Experimental,
    pub dns_listener: ArcRunner,
    pub inbound_manager: Arc<InboundManager>,
    pub dns_listen: DNSListenAddr,
    pub dns_enabled: bool,
    /// Summary of the loaded config, for config and leak checks.
    pub config_facts: Arc<config::internal::facts::ConfigFacts>,
}

impl RuntimeComponents {
    async fn stop_on_failed_activation(&self, activation: Result<()>) -> Result<()> {
        if activation.is_err() {
            self.stop_listeners().await;
        }
        activation
    }

    /// Returns `false` when no GeoData source is configured, so nothing was
    /// updated.
    async fn update_geo(&self) -> anyhow::Result<bool> {
        if !self.geo_databases.is_configured() {
            return Ok(false);
        }
        self.geo_databases.update(&self.geo_client).await?;
        self.dns_resolver.clear_cache().await;
        Ok(true)
    }

    async fn apply_runtime_settings(&self) {
        use crate::proxy::anytls;
        let settings = &self.experimental;
        crate::app::dispatcher::set_closed_flows_cap(
            settings
                .closed_flows_cap
                .unwrap_or(crate::app::dispatcher::DEFAULT_CLOSED_FLOWS_CAP),
        );
        anytls::set_buffer_config(
            settings
                .anytls_duplex_buffer_size
                .unwrap_or(anytls::DEFAULT_DUPLEX_BUFFER_SIZE),
            settings
                .anytls_relay_buffer_size
                .unwrap_or(anytls::DEFAULT_RELAY_BUFFER_SIZE),
        );
        // Hold the handle while publishing, so a network watcher replacing the
        // interface meanwhile publishes after this, not before.
        let interface = self.default_interface.read().await;
        set_net_config(interface.clone()).await;
    }

    fn start_listeners(&self) {
        self.dns_listener.run_async();
        self.inbound_manager.run_async();
    }

    async fn stop_listeners(&self) {
        self.dns_listener.shutdown();
        let _ = self.dns_listener.join().await;
        self.inbound_manager.shutdown();
        let _ = self.inbound_manager.join().await;
        self.statistics_manager.stop().await;
        // Health checks, provider refreshes and group persistence of a
        // replaced configuration would otherwise keep running.
        self.outbound_manager.stop();
    }
}

fn tun_interface_selection(config: &InternalConfig) -> Result<InterfaceSelection> {
    Ok(match &config.general.interface {
        Some(interface) if cfg!(target_os = "freebsd") => {
            return Err(Error::InvalidConfig(format!(
                "explicit TUN outbound interface {interface} is unsupported on \
                 FreeBSD"
            )));
        }
        Some(interface) => InterfaceSelection::Explicit(interface.clone()),
        // A Network Extension's own traffic never enters its tunnel, and
        // guessing the interface there can pick cellular over Wi-Fi.
        None if config.tun.auto_detect_interface == Some(false)
            || cfg!(any(target_os = "ios", target_os = "tvos")) =>
        {
            InterfaceSelection::Disabled
        }
        None => InterfaceSelection::Detect,
    })
}

fn resolve_interface_selection(
    selection: &InterfaceSelection,
) -> Result<Option<OutboundInterface>> {
    match selection {
        InterfaceSelection::Explicit(interface) => {
            Ok(Some(interface.resolve().ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "outbound interface {interface} not found"
                ))
            })?))
        }
        selection => Ok(selection.resolve()),
    }
}

#[cfg(test)]
fn tun_outbound_interface(
    config: &InternalConfig,
) -> Result<Option<OutboundInterface>> {
    resolve_interface_selection(&tun_interface_selection(config)?)
}

async fn create_components(
    cwd: PathBuf,
    cache_name: &str,
    config: InternalConfig,
    active_dispatcher: Option<Arc<Dispatcher>>,
) -> Result<RuntimeComponents> {
    let config_facts = Arc::new(config::internal::facts::ConfigFacts::from(&config));
    let (selection, default_interface) = if config.tun.enable {
        let selection = tun_interface_selection(&config)?;
        let interface = resolve_interface_selection(&selection)?;
        (selection, interface)
    } else {
        // Without TUN, only a configured `interface-name` binds outbound
        // sockets; one that is missing leaves them unbound, as before.
        let interface = config.general.interface.as_ref().and_then(|interface| {
            let resolved = interface.resolve();
            if resolved.is_none() {
                warn!("outbound interface {interface} not found");
            }
            resolved
        });
        (InterfaceSelection::Disabled, interface)
    };
    #[cfg(not(feature = "tun"))]
    let _ = selection;
    let default_interface: SharedOutboundInterface =
        Arc::new(tokio::sync::RwLock::new(default_interface));

    let cancellation_token = tokio_util::sync::CancellationToken::new();

    debug!("initializing cache store");
    let cache_store = profile::ThreadSafeCacheFile::with_persistence(
        cwd.join(cache_name).as_path().to_str().unwrap(),
        config.profile.store_selected,
        config.dns.store_fake_ip,
    );

    let system_resolver = Arc::new(
        SystemResolver::new(config.dns.ipv6)
            .map_err(|x| Error::DNSError(x.to_string()))?,
    );

    #[cfg(feature = "plugin")]
    let plugins = proxy::plugin::load(&config.plugins, &cwd).await?;
    #[cfg(not(feature = "plugin"))]
    let plugins = {
        if !config.plugins.is_empty() {
            warn!("plugins are configured but this build has no `plugin` feature");
        }
        proxy::Plugins::default()
    };

    debug!("initializing bootstrap outbounds");

    // Listeners and providers can start work before runtime activation.
    // Each generation owns its socket policy from the first bootstrap dial.
    let direct = proxy::utils::DirectConnector {
        disable_keep_alive: config.general.disable_keep_alive,
    };
    let plain_outbounds = OutboundManager::load_plain_outbounds_with_connector(
        config
            .proxies
            .into_values()
            .filter_map(|x| match x {
                OutboundProxy::ProxyServer(s) => Some(s),
                _ => None,
            })
            .collect(),
        &cwd,
        &plugins,
        direct,
    );
    direct.install(&plain_outbounds).await;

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
            .map_err(|x| Error::DNSError(x.to_string()))?
            .with_direct_connector(direct);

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
    let dns_rule_sets = config.dns.rule_sets.clone();

    let pending_country_mmdb: Option<dns::PendingMmdb> = config
        .general
        .mmdb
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
        Some(default_interface.clone()),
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
                default_interface.clone(),
                direct,
            ),
            outbound_registry.clone(),
            plugins,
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

    // The new router needs the databases to compile its rules. During a
    // reload the current dispatcher remains available for these downloads.
    let geo_client =
        |dispatcher| client.for_geodata(outbound_manager.clone(), dispatcher);
    let geo_databases =
        GeoDatabases::load(&cwd, &config.general, &geo_client(active_dispatcher))
            .await?;
    let country_mmdb = geo_databases.mmdb(Database::Country);
    if let (Some(pending), Some(mmdb)) = (pending_country_mmdb, &country_mmdb) {
        let _ = pending.set(mmdb.clone());
    }

    debug!("initializing router");
    // Rule providers compile GeoSite groups whenever they refresh.
    let keep_sites = !config.rule_providers.is_empty();
    let router = Arc::new(
        Router::new_with_direct_connector(
            config.rules,
            config.rule_providers,
            dns_resolver.clone(),
            country_mmdb,
            geo_databases.mmdb(Database::Asn),
            geo_databases.sites(),
            cwd.to_string_lossy().to_string(),
            direct,
        )
        .await,
    );
    dns_rule_sets.bind(router.get_rule_providers());
    // Some providers may have loaded before they were bound.
    for name in router.get_rule_providers().keys() {
        dns_resolver.rule_set_loaded(name).await;
    }
    if !keep_sites {
        geo_databases.release_sites();
    }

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
    let tun_runner = tun::TunRunner::new(
        config.tun,
        default_interface.clone(),
        selection,
        dispatcher.clone(),
        dns_resolver.clone(),
    );

    debug!("initializing dns listener");
    let dns_listener: ArcRunner = Arc::new(dns::DnsRunner::new(
        dns_enable,
        dns_listen.clone(),
        dns_resolver.clone(),
        &cwd,
        Some(cancellation_token.child_token()),
    ));

    info!("all components initialized");
    Ok(RuntimeComponents {
        default_interface,
        geo_databases,
        geo_client: geo_client(Some(dispatcher.clone())),
        cache_store,
        dns_resolver,
        outbound_manager,
        router,
        dispatcher,
        statistics_manager,
        inbound_manager,
        #[cfg(feature = "tun")]
        tun_runner,
        experimental: config.experimental.unwrap_or_default(),
        dns_listener,
        dns_listen,
        dns_enabled: dns_enable,
        config_facts,
    })
}

#[cfg(test)]
mod tests {
    use crate::{Config, Options, StartupOverrides, shutdown, start_scaffold};
    use std::{sync::Once, thread, time::Duration};

    static INIT: Once = Once::new();

    #[tokio::test]
    async fn tcp_keepalive_is_scoped_to_each_runtime_before_activation() {
        use tokio::net::TcpListener;

        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let build = |disabled| {
            let config = Config::Str(format!("disable-keep-alive: {disabled}"))
                .try_parse()
                .unwrap();
            super::create_components(
                cwd.path().into(),
                if disabled { "off.db" } else { "on.db" },
                config,
                None,
            )
        };
        let on = build(false).await.unwrap();
        let off = build(true).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Provider listeners already use this dispatcher during construction,
        // before apply_runtime_settings runs for the incoming configuration.
        let check = async |runtime: &super::RuntimeComponents, enabled: bool| {
            let dispatcher = &runtime.dispatcher;
            let stream = dispatcher
                .direct_connector()
                .connect_tcp(&[addr], None, None)
                .await
                .unwrap();
            let (peer, _) = listener.accept().await.unwrap();
            let accepted = socket2::SockRef::from(&peer);
            accepted.set_keepalive(!enabled).unwrap();
            dispatcher.apply_tcp_options(&peer).unwrap();
            assert_eq!(accepted.keepalive().unwrap(), enabled);
            assert_eq!(
                socket2::SockRef::from(&stream).keepalive().unwrap(),
                enabled
            );
            assert!(peer.nodelay().unwrap() && stream.nodelay().unwrap());
        };
        check(&on, true).await;
        check(&off, false).await;
        check(&on, true).await;
        on.stop_listeners().await;
        drop(on);
        check(&off, false).await;
        off.stop_listeners().await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(start_paused = true)]
    async fn failed_tun_activation_preserves_settings_and_releases_resources() {
        use std::net::TcpListener;

        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let provider_path = cwd.path().join("inbound-provider.yaml");
        std::fs::write(
            &provider_path,
            format!(
                "listeners:\n  - {{name: candidate-socks, type: socks, listen: \
                 127.0.0.1, port: {}}}\n",
                addr.port(),
            ),
        )
        .unwrap();
        let old = crate::proxy::anytls::duplex_buffer_size();
        let candidate = old + 19;
        let mut config = Config::Str(
            serde_json::json!({
                "tun": {"enable": false, "device": "invalid://test"},
                "experimental": {"anytls-duplex-buffer-size": candidate},
                "inbound-providers": {
                    "candidate": {"type": "file", "path": provider_path}
                }
            })
            .to_string(),
        )
        .try_parse()
        .unwrap();
        // Exercise activation after profile validation has completed.
        config.tun.enable = true;
        let components =
            super::create_components(cwd.path().into(), "cache.db", config, None)
                .await
                .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpListener::bind(addr) {
                    Ok(probe) => drop(probe),
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => break,
                    Err(e) => panic!("could not probe candidate listener: {e}"),
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the candidate provider never bound its port");
        let statistics = std::sync::Arc::downgrade(&components.statistics_manager);
        let activation = components.tun_runner.start().await;
        assert!(
            components
                .stop_on_failed_activation(activation)
                .await
                .is_err()
        );
        assert_eq!(crate::proxy::anytls::duplex_buffer_size(), old);
        assert!(
            TcpListener::bind(addr).is_ok(),
            "the discarded provider listener still owns its port"
        );

        drop(components);
        tokio::time::timeout(Duration::from_secs(2), async {
            while statistics.strong_count() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the discarded statistics manager still has an owner");
    }

    /// A reload stuck downloading a provider outlives a timed-out shutdown. A
    /// listener another provider already started is released once the
    /// download ends, while the host runtime keeps running.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_shutdown_stops_a_stalled_reload_later() {
        use std::net::TcpListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        crate::setup_default_crypto_provider();
        let free_port = || {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let bound = |port: u16| match TcpListener::bind(("127.0.0.1", port)) {
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => true,
            Err(e) => panic!("could not probe port {port}: {e}"),
        };
        let cwd = tempfile::tempdir().unwrap();
        let (api, candidate) = (free_port(), free_port());
        // Providers load one after another, in no set order. The first
        // download gets a listener at once; the second waits to be released.
        let listeners = format!(
            "listeners:\n  - {{name: candidate, type: socks, listen: 127.0.0.1, \
             port: {candidate}}}\n"
        );
        let stall = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall.local_addr().unwrap();
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let released = release.clone();
        tokio::spawn(async move {
            for body in [listeners, "listeners: []\n".to_owned()] {
                let (mut conn, _) = stall.accept().await.unwrap();
                let mut buf = [0; 4096];
                let _ = conn.read(&mut buf).await;
                if body.starts_with("listeners: []") {
                    released.notified().await;
                }
                let _ = conn
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: \
                             close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });

        let controller = format!("127.0.0.1:{api}");
        let config = Config::Str(
            serde_json::json!({"external-controller": controller}).to_string(),
        )
        .try_parse()
        .unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        let (log_tx, _) = tokio::sync::broadcast::channel(16);
        let instance = tokio::spawn(super::start(
            config,
            cwd.path().to_string_lossy().into_owned(),
            None,
            log_tx,
            token.clone(),
        ));
        let client = reqwest::Client::new();
        let configs = format!("http://{controller}/configs");
        tokio::time::timeout(Duration::from_secs(10), async {
            while client.get(&configs).send().await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the API never came up");

        let reload = serde_json::json!({
            "external-controller": controller,
            "inbound-providers": {
                "first": {
                    "type": "http",
                    "url": format!("http://{stall_addr}/a.yaml"),
                    "path": "a.yaml",
                    "interval": 3600
                },
                "second": {
                    "type": "http",
                    "url": format!("http://{stall_addr}/b.yaml"),
                    "path": "b.yaml",
                    "interval": 3600
                }
            }
        });
        tokio::spawn(
            client
                .put(&configs)
                .header("content-type", "application/json")
                .body(serde_json::json!({"payload": reload.to_string()}).to_string())
                .send(),
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while !bound(candidate) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the reload never started the candidate listener");

        token.cancel();
        let result = tokio::time::timeout(Duration::from_secs(10), instance)
            .await
            .expect("start did not return after its shutdown timeout")
            .unwrap();
        assert!(
            matches!(&result, Err(crate::Error::Operation(m)) if m.contains("shutdown did not finish")),
            "{result:?}"
        );
        assert!(bound(candidate), "the reload should still be downloading");

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(10), async {
            while bound(candidate) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the candidate listener was left running");
    }

    #[test]
    fn tun_resolves_outbound_interface_by_name_and_address() {
        use network_interface::{NetworkInterface, NetworkInterfaceConfig};
        let (name, address, index) = NetworkInterface::show()
            .unwrap()
            .into_iter()
            .find_map(|iface| {
                Some((
                    iface.name,
                    iface.addr.first()?.ip().to_string(),
                    iface.index,
                ))
            })
            .expect("local interface with an IP address");
        for (key, value) in [("interface", name), ("interface-name", address)] {
            let profile = serde_json::json!({(key): value});
            let cfg = Config::Str(profile.to_string()).try_parse().unwrap();
            assert_eq!(
                cfg.general.interface.unwrap().resolve().unwrap().index,
                index
            );
        }
    }

    #[test]
    fn tun_outbound_interface_detection_respects_profile() {
        let selected = |yaml: &str| {
            let config = Config::Str(yaml.into()).try_parse_strict().unwrap();
            super::tun_outbound_interface(&config)
                .map(|iface| iface.map(|i| i.index))
        };
        let detected = crate::app::net::get_outbound_interface()
            .map(|i| i.index)
            .filter(|_| !cfg!(any(target_os = "ios", target_os = "tvos")));
        assert_eq!(selected("tun: {enable: true}").unwrap(), detected);
        assert_eq!(
            selected("tun: {enable: true, auto-detect-interface: true}").unwrap(),
            detected
        );
        assert_eq!(
            selected("tun: {enable: true, auto-detect-interface: false}").unwrap(),
            None
        );
        assert!(
            selected(
                "interface: missing-clashrs-test-interface\ntun: {enable: true, \
                 auto-detect-interface: false}"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn tun_rejects_invalid_outbound_interface_selection() {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let (interface, expected) = if cfg!(target_os = "freebsd") {
            ("lo0", "unsupported on FreeBSD")
        } else {
            ("missing-clashrs-test-interface", "not found")
        };
        let config =
            Config::Str(format!("tun: {{enable: true}}\ninterface: {interface}"))
                .try_parse()
                .unwrap();
        let result =
            super::create_components(cwd.path().into(), "cache.db", config, None)
                .await;
        assert!(matches!(
            result,
            Err(crate::Error::InvalidConfig(message))
                if message.contains(interface) && message.contains(expected)
        ));
    }

    #[tokio::test]
    async fn interface_name_binds_outbound_sockets_without_tun() {
        use network_interface::{NetworkInterface, NetworkInterfaceConfig};
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let name = NetworkInterface::show()
            .unwrap()
            .into_iter()
            .find(|iface| !iface.addr.is_empty())
            .expect("an interface with an address")
            .name;
        let bound = |interface: String| {
            let config = Config::Str(format!("interface: '{interface}'"))
                .try_parse()
                .unwrap();
            let cwd = cwd.path().to_path_buf();
            async move {
                let components =
                    super::create_components(cwd, "cache.db", config, None)
                        .await
                        .unwrap();
                components
                    .default_interface
                    .read()
                    .await
                    .as_ref()
                    .map(|iface| iface.name.clone())
            }
        };
        assert_eq!(bound(name.clone()).await, Some(name));
        assert_eq!(bound("missing-clashrs-test-interface".into()).await, None);
    }

    #[test]
    fn startup_overrides_respect_each_new_configuration() -> crate::Result<()> {
        let overrides = StartupOverrides {
            controller_ipc: Some("from-cli".into()),
            #[cfg(windows)]
            controller_pipe_sddl: None,
            compatibility: true,
            standalone: false,
            launch_dir: None,
        };
        assert_eq!(overrides.profile_cache_name(), "clash-rs-cache.db");
        assert_eq!(StartupOverrides::default().profile_cache_name(), "cache.db");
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

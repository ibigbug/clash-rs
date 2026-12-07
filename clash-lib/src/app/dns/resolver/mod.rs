mod enhanced;

#[cfg(all(target_feature = "crt-static", target_env = "gnu"))]
#[path = "system_static_crt.rs"]
mod system;

#[cfg(not(all(target_feature = "crt-static", target_env = "gnu")))]
#[path = "system.rs"]
mod system;

use std::sync::Arc;

pub use enhanced::EnhancedResolver;
pub use system::SystemResolver;

use super::{Config, ThreadSafeDNSResolver};
use crate::{
    app::{
        net::{DEFAULT_OUTBOUND_INTERFACE, SharedOutboundInterface},
        profile::ThreadSafeCacheFile,
    },
    dns::{RuleDispatch, filters::PendingMmdb},
    print_and_exit,
    proxy::utils::OutboundHandlerRegistry,
};

pub async fn new(
    cfg: Config,
    store: Option<ThreadSafeCacheFile>,
    mmdb: Option<PendingMmdb>,
    outbounds: OutboundHandlerRegistry,
    rule_dispatch: Option<Arc<RuleDispatch>>,
) -> ThreadSafeDNSResolver {
    new_with_interface(
        cfg,
        store,
        mmdb,
        outbounds,
        rule_dispatch,
        // A copy of the process default as it is now, like before.
        Some(std::sync::Arc::new(tokio::sync::RwLock::new(
            DEFAULT_OUTBOUND_INTERFACE.read().await.clone(),
        ))),
    )
    .await
}

pub(crate) async fn new_with_interface(
    cfg: Config,
    store: Option<ThreadSafeCacheFile>,
    mmdb: Option<PendingMmdb>,
    outbounds: OutboundHandlerRegistry,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    interface: Option<SharedOutboundInterface>,
) -> ThreadSafeDNSResolver {
    if cfg.enable {
        match store {
            Some(store) => Arc::new(
                EnhancedResolver::new_with_interface(
                    cfg,
                    store,
                    mmdb,
                    outbounds,
                    rule_dispatch,
                    interface,
                )
                .await,
            ),
            _ => print_and_exit!("enhanced resolver requires cache store"),
        }
    } else {
        Arc::new(
            SystemResolver::new(cfg.ipv6).expect("failed to create system resolver"),
        )
    }
}

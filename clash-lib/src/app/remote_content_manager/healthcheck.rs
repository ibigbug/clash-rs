use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use portable_atomic::AtomicU64;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::proxy::AnyOutboundHandler;

use super::ProxyManager;

struct HealCheckInner {
    proxies: Vec<AnyOutboundHandler>,
}

/// When a group last used this provider, lock-free since every connection
/// through the group touches it.
struct LastTouch {
    base: Instant,
    /// Nanoseconds after `base`, plus one; 0 until first use.
    offset: AtomicU64,
}

impl LastTouch {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            offset: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let nanos =
            u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX - 1);
        self.offset.store(nanos + 1, Ordering::Relaxed);
    }

    fn get(&self) -> Option<Instant> {
        match self.offset.load(Ordering::Relaxed) {
            0 => None,
            n => Some(self.base + Duration::from_nanos(n - 1)),
        }
    }
}

pub struct HealthCheck {
    url: String,
    interval: u64,
    lazy: bool,
    pub(super) proxy_manager: ProxyManager,
    inner: Arc<tokio::sync::RwLock<HealCheckInner>>,
    last_touch: Arc<LastTouch>,
    /// Stops the background ticker. Cancelled when the `HealthCheck` is
    /// dropped, or when the [`ProxyManager`] is stopped (config reload).
    cancel: CancellationToken,
}

impl Drop for HealthCheck {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Whether a periodic tick should run a check.
///
/// A lazy health check only runs while the provider is in use, i.e. it was
/// touched within the last interval. A non-lazy one always runs.
fn should_check(
    lazy: bool,
    last_touch: Option<Instant>,
    now: Instant,
    interval: Duration,
) -> bool {
    !lazy || last_touch.is_some_and(|t| now.saturating_duration_since(t) < interval)
}

impl HealthCheck {
    pub fn new(
        proxies: Vec<AnyOutboundHandler>,
        url: String,
        interval: u64,
        lazy: bool,
        proxy_manager: ProxyManager,
    ) -> Self {
        Self {
            url,
            interval,
            lazy,
            cancel: proxy_manager.shutdown_token().child_token(),
            proxy_manager,
            inner: Arc::new(tokio::sync::RwLock::new(HealCheckInner { proxies })),
            last_touch: Arc::new(LastTouch::new()),
        }
    }

    /// Token of this health check's background work. Cancelled when it is
    /// dropped or when its [`ProxyManager`] is stopped.
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub async fn kick_off(&self) {
        let interval = Duration::from_secs(self.interval);
        let lazy = self.lazy;
        let inner = self.inner.clone();
        let last_touch = self.last_touch.clone();
        let proxy_manager = self.proxy_manager.clone();
        let url = self.url.clone();
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let run = async {
                // Initial check, regardless of `lazy`.
                let proxies = inner.read().await.proxies.clone();
                proxy_manager.check(&proxies, &url, None, false).await;

                let mut ticker = tokio::time::interval(interval);
                ticker.tick().await; // First tick completes immediately.
                loop {
                    ticker.tick().await;
                    debug!("healthcheck ticking: {}, lazy: {}", url, lazy);
                    if should_check(lazy, last_touch.get(), Instant::now(), interval)
                    {
                        let proxies = inner.read().await.proxies.clone();
                        // Other groups testing the same proxies reuse results.
                        proxy_manager
                            .check_with_max_age(
                                &proxies,
                                &url,
                                None,
                                false,
                                interval / 2,
                            )
                            .await;
                    }
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => debug!("healthcheck {} stopped", url),
                _ = run => {}
            }
        });
    }

    /// Mark the provider as in use, so a lazy health check keeps running.
    pub async fn touch(&self) {
        self.last_touch.touch();
    }

    /// Run a health check pass.
    ///
    /// `force` is forwarded to [`ProxyManager::check`]: pass `true` for a
    /// user-triggered health check (e.g. via the `/providers/:name/healthcheck`
    /// API) so that proxies currently in backoff are still tested; pass
    /// `false` for automatic post-update checks where backoff should apply.
    pub async fn check(&self, force: bool) {
        let proxies = self.inner.read().await.proxies.clone();
        self.proxy_manager
            .check(&proxies, &self.url, None, force)
            .await;
    }

    pub async fn update(&self, proxies: Vec<AnyOutboundHandler>) {
        self.inner.write().await.proxies = proxies;
    }

    pub fn auto(&self) -> bool {
        self.interval != 0
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use tokio::time::Instant;

    use super::{HealthCheck, should_check};
    use crate::{
        app::remote_content_manager::ProxyManager,
        proxy::utils::test_utils::noop::NoopResolver,
    };

    const INTERVAL: Duration = Duration::from_secs(300);

    fn hc(lazy: bool) -> HealthCheck {
        HealthCheck::new(
            vec![],
            "http://example.com".into(),
            INTERVAL.as_secs(),
            lazy,
            ProxyManager::new(Arc::new(NoopResolver), None),
        )
    }

    #[test]
    fn lazy_checks_only_recently_used_providers() {
        let now = Instant::now();
        // Never used: skip.
        assert!(!should_check(true, None, now, INTERVAL));
        // Used during the last interval: check. This used to be skipped
        // because `touch` reset the "last checked" time.
        assert!(should_check(
            true,
            Some(now - Duration::from_secs(1)),
            now,
            INTERVAL
        ));
        // Used just under one interval ago: still check (no whole-second
        // truncation).
        assert!(should_check(
            true,
            Some(now - (INTERVAL - Duration::from_millis(1))),
            now,
            INTERVAL
        ));
        // Idle for longer than one interval: skip.
        assert!(!should_check(
            true,
            Some(now - INTERVAL - Duration::from_secs(1)),
            now,
            INTERVAL
        ));
    }

    #[test]
    fn non_lazy_always_checks() {
        let now = Instant::now();
        assert!(should_check(false, None, now, INTERVAL));
        assert!(should_check(
            false,
            Some(now - Duration::from_secs(3600)),
            now,
            INTERVAL
        ));
    }

    #[tokio::test]
    async fn touch_keeps_lazy_check_running() {
        let hc = hc(true);
        assert!(hc.last_touch.get().is_none());
        hc.touch().await;
        let touched = hc.last_touch.get();
        assert!(should_check(true, touched, Instant::now(), INTERVAL));
    }

    #[tokio::test]
    async fn stopping_proxy_manager_stops_ticker() {
        let hc = hc(false);
        hc.kick_off().await;
        assert!(!hc.cancel_token().is_cancelled());
        hc.proxy_manager.stop();
        assert!(hc.cancel_token().is_cancelled());
    }
}

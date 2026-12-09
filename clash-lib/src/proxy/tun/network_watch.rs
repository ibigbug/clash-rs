//! Follows network changes while the TUN forwards traffic.
//!
//! The outbound interface is chosen when the profile loads. After sleep, a
//! new Wi-Fi network or a DHCP change, that choice, the scoped default route
//! and established DNS connections can all be stale. Interface events are
//! collected until the network has been quiet for a moment, then:
//!
//! - if the outbound interface now binds differently (another interface or
//!   address), it is replaced and the TUN stack is rebuilt, so new sessions use
//!   it;
//! - if the outbound interface went down or changed address, the scoped default
//!   route is repaired and DNS connections are reset;
//! - a failed route repair is retried with backoff until it succeeds or the
//!   network changes again;
//! - otherwise (other interfaces) nothing happens.
//!
//! macOS and Windows have event sources so far. Windows has no scoped default
//! route to repair: sockets bind to the interface with `IP_UNICAST_IF`.

use std::{
    future::Future,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::time::{Instant, sleep_until};
use tracing::{error, info, warn};

use crate::app::{
    dns::ThreadSafeDNSResolver,
    net::{
        DEFAULT_OUTBOUND_INTERFACE, InterfaceSelection, OutboundInterface,
        SharedOutboundInterface, get_interface_by_name, link_monitor::LinkEvent,
    },
};

/// How long the network must stay quiet before it is inspected.
const QUIET: Duration = Duration::from_secs(1);
/// The longest a burst of events can delay the inspection.
const SETTLE_LIMIT: Duration = Duration::from_secs(5);
/// Delays between attempts to repair the scoped default route.
const REPAIR_RETRY_FIRST: Duration = Duration::from_secs(1);
const REPAIR_RETRY_MAX: Duration = Duration::from_secs(60);

/// Points the scoped default route at the given interface.
type RouteRepair = Arc<dyn Fn(&OutboundInterface) -> io::Result<()> + Send + Sync>;

/// A route repair that failed, and when to try it again. Interface events
/// in the meantime don't move the retry.
struct PendingRepair {
    iface: OutboundInterface,
    delay: Duration,
    due: Instant,
}

pub(crate) trait LinkEvents: Send {
    fn next(&mut self) -> impl Future<Output = io::Result<LinkEvent>> + Send;
}

#[cfg(target_os = "macos")]
impl LinkEvents for crate::app::net::link_monitor::RouteSocket {
    async fn next(&mut self) -> io::Result<LinkEvent> {
        loop {
            let event = Self::next(self).await?;
            if !is_tunnel(event.index) {
                return Ok(event);
            }
        }
    }
}

#[cfg(windows)]
impl LinkEvents for crate::app::net::link_monitor::NotifySource {
    async fn next(&mut self) -> io::Result<LinkEvent> {
        loop {
            let event = Self::next(self).await?;
            // Our own TUN adapter, including the routes it installs, never
            // carries outbound traffic.
            if !crate::app::net::is_receiving_tun(event.index) {
                return Ok(event);
            }
        }
    }
}

/// Our TUN and other VPNs' interfaces never carry outbound traffic.
#[cfg(target_os = "macos")]
fn is_tunnel(index: u32) -> bool {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `name` holds IF_NAMESIZE bytes as if_indextoname requires.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    // SAFETY: on success the buffer holds a NUL-terminated name.
    !found.is_null()
        && unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_bytes()
            .starts_with(b"utun")
}

#[derive(Debug, PartialEq)]
pub(crate) enum Outcome {
    Unchanged,
    Repaired,
    Rebound,
}

pub(crate) struct NetworkWatch {
    iface: SharedOutboundInterface,
    /// The process default, published with `iface`.
    process_default: SharedOutboundInterface,
    selection: InterfaceSelection,
    resolver: ThreadSafeDNSResolver,
    repair_route: Option<RouteRepair>,
    pending_repair: Mutex<Option<PendingRepair>>,
    /// Cleared when the watch ends, so a route repair still running on the
    /// blocking pool does nothing after the TUN cleaned up its routes.
    active: Arc<AtomicBool>,
    /// The latest DNS reset, which runs beside the watch.
    dns_reset: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for NetworkWatch {
    fn drop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
    }
}

impl NetworkWatch {
    pub(crate) fn new(
        iface: SharedOutboundInterface,
        selection: InterfaceSelection,
        resolver: ThreadSafeDNSResolver,
        route_all: bool,
    ) -> Self {
        let active = Arc::new(AtomicBool::new(true));
        #[cfg(target_os = "macos")]
        let repair_route = route_all.then(|| {
            let active = active.clone();
            Arc::new(move |iface: &OutboundInterface| {
                super::routes::repair_default_route(iface, &active)
            }) as RouteRepair
        });
        #[cfg(not(target_os = "macos"))]
        let repair_route = {
            let _ = route_all;
            None
        };
        Self {
            iface,
            process_default: DEFAULT_OUTBOUND_INTERFACE.clone(),
            selection,
            resolver,
            repair_route,
            pending_repair: Mutex::new(None),
            active,
            dns_reset: Mutex::new(None),
        }
    }

    /// Repairs the scoped default route for `iface`, or schedules a retry.
    /// `delay` is how long the previous attempt waited, if any.
    async fn repair(&self, iface: OutboundInterface, delay: Option<Duration>) {
        let Some(repair_route) = self.repair_route.clone() else {
            return;
        };
        let target = iface.clone();
        let result =
            tokio::task::spawn_blocking(move || repair_route(&target)).await;
        let failed = match result {
            Ok(Ok(())) => false,
            Ok(Err(e)) => {
                warn!("failed to repair the default route: {e}");
                true
            }
            Err(e) => {
                error!("default route repair panicked: {e}");
                true
            }
        };
        *self.pending_repair.lock().unwrap() = failed.then(|| {
            let delay =
                delay.map_or(REPAIR_RETRY_FIRST, |d| (d * 2).min(REPAIR_RETRY_MAX));
            PendingRepair {
                iface,
                delay,
                due: Instant::now() + delay,
            }
        });
    }

    /// Completes when a failed route repair is due to be retried; never if
    /// there is none.
    async fn retry_due(&self) {
        let due = self.pending_repair.lock().unwrap().as_ref().map(|p| p.due);
        match due {
            Some(due) => sleep_until(due).await,
            None => std::future::pending().await,
        }
    }

    /// Retries the failed route repair, with the interface's current
    /// addresses: they decide which routes it needs.
    async fn retry_repair(&self) {
        let pending = self.pending_repair.lock().unwrap().take();
        let Some(PendingRepair { iface, delay, .. }) = pending else {
            return;
        };
        info!("retrying the default route repair for {}", iface.name);
        match get_interface_by_name(&iface.name) {
            Some(current) => self.repair(current, Some(delay)).await,
            // Without its current addresses, the routes it needs are unknown:
            // try again later.
            None => {
                warn!("{} not found, retrying the route repair later", iface.name);
                let delay = (delay * 2).min(REPAIR_RETRY_MAX);
                *self.pending_repair.lock().unwrap() = Some(PendingRepair {
                    iface,
                    delay,
                    due: Instant::now() + delay,
                });
            }
        }
    }

    /// Waits for the next interface event, retrying a failed route repair
    /// in the meantime.
    async fn next_event(
        &self,
        events: &mut impl LinkEvents,
    ) -> io::Result<LinkEvent> {
        loop {
            tokio::select! {
                event = events.next() => return event,
                () = self.retry_due() => self.retry_repair().await,
            }
        }
    }

    /// Whether `event` concerns the interface outbound traffic uses.
    async fn affects_outbound(&self, event: LinkEvent) -> bool {
        self.iface
            .read()
            .await
            .as_ref()
            .is_none_or(|iface| iface.index == event.index)
    }

    /// Waits for network changes and handles them, until the outbound
    /// interface was replaced.
    pub(crate) async fn until_rebound(
        &self,
        events: &mut impl LinkEvents,
    ) -> io::Result<()> {
        loop {
            let mut affected =
                self.affects_outbound(self.next_event(events).await?).await;
            let limit = Instant::now() + SETTLE_LIMIT;
            let mut quiet = Instant::now() + QUIET;
            loop {
                tokio::select! {
                    event = events.next() => {
                        affected |= self.affects_outbound(event?).await;
                        quiet = Instant::now() + QUIET;
                    }
                    () = sleep_until(quiet.min(limit)) => break,
                    // A retry doesn't restart the quiet period.
                    () = self.retry_due() => self.retry_repair().await,
                }
            }
            if self.refresh(affected).await == Outcome::Rebound {
                return Ok(());
            }
        }
    }

    async fn refresh(&self, affected: bool) -> Outcome {
        let Some(next) = self.selection.resolve() else {
            if affected {
                warn!("no outbound interface available, keeping the current one");
            }
            return Outcome::Unchanged;
        };
        let rebound = !self
            .iface
            .read()
            .await
            .as_ref()
            .is_some_and(|current| current.same_binding(&next));
        if !rebound && !affected {
            return Outcome::Unchanged;
        }

        if rebound {
            info!("network changed, outbound interface is now {next}");
            // Same lock order as publishing at activation: the handle, then
            // the process default.
            let mut iface = self.iface.write().await;
            *iface = Some(next.clone());
            *self.process_default.write().await = Some(next.clone());
            drop(iface);
        } else {
            info!("network changed on outbound interface {}", next.name);
        }

        self.repair(next.clone(), None).await;

        // A DNS client in the middle of reconnecting holds its lock for
        // seconds; that must not hold up the rebind.
        let resolver = self.resolver.clone();
        *self.dns_reset.lock().unwrap() = Some(tokio::spawn(async move {
            resolver.reset_connections().await;
        }));

        if rebound {
            Outcome::Rebound
        } else {
            Outcome::Repaired
        }
    }
}

/// Network change handling for one TUN forwarding task.
pub(crate) struct NetworkWatcher {
    watching: Option<(Source, NetworkWatch)>,
}

#[cfg(target_os = "macos")]
type Source = crate::app::net::link_monitor::RouteSocket;

#[cfg(windows)]
type Source = crate::app::net::link_monitor::NotifySource;

/// No event source on this platform.
#[cfg(not(any(target_os = "macos", windows)))]
pub(crate) enum Source {}

#[cfg(not(any(target_os = "macos", windows)))]
impl LinkEvents for Source {
    async fn next(&mut self) -> io::Result<LinkEvent> {
        match *self {}
    }
}

impl NetworkWatcher {
    pub(crate) fn start(watch: NetworkWatch) -> Self {
        if matches!(watch.selection, InterfaceSelection::Disabled) {
            return Self { watching: None };
        }
        #[cfg(any(target_os = "macos", windows))]
        match Source::open() {
            Ok(source) => {
                return Self {
                    watching: Some((source, watch)),
                };
            }
            Err(e) => warn!("not following network changes: {e}"),
        }
        Self { watching: None }
    }

    /// Completes once the outbound interface was replaced.
    pub(crate) async fn rebound(&mut self) {
        if let Some((source, watch)) = &mut self.watching {
            match watch.until_rebound(source).await {
                Ok(()) => return,
                Err(e) => {
                    error!("stopped following network changes: {e}");
                    self.watching = None;
                }
            }
        }
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{
        sync::{RwLock, mpsc},
        time::sleep,
    };

    use super::*;
    use crate::app::{
        dns::MockClashResolver,
        net::{Interface, OutboundInterface, link_monitor::LinkEventKind},
    };

    struct Channel(mpsc::UnboundedReceiver<LinkEvent>);

    impl LinkEvents for Channel {
        async fn next(&mut self) -> io::Result<LinkEvent> {
            self.0
                .recv()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof.into())
        }
    }

    fn local_interface() -> OutboundInterface {
        use network_interface::NetworkInterfaceConfig;
        network_interface::NetworkInterface::show()
            .unwrap()
            .into_iter()
            .next()
            .expect("an interface")
            .into()
    }

    /// A watch that selects `local` and currently uses `current`.
    fn watch(
        local: &OutboundInterface,
        current: OutboundInterface,
        resets: usize,
    ) -> (NetworkWatch, SharedOutboundInterface) {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_reset_connections()
            .times(resets)
            .return_const(());
        let selection =
            InterfaceSelection::Explicit(Interface::Name(local.name.clone()));
        let iface = Arc::new(RwLock::new(Some(current)));
        let mut watch =
            NetworkWatch::new(iface.clone(), selection, Arc::new(resolver), false);
        // Leave the real process default to the tests that run beside these.
        watch.process_default = Default::default();
        (watch, iface)
    }

    /// Waits for the DNS reset `refresh` started in the background.
    async fn dns_reset_done(watch: &NetworkWatch) {
        let reset = watch.dns_reset.lock().unwrap().take();
        reset.expect("a DNS reset").await.unwrap();
    }

    fn event(index: u32) -> LinkEvent {
        LinkEvent {
            index,
            kind: LinkEventKind::Link,
        }
    }

    #[tokio::test]
    async fn other_interfaces_are_ignored() {
        let local = local_interface();
        let (watch, iface) = watch(&local, local.clone(), 0);
        assert_eq!(watch.refresh(false).await, Outcome::Unchanged);
        assert!(!watch.affects_outbound(event(local.index + 1)).await);
        assert!(iface.read().await.as_ref().unwrap().same_binding(&local));
    }

    #[tokio::test]
    async fn a_flap_on_the_outbound_interface_resets_dns() {
        let local = local_interface();
        let (watch, _) = watch(&local, local.clone(), 1);
        assert!(watch.affects_outbound(event(local.index)).await);
        assert_eq!(watch.refresh(true).await, Outcome::Repaired);
        dns_reset_done(&watch).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_route_repair_is_retried_with_backoff() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let local = local_interface();
        let (mut watch, _) = watch(&local, local.clone(), 1);
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        watch.repair_route = Some(Arc::new(move |_: &OutboundInterface| {
            if counter.fetch_add(1, Ordering::SeqCst) < 2 {
                Err(io::Error::other("route add failed"))
            } else {
                Ok(())
            }
        }));
        let (_tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);

        assert_eq!(watch.refresh(true).await, Outcome::Repaired);
        dns_reset_done(&watch).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        let started = Instant::now();
        let waited = tokio::time::timeout(
            REPAIR_RETRY_FIRST * 3 + QUIET,
            watch.next_event(&mut events),
        )
        .await;
        assert!(waited.is_err(), "no event was sent");
        // Retried after 1s and then 2s, and the second retry succeeded.
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(watch.pending_repair.lock().unwrap().is_none());
        assert!(started.elapsed() >= REPAIR_RETRY_FIRST * 3);
    }

    #[tokio::test(start_paused = true)]
    async fn interface_events_do_not_postpone_a_route_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let local = local_interface();
        let (mut watch, _) = watch(&local, local.clone(), 1);
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        watch.repair_route = Some(Arc::new(move |_: &OutboundInterface| {
            counter.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::other("route add failed"))
        }));
        assert_eq!(watch.refresh(true).await, Outcome::Repaired);
        dns_reset_done(&watch).await;

        // An unrelated event every 400ms, each one handled as it arrives.
        let (tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);
        let sender = tokio::spawn(async move {
            while tx.send(event(u32::MAX)).is_ok() {
                sleep(Duration::from_millis(400)).await;
            }
        });
        // The events keep the watch settling, which must not hold up the
        // retry either.
        let waited = tokio::time::timeout(
            REPAIR_RETRY_FIRST + QUIET / 2,
            watch.until_rebound(&mut events),
        )
        .await;
        sender.abort();
        assert!(waited.is_err(), "still settling");
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "retried after 1s");
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_retry_uses_the_current_addresses() {
        let local = local_interface();
        let (mut watch, _) = watch(&local, local.clone(), 0);
        let (tx, mut seen) = mpsc::unbounded_channel();
        watch.repair_route = Some(Arc::new(move |iface: &OutboundInterface| {
            tx.send(iface.clone()).unwrap();
            Ok(())
        }));
        let stale = OutboundInterface {
            addr_v4: Some("203.0.113.9".parse().unwrap()),
            ..local.clone()
        };
        *watch.pending_repair.lock().unwrap() = Some(PendingRepair {
            iface: stale,
            delay: REPAIR_RETRY_FIRST,
            due: Instant::now(),
        });
        watch.retry_repair().await;
        assert_eq!(seen.recv().await.unwrap().addr_v4, local.addr_v4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_waits_while_the_interface_cannot_be_found() {
        let local = local_interface();
        let (mut watch, _) = watch(&local, local.clone(), 0);
        // Counted rather than panicking: `repair` would turn a panic into
        // another retry.
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = attempts.clone();
        watch.repair_route = Some(Arc::new(move |_: &OutboundInterface| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        let gone = OutboundInterface {
            name: "clash-test-gone0".into(),
            ..local.clone()
        };
        *watch.pending_repair.lock().unwrap() = Some(PendingRepair {
            iface: gone,
            delay: REPAIR_RETRY_FIRST,
            due: Instant::now(),
        });
        watch.retry_repair().await;
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            0,
            "repaired without the current addresses"
        );
        let pending = watch.pending_repair.lock().unwrap();
        let pending = pending.as_ref().expect("still pending");
        assert_eq!(pending.delay, REPAIR_RETRY_FIRST * 2);
    }

    #[test]
    fn ending_the_watch_stops_route_repairs() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        let local = local_interface();
        let (watch, _) = watch(&local, local.clone(), 0);
        let active = watch.active.clone();
        assert!(active.load(Ordering::SeqCst));
        drop(watch);
        assert!(!active.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_binding_replaces_the_interface_after_the_burst() {
        let local = local_interface();
        let stale = OutboundInterface {
            index: local.index + 100,
            ..local.clone()
        };
        let (watch, iface) = watch(&local, stale, 1);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);
        for _ in 0..3 {
            tx.send(event(local.index)).unwrap();
        }
        let started = Instant::now();
        watch.until_rebound(&mut events).await.unwrap();
        dns_reset_done(&watch).await;
        assert!(started.elapsed() >= QUIET);
        assert!(iface.read().await.as_ref().unwrap().same_binding(&local));
        let published = watch.process_default.read().await.clone();
        assert!(published.unwrap().same_binding(&local));
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_is_inspected_within_the_settle_limit() {
        let local = local_interface();
        let stale = OutboundInterface {
            index: local.index + 100,
            ..local.clone()
        };
        let (watch, _) = watch(&local, stale, 1);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);
        let sender = tokio::spawn(async move {
            loop {
                if tx.send(event(1)).is_err() {
                    break;
                }
                sleep(QUIET / 2).await;
            }
        });
        let started = Instant::now();
        watch.until_rebound(&mut events).await.unwrap();
        dns_reset_done(&watch).await;
        assert!(started.elapsed() <= SETTLE_LIMIT + QUIET);
        sender.abort();
    }
}

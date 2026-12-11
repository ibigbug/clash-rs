//! Follows network changes while the TUN forwards traffic.
//!
//! The outbound interface is chosen when the profile loads. After sleep, a
//! new Wi-Fi network or a DHCP change, that choice and established DNS
//! connections can be stale. Interface and default route events are
//! collected until the network has been quiet for a moment, then the
//! interface is chosen again from the current state:
//!
//! - if it now binds differently (another interface or address), it is replaced
//!   and the TUN stack is rebuilt, so new sessions use it;
//! - if the events concerned it, DNS connections are reset;
//! - otherwise nothing happens.
//!
//! Events that may have been lost, because reading them failed, are treated
//! as a change of the outbound interface. While no interface can be chosen,
//! the network is inspected again with backoff, as the event that brings one
//! back may have come before the inspection.
//!
//! Event sources come from `app::net::sys`; macOS, Windows and Linux have
//! them so far. None needs routes of its own to be repaired: sockets bind to
//! the interface (`IP_BOUND_IF`, `IP_UNICAST_IF`, `SO_BINDTODEVICE`) and use
//! the routes the system keeps for it.

use std::{future::Future, io, sync::Mutex, time::Duration};

use tokio::time::{Instant, sleep, sleep_until};
use tracing::{info, warn};

use crate::app::{
    dns::ThreadSafeDNSResolver,
    net::{
        DEFAULT_OUTBOUND_INTERFACE, InterfaceSelection, OutboundInterface,
        SharedOutboundInterface,
        sys::{self, LinkEvent},
    },
};

/// How long the network must stay quiet before it is inspected.
const QUIET: Duration = Duration::from_secs(1);
/// The longest a burst of events can delay the inspection.
const SETTLE_LIMIT: Duration = Duration::from_secs(5);
/// Delays between attempts to open the event source again.
const REOPEN_FIRST: Duration = Duration::from_secs(1);
const REOPEN_MAX: Duration = Duration::from_secs(60);
/// Delays between inspections while no outbound interface is available.
const MISSING_FIRST: Duration = Duration::from_secs(1);
const MISSING_MAX: Duration = Duration::from_secs(30);

pub(crate) trait LinkEvents: Send {
    fn next(&mut self) -> impl Future<Output = io::Result<LinkEvent>> + Send;
}

impl LinkEvents for sys::EventSource {
    async fn next(&mut self) -> io::Result<LinkEvent> {
        sys::EventSource::next(self).await
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Outcome {
    /// No outbound interface is available; the current one is kept.
    Missing,
    Unchanged,
    Reset,
    Rebound,
}

pub(crate) struct NetworkWatch {
    iface: SharedOutboundInterface,
    /// The process default, published with `iface`.
    process_default: SharedOutboundInterface,
    selection: InterfaceSelection,
    resolver: ThreadSafeDNSResolver,
    /// The latest DNS reset, which runs beside the watch.
    dns_reset: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Tests: how many more times no interface is found.
    #[cfg(test)]
    unresolved: std::sync::atomic::AtomicUsize,
}

impl NetworkWatch {
    pub(crate) fn new(
        iface: SharedOutboundInterface,
        selection: InterfaceSelection,
        resolver: ThreadSafeDNSResolver,
    ) -> Self {
        Self {
            iface,
            process_default: DEFAULT_OUTBOUND_INTERFACE.clone(),
            selection,
            resolver,
            dns_reset: Mutex::new(None),
            #[cfg(test)]
            unresolved: Default::default(),
        }
    }

    fn resolve(&self) -> Option<OutboundInterface> {
        #[cfg(test)]
        if self
            .unresolved
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .is_ok()
        {
            return None;
        }
        self.selection.resolve()
    }

    /// Whether `event` concerns the interface outbound traffic uses.
    async fn affects_outbound(&self, event: LinkEvent) -> bool {
        // Index 0: the interface is unknown, e.g. a `route change` request.
        event.index == 0
            || self
                .iface
                .read()
                .await
                .as_ref()
                .is_none_or(|iface| iface.index == event.index)
    }

    /// Waits for network changes and handles them, until the outbound
    /// interface was replaced. With `inspect_now`, the network is inspected
    /// first, as though the outbound interface changed.
    pub(crate) async fn until_rebound(
        &self,
        events: &mut impl LinkEvents,
        inspect_now: bool,
    ) -> io::Result<()> {
        let mut retry = inspect_now.then_some(Duration::ZERO);
        loop {
            let event = match retry {
                Some(delay) => tokio::select! {
                    event = events.next() => Some(event?),
                    () = sleep(delay) => None,
                },
                None => Some(events.next().await?),
            };
            let mut affected = match event {
                Some(event) => self.affects_outbound(event).await,
                None => true,
            };
            if event.is_some() {
                let limit = Instant::now() + SETTLE_LIMIT;
                let mut quiet = Instant::now() + QUIET;
                loop {
                    tokio::select! {
                        event = events.next() => {
                            affected |= self.affects_outbound(event?).await;
                            quiet = Instant::now() + QUIET;
                        }
                        () = sleep_until(quiet.min(limit)) => break,
                    }
                }
            }
            retry = match self.refresh(affected).await {
                Outcome::Rebound => return Ok(()),
                Outcome::Missing if affected => {
                    if retry.is_none_or(|d| d.is_zero()) {
                        warn!(
                            "no outbound interface available, keeping the current \
                             one until there is"
                        );
                    }
                    Some(retry.map_or(MISSING_FIRST, |d| {
                        (d * 2).clamp(MISSING_FIRST, MISSING_MAX)
                    }))
                }
                // Events of other interfaces don't end the wait.
                Outcome::Missing => retry,
                Outcome::Unchanged | Outcome::Reset => None,
            };
        }
    }

    async fn refresh(&self, affected: bool) -> Outcome {
        let Some(next) = self.resolve() else {
            return Outcome::Missing;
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
            *self.process_default.write().await = Some(next);
            drop(iface);
        } else {
            info!("network changed on outbound interface {}", next.name);
        }

        // A DNS client in the middle of reconnecting holds its lock for
        // seconds; that must not hold up the rebind.
        let resolver = self.resolver.clone();
        *self.dns_reset.lock().unwrap() = Some(tokio::spawn(async move {
            resolver.reset_connections().await;
        }));

        if rebound {
            Outcome::Rebound
        } else {
            Outcome::Reset
        }
    }

    /// Follows network changes until the outbound interface was replaced.
    /// When reading events fails, `source` is opened again with `open`, and
    /// the network is inspected as though the outbound interface changed.
    async fn follow<S: LinkEvents>(
        &self,
        source: &mut S,
        open: impl Fn() -> io::Result<S>,
    ) {
        let mut inspect_now = false;
        loop {
            let Err(e) = self.until_rebound(source, inspect_now).await else {
                return;
            };
            warn!("network change events lost: {e}; listening again");
            let mut delay = REOPEN_FIRST;
            *source = loop {
                sleep(delay).await;
                match open() {
                    Ok(source) => break source,
                    Err(e) => {
                        warn!("failed to follow network changes again: {e}");
                        delay = (delay * 2).min(REOPEN_MAX);
                    }
                }
            };
            inspect_now = true;
        }
    }
}

/// Network change handling for one TUN forwarding task.
pub(crate) struct NetworkWatcher {
    watching: Option<(sys::EventSource, NetworkWatch)>,
}

impl NetworkWatcher {
    pub(crate) fn start(watch: NetworkWatch) -> Self {
        if matches!(watch.selection, InterfaceSelection::Disabled) {
            return Self { watching: None };
        }
        match sys::EventSource::open() {
            Ok(source) => Self {
                watching: Some((source, watch)),
            },
            Err(e) => {
                if e.kind() != io::ErrorKind::Unsupported {
                    warn!("not following network changes: {e}");
                }
                Self { watching: None }
            }
        }
    }

    /// Completes once the outbound interface was replaced.
    pub(crate) async fn rebound(&mut self) {
        match &mut self.watching {
            Some((source, watch)) => {
                watch.follow(source, sys::EventSource::open).await
            }
            None => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::{RwLock, mpsc};

    use super::*;
    use crate::app::{
        dns::MockClashResolver,
        net::{Interface, sys::LinkEventKind},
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
            NetworkWatch::new(iface.clone(), selection, Arc::new(resolver));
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

    fn stale(local: &OutboundInterface) -> OutboundInterface {
        OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            index: local.index + 100,
            ..crate::app::net::InterfaceInfo::clone(local)
        })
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
        // Events of an unknown interface may be about it as well.
        assert!(watch.affects_outbound(event(0)).await);
        assert_eq!(watch.refresh(true).await, Outcome::Reset);
        dns_reset_done(&watch).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_binding_replaces_the_interface_after_the_burst() {
        let local = local_interface();
        let (watch, iface) = watch(&local, stale(&local), 1);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);
        for _ in 0..3 {
            tx.send(event(local.index)).unwrap();
        }
        let started = Instant::now();
        watch.until_rebound(&mut events, false).await.unwrap();
        dns_reset_done(&watch).await;
        assert!(started.elapsed() >= QUIET);
        assert!(iface.read().await.as_ref().unwrap().same_binding(&local));
        let published = watch.process_default.read().await.clone();
        assert!(published.unwrap().same_binding(&local));
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_is_inspected_within_the_settle_limit() {
        let local = local_interface();
        let (watch, _) = watch(&local, stale(&local), 1);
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
        watch.until_rebound(&mut events, false).await.unwrap();
        dns_reset_done(&watch).await;
        assert!(started.elapsed() <= SETTLE_LIMIT + QUIET);
        sender.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn lost_events_reopen_the_source_and_inspect_the_network() {
        let local = local_interface();
        let (watch, iface) = watch(&local, stale(&local), 1);
        // The first source fails at once; the second is only opened after
        // one failed attempt.
        let (_, rx) = mpsc::unbounded_channel();
        let mut source = Channel(rx);
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let open = || {
            if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Err(io::Error::other("no route socket"));
            }
            let (tx, rx) = mpsc::unbounded_channel();
            std::mem::forget(tx);
            Ok(Channel(rx))
        };
        let started = Instant::now();
        watch.follow(&mut source, open).await;
        dns_reset_done(&watch).await;
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(started.elapsed() >= REOPEN_FIRST * 3);
        assert!(iface.read().await.as_ref().unwrap().same_binding(&local));
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_interface_is_looked_for_again_without_events() {
        let local = local_interface();
        let (watch, iface) = watch(&local, stale(&local), 1);
        watch
            .unresolved
            .store(3, std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);
        tx.send(event(local.index)).unwrap();
        let started = Instant::now();
        // Found on the third retry, with no further event.
        watch.until_rebound(&mut events, false).await.unwrap();
        dns_reset_done(&watch).await;
        let waited = started.elapsed();
        assert!(waited >= QUIET + MISSING_FIRST * 7, "{waited:?}");
        assert!(waited < QUIET + MISSING_FIRST * 8, "{waited:?}");
        assert!(iface.read().await.as_ref().unwrap().same_binding(&local));
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn other_interfaces_do_not_start_the_search() {
        let local = local_interface();
        let (watch, _) = watch(&local, local.clone(), 0);
        watch
            .unresolved
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut events = Channel(rx);
        tx.send(event(local.index + 1)).unwrap();
        tokio::select! {
            r = watch.until_rebound(&mut events, false) => panic!("{r:?}"),
            () = sleep(MISSING_MAX * 2) => {}
        }
        // Looked for once; a second lookup would have reset DNS.
        assert_eq!(
            watch.unresolved.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn after_reopening_the_watch_goes_on() {
        let local = local_interface();
        let (watch, iface) = watch(&local, local.clone(), 2);
        let (_, rx) = mpsc::unbounded_channel();
        let mut source = Channel(rx);
        let (tx, rx) = mpsc::unbounded_channel();
        let reopened = Mutex::new(Some(Channel(rx)));
        let open = || {
            reopened
                .lock()
                .unwrap()
                .take()
                .ok_or(io::Error::other("opened twice"))
        };
        // Reopened, nothing changed: DNS is reset and the watch keeps
        // following, until the next event finds a new binding.
        let replaced = stale(&local);
        let follow = watch.follow(&mut source, open);
        tokio::pin!(follow);
        tokio::select! {
            () = &mut follow => panic!("nothing was replaced"),
            () = sleep(REOPEN_FIRST * 2) => {}
        }
        dns_reset_done(&watch).await;
        *iface.write().await = Some(replaced);
        tx.send(event(1)).unwrap();
        follow.await;
        dns_reset_done(&watch).await;
        assert!(iface.read().await.as_ref().unwrap().same_binding(&local));
    }
}

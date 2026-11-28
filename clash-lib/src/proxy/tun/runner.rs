//! TUN inbound: moves IP packets between the TUN device and the userspace
//! netstack, and hands the netstack's TCP connections and UDP packets to the
//! dispatcher.
//!
//! ```text
//!            stack_to_tun                    accept_tcp ──► dispatcher
//!   TUN  ◄──────────────────  netstack  ──►
//!        ──────────────────►             ──► handle_inbound_datagram
//!            tun_to_stack
//! ```
//!
//! When any loop ends or the runner is cancelled, the runner drops the other
//! loops, including the UDP forwarding session. Accepted TCP streams run in
//! separate tasks until their own I/O ends. When the outbound interface
//! changes, the netstack is rebuilt over the same device and the TCP streams
//! the old one accepted are closed.
//!
//! A disabled runner does nothing. A stopped runner opens and configures the
//! device before spawning forwarding. Stop signals and joins the task, then
//! cleans up routes. A finished task takes the same path before restart.
//! Forwarding owns named devices. On Unix the runner retains an external fd
//! across stops and shares the device if the next profile names the same fd.

use std::{
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{
    Error,
    app::{
        dispatcher::Dispatcher,
        dns::ThreadSafeDNSResolver,
        net::{InterfaceSelection, OutboundInterface, SharedOutboundInterface},
    },
    config::config::{TunConfig, TunDnsHijack},
    proxy::tun::{
        datagram::handle_inbound_datagram,
        device::open_device,
        network_watch::{NetworkWatch, NetworkWatcher},
        routes,
        stream::handle_inbound_stream,
    },
};

struct ForwardingTask {
    cancel: CancellationToken,
    /// The device was created by this process, so closing it removes it.
    created: bool,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}

enum TunState {
    Disabled,
    Stopped,
    Forwarding(ForwardingTask),
    Stopping(ForwardingTask),
}

impl TunState {
    async fn stop(&mut self, cfg: &TunConfig) {
        *self = match std::mem::replace(self, Self::Stopped) {
            Self::Forwarding(task) => {
                task.cancel.cancel();
                Self::Stopping(task)
            }
            state => state,
        };
        if let Self::Stopping(ForwardingTask { task, created, .. }) = self {
            #[cfg(windows)]
            let created = *created;
            #[cfg(not(windows))]
            let _ = created;
            if let Err(e) = task.await {
                error!("TUN task failed: {e}");
            }
            *self = Self::Stopped;
            // Route commands block, and may hang.
            let cfg = cfg.clone();
            let cleanup = tokio::task::spawn_blocking(move || {
                if let Err(e) = routes::maybe_routes_clean_up(&cfg) {
                    error!("failed to clean up routes: {e}");
                }
                // Wintun removes the adapter in the background. Opening the
                // same name before it is gone would reuse the dying adapter.
                #[cfg(windows)]
                if created {
                    super::device::wait_until_removed(&cfg);
                }
            });
            if let Err(e) = cleanup.await {
                error!("failed to clean up routes: {e}");
            }
        }
    }
}

pub struct TunRunner {
    cfg: TunConfig,
    default_interface: SharedOutboundInterface,
    selection: InterfaceSelection,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    state: tokio::sync::Mutex<TunState>,
    #[cfg(unix)]
    retained_fd: std::sync::OnceLock<Arc<tun_rs::AsyncDevice>>,
}

impl TunRunner {
    pub fn new(
        cfg: TunConfig,
        default_interface: SharedOutboundInterface,
        selection: InterfaceSelection,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
    ) -> Self {
        let state = if cfg.enable {
            TunState::Stopped
        } else {
            TunState::Disabled
        };
        Self {
            cfg,
            default_interface,
            selection,
            dispatcher,
            resolver,
            state: tokio::sync::Mutex::new(state),
            #[cfg(unix)]
            retained_fd: Default::default(),
        }
    }

    pub(crate) async fn start(&self) -> Result<(), Error> {
        self.start_after(None).await
    }

    async fn start_after(
        &self,
        _previous: Option<&SuspendedTun<'_>>,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().await;
        match &*state {
            TunState::Disabled => return Ok(()),
            TunState::Forwarding(task) if !task.task.is_finished() => {
                return Ok(());
            }
            TunState::Forwarding(_) | TunState::Stopping(_) => {
                state.stop(&self.cfg).await;
            }
            TunState::Stopped => {}
        }
        let (device, created) = open_device(
            &self.cfg,
            #[cfg(unix)]
            &self.retained_fd,
            #[cfg(unix)]
            _previous.and_then(|previous| previous.0.retained_fd.get()),
        )
        .await
        .inspect_err(log_init_error)?;
        if let Some(requested) = self.cfg.stack {
            info!(
                "tun.stack={requested:?}: using ClashRS native Rust stack (smoltcp)"
            );
        }
        // The filters live in a dynamic WFP session: dropping it, or the
        // process, removes them.
        #[cfg(windows)]
        let policy = if self.cfg.strict_route {
            Some(super::strict_route::Policy::install(
                device.if_index()?,
                &self.cfg,
            )?)
        } else {
            None
        };
        let cancel = CancellationToken::new();
        let network = NetworkWatcher::start(NetworkWatch::new(
            self.default_interface.clone(),
            self.selection.clone(),
            self.resolver.clone(),
        ));
        // A device handed over as a file descriptor may not tell.
        let receiving_tun = device
            .if_index()
            .inspect_err(|e| warn!("cannot tell the TUN's interface index: {e}"))
            .ok()
            .map(crate::app::net::ReceivingTun::register);
        let runner = run(
            device,
            self.cfg.clone(),
            self.default_interface.clone(),
            network,
            self.dispatcher.clone(),
            self.resolver.clone(),
            cancel.clone(),
        );
        let runner = async move {
            #[cfg(windows)]
            let _policy = policy;
            let _receiving_tun = receiving_tun;
            runner.await
        };
        let task = tokio::spawn(runner);
        *state = TunState::Forwarding(ForwardingTask {
            cancel,
            created,
            task,
        });
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        self.state.lock().await.stop(&self.cfg).await;
    }
}

/// The previous TUN normally keeps forwarding through bootstrap. Disabling TUN
/// on Windows releases Wintun before DNS bootstrap. A failed activation stops
/// the replacement before restoring the previous runner.
pub(crate) enum TunReload<'a> {
    Pending(&'a TunRunner),
    Suspended(SuspendedTun<'a>),
}

impl<'a> TunReload<'a> {
    pub(crate) async fn before_bootstrap(
        previous: &'a TunRunner,
        enable_tun: bool,
    ) -> Self {
        if cfg!(windows) && !enable_tun {
            previous.stop().await;
            Self::Suspended(SuspendedTun(previous))
        } else {
            Self::Pending(previous)
        }
    }

    pub(crate) async fn bootstrap_failed(self) {
        if let Self::Suspended(previous) = self {
            previous.restore().await;
        }
    }

    pub(crate) async fn suspend(self) -> SuspendedTun<'a> {
        match self {
            Self::Pending(previous) => {
                previous.stop().await;
                SuspendedTun(previous)
            }
            Self::Suspended(previous) => previous,
        }
    }
}

pub(crate) struct SuspendedTun<'a>(&'a TunRunner);

impl SuspendedTun<'_> {
    pub(crate) async fn start_replacement(
        &self,
        next: &TunRunner,
    ) -> Result<(), Error> {
        next.start_after(Some(self)).await
    }

    pub(crate) async fn activation_failed(self, next: &TunRunner) {
        next.stop().await;
        self.restore().await;
    }

    async fn restore(self) {
        if let Err(e) = self.0.start().await {
            error!("failed to restore previous TUN: {e}");
        }
    }
}

async fn run(
    device: Arc<tun_rs::AsyncDevice>,
    cfg: TunConfig,
    default_interface: SharedOutboundInterface,
    mut network: NetworkWatcher,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    cancellation_token: CancellationToken,
) -> Result<(), Error> {
    #[cfg(windows)]
    let closing_device = device.clone();

    // The stack is rebuilt over the same device when the outbound interface
    // changes, so sessions started afterwards bind to the new one. TCP
    // sessions accepted by the old stack end with it.
    let res = loop {
        let iface = default_interface.read().await.clone();
        let generation = CancellationToken::new();
        let (stack, tcp_listener, udp_socket) = watfaq_netstack::NetStack::new();
        let framed = tun_rs::async_framed::DeviceFramed::new(
            device.clone(),
            tun_rs::async_framed::BytesCodec::new(),
        );
        let (tun_sink, tun_stream) = StreamExt::split::<Bytes>(framed);
        let (stack_sink, stack_stream) = stack.split();

        let res = tokio::select! {
            e = stack_to_tun(stack_stream, tun_sink) => Some(Err(e)),
            e = tun_to_stack(tun_stream, stack_sink) => Some(Err(e)),
            e = accept_tcp(
                tcp_listener,
                dispatcher.clone(),
                iface.clone(),
                cfg.so_mark,
                &resolver,
                &cfg.dns_interception,
                &generation,
            ) => Some(Err(e)),
            () = handle_inbound_datagram(
                udp_socket,
                dispatcher.clone(),
                resolver.clone(),
                iface,
                cfg.so_mark,
                cfg.dns_interception.clone(),
            ) => Some(Err(stopped("UDP handler"))),
            () = network.rebound() => None,
            () = cancellation_token.cancelled() => {
                info!("tun stop signal received");
                Some(Ok(()))
            }
        };
        match res {
            Some(res) => break res,
            None => {
                info!("restarting the TUN stack for the new outbound interface");
                generation.cancel();
            }
        }
    };

    #[cfg(windows)]
    if let Err(e) = super::device::close_device(&closing_device).await {
        error!("failed to close TUN device: {e}");
    }

    match &res {
        Ok(()) => info!("tun runner exited"),
        Err(e) => error!("tun runner error: {}", e),
    }
    res
}

fn log_init_error(e: &Error) {
    match e {
        Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => error!(
            "tun initialization failed: permission denied. Please make sure the \
             program has the necessary permissions to create and manage TUN \
             interfaces."
        ),
        Error::Io(e) => error!("tun initialization I/O error: {}", e),
        e => error!("tun initialization error: {}", e),
    }
}

fn stopped(what: &str) -> Error {
    Error::Operation(format!("tun stopped unexpectedly: {what} ended"))
}

/// netstack -> TUN. Runs until the stack or the device fails.
///
/// Packets already queued are written as one batch: each is handed to the
/// sink once it is ready, then the batch is flushed once. With TUN offload
/// (Linux) the flush coalesces segments of the same flow into one write, so
/// the receiving app is woken once per batch instead of once per packet;
/// otherwise it is the same packets written back to back.
async fn stack_to_tun(
    from_stack: impl Stream<Item = std::io::Result<watfaq_netstack::Packet>> + Unpin,
    mut to_tun: impl Sink<Bytes, Error = std::io::Error> + Unpin,
) -> Error {
    /// Matches tun-rs's offload batch size, so a batch never forces a flush
    /// part-way through.
    const BATCH: usize = 128;

    let mut batches = from_stack.ready_chunks(BATCH);
    while let Some(batch) = batches.next().await {
        let mut stack_err = None;
        let mut res = Ok(());
        for pkt in batch {
            let pkt = match pkt {
                Ok(pkt) => pkt.into_bytes(),
                Err(e) => {
                    stack_err = Some(e);
                    break;
                }
            };
            // Nothing to write; with offload an empty packet would make the
            // coalescing step fail the whole flush.
            if pkt.is_empty() {
                continue;
            }
            // Take the packet only once the sink is ready, so a backpressure
            // error while it drains an earlier packet never costs this one.
            res = retry_on_backpressure(&mut to_tun, |s, cx| s.poll_ready_unpin(cx))
                .await
                .and_then(|()| to_tun.start_send_unpin(pkt));
            if res.is_err() {
                break;
            }
        }
        // Flush even after a stack error, so the packets already taken are
        // written; keep going past backpressure so none is left parked in
        // the sink waiting for the next batch.
        if res.is_ok() {
            res = retry_on_backpressure(&mut to_tun, |s, cx| s.poll_flush_unpin(cx))
                .await;
        }
        if let Err(e) = res {
            error!("failed to send pkt to tun: {}", e);
            break;
        }
        if let Some(e) = stack_err {
            error!("tun stack error: {}", e);
            break;
        }
    }
    stopped("netstack -> tun")
}

/// TUN -> netstack. Runs until the device or the stack fails.
async fn tun_to_stack(
    mut from_tun: impl Stream<Item = std::io::Result<bytes::BytesMut>> + Unpin,
    mut to_stack: impl Sink<watfaq_netstack::Packet, Error = std::io::Error> + Unpin,
) -> Error {
    /// With offload a single read can fail on its own (a malformed or
    /// oversized packet tun-rs cannot split); the next read starts clean, so
    /// skip it. Only a run of failures means the device itself is gone.
    const MAX_CONSECUTIVE_READ_ERRORS: u32 = 64;

    let mut read_errors = 0;
    while let Some(pkt) = from_tun.next().await {
        let pkt = match pkt {
            Ok(pkt) => {
                read_errors = 0;
                pkt
            }
            Err(e) => {
                read_errors += 1;
                if read_errors >= MAX_CONSECUTIVE_READ_ERRORS {
                    error!("tun stream error: {}", e);
                    break;
                }
                warn!("tun read failed, skipping packet: {}", e);
                continue;
            }
        };
        if let Err(e) = to_stack.send(watfaq_netstack::Packet::new(pkt)).await {
            error!("failed to send pkt to stack: {}", e);
            break;
        }
    }
    stopped("tun -> netstack")
}

/// Resolves matched DNS connections and dispatches the remaining streams.
async fn accept_tcp(
    mut listener: watfaq_netstack::TcpListener,
    dispatcher: Arc<Dispatcher>,
    default_interface: Option<OutboundInterface>,
    so_mark: Option<crate::app::net::SocketMark>,
    resolver: &ThreadSafeDNSResolver,
    dns_hijack: &TunDnsHijack,
    generation: &CancellationToken,
) -> Error {
    let mut dns_sessions = futures::stream::FuturesUnordered::new();
    loop {
        let stream = tokio::select! {
            next = listener.next() => match next {
                Some(stream) => stream,
                None => return stopped("TCP listener"),
            },
            _ = dns_sessions.next(), if !dns_sessions.is_empty() => continue,
        };
        debug!(
            "new tun TCP connection: {} -> {}",
            stream.local_addr(),
            stream.remote_addr()
        );
        if dns_hijack.matches(stream.remote_addr(), crate::session::Network::Tcp) {
            if dns_sessions.len() < super::dns::MAX_TCP_SESSIONS {
                dns_sessions.push(async move {
                    if let Err(e) = super::dns::serve_tcp(stream, resolver).await {
                        debug!("TUN TCP DNS session ended: {e}");
                    }
                });
            }
            continue;
        }
        let session = handle_inbound_stream(
            stream,
            dispatcher.clone(),
            default_interface.clone(),
            so_mark,
        );
        let generation = generation.clone();
        tokio::spawn(async move {
            // The stack that accepted the stream is gone once its generation
            // ends, so the stream could never make progress again.
            tokio::select! {
                () = session => {}
                () = generation.cancelled() => {}
            }
        });
    }
}

/// Drive a sink operation (readiness or flush) past TUN backpressure.
///
/// Only the Windows drivers (Wintun, TAP) report it: a write that found the
/// send buffer full for too long returns TimedOut after the device gave up on
/// (dropped) that packet and moved on, so every retry makes progress and the
/// loop ends once the buffered packets are drained. On Unix the async fd turns
/// a full buffer into `Pending` and this is a plain poll.
async fn retry_on_backpressure<S>(
    sink: &mut S,
    mut op: impl FnMut(&mut S, &mut Context<'_>) -> Poll<std::io::Result<()>>,
) -> std::io::Result<()> {
    loop {
        match std::future::poll_fn(|cx| op(&mut *sink, cx)).await {
            Err(e) if is_tun_backpressure(&e) => {
                warn!("tun send buffer full, dropping packet: {}", e);
            }
            res => return res,
        }
    }
}

/// TimedOut/WouldBlock from a TUN write mean the driver's send buffer stayed
/// full: the packet was dropped, the device is fine.
fn is_tun_backpressure(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
async fn invalid_tun_runner() -> TunRunner {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let mut cfg =
        crate::Config::Str("tun: {enable: false, device: 'invalid://test'}".into())
            .try_parse()
            .unwrap();
    // Exercise activation after profile validation has completed.
    cfg.tun.enable = true;
    crate::create_components(cwd.path().into(), "cache.db", cfg, None)
        .await
        .unwrap()
        .tun_runner
}

#[cfg(test)]
#[tokio::test]
async fn finished_tun_task_is_reopened() {
    let runner = invalid_tun_runner().await;
    let task = tokio::spawn(async { Ok(()) });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    *runner.state.lock().await = TunState::Forwarding(ForwardingTask {
        cancel: CancellationToken::new(),
        created: false,
        task,
    });
    assert!(
        runner.start().await.is_err(),
        "must attempt to open the configured device"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}

#[cfg(test)]
#[tokio::test]
async fn interrupted_tun_stop_is_completed_before_reopening() {
    let runner = invalid_tun_runner().await;
    let cancel = CancellationToken::new();
    let (release, wait_for_release) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async {
        wait_for_release.await.unwrap();
        Ok(())
    });
    *runner.state.lock().await = TunState::Forwarding(ForwardingTask {
        cancel: cancel.clone(),
        created: false,
        task,
    });

    {
        let mut stop = std::pin::pin!(runner.stop());
        assert!(futures::poll!(&mut stop).is_pending());
    }
    assert!(cancel.is_cancelled());
    assert!(matches!(*runner.state.lock().await, TunState::Stopping(_)));

    let mut restart = std::pin::pin!(runner.start());
    assert!(futures::poll!(&mut restart).is_pending());
    release.send(()).unwrap();
    assert!(
        restart.await.is_err(),
        "must reopen the device after joining"
    );
    assert!(matches!(*runner.state.lock().await, TunState::Stopped));
}

#[cfg(all(target_os = "linux", test))]
#[tokio::test]
#[ignore = "requires a disposable Linux network namespace with /dev/net/tun"]
async fn external_fd_survives_runner_restart() {
    use std::os::fd::IntoRawFd;
    crate::setup_default_crypto_provider();
    let fd = tun_rs::DeviceBuilder::new()
        .name("reloadfd0")
        .build_sync()
        .unwrap()
        .into_raw_fd();
    let present = || {
        std::fs::read_to_string("/proc/self/net/dev")
            .unwrap()
            .lines()
            .any(|line| line.trim_start().starts_with("reloadfd0:"))
    };
    assert!(present());
    let cwd = tempfile::tempdir().unwrap();
    let make_runner = async || {
        let cfg = crate::Config::Str(format!(
            "tun: {{enable: true, device: 'fd://{fd}'}}"
        ))
        .try_parse()
        .unwrap();
        crate::create_components(cwd.path().into(), "cache.db", cfg, None)
            .await
            .unwrap()
            .tun_runner
    };
    let runner = make_runner().await;
    runner.start().await.unwrap();
    runner.stop().await;
    assert!(present(), "runner dropped the external TUN before restart");
    runner.start().await.unwrap();
    let next = make_runner().await;
    let reload = TunReload::before_bootstrap(&runner, true).await;
    let previous = reload.suspend().await;
    previous.start_replacement(&next).await.unwrap();
    assert!(Arc::ptr_eq(
        runner.retained_fd.get().unwrap(),
        next.retained_fd.get().unwrap(),
    ));
    drop(runner);
    assert!(present());
    next.stop().await;
    drop(next);
    assert!(!present());
}

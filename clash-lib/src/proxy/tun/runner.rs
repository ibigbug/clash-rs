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
//! Ending any loop cancels UDP forwarding and intercepted DNS exchanges.
//! Dispatched TCP streams finish independently.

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
        dispatcher::Dispatcher, dns::ThreadSafeDNSResolver, net::OutboundInterface,
    },
    config::config::TunConfig,
    proxy::tun::{
        datagram::handle_inbound_datagram, device::open_device, routes,
        stream::handle_inbound_stream,
    },
};

struct RunningTun {
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}

pub struct TunRunner {
    cfg: TunConfig,
    default_interface: Option<OutboundInterface>,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    running: tokio::sync::Mutex<Option<RunningTun>>,
    #[cfg(unix)]
    retained_fd: std::sync::OnceLock<Arc<tun_rs::AsyncDevice>>,
}

impl TunRunner {
    pub fn new(
        cfg: TunConfig,
        default_interface: Option<OutboundInterface>,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
    ) -> Result<TunRunner, Error> {
        Ok(Self {
            cfg,
            default_interface,
            dispatcher,
            resolver,
            running: Default::default(),
            #[cfg(unix)]
            retained_fd: Default::default(),
        })
    }

    pub(crate) async fn start(&self) -> Result<(), Error> {
        self.start_after(None).await
    }

    pub(crate) async fn start_after(
        &self,
        _previous: Option<&Self>,
    ) -> Result<(), Error> {
        if !self.cfg.enable {
            return Ok(());
        }
        let mut running = self.running.lock().await;
        if let Some(task) = running.as_ref() {
            if !task.task.is_finished() {
                return Ok(());
            }
            self.stop_running(&mut running).await;
        }
        let device = open_device(
            &self.cfg,
            #[cfg(unix)]
            &self.retained_fd,
            #[cfg(unix)]
            _previous.and_then(|runner| runner.retained_fd.get()),
        )
        .await
        .inspect_err(log_init_error)?;
        if let Some(requested) = self.cfg.stack {
            info!(
                "tun.stack={requested:?}: using ClashRS native Rust stack (smoltcp)"
            );
        }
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
        let runner = run(
            device,
            self.cfg.clone(),
            self.default_interface.clone(),
            self.dispatcher.clone(),
            self.resolver.clone(),
            cancel.clone(),
        );
        #[cfg(windows)]
        let runner = async move {
            let _policy = policy;
            runner.await
        };
        let task = tokio::spawn(runner);
        *running = Some(RunningTun { cancel, task });
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        self.stop_running(&mut *self.running.lock().await).await;
    }

    async fn stop_running(&self, running: &mut Option<RunningTun>) {
        if let Some(RunningTun { cancel, task }) = running.take() {
            cancel.cancel();
            let _ = task.await;
            if let Err(e) = routes::maybe_routes_clean_up(&self.cfg) {
                error!("failed to clean up routes: {e}");
            }
        }
    }
}

async fn run(
    device: Arc<tun_rs::AsyncDevice>,
    cfg: TunConfig,
    default_interface: Option<OutboundInterface>,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    cancellation_token: CancellationToken,
) -> Result<(), Error> {
    let (stack, tcp_listener, udp_socket) = watfaq_netstack::NetStack::new();

    let framed = tun_rs::async_framed::DeviceFramed::new(
        device,
        tun_rs::async_framed::BytesCodec::new(),
    );
    let (tun_sink, tun_stream) = StreamExt::split::<Bytes>(framed);
    let (stack_sink, stack_stream) = stack.split();

    let res = tokio::select! {
        e = stack_to_tun(stack_stream, tun_sink) => Err(e),
        e = tun_to_stack(tun_stream, stack_sink) => Err(e),
        e = accept_tcp(
            tcp_listener,
            dispatcher.clone(),
            default_interface.clone(),
            cfg.so_mark,
            resolver.clone(),
            cfg.dns_hijack.clone(),
        ) => Err(e),
        () = handle_inbound_datagram(
            udp_socket,
            dispatcher,
            resolver,
            default_interface,
            cfg.so_mark,
            cfg.dns_hijack,
        ) => Err(stopped("UDP handler")),
        () = cancellation_token.cancelled() => {
            info!("tun stop signal received");
            Ok(())
        }
    };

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

/// Hands every TCP connection the netstack accepts to the dispatcher.
async fn accept_tcp(
    mut listener: watfaq_netstack::TcpListener,
    dispatcher: Arc<Dispatcher>,
    default_interface: Option<OutboundInterface>,
    so_mark: Option<crate::app::net::SocketMark>,
    resolver: ThreadSafeDNSResolver,
    dns_hijack: crate::config::config::TunDnsHijack,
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
        if dns_hijack.matches(stream.remote_addr(), true) {
            let resolver = resolver.clone();
            dns_sessions.push(async move {
                if let Err(e) = super::dns::serve_tcp(stream, &resolver).await {
                    debug!("TUN TCP DNS session ended: {e}");
                }
            });
            continue;
        }
        tokio::spawn(handle_inbound_stream(
            stream,
            dispatcher.clone(),
            default_interface.clone(),
            so_mark,
        ));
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
#[tokio::test]
async fn finished_tun_task_is_reopened() {
    crate::setup_default_crypto_provider();
    let cwd = tempfile::tempdir().unwrap();
    let mut cfg =
        crate::Config::Str("tun: {enable: false, device: 'invalid://test'}".into())
            .try_parse()
            .unwrap();
    // Exercise activation after profile validation has completed.
    cfg.tun.enable = true;
    let components =
        crate::create_components(cwd.path().into(), "cache.db", cfg, None)
            .await
            .unwrap();
    let runner = components.tun_runner;
    let task = tokio::spawn(async { Ok(()) });
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    *runner.running.lock().await = Some(RunningTun {
        cancel: CancellationToken::new(),
        task,
    });
    assert!(
        runner.start().await.is_err(),
        "must attempt to open the configured device"
    );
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
    runner.stop().await;
    let next = make_runner().await;
    next.start_after(Some(&runner)).await.unwrap();
    drop(runner);
    assert!(present());
    next.stop().await;
    drop(next);
    assert!(!present());
}

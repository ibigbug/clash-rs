//! Wasmtime host for outbound plugins.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        Arc, LazyLock, Once,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
};
use tokio_util::sync::{
    CancellationToken, DropGuard, WaitForCancellationFutureOwned,
};
use tracing::{debug, error, info, trace, warn};
use wasmtime::{
    Config, Engine, ResourceLimiter, Store, UpdateDeadline,
    component::{
        Accessor, Component, HasData, Linker, Resource, ResourceTable, StreamReader,
    },
};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use super::io::{PacketConsumer, PacketProducer, ReadProducer, WriteConsumer};
use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, SocketMark},
    },
    proxy::{
        AnyStream,
        datagram::{UdpPacket, is_sink_closed},
        transport::{TlsClient, Transport},
        utils::RemoteConnector,
    },
    session::SocksAddr,
};

mod bindings {
    wasmtime::component::bindgen!({
        path: "src/proxy/plugin/wit",
        world: "plugin",
        imports: {
            "oxi-proxy:plugin/host.log": trappable,
            default: async | store | trappable,
        },
        exports: { default: async | store },
        with: {
            "oxi-proxy:plugin/host.dialer": super::DialerCtx,
        },
    });
}

use bindings::{
    Plugin, PluginPre,
    exports::oxi_proxy::plugin::outbound::{Address, Packet},
    oxi_proxy::plugin::{host, types::TlsOptions},
};

static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    config.epoch_interruption(true);
    Engine::new(&config).expect("valid wasmtime config")
});

/// Linear memory one plugin instance may use.
pub(super) const MEMORY_LIMIT: usize = 512 << 20;
/// Resources (dialers, streams) one plugin instance may hold.
const TABLE_LIMIT: usize = 64 * 1024;
/// How often running guest code yields to other tasks.
const EPOCH_TICK: Duration = Duration::from_millis(10);
/// Largest UDP payload a plugin may pass to the host.
const MAX_PACKET: usize = 65535;
/// Longest host name a plugin may pass to the host.
const MAX_HOST: usize = 255;
/// Longest message a plugin may log, in bytes.
const MAX_LOG: usize = 4096;
/// Ticks of guest code running with no open connection before the instance
/// is stopped.
const ORPHAN_TICKS: u32 = 100;

/// Caps the linear memory of all of an instance's memories together.
#[derive(Default)]
pub(super) struct MemoryBudget {
    used: usize,
    /// Last approved growth, returned if wasmtime then fails it.
    pending: Option<(usize, usize)>,
}

impl ResourceLimiter for MemoryBudget {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.pending = None;
        let total = self.used - current + desired;
        if total > MEMORY_LIMIT || maximum.is_some_and(|m| desired > m) {
            return Ok(false);
        }
        self.used = total;
        self.pending = Some((current, desired));
        Ok(true)
    }

    fn memory_grow_failed(
        &mut self,
        error: wasmtime::Error,
    ) -> wasmtime::Result<()> {
        if let Some((current, desired)) = self.pending.take() {
            self.used = self.used - desired + current;
        }
        tracing::debug!("plugin memory growth failed: {error:?}");
        Ok(())
    }

    fn table_growing(
        &mut self,
        _current: usize,
        _desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(true)
    }
}

/// Connections an instance has open, and whether it has finished starting.
#[derive(Default)]
struct Usage {
    open: AtomicUsize,
    serving: AtomicBool,
}

/// Counts one open connection while it lives.
struct OpenConn(Arc<Usage>);

impl OpenConn {
    fn new(usage: &Arc<Usage>) -> Self {
        usage.open.fetch_add(1, Ordering::Relaxed);
        Self(usage.clone())
    }
}

impl Drop for OpenConn {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for OpenConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenConn")
    }
}

fn start_epoch_ticker() {
    static TICKER: Once = Once::new();
    TICKER.call_once(|| {
        std::thread::Builder::new()
            .name("plugin-epoch".into())
            .spawn(|| {
                loop {
                    std::thread::sleep(EPOCH_TICK);
                    ENGINE.increment_epoch();
                }
            })
            .expect("spawn plugin epoch thread");
    });
}

/// A compiled plugin component, shared by every proxy that uses it.
pub struct LoadedPlugin {
    name: String,
    pre: PluginPre<State>,
}

impl LoadedPlugin {
    pub fn load(name: &str, path: &Path) -> anyhow::Result<Self> {
        let component = Component::from_file(&ENGINE, path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let mut linker = Linker::new(&ENGINE);
        // Rust std targets WASI 0.2, componentize-py 0.3.
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        wasmtime_wasi::p3::add_to_linker(&mut linker)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        host::add_to_linker::<_, PluginHost>(&mut linker, |s| s)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        // Checks imports and exports now, without running guest code.
        let pre = linker
            .instantiate_pre(&component)
            .and_then(PluginPre::new)
            .map_err(|e| {
                anyhow::anyhow!("not an oxi-proxy:plugin component: {e:#}")
            })?;
        Ok(Self {
            name: name.to_owned(),
            pre,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

pub struct State {
    table: ResourceTable,
    wasi: WasiCtx,
    limits: MemoryBudget,
    usage: Arc<Usage>,
    orphan_ticks: u32,
    plugin: String,
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

struct PluginHost;

impl HasData for PluginHost {
    type Data<'a> = &'a mut State;
}

pub struct DialerCtx(Arc<DialerInner>);

pub struct DialerInner {
    pub connector: Arc<dyn RemoteConnector>,
    pub resolver: ThreadSafeDNSResolver,
    pub iface: Option<OutboundInterface>,
    pub so_mark: Option<SocketMark>,
    /// Set when `dialer-proxy` is configured: lookups must not go direct.
    pub via_proxy: bool,
    /// Cancelled when the app side of the connection goes away; reads the
    /// host does for the connection then end.
    pub closed: CancellationToken,
}

fn check_host(host: &str) -> Result<(), String> {
    if host.len() > MAX_HOST {
        return Err(format!("host name longer than {MAX_HOST} bytes"));
    }
    Ok(())
}

/// Reads `R` until the connection closes, then reports end of stream.
struct UntilClosed<R> {
    inner: R,
    closed: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<R> UntilClosed<R> {
    fn new(inner: R, closed: &CancellationToken) -> Self {
        Self {
            inner,
            closed: Box::pin(closed.clone().cancelled_owned()),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for UntilClosed<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn to_socks_addr(addr: &Address) -> SocksAddr {
    match addr.host.parse::<IpAddr>() {
        Ok(ip) => SocksAddr::Ip(SocketAddr::new(ip, addr.port)),
        Err(_) => SocksAddr::Domain(addr.host.clone(), addr.port),
    }
}

fn to_address(addr: &SocksAddr) -> Address {
    match addr {
        SocksAddr::Ip(a) => Address {
            host: a.ip().to_string(),
            port: a.port(),
        },
        SocksAddr::Domain(h, p) => Address {
            host: h.clone(),
            port: *p,
        },
    }
}

fn packet_ok(p: &Packet) -> bool {
    let ok = p.data.len() <= MAX_PACKET && p.addr.host.len() <= MAX_HOST;
    if !ok {
        trace!("dropping oversized plugin packet");
    }
    ok
}

// `addr` is the destination on the way out and the source on the way back.
fn outgoing(p: Packet) -> Option<UdpPacket> {
    packet_ok(&p).then(|| {
        UdpPacket::new(p.data, SocksAddr::any_ipv4(), to_socks_addr(&p.addr))
    })
}

fn incoming(p: Packet) -> Option<UdpPacket> {
    packet_ok(&p).then(|| {
        UdpPacket::new(p.data, to_socks_addr(&p.addr), SocksAddr::any_ipv4())
    })
}

fn to_destination(p: UdpPacket) -> Packet {
    Packet {
        addr: to_address(&p.dst_addr),
        data: p.data,
    }
}

fn from_source(p: UdpPacket) -> Packet {
    Packet {
        addr: to_address(&p.src_addr),
        data: p.data,
    }
}

fn dialer_of<T>(
    accessor: &Accessor<T, PluginHost>,
    dialer: &Resource<DialerCtx>,
) -> wasmtime::Result<Arc<DialerInner>> {
    accessor.with(|mut a| Ok(a.get().table.get(dialer)?.0.clone()))
}

// Pipes the guest's `tx` into `stream` and returns a guest stream of what
// `stream` receives.
fn bridge<T: Send + 'static>(
    accessor: &Accessor<T, impl HasData>,
    d: &DialerInner,
    stream: Result<AnyStream, String>,
    tx: StreamReader<u8>,
) -> wasmtime::Result<Result<StreamReader<u8>, String>> {
    let mut tx = tx;
    accessor.with(|mut a| match stream {
        Ok(stream) => {
            let (r, w) = tokio::io::split(stream);
            tx.pipe(&mut a, WriteConsumer::new(w, d.closed.clone()))?;
            let r = UntilClosed::new(r, &d.closed);
            Ok(Ok(StreamReader::new(&mut a, ReadProducer::new(r))?))
        }
        Err(e) => {
            tx.close(&mut a)?;
            Ok(Err(e))
        }
    })
}

impl host::Host for State {
    fn log(
        &mut self,
        level: host::LogLevel,
        message: String,
    ) -> wasmtime::Result<()> {
        let plugin = &self.plugin;
        let mut message = message;
        if message.len() > MAX_LOG {
            let mut end = MAX_LOG;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
            message.push('…');
        }
        match level {
            host::LogLevel::Trace => trace!(plugin, "{message}"),
            host::LogLevel::Debug => debug!(plugin, "{message}"),
            host::LogLevel::Info => info!(plugin, "{message}"),
            host::LogLevel::Warn => warn!(plugin, "{message}"),
            host::LogLevel::Error => error!(plugin, "{message}"),
        }
        Ok(())
    }
}

impl host::HostDialer for State {}

impl<T: Send> host::HostDialerWithStore<T> for PluginHost {
    async fn drop(
        accessor: &Accessor<T, Self>,
        rep: Resource<DialerCtx>,
    ) -> wasmtime::Result<()> {
        accessor.with(|mut a| a.get().table.delete(rep))?;
        Ok(())
    }

    async fn connect_tcp(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        addr: Address,
        tx: StreamReader<u8>,
    ) -> wasmtime::Result<Result<StreamReader<u8>, String>> {
        // Closes `tx` if the guest cancels this call.
        let tx = tx.guard(accessor);
        let d = dialer_of(accessor, &self_)?;
        let stream = match check_host(&addr.host) {
            Ok(()) => d
                .connector
                .connect_stream(
                    d.resolver.clone(),
                    &addr.host,
                    addr.port,
                    d.iface.as_ref(),
                    d.so_mark,
                )
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        bridge(accessor, &d, stream, tx.into())
    }

    async fn connect_tls(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        addr: Address,
        tls: TlsOptions,
        tx: StreamReader<u8>,
    ) -> wasmtime::Result<Result<StreamReader<u8>, String>> {
        let tx = tx.guard(accessor);
        let d = dialer_of(accessor, &self_)?;
        let stream = async {
            check_host(&addr.host).map_err(std::io::Error::other)?;
            // rustls requires 1..=255 bytes per protocol and 65535 in all.
            if tls.alpn.iter().any(|p| p.is_empty() || p.len() > 255)
                || tls.alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 65535
            {
                return Err(std::io::Error::other("invalid ALPN protocol list"));
            }
            let client = TlsClient::new(
                tls.skip_cert_verify,
                tls.sni.unwrap_or_else(|| addr.host.clone()),
                (!tls.alpn.is_empty()).then_some(tls.alpn),
                None,
                None,
                None,
            )?;
            let s = d
                .connector
                .connect_stream(
                    d.resolver.clone(),
                    &addr.host,
                    addr.port,
                    d.iface.as_ref(),
                    d.so_mark,
                )
                .await?;
            client.proxy_stream(s).await
        }
        .await
        .map_err(|e| e.to_string());
        bridge(accessor, &d, stream, tx.into())
    }

    async fn bind_udp(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        remote: Address,
        tx: StreamReader<Packet>,
    ) -> wasmtime::Result<Result<StreamReader<Packet>, String>> {
        let tx = tx.guard(accessor);
        let d = dialer_of(accessor, &self_)?;
        let datagram = match check_host(&remote.host) {
            Ok(()) => d
                .connector
                .connect_datagram(
                    d.resolver.clone(),
                    None,
                    to_socks_addr(&remote),
                    d.iface.as_ref(),
                    d.so_mark,
                )
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        let mut tx: StreamReader<Packet> = tx.into();
        let datagram = match datagram {
            Ok(d) => d,
            Err(e) => {
                accessor.with(|mut a| tx.close(&mut a))?;
                return Ok(Err(e));
            }
        };
        let (mut sink, stream) = datagram.split();
        // Ends the receive side, and so frees the socket, once `tx` ends.
        let done = d.closed.child_token();
        let stream = stream.take_until(Box::pin(done.clone().cancelled_owned()));
        let (out, mut queued) = mpsc::channel::<UdpPacket>(64);
        let closed = d.closed.clone();
        tokio::spawn(async move {
            let send = async {
                while let Some(pkt) = queued.recv().await {
                    match sink.send(pkt).await {
                        Ok(()) => {}
                        Err(e) if is_sink_closed(&e) => break,
                        Err(e) => trace!("plugin udp send failed: {e}"),
                    }
                }
                let _ = sink.close().await;
            };
            // A stuck upstream must not keep the socket once the app is gone.
            tokio::select! {
                _ = send => {}
                _ = closed.cancelled() => {}
            }
            done.cancel();
        });
        accessor.with(|mut a| {
            tx.pipe(&mut a, PacketConsumer::new(out, outgoing, None))?;
            Ok(Ok(StreamReader::new(
                &mut a,
                PacketProducer::new(stream, from_source, None),
            )?))
        })
    }

    async fn resolve(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        host: String,
    ) -> wasmtime::Result<Result<Vec<String>, String>> {
        let d = dialer_of(accessor, &self_)?;
        if d.via_proxy {
            return Ok(Err("resolve is unavailable with a dialer-proxy: pass the \
                           host name to connect-* instead"
                .to_owned()));
        }
        if let Err(e) = check_host(&host) {
            return Ok(Err(e));
        }
        Ok(match d.resolver.resolve_all(&host, false).await {
            Ok(ips) if ips.is_empty() => Err(format!("no address for {host}")),
            Ok(ips) => Ok(ips.iter().map(ToString::to_string).collect()),
            Err(e) => Err(e.to_string()),
        })
    }
}

enum Command {
    Stream {
        dialer: DialerCtx,
        target: Address,
        app: tokio::io::DuplexStream,
        done: oneshot::Sender<Result<(), String>>,
    },
    Datagram {
        dialer: DialerCtx,
        to_app: mpsc::Sender<UdpPacket>,
        from_app: mpsc::Receiver<UdpPacket>,
        done: oneshot::Sender<Result<(), String>>,
    },
}

/// A running plugin instance serving one configured proxy.
pub struct Instance {
    commands: mpsc::UnboundedSender<Command>,
    supports_udp: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    stopped: CancellationToken,
    usage: Arc<Usage>,
}

impl Instance {
    pub async fn start(
        plugin: &LoadedPlugin,
        options: String,
    ) -> Result<Self, String> {
        start_epoch_ticker();
        let usage = Arc::new(Usage::default());
        let mut table = ResourceTable::new();
        table.set_max_capacity(TABLE_LIMIT);
        let mut store = Store::new(
            &ENGINE,
            State {
                table,
                wasi: WasiCtx::builder().build(),
                limits: MemoryBudget::default(),
                usage: usage.clone(),
                orphan_ticks: 0,
                plugin: plugin.name.clone(),
            },
        );
        store.limiter(|s| &mut s.limits);
        // Guest code that runs without awaiting yields every tick instead of
        // holding a runtime thread; once no connection is open, it is stopped.
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|mut s| {
            let s = s.data_mut();
            let orphaned = s.usage.serving.load(Ordering::Relaxed)
                && s.usage.open.load(Ordering::Relaxed) == 0;
            s.orphan_ticks = if orphaned { s.orphan_ticks + 1 } else { 0 };
            if s.orphan_ticks >= ORPHAN_TICKS {
                warn!(
                    plugin = s.plugin,
                    "stopping plugin code that runs with no connection open"
                );
                return Ok(UpdateDeadline::Interrupt);
            }
            Ok(UpdateDeadline::Yield(1))
        });
        let instance = plugin
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| format!("failed to instantiate plugin: {e:#}"))?;
        let (ready_tx, ready_rx) = oneshot::channel();
        let (commands, rx) = mpsc::unbounded_channel();
        let name = plugin.name.clone();
        let stopped = CancellationToken::new();
        let on_stop = stopped.clone().drop_guard();
        tokio::spawn(async move {
            let _on_stop = on_stop;
            let res = store
                .run_concurrent(async move |accessor| {
                    drive(accessor, instance, options, ready_tx, rx).await
                })
                .await;
            match res {
                Ok(Ok(())) => debug!(plugin = name, "plugin instance stopped"),
                Ok(Err(e)) | Err(e) => {
                    error!(plugin = name, "plugin instance failed: {e:#}")
                }
            }
        });
        let supports_udp = ready_rx
            .await
            .map_err(|_| "plugin instance stopped during start".to_owned())??;
        usage.serving.store(true, Ordering::Relaxed);
        Ok(Self {
            commands,
            supports_udp,
            stopped,
            usage,
        })
    }

    pub fn is_alive(&self) -> bool {
        !self.commands.is_closed()
    }

    pub fn supports_udp(&self) -> bool {
        self.supports_udp
    }

    /// Cancelled once the instance has stopped and its store is gone.
    #[cfg(test)]
    pub fn stopped(&self) -> CancellationToken {
        self.stopped.clone()
    }

    pub async fn connect_stream(
        &self,
        dialer: DialerInner,
        target: &SocksAddr,
    ) -> std::io::Result<AppStream> {
        let (app, ours) = tokio::io::duplex(64 * 1024);
        let app = AppStream {
            inner: app,
            _closed: dialer.closed.clone().drop_guard(),
            _open: OpenConn::new(&self.usage),
        };
        let (done, rx) = oneshot::channel();
        self.send(Command::Stream {
            dialer: DialerCtx(Arc::new(dialer)),
            target: to_address(target),
            app: ours,
            done,
        })?;
        wait(rx).await?;
        Ok(app)
    }

    pub async fn connect_datagram(
        &self,
        dialer: DialerInner,
    ) -> std::io::Result<crate::proxy::channel_datagram::ChannelDatagram> {
        let (datagram, to_app, from_app) =
            crate::proxy::channel_datagram::ChannelDatagram::channel(256);
        // The app dropping the datagram closes the connection.
        let (watch, closed) = (to_app.clone(), dialer.closed.clone());
        let open = OpenConn::new(&self.usage);
        tokio::spawn(async move {
            let _open = open;
            tokio::select! {
                _ = watch.closed() => closed.cancel(),
                _ = closed.cancelled() => {}
            }
        });
        let (done, rx) = oneshot::channel();
        self.send(Command::Datagram {
            dialer: DialerCtx(Arc::new(dialer)),
            to_app,
            from_app,
            done,
        })?;
        wait(rx).await?;
        Ok(datagram)
    }

    fn send(&self, cmd: Command) -> std::io::Result<()> {
        self.commands
            .send(cmd)
            .map_err(|_| std::io::Error::other("plugin instance stopped"))
    }
}

async fn wait(rx: oneshot::Receiver<Result<(), String>>) -> std::io::Result<()> {
    rx.await
        .map_err(|_| std::io::Error::other("plugin instance stopped"))?
        .map_err(std::io::Error::other)
}

async fn drive(
    accessor: &Accessor<State>,
    instance: Plugin,
    options: String,
    ready: oneshot::Sender<Result<bool, String>>,
    mut commands: mpsc::UnboundedReceiver<Command>,
) -> wasmtime::Result<()> {
    let outbound = instance.oxi_proxy_plugin_outbound().clone();
    let proxy = match outbound.proxy().call_create(accessor, options).await? {
        Ok(proxy) => proxy,
        Err(e) => {
            let _ = ready.send(Err(format!("plugin rejected options: {e}")));
            return Ok(());
        }
    };
    let udp = outbound.proxy().call_supports_udp(accessor, proxy).await?;
    let _ = ready.send(Ok(udp));

    // Every open connection holds a sender; the store must keep running until
    // they are all gone, even after the handler drops `commands`.
    let (live, mut idle) = mpsc::channel::<()>(1);
    while let Some(cmd) = commands.recv().await {
        let outbound = outbound.clone();
        let live = live.clone();
        accessor.spawn(async move |accessor: &Accessor<State>| match cmd {
            Command::Stream {
                dialer,
                target,
                app,
                done,
            } => {
                let closed = dialer.0.closed.clone();
                let (app_r, app_w) = tokio::io::split(app);
                let (app_r, app_w) =
                    (Guarded(app_r, live.clone()), Guarded(app_w, live));
                let (dialer, tx) = accessor.with(|mut a| {
                    let dialer = a.get().table.push(dialer)?;
                    let tx = StreamReader::new(&mut a, ReadProducer::new(app_r))?;
                    wasmtime::Result::<_>::Ok((dialer, tx))
                })?;
                let res = outbound
                    .proxy()
                    .call_connect_stream(accessor, proxy, dialer, target, tx)
                    .await?;
                match res {
                    Ok(mut rx) => {
                        accessor.with(|mut a| {
                            if done.send(Ok(())).is_err() {
                                // The caller gave up while the plugin
                                // connected.
                                rx.close(&mut a)
                            } else {
                                rx.pipe(&mut a, WriteConsumer::new(app_w, closed))
                            }
                        })?;
                    }
                    Err(e) => {
                        let _ = done.send(Err(e));
                    }
                }
                Ok(())
            }
            Command::Datagram {
                dialer,
                to_app,
                from_app,
                done,
            } => {
                let from_app = futures::stream::unfold(from_app, |mut rx| async {
                    rx.recv().await.map(|p| (p, rx))
                })
                .boxed();
                let (dialer, tx) = accessor.with(|mut a| {
                    let dialer = a.get().table.push(dialer)?;
                    let producer = PacketProducer::new(
                        from_app,
                        to_destination,
                        Some(live.clone()),
                    );
                    wasmtime::Result::<_>::Ok((
                        dialer,
                        StreamReader::new(&mut a, producer)?,
                    ))
                })?;
                match outbound
                    .proxy()
                    .call_connect_datagram(accessor, proxy, dialer, tx)
                    .await?
                {
                    Ok(mut rx) => {
                        accessor.with(|mut a| {
                            if done.send(Ok(())).is_err() {
                                rx.close(&mut a)
                            } else {
                                rx.pipe(
                                    &mut a,
                                    PacketConsumer::new(
                                        to_app,
                                        incoming,
                                        Some(live),
                                    ),
                                )
                            }
                        })?;
                    }
                    Err(e) => {
                        let _ = done.send(Err(e));
                    }
                }
                Ok(())
            }
        })?;
    }
    drop(live);
    let _ = idle.recv().await;
    Ok(())
}

/// Keeps the instance running while the wrapped half of a connection lives.
struct Guarded<T>(T, #[allow(dead_code)] mpsc::Sender<()>);

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Guarded<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Guarded<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The app's end of a plugin stream. Dropping it closes the connection.
#[derive(Debug)]
pub struct AppStream {
    inner: tokio::io::DuplexStream,
    _closed: DropGuard,
    _open: OpenConn,
}

impl AsyncRead for AppStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AppStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl crate::proxy::ProxyStream for AppStream {}

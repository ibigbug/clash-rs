//! Wasmtime host for outbound plugins.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, LazyLock},
};

use futures::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{debug, error, info, trace, warn};
use wasmtime::{
    Config, Engine, Store,
    component::{
        Accessor, Component, HasData, Linker, Resource, ResourceAny, ResourceTable,
        StreamReader,
    },
};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use super::io::{ReadProducer, WriteConsumer};
use crate::{
    app::{
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, SocketMark},
    },
    proxy::{
        AnyOutboundDatagram, AnyStream,
        datagram::UdpPacket,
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
            "oxi-proxy:plugin/host.udp-socket": super::UdpCtx,
        },
    });
}

use bindings::{
    Plugin,
    exports::oxi_proxy::plugin::outbound::{Address, Packet},
    oxi_proxy::plugin::{host, types::TlsOptions},
};

static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    Engine::new(&config).expect("valid wasmtime config")
});

/// A compiled plugin component, shared by every proxy that uses it.
pub struct LoadedPlugin {
    name: String,
    component: Component,
    linker: Arc<Linker<State>>,
}

impl LoadedPlugin {
    pub fn load(name: &str, path: &Path) -> anyhow::Result<Self> {
        let component = Component::from_file(&ENGINE, path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let mut linker = Linker::new(&ENGINE);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        host::add_to_linker::<_, PluginHost>(&mut linker, |s| s)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            name: name.to_owned(),
            component,
            linker: Arc::new(linker),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

pub struct State {
    table: ResourceTable,
    wasi: WasiCtx,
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
}

pub struct UdpCtx(Arc<UdpInner>);

struct UdpInner {
    sink: Mutex<SplitSink<AnyOutboundDatagram, UdpPacket>>,
    stream: Mutex<SplitStream<AnyOutboundDatagram>>,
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
    stream: std::io::Result<AnyStream>,
    mut tx: StreamReader<u8>,
) -> wasmtime::Result<Result<StreamReader<u8>, String>> {
    accessor.with(|mut a| match stream {
        Ok(stream) => {
            let (r, w) = tokio::io::split(stream);
            tx.pipe(&mut a, WriteConsumer::new(w))?;
            Ok(Ok(StreamReader::new(&mut a, ReadProducer::new(r))?))
        }
        Err(e) => {
            tx.close(&mut a)?;
            Ok(Err(e.to_string()))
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
        let d = dialer_of(accessor, &self_)?;
        let stream = d
            .connector
            .connect_stream(
                d.resolver.clone(),
                &addr.host,
                addr.port,
                d.iface.as_ref(),
                d.so_mark,
            )
            .await;
        bridge(accessor, stream, tx)
    }

    async fn connect_tls(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        addr: Address,
        tls: TlsOptions,
        tx: StreamReader<u8>,
    ) -> wasmtime::Result<Result<StreamReader<u8>, String>> {
        let d = dialer_of(accessor, &self_)?;
        let stream = async {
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
        .await;
        bridge(accessor, stream, tx)
    }

    async fn bind_udp(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        remote: Address,
    ) -> wasmtime::Result<Result<Resource<UdpCtx>, String>> {
        let d = dialer_of(accessor, &self_)?;
        let datagram = d
            .connector
            .connect_datagram(
                d.resolver.clone(),
                None,
                to_socks_addr(&remote),
                d.iface.as_ref(),
                d.so_mark,
            )
            .await;
        match datagram {
            Ok(datagram) => {
                let (sink, stream) = datagram.split();
                let ctx = UdpCtx(Arc::new(UdpInner {
                    sink: Mutex::new(sink),
                    stream: Mutex::new(stream),
                }));
                Ok(Ok(accessor.with(|mut a| a.get().table.push(ctx))?))
            }
            Err(e) => Ok(Err(e.to_string())),
        }
    }

    async fn resolve(
        accessor: &Accessor<T, Self>,
        self_: Resource<DialerCtx>,
        host: String,
    ) -> wasmtime::Result<Result<Vec<String>, String>> {
        let d = dialer_of(accessor, &self_)?;
        Ok(match d.resolver.resolve(&host, false).await {
            Ok(Some(ip)) => Ok(vec![ip.to_string()]),
            Ok(None) => Err(format!("no address for {host}")),
            Err(e) => Err(e.to_string()),
        })
    }
}

impl host::HostUdpSocket for State {}

fn udp_of<T>(
    accessor: &Accessor<T, PluginHost>,
    sock: &Resource<UdpCtx>,
) -> wasmtime::Result<Arc<UdpInner>> {
    accessor.with(|mut a| Ok(a.get().table.get(sock)?.0.clone()))
}

impl<T: Send> host::HostUdpSocketWithStore<T> for PluginHost {
    async fn drop(
        accessor: &Accessor<T, Self>,
        rep: Resource<UdpCtx>,
    ) -> wasmtime::Result<()> {
        accessor.with(|mut a| a.get().table.delete(rep))?;
        Ok(())
    }

    async fn send(
        accessor: &Accessor<T, Self>,
        self_: Resource<UdpCtx>,
        packet: Packet,
    ) -> wasmtime::Result<Result<(), String>> {
        let u = udp_of(accessor, &self_)?;
        let pkt = UdpPacket::new(
            packet.data,
            SocksAddr::any_ipv4(),
            to_socks_addr(&packet.addr),
        );
        Ok(u.sink
            .lock()
            .await
            .send(pkt)
            .await
            .map_err(|e| e.to_string()))
    }

    async fn recv(
        accessor: &Accessor<T, Self>,
        self_: Resource<UdpCtx>,
    ) -> wasmtime::Result<Result<Packet, String>> {
        let u = udp_of(accessor, &self_)?;
        Ok(match u.stream.lock().await.next().await {
            Some(pkt) => Ok(Packet {
                addr: to_address(&pkt.src_addr),
                data: pkt.data,
            }),
            None => Err("socket closed".into()),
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
}

impl Instance {
    pub async fn start(
        plugin: &LoadedPlugin,
        options: String,
    ) -> Result<Self, String> {
        let mut store = Store::new(
            &ENGINE,
            State {
                table: ResourceTable::new(),
                wasi: WasiCtx::builder().build(),
                plugin: plugin.name.clone(),
            },
        );
        let instance =
            Plugin::instantiate_async(&mut store, &plugin.component, &plugin.linker)
                .await
                .map_err(|e| format!("failed to instantiate plugin: {e:#}"))?;
        let (ready_tx, ready_rx) = oneshot::channel();
        let (commands, rx) = mpsc::unbounded_channel();
        let name = plugin.name.clone();
        tokio::spawn(async move {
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
        Ok(Self {
            commands,
            supports_udp,
        })
    }

    pub fn is_alive(&self) -> bool {
        !self.commands.is_closed()
    }

    pub fn supports_udp(&self) -> bool {
        self.supports_udp
    }

    pub async fn connect_stream(
        &self,
        dialer: DialerInner,
        target: &SocksAddr,
    ) -> std::io::Result<tokio::io::DuplexStream> {
        let (app, ours) = tokio::io::duplex(64 * 1024);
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
                    Ok(rx) => {
                        accessor.with(|mut a| {
                            rx.pipe(&mut a, WriteConsumer::new(app_w))
                        })?;
                        let _ = done.send(Ok(()));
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
                let dialer = accessor.with(|mut a| a.get().table.push(dialer))?;
                let datagram = match outbound
                    .proxy()
                    .call_connect_datagram(accessor, proxy, dialer)
                    .await?
                {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = done.send(Err(e));
                        return Ok(());
                    }
                };
                let _ = done.send(Ok(()));
                let res =
                    relay_datagram(accessor, &outbound, datagram, to_app, from_app)
                        .await;
                drop(live);
                res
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

async fn relay_datagram(
    accessor: &Accessor<State>,
    outbound: &bindings::exports::oxi_proxy::plugin::outbound::Guest,
    datagram: ResourceAny,
    to_app: mpsc::Sender<UdpPacket>,
    mut from_app: mpsc::Receiver<UdpPacket>,
) -> wasmtime::Result<()> {
    let uplink = async {
        while let Some(pkt) = from_app.recv().await {
            let packet = Packet {
                addr: to_address(&pkt.dst_addr),
                data: pkt.data,
            };
            if let Err(e) = outbound
                .datagram()
                .call_send(accessor, datagram, packet)
                .await?
            {
                debug!("plugin datagram send failed: {e}");
                break;
            }
        }
        wasmtime::Result::<()>::Ok(())
    };
    let downlink = async {
        loop {
            match outbound.datagram().call_recv(accessor, datagram).await? {
                Ok(p) => {
                    let pkt = UdpPacket::new(
                        p.data,
                        to_socks_addr(&p.addr),
                        SocksAddr::any_ipv4(),
                    );
                    if to_app.send(pkt).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    debug!("plugin datagram recv failed: {e}");
                    break;
                }
            }
        }
        wasmtime::Result::<()>::Ok(())
    };
    tokio::select! {
        r = uplink => r?,
        r = downlink => r?,
    }
    datagram.resource_drop_concurrent(accessor).await
}

use self::{keys::KeyBytes, wireguard::Config};
use super::{
    ConnectorType, DialWithConnector, HandlerCommonOptions, OutboundHandler,
    OutboundType, PlainProxyAPIResponse, utils::RemoteConnector,
};
use crate::{
    Error,
    app::{
        dispatcher::{
            BoxedInstrumentedDatagram, BoxedInstrumentedStream,
            InstrumentedDatagram, InstrumentedDatagramWrapper, InstrumentedStream,
            InstrumentedStreamWrapper,
        },
        dns::ThreadSafeDNSResolver,
        net::{OutboundInterface, same_binding},
    },
    common::errors::{map_io_error, new_io_error},
    impl_default_connector,
    session::Session,
};
use async_trait::async_trait;
use erased_serde::Serialize as ErasedSerialize;
use futures::TryFutureExt;
use ipnet::IpNet;
use rand::seq::IndexedRandom;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::sync::Mutex;

mod device;
mod events;
mod keys;
mod ports;
mod stack;
mod wireguard;

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub ip: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub private_key: String,
    pub public_key: String,
    pub pre_shared_key: Option<String>,
    pub remote_dns_resolve: bool,
    pub dns: Option<Vec<String>>,
    pub mtu: Option<u16>,
    pub udp: bool,
    pub allowed_ips: Option<Vec<String>>,
    pub reserved_bits: Option<Vec<u8>>,
}

struct Inner {
    device_manager: Arc<device::DeviceManager>,
    wg_handle: tokio::task::JoinHandle<()>,
    device_manager_handle: tokio::task::JoinHandle<()>,
}

impl Inner {
    /// False once the tunnel tasks ended, e.g. after the endpoint socket
    /// closed.
    fn is_alive(&self) -> bool {
        !self.wg_handle.is_finished() && !self.device_manager_handle.is_finished()
    }

    fn stop(&self) {
        self.wg_handle.abort();
        self.device_manager_handle.abort();
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct Handler {
    opts: HandlerOptions,
    /// The tunnel and the interface it was built for. The server keeps one
    /// endpoint per peer key, so two tunnels would steal each other's replies.
    inner: Mutex<Option<(Arc<Inner>, Option<OutboundInterface>)>>,

    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuard")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl_default_connector!(Handler);

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            inner: Mutex::new(None),

            connector: Default::default(),
        }
    }

    /// The tunnel, made again when the session needs another binding.
    async fn initialize_inner(
        &self,
        resolver: ThreadSafeDNSResolver,
        sess: &Session,
    ) -> Result<Arc<Inner>, Error> {
        let mut current = self.inner.lock().await;
        if let Some((inner, iface)) = current.as_ref()
            && same_binding(iface.as_ref(), sess.iface.as_ref())
            && inner.is_alive()
        {
            return Ok(inner.clone());
        }
        let inner = Arc::new(self.build_inner(resolver, sess).await?);
        if let Some((old, _)) = current.replace((inner.clone(), sess.iface.clone()))
        {
            // Its sockets end with it: only one tunnel can be live.
            old.stop();
            // Not tied to this caller, which may be cancelled.
            let old_devices = old.device_manager.clone();
            tokio::spawn(async move { old_devices.close().await });
        }
        Ok(inner)
    }

    async fn build_inner(
        &self,
        resolver: ThreadSafeDNSResolver,
        sess: &Session,
    ) -> Result<Inner, Error> {
        let recv_pair = tokio::sync::mpsc::channel(1024);
        let send_pair = tokio::sync::mpsc::channel(1024);
        let server_ip = resolver
            .resolve(&self.opts.server, false)
            .await
            .map_err(map_io_error)?
            .ok_or(new_io_error(
                format!("invalid remote server: {}", self.opts.server).as_str(),
            ))?;
        let allowed_ips = self
            .opts
            .allowed_ips
            .as_ref()
            .map(|ips| {
                ips.iter()
                    .map(|ip| {
                        ip.parse::<IpNet>().map_err(|e| {
                            new_io_error(format!("invalid allowed ip: {e}").as_str())
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();

        let connector = self.connector.read().await.clone();
        let wg = wireguard::WireguardTunnel::new(
            Config {
                private_key: self
                    .opts
                    .private_key
                    .parse::<KeyBytes>()
                    .unwrap()
                    .0
                    .into(),
                endpoint_public_key: self
                    .opts
                    .public_key
                    .parse::<KeyBytes>()
                    .unwrap()
                    .0
                    .into(),
                pre_shared_key: self
                    .opts
                    .pre_shared_key
                    .as_ref()
                    .map(|s| s.parse::<KeyBytes>().unwrap().0.into()),
                remote_endpoint: (server_ip, self.opts.port).into(),
                source_peer_ip: self.opts.ip,
                source_peer_ipv6: self.opts.ipv6,
                keepalive_seconds: Some(10),
                allowed_ips,
                reserved_bits: match &self.opts.reserved_bits {
                    Some(bits) if bits.len() >= 3 => [bits[0], bits[1], bits[2]],
                    _ => [0, 0, 0],
                },
            },
            recv_pair.0,
            send_pair.1,
            resolver.clone(),
            connector,
            sess,
        )
        .await
        .map_err(map_io_error)?;

        let wg_handle = tokio::spawn(async move {
            wg.start_polling().await;
        });

        // use to notify the device manager to poll sockets
        let packet_notifier = tokio::sync::mpsc::channel(1024);

        let device = device::VirtualIpDevice::new(
            send_pair.0,
            recv_pair.1,
            packet_notifier.0,
            self.opts.mtu.unwrap_or(1420) as usize,
        );

        let device_manager = Arc::new(device::DeviceManager::new(
            self.opts.ip,
            self.opts.ipv6,
            resolver,
            if self.opts.remote_dns_resolve {
                self.opts
                    .dns
                    .as_ref()
                    .map(|server| {
                        // Validated when the config is loaded; skip
                        // anything unparsable rather than panic.
                        server
                            .iter()
                            .filter_map(|s| s.parse::<IpAddr>().ok())
                            .map(|ip| (ip, 53).into())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            } else {
                vec![]
            },
            packet_notifier.1,
        ));

        let device_manager_clone = device_manager.clone();
        let device_manager_handle = tokio::spawn(async move {
            device_manager_clone.poll_sockets(device).await;
        });

        Ok(Inner {
            device_manager,
            wg_handle,
            device_manager_handle,
        })
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::WireGuard
    }

    async fn support_udp(&self) -> bool {
        self.opts.udp
    }

    /// connect to remote target via TCP
    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        let inner = self
            .initialize_inner(resolver.clone(), sess)
            .await
            .map_err(map_io_error)?;

        let ip = if self.opts.remote_dns_resolve
            && sess.destination.is_domain()
            && self.opts.dns.as_ref().is_some_and(|x| !x.is_empty())
        {
            let server = self
                .opts
                .dns
                .as_ref()
                .unwrap()
                .choose(&mut rand::rng())
                .unwrap();

            inner
                .device_manager
                .look_up_dns(
                    &sess.destination.host(),
                    (
                        server.parse::<IpAddr>().map_err(|_| {
                            new_io_error(format!(
                                "invalid wireguard dns server: {server}"
                            ))
                        })?,
                        53,
                    )
                        .into(),
                )
                .await
                .ok_or(new_io_error("invalid remote address"))?
        } else {
            resolver
                .resolve(&sess.destination.host(), false)
                .map_err(map_io_error)
                .await?
                .ok_or(new_io_error("invalid remote address"))?
        };

        let remote = (ip, sess.destination.port()).into();

        let mut socket = inner.device_manager.new_tcp_socket(remote).await;
        socket.keep_alive(inner);
        let chained = InstrumentedStreamWrapper::new(socket);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let inner = self
            .initialize_inner(resolver, sess)
            .await
            .map_err(map_io_error)?;

        let socket = inner
            .device_manager
            .new_udp_socket()
            .await
            .with_guard(inner);
        let chained = InstrumentedDatagramWrapper::new(socket);
        chained.append_to_chain(self.name()).await;
        Ok(Box::new(chained))
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert(
            "public-key".to_owned(),
            Box::new(self.opts.public_key.clone()) as _,
        );
        m
    }
}

#[cfg(all(test, docker_test))]
mod tests {

    use crate::proxy::utils::{
        GLOBAL_DIRECT_CONNECTOR,
        test_utils::{
            Suite,
            config_helper::test_config_base_dir,
            docker_runner::{DockerTestRunnerBuilder, alloc_docker_port},
        },
    };

    use super::{
        super::utils::test_utils::{consts::*, docker_runner::DockerTestRunner},
        *,
    };
    use crate::{
        proxy::utils::test_utils::run_test_suites_and_cleanup, tests::initialize,
    };

    // see: https://github.com/linuxserver/docker-wireguard?tab=readme-ov-file#usage
    // we shouldn't run the wireguard server with host mode, or
    // the sysctl of `net.ipv4.conf.all.src_valid_mark` will fail
    async fn get_runner(host_port: u16) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let wg_config = test_config_dir.join("wg");
        // the following configs is in accordance with the config in `wg`
        // dir
        DockerTestRunnerBuilder::new()
            .image(IMAGE_WG)
            .env(&[
                "PUID=1000",
                "PGID=1000",
                "TZ=Etc/UTC",
                "SERVERPORT=10002",
                "SERVERURL=127.0.0.1",
                "PEERS=1",
                "PEERDNS=auto",
                "INTERNAL_SUBNET=10.13.13.0",
                "ALLOWEDIPS=0.0.0.0/0",
            ])
            .mounts(&[(wg_config.to_str().unwrap(), "/config")])
            .sysctls(&[("net.ipv4.conf.all.src_valid_mark", "1")])
            .cap_add(&["NET_ADMIN"])
            .net_mode("bridge") // the default network mode for testing is `host`
            .host_port(host_port, 10002)
            .build()
            .await
    }

    #[tokio::test]
    async fn test_wg() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();

        let runner = get_runner(host_port).await?;

        let opts = HandlerOptions {
            name: "wg".to_owned(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or("127.0.0.1".to_owned()),
            port: 10002,
            ip: Ipv4Addr::new(10, 13, 13, 2),
            ipv6: None,
            private_key: "KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=".to_owned(),
            public_key: "INBZyvB715sA5zatkiX8Jn3Dh5tZZboZ09x4pkr66ig=".to_owned(),
            pre_shared_key: Some(
                "+JmZErvtDT4ZfQequxWhZSydBV+ItqUcPMHUWY1j2yc=".to_owned(),
            ),
            remote_dns_resolve: false,
            dns: None,
            mtu: Some(1000),
            udp: true,
            allowed_ips: Some(vec!["0.0.0.0/0".to_owned()]),
            reserved_bits: None,
        };
        let handler = Arc::new(Handler::new(opts));
        handler
            .register_connector(GLOBAL_DIRECT_CONNECTOR.clone())
            .await;

        // cannot run the ping pong test, since the wireguard server is running
        // on bridge network mode and the `net.ipv4.conf.all.
        // src_valid_mark` is not supported in the host network mode the
        // latency test should be enough

        // FIXME: wait for the startup of the test runner in a more elegant way
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        run_test_suites_and_cleanup(
            handler,
            runner,
            &[Suite::LatencyTcp, Suite::DnsUdp],
        )
        .await
    }
}

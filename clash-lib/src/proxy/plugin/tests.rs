//! `tests/data/plugins/direct.wasm` is built from `tests/plugins/direct`:
//! `cargo build --release --target wasm32-wasip2` there.

use std::{collections::HashMap, path::Path, sync::Arc};

use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

use super::Handler;
use crate::{
    app::{
        dns::{SystemResolver, ThreadSafeDNSResolver},
        net::{OutboundInterface, SocketMark},
    },
    config::{
        def::PluginDef,
        internal::proxy::{OutboundProxyProtocol, builtin_types},
    },
    proxy::{
        AnyOutboundDatagram, AnyStream, DialWithConnector, OutboundHandler, Plugins,
        datagram::UdpPacket,
        utils::{DirectConnector, RemoteConnector},
    },
    session::{Network, Session, SocksAddr},
};

fn direct_plugin() -> Plugins {
    static PLUGINS: std::sync::LazyLock<Plugins> = std::sync::LazyLock::new(|| {
        let defs = HashMap::from([(
            "direct-plugin".to_owned(),
            PluginDef {
                path: "tests/data/plugins/direct.wasm".to_owned(),
            },
        )]);
        super::load_blocking(&defs, Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap()
    });
    PLUGINS.clone()
}

fn parse(yaml: &str) -> crate::Result<OutboundProxyProtocol> {
    serde_yaml::from_str(yaml)
        .map_err(|e| crate::Error::InvalidConfig(e.to_string()))
}

fn handler(extra: &str) -> Handler {
    let OutboundProxyProtocol::Plugin(cfg) =
        parse(&format!("name: p\ntype: direct-plugin\n{extra}")).unwrap()
    else {
        panic!("expected a plugin proxy");
    };
    Handler::new(cfg, &direct_plugin()).unwrap()
}

fn resolver() -> ThreadSafeDNSResolver {
    Arc::new(SystemResolver::new(false).unwrap())
}

async fn echo_tcp() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

#[test]
fn builtin_types_come_from_the_enum() {
    let types = builtin_types();
    assert!(types.contains(&"trojan"));
    assert!(types.contains(&"direct"));
    assert!(!types.contains(&"direct-plugin"));
}

#[test]
fn unknown_type_parses_as_plugin() {
    let p =
        parse("name: p\ntype: my-proto\nserver: 1.2.3.4\nport: 443\nk: v").unwrap();
    let OutboundProxyProtocol::Plugin(p) = p else {
        panic!("expected a plugin proxy");
    };
    assert_eq!(p.plugin, "my-proto");
    assert_eq!(p.server.as_deref(), Some("1.2.3.4"));
    assert_eq!(p.raw.get("k").and_then(|v| v.as_str()), Some("v"));
}

#[test]
fn builtin_type_errors_are_kept() {
    let err = parse("name: t\ntype: trojan\nserver: a\nport: 1")
        .expect_err("trojan without a password must fail")
        .to_string();
    assert!(err.contains("password"), "{err}");
}

#[test]
fn missing_plugin_is_an_error() {
    let OutboundProxyProtocol::Plugin(cfg) = parse("name: p\ntype: nope").unwrap()
    else {
        panic!("expected a plugin proxy");
    };
    assert!(Handler::new(cfg, &direct_plugin()).is_err());
}

#[test]
fn plugin_cannot_shadow_builtin() {
    let defs = HashMap::from([(
        "trojan".to_owned(),
        PluginDef {
            path: "tests/data/plugins/direct.wasm".to_owned(),
        },
    )]);
    assert!(
        super::load_blocking(&defs, Path::new(env!("CARGO_MANIFEST_DIR"))).is_err()
    );
}

#[test]
fn config_check_rejects_plugin_named_like_builtin() {
    let cfg: crate::config::def::Config =
        "plugins:\n  trojan:\n    path: x.wasm\n".parse().unwrap();
    let err = crate::config::internal::config::Config::try_from(cfg)
        .err()
        .expect("a plugin named `trojan` must be rejected")
        .to_string();
    assert!(err.contains("built-in"), "{err}");
}

async fn round_trip(mode: &str) {
    let h = handler(&format!("mode: {mode}"));
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
    for i in 0..3 {
        let msg = vec![i as u8; 100_000];
        s.write_all(&msg).await.unwrap();
        let mut got = vec![0; msg.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, msg);
    }
}

#[tokio::test]
#[tracing_test::traced_test]
async fn plugin_logs_reach_the_host() {
    round_trip("passthrough").await;
    assert!(logs_contain("direct plugin created"));
}

#[tokio::test]
async fn tcp_passthrough() {
    round_trip("passthrough").await;
}

#[tokio::test]
async fn tcp_copy() {
    round_trip("copy").await;
}

#[tokio::test]
async fn tcp_connect_error_is_reported() {
    let h = handler("");
    let closed = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let sess = Session {
        destination: SocksAddr::Ip(closed),
        ..Default::default()
    };
    assert!(h.connect_stream(&sess, resolver()).await.is_err());
}

async fn udp_round_trip(mode: &str) {
    let h = handler(&format!("mode: {mode}"));
    assert!(h.support_udp().await);

    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut d = h.connect_datagram(&sess, resolver()).await.unwrap();
    d.send(UdpPacket::new(
        b"ping".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Ip(target),
    ))
    .await
    .unwrap();
    let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), d.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pkt.data, b"ping");
    assert_eq!(pkt.src_addr, SocksAddr::Ip(target));
}

async fn half_close(mode: &str) {
    let h = handler(&format!("mode: {mode}"));
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
    s.write_all(b"bye").await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut got))
        .await
        .expect("EOF must reach the client")
        .unwrap();
    assert_eq!(got, b"bye");
}

#[tokio::test]
async fn tcp_half_close_passthrough() {
    half_close("passthrough").await;
}

#[tokio::test]
async fn tcp_half_close_copy() {
    half_close("copy").await;
}

#[tokio::test]
async fn tcp_concurrent_connections() {
    let h = Arc::new(handler("mode: copy"));
    let target = echo_tcp().await;
    let tasks: Vec<_> = (0..32u8)
        .map(|i| {
            let h = h.clone();
            tokio::spawn(async move {
                let sess = Session {
                    destination: SocksAddr::Ip(target),
                    ..Default::default()
                };
                let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
                let msg = vec![i; 50_000];
                s.write_all(&msg).await.unwrap();
                let mut got = vec![0; msg.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, msg);
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
}

async fn assert_echo(h: &Handler, target: std::net::SocketAddr) {
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
    s.write_all(b"hello").await.unwrap();
    let mut got = [0; 5];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");
}

#[tokio::test]
async fn instance_recovers_from_a_trap() {
    let h = handler("panic-port: 1");
    let target = echo_tcp().await;
    assert_echo(&h, target).await;
    let bad = Session {
        destination: SocksAddr::Ip("127.0.0.1:1".parse().unwrap()),
        ..Default::default()
    };
    assert!(h.connect_stream(&bad, resolver()).await.is_err());
    assert_echo(&h, target).await;
}

/// A plugin stuck in a loop stalls its own instance, but must not hold the
/// runtime thread the rest of clash-rs runs on.
#[tokio::test]
async fn spinning_guest_code_does_not_block_the_runtime() {
    let h = Arc::new(handler("spin-port: 1"));
    let target = echo_tcp().await;
    assert_echo(&h, target).await;
    let spinning = {
        let h = h.clone();
        tokio::spawn(async move {
            let bad = Session {
                destination: SocksAddr::Ip("127.0.0.1:1".parse().unwrap()),
                ..Default::default()
            };
            let _ = h.connect_stream(&bad, resolver()).await;
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // This test runs on a single-threaded runtime.
    let direct = async {
        let mut s = tokio::net::TcpStream::connect(target).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut got = [0; 4];
        s.read_exact(&mut got).await.unwrap();
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), direct)
        .await
        .expect("the runtime stalled behind spinning guest code");
    spinning.abort();
}

#[tokio::test]
async fn memory_limit_stops_a_greedy_plugin() {
    // A live target, so only the failed allocation can fail the connect.
    let greedy = echo_tcp().await;
    let h = handler(&format!("alloc-port: {}", greedy.port()));
    let bad = Session {
        destination: SocksAddr::Ip(greedy),
        ..Default::default()
    };
    assert!(h.connect_stream(&bad, resolver()).await.is_err());
    assert_echo(&h, echo_tcp().await).await;
}

#[tokio::test]
async fn spinning_plugin_stops_once_its_caller_is_gone() {
    let h = Arc::new(handler("spin-port: 1"));
    assert_echo(&h, echo_tcp().await).await;
    let stopped = h.instance.lock().await.as_ref().unwrap().stopped();
    let spinning = {
        let h = h.clone();
        tokio::spawn(async move {
            let bad = Session {
                destination: SocksAddr::Ip("127.0.0.1:1".parse().unwrap()),
                ..Default::default()
            };
            let _ = h.connect_stream(&bad, resolver()).await;
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    spinning.abort();
    assert_stops(stopped).await;
    assert_echo(&h, echo_tcp().await).await;
}

#[test]
fn memory_budget_covers_all_memories_together() {
    use wasmtime::ResourceLimiter;
    let mut b = super::engine::MemoryBudget::default();
    let half = super::engine::MEMORY_LIMIT / 2;
    assert!(b.memory_growing(0, half, None).unwrap());
    assert!(b.memory_growing(0, half, None).unwrap());
    assert!(!b.memory_growing(0, 1 << 16, None).unwrap());
    assert!(!b.memory_growing(half, half + (1 << 16), None).unwrap());
}

#[test]
fn memory_budget_is_not_kept_by_failed_growth() {
    use wasmtime::ResourceLimiter;
    let page = 1 << 16;
    let mut b = super::engine::MemoryBudget::default();
    let big = super::engine::MEMORY_LIMIT - page;
    assert!(!b.memory_growing(0, big, Some(2 * page)).unwrap());
    assert!(b.memory_growing(0, 2 * page, Some(2 * page)).unwrap());
    b.memory_grow_failed(wasmtime::format_err!("oom")).unwrap();
    assert!(b.memory_growing(0, big, None).unwrap());
}

#[tokio::test]
async fn udp_support_is_known_after_start_without_starting_early() {
    let h = handler("udp: false");
    assert!(h.support_udp().await, "assumed before the plugin starts");
    assert!(
        h.instance.lock().await.is_none(),
        "asking must not start it"
    );
    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip("127.0.0.1:9".parse().unwrap()),
        ..Default::default()
    };
    let err = h.connect_datagram(&sess, resolver()).await.err().unwrap();
    assert!(err.to_string().contains("does not support UDP"), "{err}");
    assert!(!h.support_udp().await);
}

#[tokio::test]
async fn resolve_works_without_a_dialer_proxy() {
    let h = handler("resolve-first: true");
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Domain("localhost".into(), target.port()),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut got = [0; 4];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
}

#[tokio::test]
async fn resolve_is_refused_with_a_dialer_proxy() {
    let h = handler("resolve-first: true\ndialer-proxy: upstream");
    h.register_connector(Arc::new(RecordingConnector::default()))
        .await;
    let sess = Session {
        destination: SocksAddr::Domain("localhost".into(), 9),
        ..Default::default()
    };
    let err = h.connect_stream(&sess, resolver()).await.err().unwrap();
    assert!(err.to_string().contains("dialer-proxy"), "{err}");
}

#[tokio::test]
async fn invalid_alpn_is_an_error_not_a_panic() {
    let h = handler("tls-alpn: ['']");
    let sess = Session {
        destination: SocksAddr::Ip(echo_tcp().await),
        ..Default::default()
    };
    let err = h.connect_stream(&sess, resolver()).await.err().unwrap();
    assert!(err.to_string().contains("ALPN"), "{err}");
}

async fn close_datagram(mode: &str) {
    let h = handler(&format!("mode: {mode}"));
    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip("127.0.0.1:9".parse().unwrap()),
        ..Default::default()
    };
    let d = h.connect_datagram(&sess, resolver()).await.unwrap();
    let before = h.instance.lock().await.clone().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    drop(d);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(before.is_alive(), "closing a datagram stopped the instance");
    assert_echo(&h, echo_tcp().await).await;
    let after = h.instance.lock().await.clone().unwrap();
    assert!(Arc::ptr_eq(&before, &after));
}

/// Once the handler and every connection are gone, the instance must stop.
async fn assert_stops(stopped: tokio_util::sync::CancellationToken) {
    tokio::time::timeout(std::time::Duration::from_secs(5), stopped.cancelled())
        .await
        .expect("instance still running after its connections closed");
}

async fn udp_session_releases_the_instance(mode: &str) {
    let h = handler(&format!("mode: {mode}"));
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip(silent.local_addr().unwrap()),
        ..Default::default()
    };
    let mut d = h.connect_datagram(&sess, resolver()).await.unwrap();
    d.send(UdpPacket::new(
        b"ping".to_vec(),
        SocksAddr::any_ipv4(),
        SocksAddr::Ip(silent.local_addr().unwrap()),
    ))
    .await
    .unwrap();
    let stopped = h.instance.lock().await.as_ref().unwrap().stopped();
    drop(d);
    drop(h);
    assert_stops(stopped).await;
}

#[tokio::test]
async fn udp_session_releases_the_instance_passthrough() {
    udp_session_releases_the_instance("passthrough").await;
}

#[tokio::test]
async fn udp_session_releases_the_instance_copy() {
    udp_session_releases_the_instance("copy").await;
}

async fn tcp_session_releases_the_instance(mode: &str) {
    let h = handler(&format!("mode: {mode}"));
    // Accepts and holds connections without ever reading or writing.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let s = h.connect_stream(&sess, resolver()).await.unwrap();
    let stopped = h.instance.lock().await.as_ref().unwrap().stopped();
    drop(s);
    drop(h);
    assert_stops(stopped).await;
}

#[tokio::test]
async fn tcp_session_releases_the_instance_passthrough() {
    tcp_session_releases_the_instance("passthrough").await;
}

#[tokio::test]
async fn tcp_session_releases_the_instance_copy() {
    tcp_session_releases_the_instance("copy").await;
}

#[tokio::test]
async fn connections_outlive_the_handler() {
    let h = handler("mode: copy");
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
    drop(h);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    s.write_all(b"still here").await.unwrap();
    let mut got = [0; 10];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"still here");
}

#[test]
fn provider_entries_reach_plugins() {
    let mapping = HashMap::from([
        ("name".to_owned(), serde_yaml::Value::from("p")),
        ("type".to_owned(), serde_yaml::Value::from("direct-plugin")),
    ]);
    assert!(matches!(
        OutboundProxyProtocol::try_from(mapping),
        Ok(OutboundProxyProtocol::Plugin(_))
    ));
}

#[test]
fn non_string_dialer_proxy_is_rejected() {
    assert!(parse("name: p\ntype: x\ndialer-proxy: [a]").is_err());
}

#[tokio::test]
async fn unavailable_dialer_proxy_is_not_bypassed() {
    let h = handler("dialer-proxy: upstream");
    let sess = Session {
        destination: SocksAddr::Ip(echo_tcp().await),
        ..Default::default()
    };
    let err = h.connect_stream(&sess, resolver()).await.err().unwrap();
    assert!(err.to_string().contains("upstream"), "{err}");
}

/// Records what the plugin's dials ask for, then dials direct without the
/// mark (setting one needs privileges).
#[derive(Debug, Default)]
struct RecordingConnector(std::sync::Mutex<Vec<(String, u16, Option<SocketMark>)>>);

#[async_trait::async_trait]
impl RemoteConnector for RecordingConnector {
    async fn connect_stream(
        &self,
        resolver: ThreadSafeDNSResolver,
        address: &str,
        port: u16,
        iface: Option<&OutboundInterface>,
        packet_mark: Option<SocketMark>,
    ) -> std::io::Result<AnyStream> {
        self.0
            .lock()
            .unwrap()
            .push((address.to_owned(), port, packet_mark));
        DirectConnector::default()
            .connect_stream(resolver, address, port, iface, None)
            .await
    }

    async fn connect_datagram(
        &self,
        _: ThreadSafeDNSResolver,
        _: Option<std::net::SocketAddr>,
        _: SocksAddr,
        _: Option<&OutboundInterface>,
        _: Option<SocketMark>,
    ) -> std::io::Result<AnyOutboundDatagram> {
        unimplemented!()
    }
}

#[tokio::test]
async fn dials_go_through_the_dialer_proxy() {
    let h = handler("mode: passthrough\ndialer-proxy: upstream");
    let recorder = Arc::new(RecordingConnector::default());
    h.register_connector(recorder.clone()).await;
    let target = echo_tcp().await;
    let sess = Session {
        destination: SocksAddr::Ip(target),
        so_mark: Some(SocketMark::from(42)),
        ..Default::default()
    };
    let mut s = h.connect_stream(&sess, resolver()).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut got = [0; 4];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    assert_eq!(
        *recorder.0.lock().unwrap(),
        vec![(
            target.ip().to_string(),
            target.port(),
            Some(SocketMark::from(42))
        )]
    );
}

#[tokio::test]
async fn udp_passthrough() {
    udp_round_trip("passthrough").await;
}

#[tokio::test]
async fn udp_copy() {
    udp_round_trip("copy").await;
}

#[tokio::test]
async fn closing_a_datagram_keeps_the_instance_passthrough() {
    close_datagram("passthrough").await;
}

#[tokio::test]
async fn closing_a_datagram_keeps_the_instance_copy() {
    close_datagram("copy").await;
}

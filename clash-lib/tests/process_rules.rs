#![cfg(any(target_os = "linux", target_os = "macos", windows))]

mod common;

use std::{net::Ipv4Addr, time::Duration};

use clash_lib::{Config, Options};
use common::{ClashInstance, Socks5UdpSession, send_http_request};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[tokio::test]
async fn process_rules_for_http_connect_and_socks_udp() {
    let api_socket = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let mixed_socket = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let api = api_socket.local_addr().unwrap().port();
    let mixed = mixed_socket.local_addr().unwrap().port();
    let exe = std::env::current_exe().unwrap();
    let path = exe.to_str().unwrap();
    // Linux reports the process leader's comm, which can differ from the
    // executable name under qemu-user and can also be truncated.
    #[cfg(target_os = "linux")]
    let comm = std::fs::read_to_string("/proc/self/comm").unwrap();
    let rule = format!("PROCESS-PATH,{path},DIRECT");
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        r#"external-controller: {LOCAL}:{api}
bind-address: {LOCAL}
mixed-port: {mixed}
mode: rule
rules: [{rule:?}, "MATCH,REJECT"]
"#
    );
    drop((api_socket, mixed_socket));
    let _instance = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api, mixed],
    )
    .unwrap();

    // Both clients connect to the proxy, while the rules see IP targets
    // on different ports. Keep both flows open for the API snapshot.
    timeout(Duration::from_secs(10), async {
        let server = TcpListener::bind((LOCAL, 0)).await.unwrap();
        let target = server.local_addr().unwrap();
        let mut tcp = TcpStream::connect((LOCAL, mixed)).await.unwrap();
        tcp.write_all(
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nping")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let mut bytes = [0; 4];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");

        let sink = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let udp = Socks5UdpSession::connect(mixed).await;
        udp.send_ipv4(b"pong", LOCAL.octets(), sink.local_addr().unwrap().port())
            .await;
        let n = sink.recv(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], b"pong");

        let url = format!("http://{LOCAL}:{api}/connections");
        let req = hyper::Request::get(&url).body(String::new()).unwrap();
        let response = send_http_request(url.parse().unwrap(), req).await.unwrap();
        let body = response.collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let connections = json["connections"].as_array().unwrap();
        for (network, source) in [
            ("Tcp", tcp.local_addr().unwrap()),
            ("Udp", udp.socket.local_addr().unwrap()),
        ] {
            let conn = connections
                .iter()
                .find(|conn| {
                    let meta = &conn["metadata"];
                    meta["network"] == network && meta["sourcePort"] == source.port()
                })
                .unwrap_or_else(|| panic!("missing {network} flow in {json}"));
            assert_eq!(conn["rule"], "ProcessPath");
            assert_eq!(conn["metadata"]["processPath"], path);
            let name = conn["metadata"]["process"].as_str().unwrap();
            assert!(!name.is_empty());
            #[cfg(target_os = "linux")]
            assert_eq!(name, comm.trim_end_matches('\n'));
            #[cfg(not(target_os = "linux"))]
            assert!(exe.file_name().unwrap().to_str().unwrap().starts_with(name));
        }
    })
    .await
    .expect("process-routed loopback traffic timed out");
}

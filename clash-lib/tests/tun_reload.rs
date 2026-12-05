#![cfg(all(windows, feature = "tun"))]

use std::{
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    time::Duration,
};

use clash_lib::{Config, Options};
use hickory_proto::{op, rr};
use http_body_util::BodyExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;

#[tokio::test]
#[ignore = "requires a Windows guest with Wintun and administrator privileges"]
async fn tun_reload_restores_on_failure_and_releases_before_dns_bootstrap() {
    let cwd = tempfile::tempdir().unwrap();
    let gateway = Ipv4Addr::new(198, 19, 67, 1);
    let tun_address_available = || UdpSocket::bind((gateway, 0)).is_ok();
    let wait_for_tun_address = |available, stage| async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            while tun_address_available() != available {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("expected TUN address availability {available} {stage}")
        });
    };
    assert!(
        !tun_address_available(),
        "test TUN address is already in use"
    );
    let controller_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mixed_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = controller_socket.local_addr().unwrap().port();
    let mixed_addr = mixed_socket.local_addr().unwrap();
    drop((controller_socket, mixed_socket));
    let controller = format!("external-controller: 127.0.0.1:{port}\n");
    let config = format!(
        "{controller}mixed-port: {}\ntun: {{enable: true, device: reload-{}, \
         gateway: {gateway}/30, auto-route: false}}",
        mixed_addr.port(),
        std::process::id()
    );
    let instance = common::ClashInstance::start(
        Options {
            config: Config::Str(config.clone()),
            cwd: Some(cwd.path().to_str().unwrap().into()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![port, mixed_addr.port()],
    )
    .unwrap();
    wait_for_tun_address(true, "after startup").await;

    let url = format!("http://127.0.0.1:{port}/configs");
    let send_reload = |payload: String| {
        let request = http::Request::put(&url)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(json!({"payload": payload}).to_string())
            .unwrap();
        common::send_http_request(url.parse().unwrap(), request)
    };
    let reload = |payload| {
        tokio::time::timeout(Duration::from_secs(20), send_reload(payload))
    };
    let unsupported_device =
        format!("{controller}tun: {{enable: true, device: 'fd://3'}}");
    let response = reload(unsupported_device).await.unwrap().unwrap();
    assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("tun fd(3) is only supported on Unix-like systems"),
        "expected device activation error, got {error}"
    );
    wait_for_tun_address(true, "after failed activation").await;
    assert!(TcpStream::connect(mixed_addr).is_ok());

    let dns = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let bootstrap = dns.local_addr().unwrap();
    let mmdb_server = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mmdb_addr = mmdb_server.local_addr().unwrap();
    let invalid = format!(
        "{controller}tun: {{enable: false}}\n\
         dns: {{enable: true, default-nameserver: ['udp://{bootstrap}'], nameserver: ['https://upstream.test/dns-query']}}\n\
         mmdb: missing.mmdb\nmmdb-download-url: 'http://{mmdb_addr}/country'\n"
    );
    let observe_bootstrap = async {
        let mut buf = [0; 4096];
        let (len, peer) = dns.recv_from(&mut buf).await.unwrap();
        let tun_was_up = tun_address_available();
        let query = op::Message::from_vec(&buf[..len]).unwrap();
        let name = query.queries[0].name().clone();
        assert!(name.to_ascii().eq_ignore_ascii_case("upstream.test."));
        let mut reply = op::Message::response(query.metadata.id, op::OpCode::Query);
        reply.add_queries(query.queries);
        reply.add_answer(rr::Record::from_rdata(
            name,
            60,
            rr::RData::A(rr::rdata::A(Ipv4Addr::LOCALHOST)),
        ));
        dns.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        tun_was_up
    };
    let stall_geodata = async {
        let (mut peer, _) = mmdb_server.accept().await.unwrap();
        assert_ne!(peer.read(&mut [0; 1024]).await.unwrap(), 0);
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\npartial")
            .await
            .unwrap();
        peer
    };
    let (response, tun_was_up, _stalled_peer) =
        tokio::time::timeout(Duration::from_secs(85), async {
            tokio::join!(send_reload(invalid), observe_bootstrap, stall_geodata)
        })
        .await
        .unwrap();
    let response = response.unwrap();
    assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("initial GeoData load timed out")
    );
    assert!(!tun_was_up, "bootstrap ran before the old TUN was removed");
    wait_for_tun_address(true, "after failed bootstrap").await;
    assert!(TcpStream::connect(mixed_addr).is_ok());

    let disabled = format!("{controller}tun: {{enable: false}}");
    let response = reload(disabled).await.unwrap().unwrap();
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
    wait_for_tun_address(false, "after disable").await;
    assert!(TcpStream::connect(mixed_addr).is_err());

    let response = reload(config).await.unwrap().unwrap();
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
    wait_for_tun_address(true, "after re-enable").await;
    drop(instance);
    wait_for_tun_address(false, "after shutdown").await;
}

#![cfg(all(windows, feature = "tun"))]

use std::{
    net::{Ipv4Addr, TcpListener, UdpSocket},
    time::Duration,
};

use clash_lib::{Config, Options};
use hickory_proto::{op, rr};
use serde_json::json;

mod common;

#[tokio::test]
#[ignore = "requires a Windows guest with Wintun and administrator privileges"]
async fn disable_releases_tun_before_dns_bootstrap_and_restores_it_on_failure() {
    let cwd = tempfile::tempdir().unwrap();
    let gateway = Ipv4Addr::new(198, 19, 67, 1);
    let tun_address_available = || UdpSocket::bind((gateway, 0)).is_ok();
    assert!(
        !tun_address_available(),
        "test TUN address is already in use"
    );
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let controller = format!("external-controller: 127.0.0.1:{port}\n");
    let config = format!(
        "{controller}tun: {{enable: true, device: reload-{}, gateway: \
         {gateway}/30, auto-route: false}}",
        std::process::id()
    );
    let _instance = common::ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(cwd.path().to_str().unwrap().into()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![port],
    )
    .unwrap();
    assert!(tun_address_available());

    let dns = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let bootstrap = dns.local_addr().unwrap();
    // Fail after the new resolver has bootstrapped.
    let invalid = format!(
        "{controller}tun: {{enable: false}}\n\
         dns: {{enable: true, default-nameserver: ['udp://{bootstrap}'], nameserver: ['https://upstream.test/dns-query']}}\n\
         mmdb: missing.mmdb\nmmdb-download-url: 'not a URI'\n"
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
    let url = format!("http://127.0.0.1:{port}/configs");
    let request = http::Request::put(&url)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(json!({"payload": invalid}).to_string())
        .unwrap();
    let reload = common::send_http_request(url.parse().unwrap(), request);
    let (response, tun_was_up) =
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(reload, observe_bootstrap)
        })
        .await
        .unwrap();
    assert_eq!(
        response.unwrap().status(),
        http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(!tun_was_up, "bootstrap ran before the old TUN was removed");
    assert!(
        tun_address_available(),
        "failed reload did not restore the old TUN"
    );
}

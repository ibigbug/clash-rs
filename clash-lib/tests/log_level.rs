use clash_lib::{
    Config, Options,
    app::logging::{EventCollector, LogEvent, setup_logging},
    config::def::LogLevel,
};
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{net::TcpListener, process::Command, time::Duration};
use tokio::sync::broadcast;

mod common;

async fn request(
    url: &str,
    method: Method,
    body: Value,
    status: StatusCode,
) -> bytes::Bytes {
    let req = http::Request::builder()
        .uri(url)
        .method(method)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .unwrap();
    let res = common::send_http_request(url.parse().unwrap(), req)
        .await
        .unwrap();
    assert_eq!(res.status(), status);
    res.into_body().collect().await.unwrap().to_bytes()
}

async fn check_level(
    url: &str,
    proxy: &reqwest::Client,
    events: &broadcast::Sender<LogEvent>,
    expected: &str,
) -> Value {
    let mut rx = events.subscribe();
    let response = proxy.get(url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.bytes().await.unwrap();
    let config: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(config["log-level"], expected);

    tracing::info!(target: "clash_lib", "info probe");
    let mut debug_seen = false;
    loop {
        match rx.try_recv().unwrap().msg.as_str() {
            msg if msg.starts_with("dispatching ") => debug_seen = true,
            "info probe" => break,
            _ => {}
        }
    }
    assert_eq!(
        debug_seen,
        expected == "debug",
        "dispatcher debug event at {expected}"
    );
    config
}

#[test]
fn config_api_overrides_dispatch_stream_span() {
    let test_binary = std::env::current_exe().unwrap();
    // Under cross, the child binary needs the same runner as the test harness.
    let runner = std::env::var("CROSS_TARGET_RUNNER").unwrap_or_default();
    let mut args = runner.split_ascii_whitespace();
    let mut child = if let Some(program) = args.next() {
        let mut command = Command::new(program);
        command.args(args).arg(&test_binary);
        command
    } else {
        Command::new(&test_binary)
    };
    let status = child
        .args(["--exact", "config_api_updates_running_log_filter"])
        .env("RUST_LOG", "warn,[dispatch_stream]=trace")
        .status()
        .unwrap();
    assert!(status.success(), "log level test exited with {status}");
}

// Use a separate integration test executable because the subscriber is
// process-wide.
#[tokio::test]
async fn config_api_updates_running_log_filter() {
    let cwd = tempfile::tempdir().unwrap();
    let path = cwd.path().join("config.yaml");
    let proxy_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = format!(
        "external-controller: 127.0.0.1:{port}\nbind-address: \
         127.0.0.1\nsocks-port: {proxy_port}\nlog-level: info\n"
    );
    std::fs::write(&path, &config).unwrap();

    let (events, _) = broadcast::channel(256);
    setup_logging(
        LogLevel::Info,
        EventCollector::new(vec![events.clone()]),
        cwd.path().to_str().unwrap(),
        None,
    );
    drop(proxy_listener);
    let _clash = common::ClashInstance::start(
        Options {
            config: Config::File(path.to_str().unwrap().into()),
            cwd: Some(cwd.path().to_str().unwrap().into()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![port, proxy_port],
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}/configs");
    let proxy = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::all(format!("socks5h://127.0.0.1:{proxy_port}"))
                .unwrap(),
        )
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Set a known baseline even when the test runner provides RUST_LOG.
    request(
        &url,
        Method::PATCH,
        json!({"log-level":"info", "mode":"global"}),
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(
        check_level(&url, &proxy, &events, "info").await["mode"],
        "global"
    );

    std::fs::write(&path, config.replace("log-level: info", "log-level: debug"))
        .unwrap();
    request(
        &url,
        Method::PUT,
        json!({"path":""}),
        StatusCode::NO_CONTENT,
    )
    .await;
    common::wait_port_ready(proxy_port).unwrap();
    check_level(&url, &proxy, &events, "debug").await;

    #[cfg(feature = "tun")]
    {
        let invalid =
            format!("{config}tun: {{enable: true, device: 'unsupported://test'}}\n");
        let response = request(
            &url,
            Method::PUT,
            json!({"payload": invalid}),
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
        let error: Value = serde_json::from_slice(&response).unwrap();
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("invalid device id")
        );
        check_level(&url, &proxy, &events, "debug").await;
    }

    // The YAML parses, but the missing MMDB has no usable download URL.
    let invalid =
        format!("{config}mmdb: missing.mmdb\nmmdb-download-url: 'not a URI'\n");
    let response = request(
        &url,
        Method::PUT,
        json!({"payload": invalid}),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await;
    let error: Value = serde_json::from_slice(&response).unwrap();
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("mmdb download failed")
    );
    check_level(&url, &proxy, &events, "debug").await;

    request(
        &url,
        Method::PATCH,
        json!({"log-level":"info"}),
        StatusCode::ACCEPTED,
    )
    .await;
    check_level(&url, &proxy, &events, "info").await;
}

use clash_lib::{
    Config, Options,
    app::logging::{EventCollector, LogEvent, setup_logging},
    config::def::LogLevel,
};
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::TcpListener;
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
        .body(if body.is_null() {
            String::new()
        } else {
            body.to_string()
        })
        .unwrap();
    let res = common::send_http_request(url.parse().unwrap(), req)
        .await
        .unwrap();
    assert_eq!(res.status(), status);
    res.into_body().collect().await.unwrap().to_bytes()
}

async fn check_level(
    url: &str,
    events: &broadcast::Sender<LogEvent>,
    expected: &str,
) -> Value {
    let body = request(url, Method::GET, Value::Null, StatusCode::OK).await;
    let config: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(config["log-level"], expected);

    let mut rx = events.subscribe();
    tracing::debug!(target: "clash_lib::app::dispatcher", "debug probe");
    tracing::info!(target: "clash_lib", "info probe");
    let mut debug_seen = false;
    loop {
        match rx.try_recv().unwrap().msg.as_str() {
            "debug probe" => debug_seen = true,
            "info probe" => break,
            _ => {}
        }
    }
    assert_eq!(debug_seen, expected == "debug");
    config
}

// Use a separate integration test executable because the subscriber is
// process-wide.
#[tokio::test]
async fn config_api_updates_running_log_filter() {
    let cwd = tempfile::tempdir().unwrap();
    let path = cwd.path().join("config.yaml");
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = format!("external-controller: 127.0.0.1:{port}\nlog-level: info\n");
    std::fs::write(&path, &config).unwrap();

    let (events, _) = broadcast::channel(256);
    setup_logging(
        LogLevel::Info,
        EventCollector::new(vec![events.clone()]),
        cwd.path().to_str().unwrap(),
        None,
    );
    let _clash = common::ClashInstance::start(
        Options {
            config: Config::File(path.to_str().unwrap().into()),
            cwd: Some(cwd.path().to_str().unwrap().into()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![port],
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}/configs");

    // Set a known baseline even when the test runner provides RUST_LOG.
    request(
        &url,
        Method::PATCH,
        json!({"log-level":"info", "mode":"global"}),
        StatusCode::ACCEPTED,
    )
    .await;
    assert_eq!(check_level(&url, &events, "info").await["mode"], "global");

    std::fs::write(&path, config.replace("log-level: info", "log-level: debug"))
        .unwrap();
    request(
        &url,
        Method::PUT,
        json!({"path":""}),
        StatusCode::NO_CONTENT,
    )
    .await;
    check_level(&url, &events, "debug").await;

    // The YAML parses, but the missing MMDB has no usable download URL.
    let invalid =
        format!("{config}mmdb: missing.mmdb\nmmdb-download-url: 'not a URI'\n");
    request(
        &url,
        Method::PUT,
        json!({"payload": invalid}),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await;
    check_level(&url, &events, "debug").await;

    request(
        &url,
        Method::PATCH,
        json!({"log-level":"info"}),
        StatusCode::ACCEPTED,
    )
    .await;
    check_level(&url, &events, "info").await;
}

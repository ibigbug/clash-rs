use bytes::Bytes;
use clash_lib::{Config, Options};
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Empty};
use serde_json::{Value, json};
use std::{fs, net::TcpListener};
use tower_http::services::ServeDir;

mod common;

// GeoSiteList with one TST group containing one Full domain.
const OLD: &[u8] = b"\x0a\x15\x0a\x03TST\x12\x0e\x08\x03\x12\x0aold.sample";
const NEW: &[u8] = b"\x0a\x15\x0a\x03TST\x12\x0e\x08\x03\x12\x0anew.sample";

async fn request(url: &str, method: Method, expected: StatusCode) -> Bytes {
    let req = http::Request::builder()
        .uri(url)
        .method(method)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = common::send_http_request(url.parse().unwrap(), req)
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
    body
}

async fn matches(api: &str, target: &str) -> bool {
    let url = format!("{api}/providers/rules/geo/match?target={target}:443");
    let result = request(&url, Method::GET, StatusCode::OK).await;
    serde_json::from_slice::<serde_json::Value>(&result).unwrap()["match"]
        .as_bool()
        .unwrap()
}

async fn configure(url: &str, method: Method, payload: Value, expected: StatusCode) {
    let req = http::Request::builder()
        .uri(url)
        .method(method)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(payload.to_string())
        .unwrap();
    let response = common::send_http_request(url.parse().unwrap(), req)
        .await
        .unwrap();
    assert_eq!(response.status(), expected);
}

async fn proxy_bytes(port: u16) -> u64 {
    let url = format!("http://127.0.0.1:{port}/connections");
    let body = request(&url, Method::GET, StatusCode::OK).await;
    serde_json::from_slice::<Value>(&body).unwrap()["downloadTotal"]
        .as_u64()
        .unwrap()
}

fn start_instance(
    config: String,
    cwd: &std::path::Path,
    ports: Vec<u16>,
) -> clash_lib::Result<common::ClashInstance> {
    common::ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(cwd.display().to_string()),
            config_path: None,
            rt: None,
            log_file: None,
        },
        ports,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn geo_downloads_follow_live_routing_and_explicit_outbounds()
-> anyhow::Result<()> {
    let origin = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = origin.local_addr()?;
    let site = format!("http://{addr}/site");
    let assets = axum::Router::new()
        .route(
            "/start",
            axum::routing::get(|| async {
                axum::response::Redirect::temporary("/redirect")
            }),
        )
        .route(
            "/redirect",
            axum::routing::get(move || async move {
                axum::response::Redirect::temporary(&site)
            }),
        )
        .route("/site", axum::routing::get(|| async { NEW }));
    tokio::spawn(async move { axum::serve(origin, assets).await.unwrap() });

    let socks_cwd = tempfile::tempdir()?;
    let socks_listener = TcpListener::bind(("127.0.0.1", 0))?;
    let socks = socks_listener.local_addr()?.port();
    let meter = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    drop(socks_listener);
    let _proxy = start_instance(
        format!(
            "external-controller: 127.0.0.1:{meter}\nsocks-port: {socks}\nmode: \
             direct"
        ),
        socks_cwd.path(),
        vec![meter, socks],
    )?;
    let cwd = tempfile::tempdir()?;
    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let api = format!("http://127.0.0.1:{port}");
    let config = |file: &str, fragment: &str| {
        format!(
            r#"external-controller: 127.0.0.1:{port}
mode: rule
geosite: {file}
geosite-download-url: 'http://localhost:{}/start{fragment}'
proxies:
  - {{name: upstream, type: socks5, server: 127.0.0.1, port: {socks}}}
rules:
  - DOMAIN,localhost,upstream
  - IP-CIDR,127.0.0.1/32,REJECT,no-resolve
  - MATCH,DIRECT"#,
            addr.port()
        )
    };
    let update = format!("{api}/configs/geo");
    let configs = format!("{api}/configs");
    let set_mode = |mode: &str| {
        configure(
            &configs,
            Method::PATCH,
            json!({"mode": mode}),
            StatusCode::ACCEPTED,
        )
    };
    let reload = |fragment: &str| {
        configure(
            &configs,
            Method::PUT,
            json!({"payload": config("replacement.dat", fragment)}),
            StatusCode::NO_CONTENT,
        )
    };
    let _client = start_instance(config("sites.dat", ""), cwd.path(), vec![port])?;
    // Cold start has no router yet. The same download now reaches the proxy
    // for localhost and matches REJECT for the redirect's IP literal.
    assert_eq!(fs::read(cwd.path().join("sites.dat"))?, NEW);
    assert_eq!(proxy_bytes(meter).await, 0);
    let error =
        request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert!(String::from_utf8_lossy(&error).contains("REJECT"));
    let rule_bytes = proxy_bytes(meter).await;
    assert!(rule_bytes > 0);

    set_mode("direct").await;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    assert_eq!(proxy_bytes(meter).await, rule_bytes);

    configure(
        &format!("{api}/proxies/GLOBAL"),
        Method::PUT,
        json!({"name":"upstream"}),
        StatusCode::ACCEPTED,
    )
    .await;
    set_mode("global").await;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    let global_bytes = proxy_bytes(meter).await;
    assert!(global_bytes > rule_bytes);

    // Loading a missing file during reload uses the still-active GLOBAL.
    reload("").await;
    assert!(proxy_bytes(meter).await > global_bytes);
    // The new runtime is in rule mode. A named outbound overrides REJECT
    // on the redirect, and overrides direct mode on the following update.
    reload("#_clash_outbound=upstream").await;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    let before = proxy_bytes(meter).await;
    set_mode("direct").await;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    assert!(proxy_bytes(meter).await > before);

    reload("#_clash_outbound=missing").await;
    let error =
        request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert!(
        String::from_utf8_lossy(&error).contains("outbound 'missing' not found")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn geosite_mirrors_follow_configured_order() -> anyhow::Result<()> {
    let cwd = tempfile::tempdir()?;
    let remote = tempfile::tempdir()?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let assets = axum::Router::new().fallback_service(ServeDir::new(remote.path()));
    tokio::spawn(async move { axum::serve(listener, assets).await.unwrap() });

    let primary = remote.path().join("primary");
    let fallback = remote.path().join("fallback");
    fs::write(&fallback, OLD)?;
    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let config = format!(
        "external-controller: 127.0.0.1:{port}
geosite: sites.dat
geosite-download-url: ['{origin}/primary', '{origin}/fallback']
rules: ['GEOSITE,TST,DIRECT', 'MATCH,DIRECT']"
    );
    let _clash = start_instance(config, cwd.path(), vec![port])?;
    let path = cwd.path().join("sites.dat");
    let update = format!("http://127.0.0.1:{port}/configs/geo");
    assert_eq!(fs::read(&path)?, OLD); // The primary returned 404 at startup.

    fs::write(&primary, b"invalid database")?;
    fs::write(&fallback, NEW)?;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    assert_eq!(fs::read(&path)?, NEW);

    fs::write(&primary, OLD)?;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    assert_eq!(fs::read(&path)?, OLD);

    fs::remove_file(&primary)?;
    fs::remove_file(&fallback)?;
    request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert_eq!(fs::read(path)?, OLD);
    Ok(())
}

#[tokio::test]
async fn geo_update_switches_live_rules_and_preserves_the_last_good_batch()
-> anyhow::Result<()> {
    let cwd = tempfile::tempdir()?;
    let remote = tempfile::tempdir()?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let source = format!("http://{}", listener.local_addr()?);
    let assets = axum::Router::new().fallback_service(ServeDir::new(remote.path()));
    tokio::spawn(async move { axum::serve(listener, assets).await.unwrap() });

    // This one-node IPv4 database maps both halves of the address space to CN.
    let country = include_bytes!("data/geo-update.mmdb").as_slice();
    let mut updated_country = country.to_vec();
    let pos = country.windows(3).position(|w| w == b"BCN").unwrap();
    updated_country[pos + 1..pos + 3].copy_from_slice(b"XX");
    let mmdb = cwd.path().join("custom.mmdb");
    let sites = cwd.path().join("custom.dat");
    fs::write(&mmdb, country)?;
    fs::write(&sites, OLD)?;
    let asn = cwd.path().join("asn.mmdb");
    fs::write(&asn, country)?;
    fs::write(remote.path().join("country"), &updated_country)?;
    let remote_sites = remote.path().join("sites");

    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let config = format!(
        "external-controller: 127.0.0.1:{port}
mmdb: custom.mmdb
mmdb-download-url: '{source}/country'
asn-mmdb: asn.mmdb
asn-mmdb-download-url: '{source}/asn'
geosite: custom.dat
geosite-download-url: '{source}/sites'
rule-providers:
  geo:
    type: inline
    behavior: classical
    payload: ['GEOSITE,TST', 'GEOIP,CN,no-resolve']
rules: ['IN-TYPE,INNER,DIRECT', 'RULE-SET,geo,DIRECT', 'MATCH,REJECT']"
    );
    let _clash = start_instance(config, cwd.path(), vec![port])?;
    let api = format!("http://127.0.0.1:{port}");
    let update = format!("{api}/configs/geo");
    assert!(matches(&api, "old.sample").await);
    assert!(matches(&api, "192.0.2.1").await);

    // The MMDB download succeeds before GeoSite returns 404.
    let error =
        request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert!(
        serde_json::from_slice::<serde_json::Value>(&error)?["message"]
            .as_str()
            .unwrap()
            .contains("404")
    );
    assert_eq!(fs::read(&mmdb)?, country);
    assert!(matches(&api, "192.0.2.1").await);

    fs::write(&remote_sites, NEW)?;
    // A bad optional ASN database must also prevent either other file
    // switching.
    fs::write(remote.path().join("asn"), b"invalid ASN MMDB")?;
    request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert_eq!(fs::read(&sites)?, OLD);
    assert_eq!(fs::read(&mmdb)?, country);
    fs::write(remote.path().join("asn"), &updated_country)?;
    request(&update, Method::POST, StatusCode::NO_CONTENT).await;
    assert_eq!(fs::read(&asn)?, updated_country);
    assert_eq!(fs::read(&sites)?, NEW);
    assert_eq!(fs::read(&mmdb)?, updated_country);
    assert!(matches(&api, "new.sample").await);
    assert!(!matches(&api, "old.sample").await);
    assert!(!matches(&api, "192.0.2.1").await);

    fs::write(remote.path().join("country"), country)?;
    let mut missing_group = OLD.to_vec();
    missing_group[4..7].copy_from_slice(b"ALT");
    // Only TST is active. Append an ALT group with a one-byte Regex pattern.
    let with_inactive_regex = |pattern: u8| {
        [
            OLD,
            b"\x0a\x0c\x0a\x03ALT\x12\x05\x08\x01\x12\x01",
            &[pattern],
        ]
        .concat()
    };
    let invalid_regex = with_inactive_regex(b'[');
    for invalid in [
        b"".as_slice(),
        b"invalid protobuf",
        missing_group.as_slice(),
        invalid_regex.as_slice(),
    ] {
        fs::write(&remote_sites, invalid)?;
        request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
        assert_eq!(fs::read(&sites)?, NEW);
        assert_eq!(fs::read(&mmdb)?, updated_country);
        assert!(matches(&api, "new.sample").await);
        assert!(!matches(&api, "192.0.2.1").await);
    }

    let valid_regex = with_inactive_regex(b'.');
    fs::write(&remote_sites, &valid_regex)?;
    fs::write(remote.path().join("country"), b"invalid MMDB")?;
    request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert!(matches(&api, "new.sample").await);
    fs::write(remote.path().join("country"), country)?;
    request(
        &format!("{api}/upgrade/geo"),
        Method::POST,
        StatusCode::NO_CONTENT,
    )
    .await;
    assert!(matches(&api, "old.sample").await);
    assert!(matches(&api, "192.0.2.1").await);
    assert_eq!(fs::read(&sites)?, valid_regex);
    Ok(())
}

#[tokio::test]
async fn geo_update_deduplicates_aliases_of_a_missing_mmdb() -> anyhow::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let mmdb = include_bytes!("data/geo-update.mmdb").as_slice();
    let downloads = Arc::new(AtomicUsize::new(0));
    let counter = downloads.clone();
    let assets = axum::Router::new().fallback(move || {
        counter.fetch_add(1, Ordering::Relaxed);
        async move { mmdb }
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let source = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, assets).await.unwrap() });

    for asn_url in ["asn", "country"] {
        let cwd = tempfile::tempdir()?;
        fs::create_dir(cwd.path().join("sub"))?;
        let destination = cwd.path().join("shared.mmdb");
        fs::write(&destination, mmdb)?;
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let config = format!(
            r#"external-controller: 127.0.0.1:{port}
mmdb: shared.mmdb
mmdb-download-url: 'http://{source}/country'
asn-mmdb: sub/../shared.mmdb
asn-mmdb-download-url: 'http://{source}/{asn_url}'"#
        );
        let _clash = start_instance(config, cwd.path(), vec![port])?;
        fs::remove_file(&destination)?;
        let update = format!("http://127.0.0.1:{port}/configs/geo");
        if asn_url == "country" {
            let before = downloads.load(Ordering::Relaxed);
            request(&update, Method::POST, StatusCode::NO_CONTENT).await;
            assert_eq!(downloads.load(Ordering::Relaxed) - before, 1);
            assert_eq!(fs::read(&destination)?, mmdb);
        } else {
            let error =
                request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR)
                    .await;
            assert!(
                String::from_utf8_lossy(&error)
                    .contains("conflicting GeoData download URLs")
            );
            assert!(!destination.try_exists()?);
        }
    }
    Ok(())
}

#[tokio::test]
async fn geo_update_reports_when_nothing_is_configured() -> anyhow::Result<()> {
    let cwd = tempfile::tempdir()?;
    let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
    let config =
        format!("external-controller: 127.0.0.1:{port}\nrules: ['MATCH,DIRECT']");
    let _clash = start_instance(config, cwd.path(), vec![port])?;
    let update = format!("http://127.0.0.1:{port}/configs/geo");
    let body = request(&update, Method::POST, StatusCode::OK).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"updated": false})
    );
    Ok(())
}

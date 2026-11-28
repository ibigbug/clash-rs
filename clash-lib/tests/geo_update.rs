use bytes::Bytes;
use clash_lib::{Config, Options};
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Empty};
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
rules: ['RULE-SET,geo,DIRECT', 'MATCH,REJECT']"
    );
    let _clash = common::ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(cwd.path().display().to_string()),
            config_path: None,
            rt: None,
            log_file: None,
        },
        vec![port],
    )?;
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
    for invalid in [
        b"".as_slice(),
        b"invalid protobuf",
        missing_group.as_slice(),
    ] {
        fs::write(&remote_sites, invalid)?;
        request(&update, Method::POST, StatusCode::INTERNAL_SERVER_ERROR).await;
        assert_eq!(fs::read(&sites)?, NEW);
        assert_eq!(fs::read(&mmdb)?, updated_country);
        assert!(matches(&api, "new.sample").await);
        assert!(!matches(&api, "192.0.2.1").await);
    }

    fs::write(&remote_sites, OLD)?;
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
    Ok(())
}

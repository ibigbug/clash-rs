use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, ensure};
use axum::{
    Json,
    extract::{Query, State},
    response::IntoResponse,
};
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::restart;
use crate::{
    app::api::AppState,
    common::{http::HttpClient, utils::download_to_temp},
};

const LATEST_RELEASE: &str =
    "https://api.github.com/repos/ibigbug/clash-rs/releases/latest";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) static IN_PROGRESS: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());
/// The new binary is in place and only a restart is missing. Upgrading again
/// would replace the backup of the version that is still running.
static INSTALLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[derive(Deserialize)]
pub struct UpgradeQuery {
    channel: Option<String>,
    force: Option<String>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
}

/// Replace the running binary with the latest stable release and restart.
/// Requests and responses follow Mihomo's `POST /upgrade`, which dashboards
/// such as zashboard and metacubexd call.
pub async fn handle(
    State(state): State<Arc<AppState>>,
    Query(query): Query<UpgradeQuery>,
    restart: Arc<tokio::sync::Notify>,
) -> axum::response::Response {
    if let Some(response) = restart::embedded() {
        return response;
    }
    match query
        .channel
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("" | "auto" | "release") => {}
        Some(channel) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"message": format!("unsupported channel '{channel}'")})),
            )
                .into_response();
        }
    }
    // Reinstalls the latest release even when it is not newer.
    let force = query.force.as_deref() == Some("true");
    let Ok(guard) = IN_PROGRESS.try_lock() else {
        return conflict("an upgrade is already in progress");
    };
    // The binary on disk may already be the new one.
    if restart::pending() {
        return conflict("a restart is pending");
    }
    if INSTALLED.load(std::sync::atomic::Ordering::SeqCst) {
        return conflict("the upgrade is installed; restart to finish it");
    }
    // This client follows the routing rules, so GitHub is reached through a
    // proxy when the config says so.
    let client = state.components.read().unwrap().geo_client.clone();
    // A separate task, so that closing the page does not abort the upgrade.
    let task = tokio::spawn(async move {
        let result = upgrade(&client, force, restart).await;
        drop(guard);
        result.inspect_err(|e| warn!("upgrade failed: {e:#}"))
    });
    match task.await.unwrap_or_else(|e| Err(e.into())) {
        Ok(Some(version)) => {
            info!("upgraded to {version}, restarting");
            Json(json!({"status": "ok", "updated": true, "version": version}))
                .into_response()
        }
        // Mihomo reports this as an error, with this exact message.
        Ok(None) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"message": format!(
                "update error: already using latest version {}",
                env!("CLASH_VERSION_OVERRIDE")
            )})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"message": format!("{e:#}")})),
        )
            .into_response(),
    }
}

fn conflict(message: &str) -> axum::response::Response {
    (StatusCode::CONFLICT, Json(json!({"message": message}))).into_response()
}

async fn upgrade(
    client: &HttpClient,
    force: bool,
    restart: Arc<tokio::sync::Notify>,
) -> anyhow::Result<Option<String>> {
    let metadata = tokio::time::timeout(
        CHECK_TIMEOUT,
        download_to_temp(LATEST_RELEASE, &std::env::temp_dir(), client),
    )
    .await
    .context("timed out checking for a new release")?
    .context("failed to check for a new release")?;
    let release: Release = serde_json::from_slice(&fs::read(metadata.path())?)
        .context("unexpected release metadata")?;

    let version = release.tag_name.trim_start_matches('v');
    if !force && !is_newer(version, env!("CARGO_PKG_VERSION"))? {
        return Ok(None);
    }

    let name = format!(
        "clash-rs-{}{}",
        env!("CLASH_RELEASE_TARGET"),
        std::env::consts::EXE_SUFFIX
    );
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == name)
        .with_context(|| format!("release {version} has no {name}"))?;
    let digest = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .with_context(|| format!("{name} has no SHA-256 digest"))?;

    let exe = restart::executable()?;
    let dir = exe.parent().context("executable has no parent directory")?;
    info!("downloading {name} {version}");
    let download = tokio::time::timeout(
        DOWNLOAD_TIMEOUT,
        download_to_temp(&asset.browser_download_url, dir, client),
    )
    .await
    .context("timed out downloading the new binary")?
    .with_context(|| format!("failed to download {name} to {}", dir.display()))?;
    let (download, actual) = tokio::task::spawn_blocking(move || {
        // Make sure the content is on disk before the file takes the place of
        // the binary.
        download.as_file().sync_all()?;
        let hash = sha256(download.path())?;
        anyhow::Ok((download, hash))
    })
    .await??;
    ensure!(actual == digest, "{name} does not match its SHA-256 digest");

    // Linux refuses to execute a file that is still open for writing.
    let new = download.into_temp_path();
    #[cfg(unix)]
    fs::set_permissions(&new, fs::metadata(&exe)?.permissions())?;
    check_binary(&new, version).await?;

    replace(&exe, new)?;
    INSTALLED.store(true, std::sync::atomic::Ordering::SeqCst);
    restart::schedule(restart);
    Ok(Some(version.to_owned()))
}

fn sha256(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        match std::io::Read::read(&mut file, &mut buf)? {
            0 => return Ok(hex::encode(hasher.finalize())),
            n => hasher.update(&buf[..n]),
        }
    }
}

/// Nightlies carry the version of the release they follow, so only the numeric
/// part counts: a nightly must not be "upgraded" to the older release.
fn is_newer(candidate: &str, current: &str) -> anyhow::Result<bool> {
    let parse = |version: &str| {
        version
            .split('.')
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("unsupported version '{version}'"))
    };
    Ok(parse(candidate)? > parse(current)?)
}

/// Make sure the new binary runs on this machine before switching to it.
async fn check_binary(path: &Path, version: &str) -> anyhow::Result<()> {
    let output = tokio::time::timeout(
        CHECK_TIMEOUT,
        tokio::process::Command::new(path)
            .arg("-V")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("the new binary did not respond")?
    .context("the new binary cannot run on this system")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        output.status.success() && stdout.trim().ends_with(version),
        "the new binary failed its version check ({}): {stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Install the new binary. The old one stays as `<name>.old`, a way back.
fn replace(exe: &Path, new: tempfile::TempPath) -> anyhow::Result<()> {
    let mut old = exe.as_os_str().to_owned();
    old.push(".old");
    let old = PathBuf::from(old);
    // On Unix the binary can be swapped in one step, so it never goes missing.
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&old);
        if fs::hard_link(exe, &old).is_err() {
            fs::copy(exe, &old)
                .with_context(|| format!("failed to back up {}", exe.display()))?;
        }
        new.persist(exe)
            .map_err(|e| e.error)
            .context("failed to install the new binary")?;
        // A rename is only durable once its directory is.
        if let Some(dir) = exe.parent()
            && let Err(e) = fs::File::open(dir).and_then(|dir| dir.sync_all())
        {
            warn!("failed to sync {}: {e}", dir.display());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    replace_by_rename(exe, &old, new)
}

/// Windows cannot replace a running executable, only rename it.
#[cfg(not(unix))]
fn replace_by_rename(
    exe: &Path,
    old: &Path,
    new: tempfile::TempPath,
) -> anyhow::Result<()> {
    fs::rename(exe, old)
        .with_context(|| format!("failed to back up {}", exe.display()))?;
    if let Err(e) = new.persist(exe) {
        fs::rename(old, exe).with_context(|| {
            format!("failed to restore {} from {}", exe.display(), old.display())
        })?;
        return Err(e).context("failed to install the new binary");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("0.10.0", "0.9.9").unwrap());
        assert!(!is_newer("0.11.0", "0.11.0").unwrap());
        assert!(!is_newer("0.10.12", "0.11.0").unwrap());
        assert!(is_newer("latest", "0.11.0").is_err());
    }

    #[test]
    fn hashes_files() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), "abc").unwrap();
        assert_eq!(
            sha256(file.path()).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn replace_keeps_a_backup_and_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("clash-rs");
        let new = |content: &str| {
            let file = tempfile::NamedTempFile::new_in(&dir).unwrap();
            fs::write(file.path(), content).unwrap();
            file.into_temp_path()
        };
        let old = dir.path().join("clash-rs.old");
        fs::write(&exe, "1").unwrap();

        replace(&exe, new("2")).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"2");
        assert_eq!(fs::read(&old).unwrap(), b"1");

        let missing = new("3");
        fs::remove_file(&missing).unwrap();
        assert!(replace(&exe, missing).is_err());
        assert_eq!(fs::read(&exe).unwrap(), b"2");
    }
}

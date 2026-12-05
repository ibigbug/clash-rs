#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{io, path::PathBuf, sync::OnceLock};

use axum::{Json, response::IntoResponse};
use serde_json::Map;

/// Path of the running binary, remembered from the first call. After an upgrade
/// renames the binary, Linux would report the path of the old one.
pub(super) fn executable() -> io::Result<PathBuf> {
    static EXECUTABLE: OnceLock<PathBuf> = OnceLock::new();
    if let Some(exec) = EXECUTABLE.get() {
        return Ok(exec.clone());
    }
    let exec = std::env::current_exe()?;
    // macOS reports a symlink as is; upgrades must replace its target.
    #[cfg(unix)]
    let exec = exec.canonicalize().unwrap_or(exec);
    Ok(EXECUTABLE.get_or_init(|| exec).clone())
}

/// Restart after a delay that lets the API response reach the client.
pub(super) fn schedule(exec: PathBuf) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        #[cfg(unix)]
        {
            use tracing::info;

            let err = std::process::Command::new(exec)
                .args(std::env::args().skip(1))
                .envs(std::env::vars())
                .exec();
            info!("process restarted: {}", err);
        }
        #[cfg(windows)]
        {
            use tracing::error;

            match std::process::Command::new(exec)
                .args(std::env::args().skip(1))
                .envs(std::env::vars())
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .spawn()
            {
                Ok(_) => {
                    // exit the current process
                    std::process::exit(0);
                }
                Err(e) => {
                    error!("Failed to restart: {}", e);
                }
            }
        }
    });
}

pub async fn handle() -> impl IntoResponse {
    match executable() {
        Ok(exec) => {
            let mut map = Map::new();
            map.insert("status".to_owned(), "ok".into());
            schedule(exec);
            Json(map).into_response()
        }
        Err(e) => {
            (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

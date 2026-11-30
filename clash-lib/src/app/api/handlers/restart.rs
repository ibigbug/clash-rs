#[cfg(unix)]
use std::os::unix::process::CommandExt;

use axum::{Json, response::IntoResponse};
use serde_json::Map;

pub async fn handle() -> impl IntoResponse {
    if crate::config::safe_paths::SafePaths::current()
        .is_some_and(|paths| paths.is_managed())
    {
        return (
            http::StatusCode::CONFLICT,
            "restart the managed core through its service",
        )
            .into_response();
    }
    match std::env::current_exe() {
        Ok(exec) => {
            let mut map = Map::new();
            map.insert("status".to_owned(), "ok".into());
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;

                // The arguments may contain paths relative to the launch
                // directory. It can be gone or inaccessible by now, which does
                // not matter if they are all absolute.
                let working_dir = std::env::current_dir();
                if let Some(dir) = crate::LAUNCH_DIR.get()
                    && let Err(e) = std::env::set_current_dir(dir)
                {
                    tracing::warn!("cannot return to {}: {e}", dir.display());
                }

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

                // Still running, so the restart failed.
                if let Ok(dir) = working_dir {
                    let _ = std::env::set_current_dir(dir);
                }
            });
            Json(map).into_response()
        }
        Err(e) => {
            (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

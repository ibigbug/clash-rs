#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::sync::Arc;

use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use serde_json::Map;
use tokio::sync::Mutex;

use crate::{GlobalState, app::api::AppState};

pub fn routes(global_state: Arc<Mutex<GlobalState>>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/restart", post(handle))
        .with_state(global_state)
}

/// Respond, then have the main loop shut down (which removes the TUN routes)
/// and start the process again with [`exec_self`].
async fn handle(State(global): State<Arc<Mutex<GlobalState>>>) -> impl IntoResponse {
    // Everything is stopped before starting it again, so refuse up front what
    // would fail then, e.g. an executable replaced by an upgrade (Linux then
    // reports it as "/path (deleted)").
    match std::env::current_exe() {
        Ok(exe) if exe.is_file() => {}
        Ok(exe) => {
            return (
                http::StatusCode::INTERNAL_SERVER_ERROR,
                format!("cannot restart: {} not found", exe.display()),
            )
                .into_response();
        }
        Err(e) => {
            return (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response();
        }
    }
    let restart = global.lock().await.restart.clone();
    tokio::spawn(async move {
        // Let the response go out first.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        restart.notify_one();
    });
    let mut map = Map::new();
    map.insert("status".to_owned(), "ok".into());
    Json(map).into_response()
}

/// Replace the current process with a new instance of the same executable, and
/// the same arguments and environment. Only returns if that failed.
pub fn exec_self() -> std::io::Error {
    let exec = match std::env::current_exe() {
        Ok(exec) => exec,
        Err(e) => return e,
    };

    // The arguments may contain paths relative to the launch directory, so the
    // new instance starts there. It can be gone or inaccessible by now, which
    // does not matter if they are all absolute.
    let launch_dir = crate::LAUNCH_DIR.get();

    tracing::info!("restarting {}", exec.display());
    let mut command = std::process::Command::new(exec);
    command.args(std::env::args_os().skip(1));

    #[cfg(unix)]
    {
        // exec keeps the working directory: move there, and back if exec
        // fails, so that a host process is left where it was.
        let previous = std::env::current_dir();
        if let Some(dir) = launch_dir
            && let Err(e) = std::env::set_current_dir(dir)
        {
            tracing::warn!("cannot return to {}: {e}", dir.display());
        }
        let e = command.exec();
        if launch_dir.is_some()
            && let Ok(dir) = previous
        {
            let _ = std::env::set_current_dir(dir);
        }
        e
    }
    #[cfg(windows)]
    {
        match launch_dir {
            Some(dir) if dir.is_dir() => {
                command.current_dir(dir);
            }
            Some(dir) => tracing::warn!("cannot return to {}", dir.display()),
            None => {}
        }
        match command
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
        {
            Ok(_) => std::process::exit(0),
            Err(e) => e,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (launch_dir, command);
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "restart is not supported on this platform",
        )
    }
}

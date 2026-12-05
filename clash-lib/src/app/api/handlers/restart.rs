#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    io,
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{Json, response::IntoResponse};
use serde_json::Map;

/// Set for the process that replaces this one on Windows.
#[cfg(windows)]
const PREVIOUS_PID: &str = "CLASH_RS_PREVIOUS_PID";

/// Windows cannot replace a process in place, so the new one starts while the
/// old one still holds its ports and TUN device. Wait until it is gone.
#[cfg(windows)]
pub(crate) fn wait_for_previous_process() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows::Win32::{
        Foundation::HANDLE,
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };

    let Some(pid) = std::env::var(PREVIOUS_PID)
        .ok()
        .and_then(|pid| pid.parse().ok())
    else {
        return;
    };
    // Opening fails when the process has already exited.
    if let Ok(process) = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
        let process = unsafe { OwnedHandle::from_raw_handle(process.0) };
        let waited =
            unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), 10_000) };
        if waited == windows::Win32::Foundation::WAIT_TIMEOUT {
            eprintln!("previous process {pid} is still running, starting anyway");
        }
    }
}

/// Sockets are inheritable by default on Windows. A new process that inherits
/// the listeners keeps their ports occupied and cannot bind them itself. The
/// standard streams are still passed on, as `Command` duplicates them.
#[cfg(windows)]
fn disable_handle_inheritance() {
    use windows::Win32::Foundation::{
        HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation,
    };

    // Handles are multiples of 4; invalid ones just return an error.
    for handle in (4..=0x4_0000_usize).step_by(4) {
        let _ = unsafe {
            SetHandleInformation(
                HANDLE(handle as _),
                HANDLE_FLAG_INHERIT.0,
                HANDLE_FLAGS(0),
            )
        };
    }
}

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

static PENDING: AtomicBool = AtomicBool::new(false);

/// Whether a restart has been scheduled and not failed yet.
pub(super) fn pending() -> bool {
    PENDING.load(Ordering::SeqCst)
}

/// Restart after a delay that lets the API response reach the client. Returns
/// false if a restart is already pending: on Windows a second one would start a
/// second process.
pub(super) fn schedule(exec: PathBuf) -> bool {
    if PENDING.swap(true, Ordering::SeqCst) {
        return false;
    }
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;

        // The arguments may contain paths relative to the launch directory. It
        // can be gone or inaccessible by now, which does not matter if
        // they are all absolute.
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

            disable_handle_inheritance();
            match std::process::Command::new(exec)
                .args(std::env::args().skip(1))
                .envs(std::env::vars())
                .env(PREVIOUS_PID, std::process::id().to_string())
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
        PENDING.store(false, Ordering::SeqCst);
    });
    true
}

/// Like Mihomo, refuse to touch the executable of an application that embeds
/// the library: it is not clash-rs.
pub(super) fn embedded() -> Option<axum::response::Response> {
    (!crate::is_standalone()).then(|| {
        (
            http::StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "message": "not available when clash-rs is embedded"
            })),
        )
            .into_response()
    })
}

pub async fn handle() -> impl IntoResponse {
    if let Some(response) = embedded() {
        return response;
    }
    // Held until the restart is scheduled, so that no upgrade starts in
    // between.
    let Ok(_upgrade) = super::upgrade::IN_PROGRESS.try_lock() else {
        return (http::StatusCode::CONFLICT, "an upgrade is in progress")
            .into_response();
    };
    match executable() {
        Ok(exec) => {
            let mut map = Map::new();
            map.insert("status".to_owned(), "ok".into());
            // A restart that is already pending answers this request too.
            schedule(exec);
            Json(map).into_response()
        }
        Err(e) => {
            (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
    }
}

//! Starting the process again, possibly from a new executable.

#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{io, path::PathBuf, sync::OnceLock};

/// Set for the process that replaces this one on Windows.
#[cfg(windows)]
const PREVIOUS_PID: &str = "CLASH_RS_PREVIOUS_PID";

/// Windows cannot replace a process in place, so the new one starts while the
/// old one may still hold its ports and TUN device. Wait until it is gone.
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

/// Handles are inheritable unless created otherwise, sockets included. A new
/// process that inherits one keeps what it holds, such as a port, occupied.
/// The standard streams are still passed on, as `Command` duplicates them.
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
/// replaces the binary, Linux would report the old one as deleted.
pub(crate) fn executable() -> io::Result<PathBuf> {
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

/// Replace the current process with a new instance of the same executable, and
/// the same arguments and environment. Only returns if that failed.
pub(crate) fn exec_self() -> std::io::Error {
    let exec = match executable() {
        Ok(exec) => exec,
        Err(e) => return e,
    };

    // The arguments may contain paths relative to the launch directory, so the
    // new instance starts there. It can be gone or inaccessible by now, which
    // does not matter if they are all absolute.
    let launch_dir = super::LAUNCH_DIR.get();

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
        disable_handle_inheritance();
        match command
            .env(PREVIOUS_PID, std::process::id().to_string())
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

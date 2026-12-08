use std::{io, path::Path, process::Command};

/// Set for the process that replaces this one on Windows.
const PREVIOUS_PID: &str = "CLASH_RS_PREVIOUS_PID";

/// Windows cannot replace a process in place, so the new one starts while the
/// old one may still hold its ports and TUN device. Wait until it is gone.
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

/// Windows cannot replace a process in place: start `command` in
/// `launch_dir` as a new process and exit. Only returns if that failed.
pub(super) fn exec(mut command: Command, launch_dir: Option<&Path>) -> io::Error {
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

use std::{io, os::unix::process::CommandExt, path::Path, process::Command};

/// Replace the current process with `command`, started in `launch_dir`. Only
/// returns if that failed.
pub(super) fn exec(mut command: Command, launch_dir: Option<&Path>) -> io::Error {
    // exec keeps the working directory: move there, and back if exec fails,
    // so that a host process is left where it was.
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

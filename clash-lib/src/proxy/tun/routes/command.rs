//! Running the system's route commands.

use std::{io, process::Command};

use tracing::info;

use crate::common::errors::new_io_error;

/// Runs `cmd`, failing with its stderr if it fails.
pub(super) fn run(cmd: &mut Command) -> io::Result<()> {
    run_unless(cmd, |_| false)
}

/// Like [`run`], but a failure whose output (stdout, then stderr) `done`
/// accepts, such as a route that is already there, counts as success.
pub(super) fn run_unless(
    cmd: &mut Command,
    done: impl FnOnce(&str) -> bool,
) -> io::Result<()> {
    let shown = std::iter::once(cmd.get_program())
        .chain(cmd.get_args())
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    info!("executing: {shown}");
    let out = cmd.output()?;
    if out.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if done(&format!("{stdout}{stderr}")) {
        info!("{shown}: already done");
        return Ok(());
    }
    Err(new_io_error(format!("{shown} failed: {}", stderr.trim())))
}

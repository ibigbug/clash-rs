//! Shutting down on signals. The library leaves them to the binary, since a
//! signal handler applies to the whole process.

/// Shut the instance down cleanly on Ctrl-C, and on SIGTERM and SIGHUP on
/// Unix. A further signal, or one before the instance started, exits right
/// away.
pub fn handle() -> Result<(), ctrlc::Error> {
    ctrlc::set_handler(|| {
        // Without an instance to stop, nothing needs cleaning up.
        if !clash::shutdown() {
            tracing::warn!("exiting without cleaning up");
            std::process::exit(130);
        }
        tracing::info!("interrupt again to exit right away");
    })
}

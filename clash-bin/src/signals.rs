//! Shutting down on signals. The library leaves them to the binary, since a
//! signal handler applies to the whole process.

use std::sync::atomic::{AtomicBool, Ordering};

/// Shut down cleanly on Ctrl-C, and on SIGTERM and SIGHUP on Unix. Starting up
/// finishes first. A second signal exits right away, without cleaning up.
pub fn handle() -> Result<(), ctrlc::Error> {
    static SIGNALLED: AtomicBool = AtomicBool::new(false);
    ctrlc::set_handler(|| {
        if SIGNALLED.swap(true, Ordering::SeqCst) || !clash::shutdown() {
            tracing::warn!("exiting without cleaning up");
            std::process::exit(130);
        }
        tracing::info!("interrupt again to exit right away");
    })
}

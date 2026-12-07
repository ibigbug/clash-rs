//! Control over the clash-rs process itself: restarting it, replacing its
//! executable, and where it was launched from.

mod exec;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::{Mutex, Notify, OwnedMutexGuard};

#[cfg(windows)]
pub(crate) use exec::wait_for_previous_process;
pub(crate) use exec::{exec_self, executable};

/// How long a scheduled restart waits, so that the API response that asked
/// for it reaches the client.
const RESTART_DELAY: Duration = Duration::from_secs(1);

/// Restart and upgrade state of one instance.
pub(crate) struct ProcessControl {
    /// The process is the clash-rs binary itself rather than an application
    /// that embeds the library. Only then may it restart or replace its
    /// executable.
    standalone: bool,
    /// Asks the main loop to shut down and start the process again.
    restart: Notify,
    restart_pending: AtomicBool,
    /// Held while the executable is being replaced, or a restart scheduled,
    /// so that the two never overlap.
    executable: Arc<Mutex<()>>,
    /// The new binary is in place and only a restart is missing. Upgrading
    /// again would replace the backup of the version that is still running.
    upgrade_installed: AtomicBool,
}

impl ProcessControl {
    pub(crate) fn new(standalone: bool) -> Arc<Self> {
        Arc::new(Self {
            standalone,
            restart: Notify::new(),
            restart_pending: AtomicBool::new(false),
            executable: Arc::new(Mutex::new(())),
            upgrade_installed: AtomicBool::new(false),
        })
    }

    pub(crate) fn standalone(&self) -> bool {
        self.standalone
    }

    /// Exclusive access to the executable, unless someone else holds it.
    pub(crate) fn try_lock_executable(&self) -> Option<OwnedMutexGuard<()>> {
        self.executable.clone().try_lock_owned().ok()
    }

    /// Whether a restart has been scheduled.
    pub(crate) fn restart_pending(&self) -> bool {
        self.restart_pending.load(Ordering::SeqCst)
    }

    /// Have the main loop shut down (which removes the TUN routes) and start
    /// the process again with [`exec_self`], after [`RESTART_DELAY`]. A
    /// restart that is already pending covers this request too.
    pub(crate) fn schedule_restart(self: &Arc<Self>) {
        if self.restart_pending.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RESTART_DELAY).await;
            this.restart.notify_one();
        });
    }

    /// Resolves once a scheduled restart is due.
    pub(crate) async fn restart_requested(&self) {
        self.restart.notified().await
    }

    pub(crate) fn upgrade_installed(&self) -> bool {
        self.upgrade_installed.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_upgrade_installed(&self) {
        self.upgrade_installed.store(true, Ordering::SeqCst);
    }
}

/// Directory the process was launched from, if it has since moved elsewhere.
/// Process-wide, like the working directory itself.
static LAUNCH_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Change the working directory of the process. A restart returns to the
/// original one, as relative command-line arguments refer to it.
pub fn change_working_dir(dir: &Path) -> std::io::Result<()> {
    let launch_dir = std::env::current_dir();
    std::env::set_current_dir(dir)?;
    if let Ok(launch_dir) = launch_dir {
        LAUNCH_DIR.get_or_init(|| launch_dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_lock_is_exclusive() {
        let control = ProcessControl::new(true);
        let guard = control.try_lock_executable().unwrap();
        assert!(control.try_lock_executable().is_none());
        drop(guard);
        assert!(control.try_lock_executable().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_is_scheduled_once() {
        let control = ProcessControl::new(true);
        assert!(!control.restart_pending());
        control.schedule_restart();
        control.schedule_restart();
        assert!(control.restart_pending());
        control.restart_requested().await;
        // Only one notification was stored.
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                control.restart_requested()
            )
            .await
            .is_err()
        );
    }
}

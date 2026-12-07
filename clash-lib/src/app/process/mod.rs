//! Control over the clash-rs process itself: restarting it and replacing its
//! executable.

#[cfg(not(any(unix, windows)))]
mod other;
#[cfg(not(any(unix, windows)))]
use other::exec;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::exec;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::exec;

use std::{
    io,
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::{Mutex, Notify, OwnedMutexGuard};

#[cfg(windows)]
pub(crate) use windows::wait_for_previous_process;

/// How long a scheduled restart waits, so that the API response that asked
/// for it reaches the client.
const RESTART_DELAY: Duration = Duration::from_secs(1);

/// Restart and upgrade state of one instance.
pub(crate) struct ProcessControl {
    /// The process is the clash-rs binary itself rather than an application
    /// that embeds the library. Only then may it restart or replace its
    /// executable.
    standalone: bool,
    /// Directory the process was launched from, if it has since moved
    /// elsewhere. A restart returns there, as relative command-line arguments
    /// refer to it.
    launch_dir: Option<PathBuf>,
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
    pub(crate) fn new(standalone: bool, launch_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            standalone,
            launch_dir,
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
    /// the process again with [`Self::exec_self`], after [`RESTART_DELAY`]. A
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

    /// Replace the current process with a new instance of the same
    /// executable, with the same arguments and environment, started in the
    /// launch directory. Only returns if that failed.
    pub(crate) fn exec_self(&self) -> io::Error {
        let path = match executable() {
            Ok(path) => path,
            Err(e) => return e,
        };
        tracing::info!("restarting {}", path.display());
        let mut command = std::process::Command::new(path);
        command.args(std::env::args_os().skip(1));
        // The launch directory can be gone or inaccessible by now, which does
        // not matter if the arguments are all absolute.
        exec(command, self.launch_dir.as_deref())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_lock_is_exclusive() {
        let control = ProcessControl::new(true, None);
        let guard = control.try_lock_executable().unwrap();
        assert!(control.try_lock_executable().is_none());
        drop(guard);
        assert!(control.try_lock_executable().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn restart_is_scheduled_once() {
        let control = ProcessControl::new(true, None);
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

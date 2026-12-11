use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

/// Coalescing "poll the stack soon" signal: any number of kicks between two
/// polls wake the stack task once.
#[derive(Default)]
pub(crate) struct StackKick {
    pending: AtomicBool,
    notify: Notify,
}

impl StackKick {
    pub(crate) fn kick(&self) {
        // AcqRel so the stack task's `take` sees writes made before the kick.
        if !self.pending.swap(true, Ordering::AcqRel) {
            self.notify.notify_one();
        }
    }

    /// Clears the pending flag; call right before polling the stack.
    pub(crate) fn take(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    /// Waits for a kick, then clears it. Skips permits left by a `take`.
    pub(crate) async fn kicked(&self) {
        loop {
            self.notify.notified().await;
            if self.take() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    #[test]
    fn burst_of_kicks_wakes_once() {
        let kick = StackKick::default();
        for _ in 0..1000 {
            kick.kick();
        }
        assert!(kick.kicked().now_or_never().is_some());
        assert!(
            kick.kicked().now_or_never().is_none(),
            "a burst must coalesce into a single wakeup"
        );
    }

    #[test]
    fn kick_after_take_wakes_again() {
        let kick = StackKick::default();
        kick.kick();
        assert!(kick.kicked().now_or_never().is_some());
        kick.kick();
        assert!(kick.kicked().now_or_never().is_some());
    }

    #[test]
    fn take_consumes_the_kick() {
        let kick = StackKick::default();
        kick.kick();
        assert!(kick.take());
        assert!(
            kick.kicked().now_or_never().is_none(),
            "a kick served by take must not wake again"
        );
        kick.kick();
        assert!(kick.kicked().now_or_never().is_some());
    }

    #[tokio::test]
    async fn kick_wakes_a_waiting_task() {
        let kick = StackKick::default();
        let mut waiter = std::pin::pin!(kick.kicked());
        assert!(futures::poll!(waiter.as_mut()).is_pending());
        kick.kick();
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("kick must wake the waiter");
    }

    /// A `select!` arm that loses after being woken must not lose the kick.
    #[tokio::test]
    async fn kick_survives_a_cancelled_waiter() {
        let kick = StackKick::default();
        {
            let mut waiter = std::pin::pin!(kick.kicked());
            assert!(futures::poll!(waiter.as_mut()).is_pending());
            kick.kick();
        }
        assert!(kick.kicked().now_or_never().is_some());
    }

    /// Cross-thread kicks racing the consumer's `take` must still lead it
    /// to observe the last write made before a kick.
    #[test]
    fn kicks_racing_take_are_never_lost() {
        use std::sync::{Arc, atomic::AtomicUsize};
        const N: usize = 20_000;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let kick = Arc::new(StackKick::default());
        let seq = Arc::new(AtomicUsize::new(0));
        let producer = std::thread::spawn({
            let (kick, seq) = (kick.clone(), seq.clone());
            move || {
                for i in 1..=N {
                    seq.store(i, Ordering::Relaxed);
                    kick.kick();
                }
            }
        });
        rt.block_on(async {
            loop {
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    kick.kicked(),
                )
                .await
                .expect("kick lost");
                kick.take();
                if seq.load(Ordering::Relaxed) == N {
                    break;
                }
            }
        });
        producer.join().unwrap();
    }
}

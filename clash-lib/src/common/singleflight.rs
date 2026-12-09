//! Coalesces concurrent calls for the same key into one execution.

use std::{
    collections::HashMap,
    future::Future,
    hash::Hash,
    sync::{Arc, Mutex, MutexGuard, Weak},
};

use tokio::sync::OnceCell;

type Table<K, V> = Mutex<HashMap<K, Weak<Flight<K, V>>>>;

pub struct SingleFlight<K: Hash + Eq, V> {
    table: Arc<Table<K, V>>,
}

struct Flight<K: Hash + Eq, V> {
    key: K,
    table: Arc<Table<K, V>>,
    result: OnceCell<V>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl<K: Hash + Eq, V> Flight<K, V> {
    /// Removes this flight's entry, leaving a newer one for the key alone.
    fn unlink(&self) {
        let mut table = lock(&self.table);
        if table
            .get(&self.key)
            .is_some_and(|w| std::ptr::eq(w.as_ptr(), self))
        {
            table.remove(&self.key);
        }
    }
}

impl<K: Hash + Eq, V> Drop for Flight<K, V> {
    // Every caller left, whether done, cancelled or panicked.
    fn drop(&mut self) {
        self.unlink();
    }
}

impl<K: Hash + Eq + Clone, V: Clone> SingleFlight<K, V> {
    /// Runs `init` once for overlapping calls with the same key and gives
    /// each caller the result. If the running caller is cancelled or
    /// panics, a waiting caller runs its own `init`.
    pub async fn work<F, Fut>(&self, key: K, init: F) -> V
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V>,
    {
        let flight = self.join(key);
        flight
            .result
            .get_or_init(|| async {
                let value = init().await;
                flight.unlink();
                value
            })
            .await
            .clone()
    }

    fn join(&self, key: K) -> Arc<Flight<K, V>> {
        let mut table = lock(&self.table);
        if let Some(flight) = table.get(&key).and_then(Weak::upgrade) {
            return flight;
        }
        let flight = Arc::new(Flight {
            key: key.clone(),
            table: self.table.clone(),
            result: OnceCell::new(),
        });
        table.insert(key, Arc::downgrade(&flight));
        flight
    }
}

impl<K: Hash + Eq, V> SingleFlight<K, V> {
    /// Later calls start fresh instead of joining running ones, which still
    /// finish for their own callers.
    pub fn clear(&self) {
        lock(&self.table).clear();
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        lock(&self.table).is_empty()
    }
}

impl<K: Hash + Eq, V> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self {
            table: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
        time::Duration,
    };

    use futures::FutureExt;
    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn overlapping_calls_run_once() {
        let sf = SingleFlight::default();
        let runs = AtomicUsize::new(0);
        let gate = Notify::new();
        let call = || {
            sf.work("k", || async {
                runs.fetch_add(1, SeqCst);
                gate.notified().await;
                7
            })
        };
        let (a, b, c, _) = tokio::join!(call(), call(), call(), async {
            tokio::task::yield_now().await;
            gate.notify_one();
        });
        assert_eq!((a, b, c), (7, 7, 7));
        assert_eq!(runs.load(SeqCst), 1);
        assert!(sf.is_empty());
        assert_eq!(sf.work("k", || async { 8 }).await, 8);
    }

    #[tokio::test]
    async fn a_waiter_takes_over_from_a_cancelled_caller() {
        let sf = SingleFlight::default();
        let mut first = Box::pin(sf.work("k", std::future::pending::<i32>));
        assert!((&mut first).now_or_never().is_none());
        let mut second = Box::pin(sf.work("k", || async { 2 }));
        assert!((&mut second).now_or_never().is_none());
        drop(first);
        assert_eq!(second.await, 2);
        assert!(sf.is_empty());
    }

    #[tokio::test]
    async fn abandoned_keys_are_removed() {
        let sf = SingleFlight::<u32, ()>::default();
        for i in 0..100 {
            let work = sf.work(i, std::future::pending);
            let _ = tokio::time::timeout(Duration::from_millis(1), work).await;
        }
        assert!(sf.is_empty());
    }

    #[tokio::test]
    async fn a_panicking_init_releases_the_key() {
        let sf = SingleFlight::default();
        let work = sf.work("k", || async { panic!("boom") });
        assert!(
            std::panic::AssertUnwindSafe(work)
                .catch_unwind()
                .await
                .is_err()
        );
        assert!(sf.is_empty());
        assert_eq!(sf.work("k", || async { 1 }).await, 1);
    }

    #[tokio::test]
    async fn clear_detaches_running_calls() {
        let sf = SingleFlight::default();
        let old_gate = Notify::new();
        let mut old = Box::pin(sf.work("k", || async {
            old_gate.notified().await;
            1
        }));
        assert!((&mut old).now_or_never().is_none());
        sf.clear();

        let new_gate = Notify::new();
        let mut new = Box::pin(sf.work("k", || async {
            new_gate.notified().await;
            2
        }));
        assert!((&mut new).now_or_never().is_none());
        old_gate.notify_one();
        assert_eq!(old.await, 1);

        // The old call finishing leaves the new one registered.
        let mut joined = Box::pin(sf.work("k", || async { 3 }));
        assert!((&mut joined).now_or_never().is_none());
        new_gate.notify_one();
        assert_eq!(tokio::join!(new, joined), (2, 2));
        assert!(sf.is_empty());
    }
}

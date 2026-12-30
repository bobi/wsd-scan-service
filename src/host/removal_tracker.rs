use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

pub struct DeviceRemovalTracker {
    grace_period: Duration,
    removals: Arc<Mutex<HashMap<String, (u64, CancellationToken)>>>,
    next_gen: AtomicU64,
}

impl DeviceRemovalTracker {
    pub fn new(grace_period: Duration) -> Self {
        Self {
            grace_period,
            removals: Arc::new(Mutex::new(HashMap::new())),
            next_gen: AtomicU64::new(1),
        }
    }

    pub fn schedule<F, Fut>(&self, device_id: String, removal_action: F)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        info!(%device_id, "Device marked for removal (grace period started)");
        self.cancel(&device_id);

        let token = CancellationToken::new();
        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.removals.lock().expect("removal tracker lock poisoned");
            guard.insert(device_id.clone(), (generation, token.clone()));
        }

        let delay = self.grace_period;
        let removals = Arc::clone(&self.removals);
        tokio::spawn(async move {
            tokio::select! {
                _ = token.cancelled() => {
                    debug!(%device_id, "Device removal cancelled");
                }
                _ = tokio::time::sleep(delay) => {
                    if !token.is_cancelled() {
                        removal_action().await;
                    }
                }
            }

            let mut guard = removals.lock().expect("removal tracker lock poisoned");
            if guard.get(&device_id).is_some_and(|(g, _)| *g == generation) {
                guard.remove(&device_id);
            }
        });
    }

    pub fn cancel(&self, device_id: &str) {
        let mut guard = self.removals.lock().expect("removal tracker lock poisoned");
        if let Some((_, token)) = guard.remove(device_id) {
            token.cancel();
        }
    }

    pub fn cancel_all(&self) {
        let mut guard = self.removals.lock().expect("removal tracker lock poisoned");
        for (_, (_, token)) in guard.drain() {
            token.cancel();
        }
    }
}

impl Drop for DeviceRemovalTracker {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    #[tokio::test]
    async fn executes_cancels_and_reschedules() {
        let tracker = DeviceRemovalTracker::new(Duration::from_millis(50));

        let ran = Arc::new(AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);
        tracker.schedule("dev-1".to_string(), move || async move {
            ran_clone.store(true, Ordering::SeqCst);
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(ran.load(Ordering::SeqCst));
        assert!(tracker.removals.lock().unwrap().is_empty());

        let cancelled_ran = Arc::new(AtomicBool::new(false));
        let cancelled_clone = Arc::clone(&cancelled_ran);
        tracker.schedule("dev-2".to_string(), move || async move {
            cancelled_clone.store(true, Ordering::SeqCst);
        });
        tracker.cancel("dev-2");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!cancelled_ran.load(Ordering::SeqCst));
        assert!(tracker.removals.lock().unwrap().is_empty());
    }
}

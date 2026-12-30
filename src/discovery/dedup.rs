use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Bounded FIFO duplicate detector matching WsdScanService.Discovery.Utils.DuplicateDetector.
#[derive(Debug)]
pub struct DuplicateDetector<T> {
    capacity: usize,
    queue: VecDeque<T>,
    set: HashSet<T>,
}

impl<T: Eq + Hash + Clone> DuplicateDetector<T> {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "capacity must be positive");
        Self {
            capacity,
            queue: VecDeque::with_capacity(capacity),
            set: HashSet::with_capacity(capacity),
        }
    }

    pub fn add_if_not_duplicate(&mut self, value: T) -> bool {
        if self.set.contains(&value) {
            return false;
        }
        if self.set.len() == self.capacity
            && let Some(oldest) = self.queue.pop_back()
        {
            self.set.remove(&oldest);
        }
        self.queue.push_front(value.clone());
        self.set.insert(value);
        true
    }

    pub fn remove(&mut self, value: &T) -> bool {
        if self.set.remove(value) {
            if let Some(pos) = self.queue.iter().position(|x| x == value) {
                self.queue.remove(pos);
            }
            true
        } else {
            false
        }
    }

    pub fn clear(&mut self) {
        self.queue.clear();
        self.set.clear();
    }
}

/// Tracks outbound Probe/Resolve MessageIDs and their last transmission timestamp to enforce
/// DPWS R4065/R4066 (`MATCH_TIMEOUT`) and `wsa:RelatesTo` correlation.
pub(crate) struct ActiveRequestTracker {
    timeout: Duration,
    sent: Mutex<HashMap<String, Instant>>,
}

impl ActiveRequestTracker {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            sent: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn record_at(&self, message_id: String, now: Instant) {
        let mut guard = self.sent.lock().expect("active requests lock poisoned");
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < self.timeout);
        guard.insert(message_id, now);
    }

    pub(crate) fn record(&self, message_id: String) {
        self.record_at(message_id, Instant::now());
    }

    pub(crate) fn is_valid_match_at(&self, relates_to: Option<&str>, now: Instant) -> bool {
        let Some(rel) = relates_to else {
            return false;
        };
        let mut guard = self.sent.lock().expect("active requests lock poisoned");
        guard.retain(|_, ts| now.saturating_duration_since(*ts) < self.timeout);
        guard.contains_key(rel)
    }

    pub(crate) fn is_valid_match(&self, relates_to: Option<&str>) -> bool {
        self.is_valid_match_at(relates_to, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_detector_evicts_fifo_and_supports_remove_clear() {
        let mut det = DuplicateDetector::new(2);

        assert!(det.add_if_not_duplicate("msg-1".to_string()));
        assert!(!det.add_if_not_duplicate("msg-1".to_string()));
        assert!(det.add_if_not_duplicate("msg-2".to_string()));
        assert!(det.add_if_not_duplicate("msg-3".to_string())); // evicts msg-1

        assert!(!det.add_if_not_duplicate("msg-2".to_string()));
        assert!(!det.add_if_not_duplicate("msg-3".to_string()));
        assert!(det.add_if_not_duplicate("msg-1".to_string())); // re-added

        assert!(det.remove(&"msg-1".to_string()));
        assert!(!det.remove(&"msg-1".to_string()));
        assert!(det.add_if_not_duplicate("msg-1".to_string()));

        det.clear();
        assert!(det.add_if_not_duplicate("msg-1".to_string()));
        assert!(det.add_if_not_duplicate("msg-3".to_string()));
    }

    #[test]
    fn active_request_tracker_validates_relates_to_and_expiry() {
        let tracker = ActiveRequestTracker::new(Duration::from_secs(10));
        let t0 = Instant::now();
        tracker.record_at("urn:uuid:probe-1".to_string(), t0);

        assert!(tracker.is_valid_match_at(Some("urn:uuid:probe-1"), t0 + Duration::from_secs(5)));
        assert!(!tracker.is_valid_match_at(Some("urn:uuid:unknown"), t0 + Duration::from_secs(5)));
        assert!(!tracker.is_valid_match_at(None, t0 + Duration::from_secs(5)));
        assert!(!tracker.is_valid_match_at(Some("urn:uuid:probe-1"), t0 + Duration::from_secs(10)));
    }
}

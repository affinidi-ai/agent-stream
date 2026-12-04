//! Rate limit for a WARN that can repeat as often as its cause does, such as a
//! full queue or a request header any caller can send.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The shortest time between two WARNs of one [`WarnThrottle`].
pub const WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Rate-limits a repeating WARN to one per [`WARN_INTERVAL`]. `record` counts
/// an occurrence and, when a WARN may be logged, returns how many occurrences
/// it stands for.
pub struct WarnThrottle {
    pending: AtomicU64,
    last: std::sync::Mutex<Option<Instant>>,
}

impl WarnThrottle {
    pub const fn new() -> Self {
        Self {
            pending: AtomicU64::new(0),
            last: std::sync::Mutex::new(None),
        }
    }

    pub fn record(&self) -> Option<u64> {
        self.pending
            .fetch_add(1, Ordering::Relaxed);
        let Ok(mut last) = self.last.try_lock() else {
            return None;
        };
        if last.is_some_and(|at| at.elapsed() < WARN_INTERVAL) {
            return None;
        }
        *last = Some(Instant::now());
        Some(
            self.pending
                .swap(0, Ordering::Relaxed),
        )
    }

    /// Let the next occurrence be logged, as if the interval had passed.
    #[cfg(test)]
    pub fn expire(&self) {
        *self.last.lock().unwrap() = Instant::now().checked_sub(WARN_INTERVAL);
    }
}

impl Default for WarnThrottle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warn_throttle_logs_once_per_interval_and_counts_what_it_held_back() {
        let throttle = WarnThrottle::new();
        assert_eq!(throttle.record(), Some(1), "the first occurrence is logged");
        assert_eq!(throttle.record(), None);
        assert_eq!(throttle.record(), None);

        throttle.expire();
        assert_eq!(throttle.record(), Some(3), "the next WARN reports the held-back occurrences");
    }
}

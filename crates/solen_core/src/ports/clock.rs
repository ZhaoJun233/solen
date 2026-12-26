//! Monotonic time for local deadlines, independent of wall-clock corrections.

use std::time::{Duration, Instant};

/// Compare readings only within the same clock. They are not timestamps and must not be persisted.
pub trait MonotonicClock: Send + Sync + 'static {
    /// Nondecreasing elapsed time from a fixed origin. Zero is a valid reading.
    #[must_use]
    fn now_monotonic(&self) -> Duration;
}

/// System monotonic clock backed by [`Instant`]. Clones share the same origin.
#[derive(Debug, Clone)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    /// Anchors a new independent clock at construction time.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_monotonic(&self) -> Duration {
        self.origin.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use crate::ports::{MonotonicClock, SystemMonotonicClock};

    #[derive(Default)]
    struct ManualClock(AtomicU64);

    impl MonotonicClock for ManualClock {
        fn now_monotonic(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::Relaxed))
        }
    }

    #[test]
    fn injected_clock_can_pause_and_advance_without_sleeping() {
        let manual = Arc::new(ManualClock::default());
        let clock: Arc<dyn MonotonicClock> = manual.clone();
        assert_eq!(clock.now_monotonic(), Duration::ZERO);
        manual.0.store(1_250, Ordering::Relaxed);
        let advanced = clock.now_monotonic();
        assert_eq!(advanced, Duration::from_millis(1_250));
        assert_eq!(clock.now_monotonic(), advanced);
    }

    #[test]
    fn system_clock_clones_keep_the_same_origin() {
        let clock = SystemMonotonicClock::default();
        let before = clock.now_monotonic();
        let cloned = clock.clone();
        assert_eq!(cloned.origin, clock.origin);
        assert!(cloned.now_monotonic() >= before);
    }
}

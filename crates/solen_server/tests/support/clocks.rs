use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use chrono::{DateTime, Utc};
use solen_core::ports::MonotonicClock;

#[derive(Debug)]
pub struct VirtualClock(AtomicI64);

impl VirtualClock {
    pub fn new(unix_secs: i64) -> Self {
        Self(AtomicI64::new(unix_secs))
    }

    pub fn advance(&self, delta_secs: i64) {
        self.0.fetch_add(delta_secs, Ordering::AcqRel);
    }

    pub fn unix_secs(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }

    pub fn now_utc(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.unix_secs(), 0).expect("valid timestamp")
    }
}

impl TimeSource for VirtualClock {
    fn now(&self) -> DateTime<Utc> {
        self.now_utc()
    }
}

#[derive(Default)]
pub struct ManualMonotonic(AtomicU64);

impl ManualMonotonic {
    pub fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::AcqRel);
    }
}

impl MonotonicClock for ManualMonotonic {
    fn now_monotonic(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Acquire))
    }
}

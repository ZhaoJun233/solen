//! Deterministic per-provider three-state circuit breaker (`Closed` / `Open` / `HalfOpen`).

use solen_core::error::ErrorKind;

/// Three-state circuit breaker status for a single upstream provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Requests flow normally.
    Closed,
    /// Upstream tripped after consecutive transient failures; fast-fail until cooldown expires.
    Open {
        /// Unix timestamp (seconds) after which a half-open probe is permitted.
        retry_after_unix: i64,
    },
    /// Allowing a single probe request to check upstream recovery.
    HalfOpen,
}

/// Kind of permit granted by [`CircuitBreaker::try_acquire_permit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbePermit {
    /// Ordinary request permit in the `Closed` state.
    Closed,
    /// Exclusive recovery probe permit in the `HalfOpen` state.
    HalfOpen,
}

/// Deterministic per-provider circuit breaker driven by caller-supplied timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_secs: i64,
    consecutive_failures: u32,
    state: CircuitState,
    half_open_probe_in_flight: bool,
}

impl CircuitBreaker {
    /// Constructs a new circuit breaker with a minimum threshold of 1 failure and 1s cooldown.
    #[must_use]
    pub const fn new(failure_threshold: u32, cooldown_secs: i64) -> Self {
        let clamped_threshold = if failure_threshold == 0 {
            1
        } else {
            failure_threshold
        };
        let clamped_cooldown = if cooldown_secs < 1 { 1 } else { cooldown_secs };
        Self {
            failure_threshold: clamped_threshold,
            cooldown_secs: clamped_cooldown,
            consecutive_failures: 0,
            state: CircuitState::Closed,
            half_open_probe_in_flight: false,
        }
    }

    /// Returns the current circuit state evaluated at `now_unix` (transitions `Open` -> `HalfOpen`).
    pub fn evaluate(&mut self, now_unix: i64) -> CircuitState {
        if let CircuitState::Open { retry_after_unix } = self.state
            && now_unix >= retry_after_unix
        {
            self.state = CircuitState::HalfOpen;
            self.half_open_probe_in_flight = false;
        }
        self.state
    }

    /// Returns `true` when the provider is allowed to accept a request at `now_unix`.
    pub fn allows_request(&mut self, now_unix: i64) -> bool {
        match self.evaluate(now_unix) {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => !self.half_open_probe_in_flight,
            CircuitState::Open { .. } => false,
        }
    }

    /// Attempts to claim a permit for a request at `now_unix` (allows only one in-flight probe in `HalfOpen`).
    pub fn try_acquire(&mut self, now_unix: i64) -> bool {
        self.try_acquire_permit(now_unix).is_some()
    }

    /// Attempts to claim a permit and reports whether it is an exclusive `HalfOpen` probe.
    pub(crate) fn try_acquire_permit(&mut self, now_unix: i64) -> Option<ProbePermit> {
        match self.evaluate(now_unix) {
            CircuitState::Closed => Some(ProbePermit::Closed),
            CircuitState::HalfOpen => {
                if self.half_open_probe_in_flight {
                    None
                } else {
                    self.half_open_probe_in_flight = true;
                    Some(ProbePermit::HalfOpen)
                }
            }
            CircuitState::Open { .. } => None,
        }
    }

    /// Releases a `HalfOpen` probe slot without counting a failure (for example on cancellation).
    pub const fn release_probe(&mut self) {
        self.half_open_probe_in_flight = false;
    }

    /// Records a successful upstream response, resetting the breaker to [`CircuitState::Closed`].
    pub const fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = CircuitState::Closed;
        self.half_open_probe_in_flight = false;
    }

    /// Records an error outcome; only retryable [`ErrorKind`]s (`Transient`/`Timeout`) trip it.
    pub const fn record_error(&mut self, kind: ErrorKind, now_unix: i64) {
        self.half_open_probe_in_flight = false;
        if !kind.is_retryable() {
            return;
        }
        if matches!(self.state, CircuitState::HalfOpen) {
            self.state = CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            };
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= self.failure_threshold {
            self.state = CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            };
        }
    }
}

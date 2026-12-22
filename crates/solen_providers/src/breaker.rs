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

/// Identity of one permit granted by [`CircuitBreaker::acquire`].
///
/// `generation` changes on every breaker transition, and `probe_id` uniquely identifies one
/// in-flight `HalfOpen` probe. Late results from an older `Closed` generation can therefore never
/// close, reopen, or release a newer `HalfOpen` probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BreakerPermit {
    pub(crate) provider_id: String,
    pub(crate) is_half_open: bool,
    pub(crate) generation: u64,
    pub(crate) probe_id: Option<u64>,
}

/// Deterministic per-provider circuit breaker driven by caller-supplied timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_secs: i64,
    consecutive_failures: u32,
    state: CircuitState,
    generation: u64,
    next_probe_id: u64,
    active_probe_id: Option<u64>,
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
            generation: 0,
            next_probe_id: 0,
            active_probe_id: None,
        }
    }

    /// Returns the current circuit state evaluated at `now_unix` (transitions `Open` -> `HalfOpen`).
    pub fn evaluate(&mut self, now_unix: i64) -> CircuitState {
        if let CircuitState::Open { retry_after_unix } = self.state
            && now_unix >= retry_after_unix
        {
            self.transition(CircuitState::HalfOpen);
        }
        self.state
    }

    /// Returns `true` when the provider is allowed to accept a request at `now_unix`.
    pub fn allows_request(&mut self, now_unix: i64) -> bool {
        match self.evaluate(now_unix) {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => self.active_probe_id.is_none(),
            CircuitState::Open { .. } => false,
        }
    }

    /// Attempts to claim a permit for a request at `now_unix` (allows only one in-flight probe in `HalfOpen`).
    pub fn try_acquire(&mut self, now_unix: i64) -> bool {
        self.acquire("", now_unix).is_some()
    }

    /// Attempts to claim a permit carrying the breaker's full identity at `now_unix`.
    pub(crate) fn acquire(&mut self, provider_id: &str, now_unix: i64) -> Option<BreakerPermit> {
        match self.evaluate(now_unix) {
            CircuitState::Closed => Some(BreakerPermit {
                provider_id: provider_id.to_owned(),
                is_half_open: false,
                generation: self.generation,
                probe_id: None,
            }),
            CircuitState::HalfOpen => {
                if self.active_probe_id.is_some() {
                    return None;
                }
                let probe_id = self.next_probe_id;
                self.next_probe_id = self.next_probe_id.saturating_add(1);
                self.active_probe_id = Some(probe_id);
                Some(BreakerPermit {
                    provider_id: provider_id.to_owned(),
                    is_half_open: true,
                    generation: self.generation,
                    probe_id: Some(probe_id),
                })
            }
            CircuitState::Open { .. } => None,
        }
    }

    /// Releases a `HalfOpen` probe slot without counting a failure (for example on cancellation).
    pub const fn release_probe(&mut self) {
        self.active_probe_id = None;
    }

    /// Releases the active probe slot only when `permit` still owns that exact probe.
    pub(crate) fn release_permit(&mut self, permit: &BreakerPermit) {
        if permit.is_half_open
            && permit.generation == self.generation
            && matches!(self.state, CircuitState::HalfOpen)
            && permit.probe_id.is_some()
            && self.active_probe_id == permit.probe_id
        {
            self.active_probe_id = None;
        }
    }

    /// Records a permit-bound success, ignoring results from an expired generation or probe.
    pub(crate) fn record_permit_success(&mut self, permit: &BreakerPermit) {
        if permit.generation != self.generation {
            return;
        }
        if permit.is_half_open {
            if !matches!(self.state, CircuitState::HalfOpen)
                || permit.probe_id.is_none()
                || self.active_probe_id != permit.probe_id
            {
                return;
            }
            self.consecutive_failures = 0;
            self.transition(CircuitState::Closed);
            return;
        }
        if matches!(self.state, CircuitState::Closed) {
            self.consecutive_failures = 0;
        }
    }

    /// Records a permit-bound error; only retryable [`ErrorKind`]s (`Transient`/`Timeout`) trip it.
    pub(crate) fn record_permit_error(
        &mut self,
        permit: &BreakerPermit,
        kind: ErrorKind,
        now_unix: i64,
    ) {
        if permit.generation != self.generation {
            return;
        }
        if permit.is_half_open {
            if !matches!(self.state, CircuitState::HalfOpen)
                || permit.probe_id.is_none()
                || self.active_probe_id != permit.probe_id
            {
                return;
            }
            self.active_probe_id = None;
            if !kind.is_retryable() {
                return;
            }
            self.transition(CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            });
            return;
        }
        if !matches!(self.state, CircuitState::Closed) || !kind.is_retryable() {
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= self.failure_threshold {
            self.transition(CircuitState::Open {
                retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
            });
        }
    }

    /// Records a successful upstream response without permit identity (legacy direct calls).
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        if !matches!(self.state, CircuitState::Closed) || self.active_probe_id.is_some() {
            self.transition(CircuitState::Closed);
        }
    }

    /// Records an error outcome without permit identity (legacy direct calls).
    pub fn record_error(&mut self, kind: ErrorKind, now_unix: i64) {
        match self.state {
            CircuitState::HalfOpen => {
                self.active_probe_id = None;
                if kind.is_retryable() {
                    self.transition(CircuitState::Open {
                        retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
                    });
                }
            }
            CircuitState::Closed => {
                if !kind.is_retryable() {
                    return;
                }
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.failure_threshold {
                    self.transition(CircuitState::Open {
                        retry_after_unix: now_unix.saturating_add(self.cooldown_secs),
                    });
                }
            }
            CircuitState::Open { .. } => {}
        }
    }

    /// Enters a new breaker generation, clearing any probe slot owned by the previous generation.
    fn transition(&mut self, next: CircuitState) {
        self.state = next;
        self.active_probe_id = None;
        self.generation = self.generation.saturating_add(1);
    }
}

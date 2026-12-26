//! Deterministic per-provider three-state circuit breaker (`Closed` / `Open` / `HalfOpen`).

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use solen_core::error::ErrorKind;
use solen_core::ports::{MonotonicClock, SystemMonotonicClock};

/// Three-state circuit breaker status for a single upstream provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Requests flow normally.
    Closed,
    /// Upstream tripped after consecutive transient failures; fast-fail until cooldown expires.
    Open {
        /// Estimated Unix retry time, projected from the remaining cooldown at inspection.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Closed,
    Open { since: Duration },
    HalfOpen,
}

// Lazy initialization preserves the public const constructor and a shared origin across clones.
static SYSTEM_CLOCK: LazyLock<Arc<dyn MonotonicClock>> =
    LazyLock::new(|| Arc::new(SystemMonotonicClock::new()));

#[derive(Clone)]
struct BreakerClock(Option<Arc<dyn MonotonicClock>>);

impl BreakerClock {
    fn now(&self) -> Duration {
        self.0
            .as_ref()
            .unwrap_or_else(|| &SYSTEM_CLOCK)
            .now_monotonic()
    }
}

impl std::fmt::Debug for BreakerClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Injected"
        } else {
            "System"
        })
    }
}

impl PartialEq for BreakerClock {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for BreakerClock {}

/// Per-provider circuit breaker with a monotonic cooldown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_secs: i64,
    consecutive_failures: u32,
    clock: BreakerClock,
    state: Phase,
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
            clock: BreakerClock(None),
            state: Phase::Closed,
            generation: 0,
            next_probe_id: 0,
            active_probe_id: None,
        }
    }

    /// Uses an injected monotonic clock for deterministic cooldowns.
    #[must_use]
    pub fn with_clock(
        failure_threshold: u32,
        cooldown_secs: i64,
        clock: Arc<dyn MonotonicClock>,
    ) -> Self {
        Self {
            clock: BreakerClock(Some(clock)),
            ..Self::new(failure_threshold, cooldown_secs)
        }
    }

    fn refresh(&mut self) -> Duration {
        let Phase::Open { since } = self.state else {
            return Duration::ZERO;
        };
        let elapsed = self.clock.now().saturating_sub(since);
        let remaining =
            Duration::from_secs(self.cooldown_secs.unsigned_abs()).saturating_sub(elapsed);
        if remaining.is_zero() {
            self.transition(Phase::HalfOpen);
        }
        remaining
    }

    /// Only the retry estimate uses `now_unix`. Round up any fractional second still locked.
    pub fn evaluate(&mut self, now_unix: i64) -> CircuitState {
        let remaining = self.refresh();
        match self.state {
            Phase::Closed => CircuitState::Closed,
            Phase::HalfOpen => CircuitState::HalfOpen,
            Phase::Open { .. } => CircuitState::Open {
                retry_after_unix: now_unix.saturating_add_unsigned(
                    remaining
                        .as_secs()
                        .saturating_add(u64::from(remaining.subsec_nanos() != 0)),
                ),
            },
        }
    }

    /// Wall time is accepted for compatibility and cannot affect admission.
    pub fn allows_request(&mut self, _now_unix: i64) -> bool {
        self.can_accept()
    }

    pub(crate) fn can_accept(&mut self) -> bool {
        self.refresh();
        match self.state {
            Phase::Closed => true,
            Phase::HalfOpen => self.active_probe_id.is_none(),
            Phase::Open { .. } => false,
        }
    }

    /// Claims at most one in-flight probe in `HalfOpen`, independent of wall time.
    pub fn try_acquire(&mut self, _now_unix: i64) -> bool {
        self.acquire("").is_some()
    }

    pub(crate) fn acquire(&mut self, provider_id: &str) -> Option<BreakerPermit> {
        self.refresh();
        match self.state {
            Phase::Closed => Some(BreakerPermit {
                provider_id: provider_id.to_owned(),
                is_half_open: false,
                generation: self.generation,
                probe_id: None,
            }),
            Phase::HalfOpen => {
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
            Phase::Open { .. } => None,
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
            && matches!(self.state, Phase::HalfOpen)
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
            if !matches!(self.state, Phase::HalfOpen)
                || permit.probe_id.is_none()
                || self.active_probe_id != permit.probe_id
            {
                return;
            }
            self.consecutive_failures = 0;
            self.transition(Phase::Closed);
            return;
        }
        if matches!(self.state, Phase::Closed) {
            self.consecutive_failures = 0;
        }
    }

    /// Records a permit-bound error; only retryable [`ErrorKind`]s (`Transient`/`Timeout`) trip it.
    pub(crate) fn record_permit_error(&mut self, permit: &BreakerPermit, kind: ErrorKind) {
        if permit.generation != self.generation {
            return;
        }
        if permit.is_half_open {
            if !matches!(self.state, Phase::HalfOpen)
                || permit.probe_id.is_none()
                || self.active_probe_id != permit.probe_id
            {
                return;
            }
        } else if !matches!(self.state, Phase::Closed) {
            return;
        }
        self.apply_error(kind);
    }

    /// Records a successful upstream response without permit identity (legacy direct calls).
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        if !matches!(self.state, Phase::Closed) || self.active_probe_id.is_some() {
            self.transition(Phase::Closed);
        }
    }

    /// Records an error outcome without permit identity (legacy direct calls).
    pub fn record_error(&mut self, kind: ErrorKind, _now_unix: i64) {
        self.apply_error(kind);
    }

    fn apply_error(&mut self, kind: ErrorKind) {
        match self.state {
            Phase::HalfOpen => self.active_probe_id = None,
            Phase::Closed if kind.is_retryable() => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures < self.failure_threshold {
                    return;
                }
            }
            Phase::Closed | Phase::Open { .. } => return,
        }
        if kind.is_retryable() {
            self.transition(Phase::Open {
                since: self.clock.now(),
            });
        }
    }

    /// Enters a new breaker generation, clearing any probe slot owned by the previous generation.
    fn transition(&mut self, next: Phase) {
        self.state = next;
        self.active_probe_id = None;
        self.generation = self.generation.saturating_add(1);
    }
}

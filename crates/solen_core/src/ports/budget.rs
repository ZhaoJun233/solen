//! Zero-IO hard token budget ledger port and strong DTOs (RFC 0004 §3).
//!
//! Budgeting is disabled when `daily_token_budget` is `None`; callers then skip the port entirely.
//! When enabled, every upstream attempt reserves before dispatch, settles with reported usage,
//! or stays unsettled when the outcome is unknown.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::BoxFuture;
use crate::error::SolenError;

/// Machine code for a daily hard-limit rejection.
pub const BUDGET_EXHAUSTED_CODE: &str = "budget_exhausted";
/// Machine code for an unbounded input/output request while budgeting is enabled.
pub const BUDGET_UNBOUNDED_INPUT_CODE: &str = "budget_unbounded_input";
/// Machine code for a generic budget policy refusal.
pub const BUDGET_REJECTED_CODE: &str = "budget_rejected";

/// Opaque idempotency key identifying one upstream attempt in the budget ledger.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BudgetAttemptId(String);

impl BudgetAttemptId {
    /// Wraps a non-empty caller-chosen idempotency key.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Returns the underlying key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying key string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

/// Lifecycle status of a budget ledger attempt row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetAttemptStatus {
    /// Reserved before sending the upstream request; counts toward the daily window.
    Reserved,
    /// Settled with actual reported usage.
    Settled,
    /// Released because the attempt was never sent; excluded from the daily window.
    Released,
    /// Sent but the outcome or usage is unknown; the full reservation stays counted.
    Unsettled,
}

impl BudgetAttemptStatus {
    /// Returns the canonical `SQLite` status token (`unresolved` for [`Self::Unsettled`]).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Settled => "settled",
            Self::Released => "released",
            Self::Unsettled => "unresolved",
        }
    }

    /// Parses a persisted status token (`unresolved` and `unsettled` both map to `Unsettled`).
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reserved" => Some(Self::Reserved),
            "settled" => Some(Self::Settled),
            "released" => Some(Self::Released),
            "unresolved" | "unsettled" => Some(Self::Unsettled),
            _ => None,
        }
    }

    /// Returns `true` when this status contributes tokens to the daily window.
    #[must_use]
    pub const fn counts_toward_window(self) -> bool {
        matches!(self, Self::Reserved | Self::Settled | Self::Unsettled)
    }
}

/// Request to atomically reserve quota for one upstream attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetReserveRequest {
    /// Idempotent attempt identifier; replays never double-reserve or double-charge.
    pub attempt_id: BudgetAttemptId,
    /// UTC calendar day (`YYYY-MM-DD`) captured at attempt start; settlement stays in this window.
    pub window_utc_day: String,
    /// Conservative upper bound: provable input bound plus forced output ceiling.
    pub reserved_tokens: u64,
    /// Daily hard limit enforced inside the reservation transaction.
    pub daily_limit_tokens: u64,
    /// Concrete provider identifier recorded for attribution.
    pub provider_id: String,
    /// Concrete upstream model name recorded for attribution.
    pub model: String,
    /// Optional anonymous trace identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Attempt start timestamp in Unix seconds stored as `created_unix`.
    pub now_unix: i64,
}

/// Point-in-time accounting summary for one UTC budget window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetWindowSnapshot {
    /// UTC day (`YYYY-MM-DD`) described by this snapshot.
    pub window_utc_day: String,
    /// Daily hard limit supplied by the caller.
    pub daily_limit_tokens: u64,
    /// Sum of `actual_tokens` across `settled` attempts.
    pub settled_tokens: u64,
    /// Sum of `reserved_tokens` across `reserved` and `unsettled` attempts
    /// (`reserved_tokens + unresolved_tokens`).
    pub outstanding_tokens: u64,
    /// Sum of `reserved_tokens` across in-flight `reserved` attempts.
    pub reserved_tokens: u64,
    /// Sum of `reserved_tokens` across `unsettled` (`unresolved`) attempts.
    pub unresolved_tokens: u64,
    /// Total counted against the limit (`settled_tokens + outstanding_tokens`).
    pub used_tokens: u64,
    /// Remaining allowance (`daily_limit_tokens.saturating_sub(used_tokens)`).
    pub remaining_tokens: u64,
    /// Number of `reserved` attempts.
    pub reserved_attempts: u64,
    /// Number of `settled` attempts.
    pub settled_attempts: u64,
    /// Number of `released` attempts.
    pub released_attempts: u64,
    /// Number of `unsettled` attempts.
    pub unsettled_attempts: u64,
}

impl BudgetWindowSnapshot {
    /// Returns `true` when adding `additional_tokens` would exceed the daily hard limit.
    #[must_use]
    pub fn would_exceed(&self, additional_tokens: u64) -> bool {
        self.used_tokens.saturating_add(additional_tokens) > self.daily_limit_tokens
    }
}

/// Result of an atomic budget reservation attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BudgetReserveOutcome {
    /// Reservation committed; the attempt may be sent upstream.
    Reserved {
        /// Attempt identifier that was reserved.
        attempt_id: BudgetAttemptId,
        /// Reservation upper bound recorded in the ledger.
        reserved_tokens: u64,
        /// Window state after the reservation committed.
        window: BudgetWindowSnapshot,
    },
    /// An attempt with the same identifier already exists; no second reservation was created.
    ///
    /// Fail-Closed for every status: callers must never treat a replayed id as permission to send.
    AlreadyRecorded {
        /// Existing attempt identifier.
        attempt_id: BudgetAttemptId,
        /// Existing row status.
        status: BudgetAttemptStatus,
        /// Tokens currently reserved for this attempt.
        reserved_tokens: u64,
    },
    /// Reservation rejected because the daily hard limit would be exceeded; do not send upstream.
    Exhausted {
        /// Rejected attempt identifier (no row is created).
        attempt_id: BudgetAttemptId,
        /// Tokens that were requested.
        requested_tokens: u64,
        /// Window state that caused the rejection.
        window: BudgetWindowSnapshot,
    },
}

impl BudgetReserveOutcome {
    /// Returns `true` when the caller may send the upstream attempt.
    ///
    /// Only a fresh [`Self::Reserved`] permits dispatch; [`Self::AlreadyRecorded`] is
    /// Fail-Closed regardless of the existing row status.
    #[must_use]
    pub fn permits_attempt(&self) -> bool {
        matches!(self, Self::Reserved { .. })
    }

    /// Returns the stable rejection machine code when the attempt must not be sent.
    #[must_use]
    pub fn rejection_code(&self) -> Option<&'static str> {
        match self {
            Self::Reserved { .. } => None,
            Self::AlreadyRecorded { .. } => Some(BUDGET_REJECTED_CODE),
            Self::Exhausted { .. } => Some(BUDGET_EXHAUSTED_CODE),
        }
    }
}

/// Request to settle a reserved attempt with actual reported usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSettleRequest {
    /// Attempt identifier returned from reservation.
    pub attempt_id: BudgetAttemptId,
    /// Actual tokens from upstream usage; `None` keeps the attempt `Unsettled` with its full reservation counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_tokens: Option<u64>,
    /// Completion timestamp in Unix seconds stored as `updated_unix` (window stays unchanged).
    pub now_unix: i64,
}

/// Result of settling or reporting usage for one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BudgetSettleOutcome {
    /// Attempt settled with actual usage.
    Settled {
        /// Settled attempt identifier.
        attempt_id: BudgetAttemptId,
        /// Actual tokens written to the ledger.
        actual_tokens: u64,
        /// Window state after settlement.
        window: BudgetWindowSnapshot,
    },
    /// No usage was available; the attempt remains counted as unsettled.
    Unsettled {
        /// Attempt identifier that remains unsettled.
        attempt_id: BudgetAttemptId,
        /// Full reservation still counted against the window.
        reserved_tokens: u64,
        /// Window state after the update.
        window: BudgetWindowSnapshot,
    },
    /// Attempt was already terminal; replay is a no-op and never double-charges.
    AlreadyRecorded {
        /// Existing attempt identifier.
        attempt_id: BudgetAttemptId,
        /// Existing terminal status.
        status: BudgetAttemptStatus,
        /// Existing actual usage if previously settled.
        actual_tokens: Option<u64>,
    },
    /// No reservation exists for the identifier; callers must not invent charges.
    NotFound {
        /// Unknown attempt identifier.
        attempt_id: BudgetAttemptId,
    },
}

/// Request to release a reservation for an attempt that was never sent upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetReleaseRequest {
    /// Attempt identifier returned from reservation.
    pub attempt_id: BudgetAttemptId,
    /// Release timestamp in Unix seconds stored as `updated_unix`.
    pub now_unix: i64,
}

/// Result of releasing a reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BudgetReleaseOutcome {
    /// Reservation was released and no longer counts toward the window.
    Released {
        /// Released attempt identifier.
        attempt_id: BudgetAttemptId,
    },
    /// Attempt was already terminal or unsettled; no change was applied.
    AlreadyRecorded {
        /// Existing attempt identifier.
        attempt_id: BudgetAttemptId,
        /// Existing status that prevented release.
        status: BudgetAttemptStatus,
    },
    /// No reservation exists for the identifier.
    NotFound {
        /// Unknown attempt identifier.
        attempt_id: BudgetAttemptId,
    },
}

/// Query for a UTC budget window summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetWindowQuery {
    /// UTC day (`YYYY-MM-DD`) to summarise.
    pub window_utc_day: String,
    /// Daily hard limit supplied by the caller for remaining-allowance calculation.
    pub daily_limit_tokens: u64,
}

/// Request to prune expired settled/released ledger detail rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPruneRequest {
    /// Current Unix timestamp in seconds.
    pub now_unix: i64,
    /// Retention window in days for settled/released rows (`>= 1`).
    pub retention_days: u16,
}

/// Shared thread-safe per-turn token budget ledger reused across every LLM call in one turn.
///
/// Tool-call rounds, final summaries, and candidate retries share one tracker so reservations
/// can never exceed `per_turn_max_tokens` even when upstream usage is missing. Zero IO.
#[derive(Debug)]
pub struct TurnBudgetTracker {
    limit: Option<u64>,
    committed: AtomicU64,
}

impl Default for TurnBudgetTracker {
    fn default() -> Self {
        Self::new(None)
    }
}

impl TurnBudgetTracker {
    /// Creates a tracker with an optional hard ceiling in tokens (`None` tracks spend only).
    #[must_use]
    pub fn new(limit: Option<u64>) -> Self {
        Self {
            limit,
            committed: AtomicU64::new(0),
        }
    }

    /// Atomically reserves `tokens` against the turn ceiling before an upstream call.
    ///
    /// # Errors
    /// Returns `Err(remaining_tokens)` without changing the ledger when the reservation would
    /// exceed the ceiling or overflow `u64`; `remaining_tokens` saturates at zero.
    pub fn try_reserve(&self, tokens: u64) -> Result<(), u64> {
        let mut current = self.committed.load(Ordering::Acquire);
        loop {
            let allowed = current
                .checked_add(tokens)
                .filter(|next| self.limit.is_none_or(|limit| *next <= limit));
            let Some(next) = allowed else {
                return Err(self.remaining_from(current));
            };
            match self.committed.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_previous) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    /// Returns unspent tokens from a reservation that never reached the upstream provider.
    pub fn release_unspent(&self, tokens: u64) {
        self.adjust(|current| current.saturating_sub(tokens));
    }

    /// Replaces a dispatched reservation with the upstream-reported `actual` token usage.
    ///
    /// Reported usage is authoritative even when it exceeds the original reservation; later
    /// reservations then fail closed because no remaining allowance is left.
    pub fn reconcile(&self, reserved: u64, actual: u64) {
        self.adjust(|current| current.saturating_sub(reserved).saturating_add(actual));
    }

    /// Returns total tokens currently counted against the turn (outstanding plus settled).
    #[must_use]
    pub fn spent_tokens(&self) -> u64 {
        self.committed.load(Ordering::Acquire)
    }

    /// Returns the configured per-turn ceiling in tokens, if any.
    #[must_use]
    pub fn limit_tokens(&self) -> Option<u64> {
        self.limit
    }

    fn remaining_from(&self, current: u64) -> u64 {
        self.limit.map_or(0, |limit| limit.saturating_sub(current))
    }

    fn adjust(&self, update: impl Fn(u64) -> u64) {
        let mut current = self.committed.load(Ordering::Acquire);
        loop {
            let next = update(current);
            match self.committed.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_previous) => return,
                Err(observed) => current = observed,
            }
        }
    }
}

/// Zero-IO sink for budget rejection metrics (RFC 0004 §3.4.4).
pub trait BudgetMetricsPort: Send + Sync {
    /// Records one rejected budget attempt with its stable machine rejection code.
    fn record_budget_rejection(&self, reason: &'static str);
}

/// No-op [`BudgetMetricsPort`] for callers that do not export budget metrics.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBudgetMetrics;

impl BudgetMetricsPort for NoopBudgetMetrics {
    fn record_budget_rejection(&self, _reason: &'static str) {}
}

/// Zero-IO token budget ledger port implemented by Layer 1 `solen_storage`.
pub trait TokenBudgetPort: Send + Sync {
    /// Atomically reserves quota for one upstream attempt against `daily_limit_tokens`.
    ///
    /// Implementations must use a short local transaction (never spanning network IO) and must be
    /// idempotent by `attempt_id`.
    ///
    /// # Errors
    /// Returns a storage error when the ledger cannot be read or updated; callers fail closed.
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>>;

    /// Settles a reserved attempt with actual usage, or keeps it unsettled when usage is missing.
    ///
    /// # Errors
    /// Returns a storage error when the ledger cannot be updated.
    fn settle_attempt<'a>(
        &'a self,
        request: &'a BudgetSettleRequest,
    ) -> BoxFuture<'a, Result<BudgetSettleOutcome, SolenError>>;

    /// Releases a reservation for an attempt that was never sent upstream.
    ///
    /// # Errors
    /// Returns a storage error when the ledger cannot be updated.
    fn release_attempt<'a>(
        &'a self,
        request: &'a BudgetReleaseRequest,
    ) -> BoxFuture<'a, Result<BudgetReleaseOutcome, SolenError>>;

    /// Returns the current accounting snapshot for `window_utc_day`.
    ///
    /// # Errors
    /// Returns a storage error when the ledger cannot be read.
    fn window_snapshot<'a>(
        &'a self,
        query: &'a BudgetWindowQuery,
    ) -> BoxFuture<'a, Result<BudgetWindowSnapshot, SolenError>>;

    /// Deletes expired `settled`/`released` rows and never deletes `reserved` or `unsettled` rows.
    ///
    /// # Errors
    /// Returns a storage error when the ledger cannot be cleaned.
    fn prune_expired<'a>(
        &'a self,
        request: &'a BudgetPruneRequest,
    ) -> BoxFuture<'a, Result<u64, SolenError>>;
}

#[cfg(test)]
mod tests {
    use super::{
        BUDGET_EXHAUSTED_CODE, BUDGET_REJECTED_CODE, BudgetAttemptId, BudgetAttemptStatus,
        BudgetMetricsPort, BudgetReserveOutcome, BudgetWindowSnapshot, NoopBudgetMetrics,
        TurnBudgetTracker,
    };

    fn snapshot(used: u64, limit: u64) -> BudgetWindowSnapshot {
        BudgetWindowSnapshot {
            window_utc_day: "2026-12-21".to_owned(),
            daily_limit_tokens: limit,
            settled_tokens: used,
            outstanding_tokens: 0,
            reserved_tokens: 0,
            unresolved_tokens: 0,
            used_tokens: used,
            remaining_tokens: limit.saturating_sub(used),
            reserved_attempts: 0,
            settled_attempts: 1,
            released_attempts: 0,
            unsettled_attempts: 0,
        }
    }

    #[test]
    fn status_tokens_round_trip_and_window_membership_is_explicit() {
        assert_eq!(BudgetAttemptStatus::Reserved.as_str(), "reserved");
        assert_eq!(BudgetAttemptStatus::Unsettled.as_str(), "unresolved");
        for status in [
            BudgetAttemptStatus::Reserved,
            BudgetAttemptStatus::Settled,
            BudgetAttemptStatus::Released,
            BudgetAttemptStatus::Unsettled,
        ] {
            assert_eq!(
                BudgetAttemptStatus::parse_str(status.as_str()),
                Some(status)
            );
            assert_eq!(
                status.counts_toward_window(),
                !matches!(status, BudgetAttemptStatus::Released)
            );
        }
        assert_eq!(
            BudgetAttemptStatus::parse_str("unsettled"),
            Some(BudgetAttemptStatus::Unsettled)
        );
        assert_eq!(BudgetAttemptStatus::parse_str("unknown"), None);
    }

    #[test]
    fn reserve_outcome_helpers_and_snapshot_bounds() {
        let id = BudgetAttemptId::new("attempt-10001");
        let reserved = BudgetReserveOutcome::Reserved {
            attempt_id: id.clone(),
            reserved_tokens: 100,
            window: snapshot(100, 1_000),
        };
        assert!(reserved.permits_attempt());
        assert_eq!(reserved.rejection_code(), None);

        let exhausted = BudgetReserveOutcome::Exhausted {
            attempt_id: id,
            requested_tokens: 500,
            window: snapshot(900, 1_000),
        };
        assert!(!exhausted.permits_attempt());
        assert_eq!(exhausted.rejection_code(), Some(BUDGET_EXHAUSTED_CODE));

        let window = snapshot(900, 1_000);
        assert!(window.would_exceed(101));
        assert!(!window.would_exceed(100));
    }

    #[test]
    fn already_recorded_outcome_is_fail_closed_for_every_status() {
        for status in [
            BudgetAttemptStatus::Reserved,
            BudgetAttemptStatus::Settled,
            BudgetAttemptStatus::Unsettled,
            BudgetAttemptStatus::Released,
        ] {
            let outcome = BudgetReserveOutcome::AlreadyRecorded {
                attempt_id: BudgetAttemptId::new("attempt-dup-10001"),
                status,
                reserved_tokens: 25,
            };
            assert!(!outcome.permits_attempt());
            assert_eq!(outcome.rejection_code(), Some(BUDGET_REJECTED_CODE));
        }
    }

    #[test]
    fn turn_budget_tracker_enforces_limit_release_and_reconcile() {
        let tracker = TurnBudgetTracker::new(Some(100));
        assert_eq!(tracker.limit_tokens(), Some(100));
        assert_eq!(tracker.spent_tokens(), 0);
        assert!(tracker.try_reserve(60).is_ok());
        assert_eq!(tracker.try_reserve(50), Err(40));
        assert_eq!(tracker.spent_tokens(), 60);
        assert!(tracker.try_reserve(40).is_ok());
        assert_eq!(tracker.try_reserve(1), Err(0));
        assert_eq!(tracker.spent_tokens(), 100);

        tracker.release_unspent(30);
        assert_eq!(tracker.spent_tokens(), 70);
        tracker.reconcile(50, 80);
        assert_eq!(tracker.spent_tokens(), 100);
        tracker.release_unspent(1_000);
        assert_eq!(tracker.spent_tokens(), 0);

        let unbounded = TurnBudgetTracker::default();
        assert_eq!(unbounded.limit_tokens(), None);
        assert!(unbounded.try_reserve(u64::MAX).is_ok());
        assert_eq!(unbounded.try_reserve(1), Err(0));
        assert_eq!(unbounded.spent_tokens(), u64::MAX);
    }

    #[test]
    fn turn_budget_tracker_reconcile_allows_authoritative_overrun() {
        let tracker = TurnBudgetTracker::new(Some(100));
        assert!(tracker.try_reserve(40).is_ok());
        tracker.reconcile(40, 120);
        assert_eq!(tracker.spent_tokens(), 120);
        assert_eq!(tracker.try_reserve(1), Err(0));
    }

    #[test]
    fn turn_budget_tracker_concurrent_reservations_never_exceed_limit() {
        let tracker = TurnBudgetTracker::new(Some(100));
        let successes = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _worker in 0..8 {
                scope.spawn(|| {
                    for _attempt in 0..64 {
                        if tracker.try_reserve(1).is_ok() {
                            successes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(successes.load(std::sync::atomic::Ordering::Acquire), 100);
        assert_eq!(tracker.spent_tokens(), 100);
        assert_eq!(tracker.try_reserve(1), Err(0));
    }

    #[test]
    fn noop_budget_metrics_accepts_rejections() {
        let metrics: &dyn BudgetMetricsPort = &NoopBudgetMetrics;
        metrics.record_budget_rejection(BUDGET_REJECTED_CODE);
    }
}

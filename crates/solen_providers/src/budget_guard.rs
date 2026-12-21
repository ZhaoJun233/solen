//! Pre-attempt token budget admission and reconciliation (RFC 0004 §3, D2-A / M9).
//!
//! Every upstream HTTP attempt reserves a provable input bound plus a forced output ceiling before
//! dispatch. Reservations for requests that never leave the process are released; attempts that
//! reached the wire settle with reported usage or stay unresolved when usage is missing or the
//! outcome is unknown.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aster_forge_utils::time::TimeSource;
use solen_core::config::BudgetConfig;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::LlmRequest;
use solen_core::ports::{
    BUDGET_REJECTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE, BudgetAttemptId, BudgetReleaseOutcome,
    BudgetReleaseRequest, BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome,
    BudgetSettleRequest, TokenBudgetPort, TurnBudgetTracker,
};

/// Fixed structural allowance per request so serialized JSON framing is never undercounted.
const STRUCTURAL_TOKENS_FIXED: u64 = 64;
const STRUCTURAL_TOKENS_PER_MESSAGE: u64 = 32;

/// Builds a Fail-Closed budget policy rejection with a stable machine code.
pub(crate) fn budget_denied(reason: &'static str) -> SolenError {
    SolenError::PolicyDenied {
        component: "providers",
        reason,
    }
}

/// Returns a copy of `request` whose `max_output_tokens` is pinned to the forced ceiling.
pub(crate) fn with_output_ceiling(request: &LlmRequest, output_ceiling: u32) -> LlmRequest {
    LlmRequest {
        max_output_tokens: Some(output_ceiling),
        ..request.clone()
    }
}

/// Per-turn budget state backed by either the caller's shared tracker or a call-local tracker.
#[derive(Debug, Clone)]
pub(crate) struct TurnBudgetState {
    tracker: Arc<TurnBudgetTracker>,
    config_limit: Option<u64>,
}

impl TurnBudgetState {
    /// Creates a call-local tracker bounded by `per_turn_max_tokens`.
    pub(crate) fn local(limit: Option<u64>) -> Self {
        Self {
            tracker: Arc::new(TurnBudgetTracker::new(limit)),
            config_limit: None,
        }
    }

    /// Reuses a tracker shared across every LLM call in one turn, still honoring the configured cap.
    pub(crate) fn from_shared(tracker: Arc<TurnBudgetTracker>, config_limit: Option<u64>) -> Self {
        Self {
            tracker,
            config_limit,
        }
    }

    /// Atomically reserves `reserved_tokens` against both the shared tracker and configured cap.
    pub(crate) fn reserve(&self, reserved_tokens: u64) -> Result<(), SolenError> {
        self.tracker
            .try_reserve(reserved_tokens)
            .map_err(|_remaining| budget_denied(BUDGET_REJECTED_CODE))?;
        if let Some(limit) = self.config_limit
            && self.tracker.spent_tokens() > limit
        {
            self.tracker.release_unspent(reserved_tokens);
            return Err(budget_denied(BUDGET_REJECTED_CODE));
        }
        Ok(())
    }

    /// Refunds a reservation that never reached the upstream provider.
    pub(crate) fn release_unspent(&self, reserved_tokens: u64) {
        self.tracker.release_unspent(reserved_tokens);
    }

    /// Replaces a dispatched reservation with the authoritative upstream-reported usage.
    pub(crate) fn reconcile(&self, reserved_tokens: u64, actual_tokens: u64) {
        self.tracker.reconcile(reserved_tokens, actual_tokens);
    }
}

/// Successful ledger admission for one upstream attempt.
#[derive(Debug, Clone)]
pub(crate) struct BudgetAdmission {
    attempt_id: BudgetAttemptId,
    reserved_tokens: u64,
}

impl BudgetAdmission {
    /// Attempt identifier used for idempotent settlement/release.
    pub(crate) fn attempt_id(&self) -> &BudgetAttemptId {
        &self.attempt_id
    }

    /// Reservation upper bound recorded in the ledger.
    pub(crate) fn reserved_tokens(&self) -> u64 {
        self.reserved_tokens
    }
}

/// Process-wide monotonic sequence making attempt identifiers unique across router instances.
static ATTEMPT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Token budget port binding and admission rules for a [`crate::ProviderRouter`].
#[derive(Clone)]
pub(crate) struct BudgetGuard {
    port: Arc<dyn TokenBudgetPort>,
    config: BudgetConfig,
}

impl BudgetGuard {
    pub(crate) fn new(port: Arc<dyn TokenBudgetPort>, config: BudgetConfig) -> Self {
        Self { port, config }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.config.is_enabled()
    }

    /// Builds the per-turn tracker for one call, reusing `request.turn_budget` when present.
    pub(crate) fn turn_state(&self, request: &LlmRequest) -> TurnBudgetState {
        match &request.turn_budget {
            Some(shared) => {
                TurnBudgetState::from_shared(Arc::clone(shared), self.config.per_turn_max_tokens)
            }
            None => TurnBudgetState::local(self.config.per_turn_max_tokens),
        }
    }

    /// Rejects unbounded multimodal inputs and missing forced output ceilings before encoding.
    pub(crate) fn precheck_request(&self, request: &LlmRequest) -> Result<u32, SolenError> {
        if request_contains_multimodal(request) {
            return Err(budget_denied(BUDGET_UNBOUNDED_INPUT_CODE));
        }
        self.output_ceiling(request)
    }

    /// Bounds the encoded wire payload and reserves quota for one upstream attempt before dispatch.
    #[expect(
        clippy::too_many_arguments,
        reason = "admission needs the encoded wire size, provider metadata, clock and turn state"
    )]
    pub(crate) async fn admit(
        &self,
        output_ceiling: u32,
        wire_payload_bytes: usize,
        message_count: usize,
        provider_id: &str,
        model: &str,
        time_source: &dyn TimeSource,
        turn: &TurnBudgetState,
    ) -> Result<BudgetAdmission, SolenError> {
        let input_bound = estimate_wire_input_upper_bound(wire_payload_bytes, message_count)?;
        let reserved_tokens = input_bound
            .checked_add(u64::from(output_ceiling))
            .ok_or_else(|| budget_denied(BUDGET_REJECTED_CODE))?;
        let daily_limit_tokens = self
            .config
            .daily_token_budget
            .ok_or_else(|| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
        turn.reserve(reserved_tokens)?;
        let mut charge = TurnChargeGuard {
            turn,
            reserved_tokens,
            armed: true,
        };

        let (window_utc_day, now_unix, subsec_nanos) = utc_now_parts(time_source);
        let reserve_request = BudgetReserveRequest {
            attempt_id: BudgetAttemptId::new(format!(
                "{provider_id}-{}-{now_unix}-{subsec_nanos}-{}",
                std::process::id(),
                ATTEMPT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            )),
            window_utc_day,
            reserved_tokens,
            daily_limit_tokens,
            provider_id: provider_id.to_owned(),
            model: model.to_owned(),
            trace_id: None,
            now_unix,
        };
        let outcome = self
            .port
            .reserve_attempt(&reserve_request)
            .await
            .map_err(|err| {
                aster_forge_logging::error!(
                    provider = %provider_id,
                    error_kind = err.kind().as_str(),
                    "token budget reservation failed; failing closed"
                );
                budget_denied(BUDGET_REJECTED_CODE)
            })?;
        match &outcome {
            BudgetReserveOutcome::Reserved { .. } => {
                charge.armed = false;
                Ok(BudgetAdmission {
                    attempt_id: reserve_request.attempt_id,
                    reserved_tokens,
                })
            }
            BudgetReserveOutcome::AlreadyRecorded { .. } => {
                // A freshly generated attempt id must never collide with an existing ledger row;
                // permitting it would send a request without reserving any quota.
                aster_forge_logging::warn!(
                    provider = %provider_id,
                    reason = BUDGET_REJECTED_CODE,
                    "token budget attempt id collided with an existing ledger row; failing closed"
                );
                Err(budget_denied(BUDGET_REJECTED_CODE))
            }
            BudgetReserveOutcome::Exhausted { .. } => {
                let reason = outcome.rejection_code().unwrap_or(BUDGET_REJECTED_CODE);
                aster_forge_logging::warn!(
                    provider = %provider_id,
                    reason,
                    "token budget rejected upstream attempt"
                );
                Err(budget_denied(reason))
            }
        }
    }

    /// Settles a dispatched attempt with reported usage, or keeps it unresolved when usage is absent.
    pub(crate) async fn settle(
        &self,
        attempt_id: &BudgetAttemptId,
        actual_tokens: Option<u64>,
        time_source: &dyn TimeSource,
    ) -> Result<(), SolenError> {
        let request = BudgetSettleRequest {
            attempt_id: attempt_id.clone(),
            actual_tokens,
            now_unix: now_unix_secs(time_source),
        };
        match self.port.settle_attempt(&request).await {
            Ok(
                BudgetSettleOutcome::Settled { .. }
                | BudgetSettleOutcome::Unsettled { .. }
                | BudgetSettleOutcome::AlreadyRecorded { .. },
            ) => Ok(()),
            Ok(BudgetSettleOutcome::NotFound { .. }) => Err(SolenError::Internal {
                component: "providers",
                detail: "budget settlement found no reservation".to_owned(),
            }),
            Err(err) => Err(err),
        }
    }

    /// Releases a reservation for an attempt that was never dispatched upstream.
    pub(crate) async fn release(
        &self,
        attempt_id: &BudgetAttemptId,
        time_source: &dyn TimeSource,
    ) -> Result<(), SolenError> {
        let request = BudgetReleaseRequest {
            attempt_id: attempt_id.clone(),
            now_unix: now_unix_secs(time_source),
        };
        match self.port.release_attempt(&request).await {
            Ok(
                BudgetReleaseOutcome::Released { .. }
                | BudgetReleaseOutcome::AlreadyRecorded { .. },
            ) => Ok(()),
            Ok(BudgetReleaseOutcome::NotFound { .. }) => Err(SolenError::Internal {
                component: "providers",
                detail: "budget release found no reservation".to_owned(),
            }),
            Err(err) => Err(err),
        }
    }

    fn output_ceiling(&self, request: &LlmRequest) -> Result<u32, SolenError> {
        let cap = self
            .config
            .per_call_max_output_tokens
            .ok_or_else(|| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
        let ceiling = match request.max_output_tokens {
            Some(requested) if requested > 0 => requested.min(cap),
            _ => cap,
        };
        if ceiling == 0 {
            return Err(budget_denied(BUDGET_UNBOUNDED_INPUT_CODE));
        }
        Ok(ceiling)
    }
}

/// Refunds the turn tracker reservation unless the ledger accepted and now owns it.
struct TurnChargeGuard<'a> {
    turn: &'a TurnBudgetState,
    reserved_tokens: u64,
    armed: bool,
}

impl Drop for TurnChargeGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.turn.release_unspent(self.reserved_tokens);
        }
    }
}

/// RAII guard for one resolved budget attempt.
///
/// Explicit settlement or release disarms the guard. Dropping a dispatched-but-unsettled attempt
/// spawns an idempotent `unresolved` settlement so the ledger row cannot stay `reserved` forever.
pub(crate) struct PendingSettlement {
    guard: BudgetGuard,
    attempt_id: BudgetAttemptId,
    time_source: Arc<dyn TimeSource>,
    turn: Option<TurnBudgetState>,
    reserved_tokens: u64,
    dispatched: bool,
    finished: bool,
}

impl PendingSettlement {
    pub(crate) fn new(
        guard: BudgetGuard,
        admission: &BudgetAdmission,
        time_source: Arc<dyn TimeSource>,
        turn: Option<TurnBudgetState>,
    ) -> Self {
        Self {
            guard,
            attempt_id: admission.attempt_id().clone(),
            time_source,
            turn,
            reserved_tokens: admission.reserved_tokens(),
            dispatched: false,
            finished: false,
        }
    }

    /// Marks the attempt as possibly sent, so any drop settles it as `unresolved`.
    pub(crate) fn mark_dispatched(&mut self) {
        self.dispatched = true;
    }

    /// Settles the attempt; `None` keeps the full reservation counted as unresolved.
    pub(crate) async fn settle(mut self, actual_tokens: Option<u64>) -> Result<(), SolenError> {
        let result = self
            .guard
            .settle(&self.attempt_id, actual_tokens, self.time_source.as_ref())
            .await;
        self.finished = true;
        if result.is_ok()
            && let (Some(turn), Some(actual)) = (&self.turn, actual_tokens)
        {
            turn.reconcile(self.reserved_tokens, actual);
        }
        result
    }

    /// Releases an attempt that never reached the upstream provider.
    pub(crate) async fn release(mut self) -> Result<(), SolenError> {
        let result = self
            .guard
            .release(&self.attempt_id, self.time_source.as_ref())
            .await;
        self.finished = true;
        if result.is_ok()
            && let Some(turn) = &self.turn
        {
            turn.release_unspent(self.reserved_tokens);
        }
        result
    }
}

impl Drop for PendingSettlement {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            // Without a runtime the reservation stays counted, which is Fail-Closed.
            return;
        };
        let guard = self.guard.clone();
        let attempt_id = self.attempt_id.clone();
        let time_source = Arc::clone(&self.time_source);
        let turn = self.turn.clone();
        let reserved = self.reserved_tokens;
        if self.dispatched {
            drop(handle.spawn(async move {
                if let Err(err) = guard.settle(&attempt_id, None, time_source.as_ref()).await {
                    aster_forge_logging::error!(
                        error_kind = err.kind().as_str(),
                        "abandoned token budget attempt settlement failed; reservation stays counted"
                    );
                }
                drop(turn);
            }));
        } else {
            drop(handle.spawn(async move {
                if guard
                    .release(&attempt_id, time_source.as_ref())
                    .await
                    .is_ok()
                {
                    if let Some(turn) = turn {
                        turn.release_unspent(reserved);
                    }
                } else {
                    aster_forge_logging::error!(
                        "abandoned token budget reservation release failed; reservation stays counted"
                    );
                }
            }));
        }
    }
}

/// Conservative input-token upper bound over the final serialized wire JSON bytes.
///
/// Under byte-level BPE every token covers at least one UTF-8 byte, so the serialized payload
/// length plus per-message framing overhead strictly bounds the real input token count.
pub(crate) fn estimate_wire_input_upper_bound(
    wire_payload_bytes: usize,
    message_count: usize,
) -> Result<u64, SolenError> {
    let payload = u64::try_from(wire_payload_bytes)
        .map_err(|_overflow| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
    let messages = u64::try_from(message_count)
        .map_err(|_overflow| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
    let message_overhead = messages
        .checked_mul(STRUCTURAL_TOKENS_PER_MESSAGE)
        .and_then(|overhead| overhead.checked_add(STRUCTURAL_TOKENS_FIXED))
        .ok_or_else(|| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
    payload
        .checked_add(message_overhead)
        .ok_or_else(|| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))
}

fn request_contains_multimodal(request: &LlmRequest) -> bool {
    request.messages.iter().any(|msg| {
        msg.blocks.iter().any(|block| {
            matches!(
                block,
                ContentBlock::Image { .. } | ContentBlock::ImageRef { .. }
            )
        })
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_providers has no aster_forge_db dependency; reads injected TimeSource directly"
)]
fn utc_now_parts(time_source: &dyn TimeSource) -> (String, i64, u32) {
    let now = time_source.now();
    (
        now.format("%Y-%m-%d").to_string(),
        now.timestamp(),
        now.timestamp_subsec_nanos(),
    )
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_providers has no aster_forge_db dependency; reads injected TimeSource directly"
)]
fn now_unix_secs(time_source: &dyn TimeSource) -> i64 {
    time_source.now().timestamp()
}

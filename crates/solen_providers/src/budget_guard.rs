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
use tokio::sync::oneshot;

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
///
/// Until a [`PendingSettlement`] claims it, dropping the admission releases the freshly created
/// reservation and refunds the turn tracker because the request never left the router.
pub(crate) struct BudgetAdmission {
    attempt_id: BudgetAttemptId,
    reserved_tokens: u64,
    unclaimed: Option<UnclaimedReservation>,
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

/// Releases a fresh reservation (and its turn charge) unless a settlement claims it in time.
struct UnclaimedReservation {
    port: Arc<dyn TokenBudgetPort>,
    attempt_id: BudgetAttemptId,
    provider_id: String,
    now_unix: i64,
    reserved_tokens: u64,
    turn: Option<TurnBudgetState>,
    runtime_handle: Option<tokio::runtime::Handle>,
    armed: bool,
}

impl UnclaimedReservation {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnclaimedReservation {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        spawn_release_reservation(
            Arc::clone(&self.port),
            self.attempt_id.clone(),
            self.provider_id.clone(),
            self.now_unix,
            self.turn.take(),
            self.reserved_tokens,
            self.runtime_handle.as_ref(),
        );
    }
}

/// Wrapper crossing the cancellation-safe reservation channel.
///
/// If the caller drops its future before claiming an `Ok(Reserved)` outcome, `Drop` releases the
/// committed row instead of stranding quota. Non-`Reserved` outcomes are never released.
struct ReservationReceipt {
    port: Arc<dyn TokenBudgetPort>,
    provider_id: String,
    now_unix: i64,
    runtime_handle: Option<tokio::runtime::Handle>,
    result: Option<Result<BudgetReserveOutcome, SolenError>>,
}

impl ReservationReceipt {
    fn claim(mut self) -> Result<BudgetReserveOutcome, SolenError> {
        match self.result.take() {
            Some(result) => result,
            None => Err(SolenError::Internal {
                component: "providers",
                detail: "token budget reservation receipt missing result".to_owned(),
            }),
        }
    }

    async fn release_unclaimed(mut self) {
        if let Some(Ok(BudgetReserveOutcome::Reserved { attempt_id, .. })) = self.result.take()
            && release_reservation(&self.port, &attempt_id, &self.provider_id, self.now_unix).await
        {
            aster_forge_logging::debug!(
                provider = %self.provider_id,
                "released unclaimed token budget reservation after caller cancellation"
            );
        }
    }
}

impl Drop for ReservationReceipt {
    fn drop(&mut self) {
        if let Some(Ok(BudgetReserveOutcome::Reserved { attempt_id, .. })) = self.result.take() {
            spawn_release_reservation(
                Arc::clone(&self.port),
                attempt_id,
                self.provider_id.clone(),
                self.now_unix,
                None,
                0,
                self.runtime_handle.as_ref(),
            );
        }
    }
}

/// Runs `reserve_attempt` in a detached task so cancellation cannot lose its committed outcome.
async fn reserve_cancellation_safe(
    port: Arc<dyn TokenBudgetPort>,
    request: BudgetReserveRequest,
    now_unix: i64,
) -> Result<BudgetReserveOutcome, SolenError> {
    let (sender, receiver) = oneshot::channel();
    let task_port = Arc::clone(&port);
    let provider_id = request.provider_id.clone();
    drop(tokio::spawn(async move {
        let result = task_port.reserve_attempt(&request).await;
        let receipt = ReservationReceipt {
            port: Arc::clone(&task_port),
            provider_id,
            now_unix,
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            result: Some(result),
        };
        if let Err(receipt) = sender.send(receipt) {
            // Caller future was cancelled before delivery, so nothing was sent upstream.
            receipt.release_unclaimed().await;
        }
    }));
    let receipt = receiver.await.map_err(|_closed| SolenError::Internal {
        component: "providers",
        detail: "token budget reservation task ended without a result".to_owned(),
    })?;
    receipt.claim()
}

fn resolve_runtime_handle(
    saved: Option<&tokio::runtime::Handle>,
) -> Option<tokio::runtime::Handle> {
    saved
        .cloned()
        .or_else(|| tokio::runtime::Handle::try_current().ok())
}

fn spawn_release_reservation(
    port: Arc<dyn TokenBudgetPort>,
    attempt_id: BudgetAttemptId,
    provider_id: String,
    now_unix: i64,
    turn: Option<TurnBudgetState>,
    reserved_tokens: u64,
    runtime_handle: Option<&tokio::runtime::Handle>,
) {
    let Some(handle) = resolve_runtime_handle(runtime_handle) else {
        // Without a runtime the reservation stays counted, which is Fail-Closed.
        aster_forge_logging::error!(
            provider = %provider_id,
            "unclaimed token budget reservation dropped without runtime; reservation stays counted"
        );
        return;
    };
    drop(handle.spawn(async move {
        let released = release_reservation(&port, &attempt_id, &provider_id, now_unix).await;
        if released && let Some(turn) = turn {
            turn.release_unspent(reserved_tokens);
        }
    }));
}

async fn release_reservation(
    port: &Arc<dyn TokenBudgetPort>,
    attempt_id: &BudgetAttemptId,
    provider_id: &str,
    now_unix: i64,
) -> bool {
    let request = BudgetReleaseRequest {
        attempt_id: attempt_id.clone(),
        now_unix,
    };
    match port.release_attempt(&request).await {
        Ok(
            BudgetReleaseOutcome::Released { .. } | BudgetReleaseOutcome::AlreadyRecorded { .. },
        ) => true,
        Ok(BudgetReleaseOutcome::NotFound { .. }) => {
            aster_forge_logging::warn!(
                provider = %provider_id,
                "abandoned token budget reservation release found no ledger row"
            );
            false
        }
        Err(err) => {
            aster_forge_logging::warn!(
                provider = %provider_id,
                error_kind = err.kind().as_str(),
                "abandoned token budget reservation release failed; reservation stays counted"
            );
            false
        }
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
        let attempt_id = reserve_request.attempt_id.clone();
        let outcome = reserve_cancellation_safe(Arc::clone(&self.port), reserve_request, now_unix)
            .await
            .map_err(|err| {
                aster_forge_logging::error!(
                    provider = %provider_id,
                    error_kind = err.kind().as_str(),
                    "token budget reservation failed; failing closed"
                );
                budget_denied(BUDGET_REJECTED_CODE)
            })?;
        let rejection = outcome.rejection_code();
        match outcome {
            BudgetReserveOutcome::Reserved { .. } => {
                charge.armed = false;
                let unclaimed = UnclaimedReservation {
                    port: Arc::clone(&self.port),
                    attempt_id: attempt_id.clone(),
                    provider_id: provider_id.to_owned(),
                    now_unix,
                    reserved_tokens,
                    turn: Some(turn.clone()),
                    runtime_handle: tokio::runtime::Handle::try_current().ok(),
                    armed: true,
                };
                Ok(BudgetAdmission {
                    attempt_id,
                    reserved_tokens,
                    unclaimed: Some(unclaimed),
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
                let reason = rejection.unwrap_or(BUDGET_REJECTED_CODE);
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
    runtime_handle: Option<tokio::runtime::Handle>,
    dispatched: bool,
    finished: bool,
}

impl PendingSettlement {
    pub(crate) fn new(
        guard: BudgetGuard,
        admission: &mut BudgetAdmission,
        time_source: Arc<dyn TimeSource>,
        turn: Option<TurnBudgetState>,
    ) -> Self {
        let mut turn = turn;
        if let Some(mut unclaimed) = admission.unclaimed.take() {
            // The settlement owns the reservation from here on; never release it on this drop.
            unclaimed.disarm();
            if turn.is_none() {
                turn = unclaimed.turn.take();
            }
        }
        Self {
            guard,
            attempt_id: admission.attempt_id().clone(),
            time_source,
            turn,
            reserved_tokens: admission.reserved_tokens(),
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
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
        let Some(handle) = resolve_runtime_handle(self.runtime_handle.as_ref()) else {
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

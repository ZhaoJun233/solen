//! Pre-attempt token budget admission and reconciliation (RFC 0004 §3, D2-A / M9).
//!
//! Every upstream HTTP attempt reserves a provable input bound plus a forced output ceiling before
//! dispatch. Reservations for requests that never leave the process are released; attempts that
//! reached the wire settle with reported usage or stay unreserved-but-unresolved when usage is
//! missing or the outcome is unknown.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aster_forge_utils::time::TimeSource;
use solen_core::config::BudgetConfig;
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::ports::{
    BUDGET_REJECTED_CODE, BUDGET_UNBOUNDED_INPUT_CODE, BudgetAttemptId, BudgetReleaseOutcome,
    BudgetReleaseRequest, BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome,
    BudgetSettleRequest, TokenBudgetPort,
};
use solen_core::ports::{LlmRequest, TokenUsage};

/// Fixed structural allowance per request/message/tool so serialized framing is never undercounted.
const STRUCTURAL_TOKENS_FIXED: u64 = 64;
const STRUCTURAL_TOKENS_PER_MESSAGE: u64 = 32;
const STRUCTURAL_TOKENS_PER_TOOL: u64 = 32;

/// Builds a Fail-Closed budget policy rejection with a stable machine code.
pub(crate) fn budget_denied(reason: &'static str) -> SolenError {
    SolenError::PolicyDenied {
        component: "providers",
        reason,
    }
}

/// Per-turn reservation accumulator checked against `per_turn_max_tokens` when configured.
#[derive(Debug, Default)]
pub(crate) struct TurnBudgetState {
    reserved_tokens: u64,
}

impl TurnBudgetState {
    fn charge(
        &mut self,
        reserved_tokens: u64,
        per_turn_max_tokens: Option<u64>,
    ) -> Result<(), SolenError> {
        if let Some(limit) = per_turn_max_tokens {
            let next = self
                .reserved_tokens
                .checked_add(reserved_tokens)
                .ok_or_else(|| budget_denied(BUDGET_REJECTED_CODE))?;
            if next > limit {
                return Err(budget_denied(BUDGET_REJECTED_CODE));
            }
            self.reserved_tokens = next;
        }
        Ok(())
    }
}

/// Successful ledger admission for one upstream attempt.
#[derive(Debug, Clone)]
pub(crate) struct BudgetAdmission {
    attempt_id: BudgetAttemptId,
    output_ceiling: u32,
}

impl BudgetAdmission {
    /// Attempt identifier used for idempotent settlement/release.
    pub(crate) fn attempt_id(&self) -> &BudgetAttemptId {
        &self.attempt_id
    }

    /// Returns a copy of `request` whose `max_output_tokens` is clamped to the forced ceiling.
    pub(crate) fn capped_request(&self, request: &LlmRequest) -> LlmRequest {
        LlmRequest {
            max_output_tokens: Some(self.output_ceiling),
            ..request.clone()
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

    /// Validates provable bounds and reserves quota for one upstream attempt before dispatch.
    pub(crate) async fn admit(
        &self,
        request: &LlmRequest,
        provider_id: &str,
        model: &str,
        time_source: &dyn TimeSource,
        turn: &mut TurnBudgetState,
    ) -> Result<BudgetAdmission, SolenError> {
        let input_bound = estimate_input_upper_bound(request)?;
        let output_ceiling = self.output_ceiling(request)?;
        let reserved_tokens = input_bound
            .checked_add(u64::from(output_ceiling))
            .ok_or_else(|| budget_denied(BUDGET_REJECTED_CODE))?;
        let daily_limit_tokens = self
            .config
            .daily_token_budget
            .ok_or_else(|| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
        turn.charge(reserved_tokens, self.config.per_turn_max_tokens)?;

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
            BudgetReserveOutcome::Reserved { .. } => {}
            BudgetReserveOutcome::AlreadyRecorded { .. } => {
                // A freshly generated attempt id must never collide with an existing ledger row;
                // permitting it would send a request without reserving any quota.
                aster_forge_logging::warn!(
                    provider = %provider_id,
                    reason = BUDGET_REJECTED_CODE,
                    "token budget attempt id collided with an existing ledger row; failing closed"
                );
                return Err(budget_denied(BUDGET_REJECTED_CODE));
            }
            BudgetReserveOutcome::Exhausted { .. } => {
                let reason = outcome.rejection_code().unwrap_or(BUDGET_REJECTED_CODE);
                aster_forge_logging::warn!(
                    provider = %provider_id,
                    reason,
                    "token budget rejected upstream attempt"
                );
                return Err(budget_denied(reason));
            }
        }
        Ok(BudgetAdmission {
            attempt_id: reserve_request.attempt_id,
            output_ceiling,
        })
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

/// Converts reported usage into settlement tokens; zero usage is treated as missing usage.
pub(crate) fn usage_tokens(usage: TokenUsage) -> Option<u64> {
    let total = usage.input_tokens.saturating_add(usage.output_tokens);
    (total > 0).then_some(total)
}

fn byte_len(raw: &str) -> u64 {
    u64::try_from(raw.len()).unwrap_or(u64::MAX)
}

pub(crate) fn estimate_input_upper_bound(request: &LlmRequest) -> Result<u64, SolenError> {
    let mut bound = STRUCTURAL_TOKENS_FIXED;
    for message in &request.messages {
        bound = bound.saturating_add(STRUCTURAL_TOKENS_PER_MESSAGE);
        bound = bound.saturating_add(byte_len(&message.role));
        if let Some(tool_call_id) = &message.tool_call_id {
            bound = bound.saturating_add(byte_len(tool_call_id));
        }
        if let Some(tool_name) = &message.tool_name {
            bound = bound.saturating_add(byte_len(tool_name));
        }
        for block in &message.blocks {
            match block {
                ContentBlock::Text { text } => {
                    bound = bound.saturating_add(byte_len(text));
                }
                ContentBlock::QuoteRef {
                    quoted_message_id,
                    preview,
                } => {
                    bound = bound.saturating_add(byte_len(quoted_message_id));
                    if let Some(preview) = preview {
                        bound = bound.saturating_add(byte_len(preview));
                    }
                }
                // Binary/multimodal payloads have no reliable token upper bound without a tokenizer.
                ContentBlock::Image { .. } | ContentBlock::ImageRef { .. } => {
                    return Err(budget_denied(BUDGET_UNBOUNDED_INPUT_CODE));
                }
            }
        }
        for tool_call in &message.tool_calls {
            bound = bound.saturating_add(byte_len(&tool_call.call_id));
            bound = bound.saturating_add(byte_len(&tool_call.tool_name));
            let encoded = serde_json::to_vec(&tool_call.arguments)
                .map_err(|_err| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
            bound = bound.saturating_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX));
        }
    }
    for tool in &request.tools {
        bound = bound.saturating_add(STRUCTURAL_TOKENS_PER_TOOL);
        bound = bound.saturating_add(byte_len(tool.name.as_str()));
        bound = bound.saturating_add(byte_len(&tool.description));
        let encoded = serde_json::to_vec(&tool.input_schema)
            .map_err(|_err| budget_denied(BUDGET_UNBOUNDED_INPUT_CODE))?;
        bound = bound.saturating_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX));
    }
    Ok(bound)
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

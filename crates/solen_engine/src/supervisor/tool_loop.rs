//! Bounded LLM + tool execution loop, concurrent read-only wave dispatch, and RBAC precheck audit.

use std::sync::Arc;
use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::content::ContentBlock;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::{
    ChatVisibility, DirectAllowlist, PrincipalRole, RbacAuditRecord, RbacAuditStage,
    ToolAccessDecision, ToolAccessRequest, ToolGrant, ToolMutability, ToolVerification,
    evaluate_tool_access,
};
use solen_core::ports::{
    CancelTokenPort, GenerationOutcome, LlmMessage, LlmResponse, LlmStreamSink, LlmToolCall,
    MAX_TOOL_OUTPUT_BYTES, ToolAuthorizationContext, ToolCallContext, ToolRegistryPort, ToolSpec,
    TurnBudgetTracker, truncate_utf8_bytes,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::policy::{
    PolicyGuard, PolicySnapshot, ToolMutabilityGate, TurnAuth, policy_tool_execution_current,
};
use super::{ActorSharedContext, EngineCancelAdapter, TurnWork};
use crate::HARD_MAX_TOOL_ROUNDS;

/// Engine-precheck classification for a single model-requested tool call.
pub(super) enum PrecheckDecision {
    /// Call is authorized and ready for execution-time verification.
    Allow(ToolAuthorizationContext),
    /// Call is denied before any plugin runs; carries the redacted audit record to emit.
    Deny(RbacAuditRecord),
}

/// Inputs shared by every model-requested tool call in one precheck round.
pub(super) struct PrecheckContext<'a> {
    /// Target conversation scope key.
    pub(super) conversation_key: &'a ConversationKey,
    /// Caller role resolved for this turn.
    pub(super) role: PrincipalRole,
    /// Group vs direct chat visibility.
    pub(super) visibility: ChatVisibility,
    /// Direct-message allowlist status.
    pub(super) direct_allowlist: DirectAllowlist,
    /// Explicitly granted tool names for this turn.
    pub(super) allowed_tools: &'a [String],
    /// Tools visible to the model for this turn.
    pub(super) available: &'a [ToolSpec],
    /// Tool registry snapshot version.
    pub(super) snapshot_version: u64,
    /// Live registry catalog used only to verify identity/mutability of tools filtered out of
    /// the model-visible list; it can refine denial reasons and audit fields but never grants.
    pub(super) catalog: Option<&'a dyn ToolRegistryPort>,
    /// Whether this turn forbids mutating tools (unaddressed follow-up/interjection turns).
    pub(super) mutability_gate: ToolMutabilityGate,
}

/// Re-validates a model-requested tool call Fail-Closed against the turn's authorization.
pub(super) fn precheck_tool_call(
    context: &PrecheckContext<'_>,
    call: &LlmToolCall,
) -> PrecheckDecision {
    let spec = context
        .available
        .iter()
        .find(|candidate| candidate.name.as_str() == call.tool_name);
    let verified: Option<(&str, ToolMutability)> = match spec {
        Some(known) => Some((known.name.as_str(), known.mutability)),
        None => context
            .catalog
            .and_then(|catalog| catalog.lookup_tool_mutability(&call.tool_name))
            .map(|item| (call.tool_name.as_str(), item)),
    };
    let mutability = verified.map_or(ToolMutability::Mutating, |(_, item)| item);
    if context.mutability_gate == ToolMutabilityGate::ReadOnlyOnly
        && mutability == ToolMutability::Mutating
    {
        let mut record = RbacAuditRecord::new(
            RbacAuditStage::Precheck,
            "mutating_tool_forbidden",
            context.role,
            context.conversation_key,
        );
        if let Some((name, item_mutability)) = verified {
            record = record.with_verified_tool(name, item_mutability);
        }
        return PrecheckDecision::Deny(record);
    }
    let grant = if verified.is_some()
        && context
            .allowed_tools
            .iter()
            .any(|tool| tool == &call.tool_name)
    {
        ToolGrant::ExplicitlyAllowed
    } else {
        ToolGrant::NotGranted
    };
    let decision = evaluate_tool_access(&ToolAccessRequest {
        conversation_key: context.conversation_key,
        role: context.role,
        chat_visibility: context.visibility,
        direct_allowlist: context.direct_allowlist,
        tool_mutability: mutability,
        tool_grant: grant,
        tool_verification: if verified.is_some() {
            ToolVerification::Verified
        } else {
            ToolVerification::Unverified
        },
    });
    match decision {
        ToolAccessDecision::Allow => PrecheckDecision::Allow(ToolAuthorizationContext {
            snapshot_version: context.snapshot_version,
            chat_visibility: context.visibility,
            direct_allowlist: context.direct_allowlist,
            tool_grant: grant,
            expected_mutability: mutability,
        }),
        ToolAccessDecision::Deny(reason) => {
            let mut record = RbacAuditRecord::new(
                RbacAuditStage::Precheck,
                reason.as_str(),
                context.role,
                context.conversation_key,
            );
            if let Some((name, item_mutability)) = verified {
                record = record.with_verified_tool(name, item_mutability);
            }
            PrecheckDecision::Deny(record)
        }
    }
}

fn role_label(role: PrincipalRole) -> &'static str {
    match role {
        PrincipalRole::Owner => "owner",
        PrincipalRole::Admin => "admin",
        PrincipalRole::Member => "member",
        PrincipalRole::Blocked => "blocked",
    }
}

fn mutability_label(mutability: Option<ToolMutability>) -> &'static str {
    match mutability {
        Some(ToolMutability::ReadOnly) => "read_only",
        Some(ToolMutability::Mutating) => "mutating",
        None => "unverified",
    }
}

/// Emits the structured, redacted precheck denial audit event (no bodies, arguments, raw IDs, or tokens).
pub(super) fn emit_precheck_audit(record: &RbacAuditRecord) {
    aster_forge_logging::warn!(
        stage = record.stage.as_str(),
        reason = record.reason,
        verified_tool = %record.verified_tool,
        mutability = mutability_label(record.mutability),
        caller_role = role_label(record.caller_role),
        redacted_scope = %record.redacted_scope,
        "tool call denied by engine RBAC precheck"
    );
    #[cfg(test)]
    audit_capture::push(record);
}

enum ClassifiedToolCall {
    Denied(usize),
    Allowed {
        index: usize,
        call: LlmToolCall,
        auth: ToolAuthorizationContext,
    },
}

/// Creates the single per-turn tracker and attaches it to the request shared by every LLM call.
fn attach_turn_budget(shared: &ActorSharedContext, request: &mut solen_core::ports::LlmRequest) {
    let tracker = Arc::new(TurnBudgetTracker::new(
        shared.configured_per_turn_max_tokens(),
    ));
    request.turn_budget = Some(tracker);
}

fn prepare_convergence(request: &mut solen_core::ports::LlmRequest) {
    request.tools.clear();
    request.messages.push(LlmMessage::new(
        "system",
        vec![ContentBlock::Text {
            text: "Tool round limit reached. Provide your final answer directly without calling additional tools."
                .to_owned(),
        }],
    ));
}

#[expect(
    clippy::too_many_arguments,
    reason = "turn loop entry accepts turn context, auth, policy snapshot, and mutability gate"
)]
pub(super) async fn run_llm_and_tool_loop(
    shared: &ActorSharedContext,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    mut context: crate::context::AssembledContext,
    snapshot_version: u64,
    policy: &PolicySnapshot,
    mutability_gate: ToolMutabilityGate,
    sink: Option<&dyn LlmStreamSink>,
) -> Result<LlmResponse, SolenError> {
    let turn_budget = Duration::from_secs(shared.settings.turn_budget_secs.max(1));
    attach_turn_budget(shared, &mut context.request);
    let context_budget = shared.settings.context_token_budget;
    let budget_token = work.turn_cancel.child_token();
    let cancel_adapter = EngineCancelAdapter {
        token: budget_token.clone(),
    };
    let max_rounds = usize::from(
        shared
            .settings
            .max_tool_rounds
            .clamp(1, HARD_MAX_TOOL_ROUNDS),
    );
    let read_concurrency = shared.settings.max_read_tool_concurrency.clamp(1, 16);

    let loop_fut = run_tool_rounds(
        shared,
        work,
        turn_auth,
        context,
        snapshot_version,
        policy,
        mutability_gate,
        sink,
        context_budget,
        &budget_token,
        &cancel_adapter,
        max_rounds,
        read_concurrency,
    );

    match tokio::time::timeout(turn_budget, loop_fut).await {
        Ok(result) => result,
        Err(_elapsed) => {
            budget_token.cancel();
            let timeout_ms = shared
                .settings
                .turn_budget_secs
                .max(1)
                .saturating_mul(1_000);
            aster_forge_logging::warn!(
                operation = "engine_turn",
                timeout_ms = timeout_ms,
                "engine turn budget deadline expired"
            );
            Err(SolenError::Timeout {
                component: "engine_turn",
            })
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal loop body separated from timeout wrapper to stay under line budget"
)]
async fn run_tool_rounds(
    shared: &ActorSharedContext,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    mut context: crate::context::AssembledContext,
    snapshot_version: u64,
    policy: &PolicySnapshot,
    mutability_gate: ToolMutabilityGate,
    sink: Option<&dyn LlmStreamSink>,
    context_budget: usize,
    budget_token: &CancellationToken,
    cancel_adapter: &EngineCancelAdapter,
    max_rounds: usize,
    read_concurrency: usize,
) -> Result<LlmResponse, SolenError> {
    for round in 0..max_rounds {
        if budget_token.is_cancelled() {
            return Err(SolenError::Cancelled {
                component: "engine",
            });
        }
        context.fit_request(context_budget)?;
        let response = match shared
            .ports
            .llm
            .complete_generation(&context.request, sink, Some(cancel_adapter))
            .await?
            .into_step()?
        {
            GenerationOutcome::FinalAnswer(answer) => return Ok(answer),
            GenerationOutcome::ToolCalls(response) => response,
        };
        let Some(registry) = shared.ports.tools.as_ref() else {
            return Err(SolenError::Chat(solen_core::error::ChatFailure::Incomplete));
        };
        if round == 0
            && work.inbound.channel != ChannelKind::Local
            && context.request.tools.is_empty()
        {
            return converge_empty_tool_hallucination(
                shared,
                registry.as_ref(),
                work,
                turn_auth,
                snapshot_version,
                mutability_gate,
                &mut context,
                context_budget,
                &response.tool_calls,
                sink,
                budget_token,
                cancel_adapter,
            )
            .await;
        }
        let request = &mut context.request;
        let exec = ToolExec {
            shared,
            work,
            auth: turn_auth,
            policy,
            cancel: budget_token,
        };
        let tool_outputs = execute_tool_round(
            registry,
            &exec,
            &request.tools,
            snapshot_version,
            mutability_gate,
            &response.tool_calls,
            read_concurrency,
        )
        .await?;

        // Emit the assistant's tool-call turn before paired tool outputs so strict
        // OpenAI, Anthropic, and Gemini APIs can correlate every tool_call_id.
        request.messages.push(LlmMessage::assistant_tool_calls(
            response.text.clone(),
            response.tool_calls.clone(),
        ));
        for (call, tool_text) in response.tool_calls.iter().zip(tool_outputs) {
            request.messages.push(LlmMessage::tool_result(
                call.call_id.clone(),
                call.tool_name.clone(),
                tool_text,
            ));
        }
    }

    // Bounded convergence: once `max_tool_rounds` is exhausted, strip all tools and request a
    // final direct summary so a looping model can never spin indefinitely.
    prepare_convergence(&mut context.request);
    context.fit_request(context_budget)?;
    shared
        .ports
        .llm
        .complete_generation(&context.request, sink, Some(cancel_adapter))
        .await?
        .into_convergence_answer()
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries the active loop state without extra wrapper allocation"
)]
async fn converge_empty_tool_hallucination(
    shared: &ActorSharedContext,
    registry: &dyn ToolRegistryPort,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    snapshot_version: u64,
    mutability_gate: ToolMutabilityGate,
    context: &mut crate::context::AssembledContext,
    context_budget: usize,
    calls: &[LlmToolCall],
    sink: Option<&dyn LlmStreamSink>,
    budget_token: &CancellationToken,
    cancel_adapter: &EngineCancelAdapter,
) -> Result<LlmResponse, SolenError> {
    audit_empty_tool_hallucinations(
        registry,
        work,
        turn_auth,
        snapshot_version,
        mutability_gate,
        calls,
    );
    context.apply_empty_tool_convergence(context_budget)?;
    if budget_token.is_cancelled() {
        return Err(SolenError::Cancelled {
            component: "engine",
        });
    }
    context.fit_request(context_budget)?;
    shared
        .ports
        .llm
        .complete_generation(&context.request, sink, Some(cancel_adapter))
        .await?
        .into_convergence_answer()
}

fn audit_empty_tool_hallucinations(
    registry: &dyn ToolRegistryPort,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    snapshot_version: u64,
    mutability_gate: ToolMutabilityGate,
    calls: &[LlmToolCall],
) {
    let direct_allowlist = if turn_auth.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    let context = PrecheckContext {
        conversation_key: &work.inbound.conversation_key,
        role: turn_auth.role,
        visibility: work.inbound.visibility,
        direct_allowlist,
        allowed_tools: &turn_auth.allowed_tools,
        available: &[],
        snapshot_version,
        catalog: Some(registry),
        mutability_gate,
    };
    for call in calls {
        match precheck_tool_call(&context, call) {
            PrecheckDecision::Deny(audit) => emit_precheck_audit(&audit),
            PrecheckDecision::Allow(auth) => {
                // Live catalog may have gained a granted tool mid-generation; zero visible tools
                // at turn start still fails closed with zero plugin execution.
                let forced = RbacAuditRecord::new(
                    RbacAuditStage::Precheck,
                    "tool_not_granted",
                    turn_auth.role,
                    &work.inbound.conversation_key,
                )
                .with_verified_tool(&call.tool_name, auth.expected_mutability);
                emit_precheck_audit(&forced);
            }
        }
    }
}

const TOOL_DENIED_TEXT: &str = "Tool invocation denied by access policy.";

/// Stable precheck audit reason when the turn's policy snapshot went stale before tool dispatch.
const POLICY_SNAPSHOT_STALE_REASON: &str = "policy_snapshot_stale";

fn fill_tool_denied(ordered_results: &mut [Option<String>], index: usize) {
    if let Some(slot) = ordered_results.get_mut(index) {
        *slot = Some(TOOL_DENIED_TEXT.to_owned());
    }
}

/// Builds the redacted precheck audit record for a call denied because the snapshot went stale.
fn policy_snapshot_stale_audit(
    role: PrincipalRole,
    conversation_key: &ConversationKey,
    call: &LlmToolCall,
    auth: &ToolAuthorizationContext,
) -> RbacAuditRecord {
    RbacAuditRecord::new(
        RbacAuditStage::Precheck,
        POLICY_SNAPSHOT_STALE_REASON,
        role,
        conversation_key,
    )
    .with_verified_tool(&call.tool_name, auth.expected_mutability)
}

pub(super) struct ToolExec<'a> {
    pub(super) shared: &'a ActorSharedContext,
    pub(super) work: &'a TurnWork,
    pub(super) auth: &'a TurnAuth,
    pub(super) policy: &'a PolicySnapshot,
    pub(super) cancel: &'a CancellationToken,
}

impl ToolExec<'_> {
    async fn policy_current(&self) -> Result<bool, SolenError> {
        policy_tool_execution_current(
            self.shared,
            &self.work.inbound.conversation_key,
            self.policy,
            self.cancel,
        )
        .await
    }
}

async fn execute_tool_round(
    registry: &Arc<dyn ToolRegistryPort>,
    exec: &ToolExec<'_>,
    available: &[ToolSpec],
    snapshot_version: u64,
    mutability_gate: ToolMutabilityGate,
    calls: &[LlmToolCall],
    read_concurrency: usize,
) -> Result<Vec<String>, SolenError> {
    let turn_auth = exec.auth;
    let work = exec.work;
    let direct_allowlist = if turn_auth.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };

    // Second line of defense: re-validate every model-requested tool call Fail-Closed.
    let mut classified = Vec::with_capacity(calls.len());
    for (index, call) in calls.iter().enumerate() {
        let context = PrecheckContext {
            conversation_key: &work.inbound.conversation_key,
            role: turn_auth.role,
            visibility: work.inbound.visibility,
            direct_allowlist,
            allowed_tools: &turn_auth.allowed_tools,
            available,
            snapshot_version,
            catalog: Some(registry.as_ref()),
            mutability_gate,
        };
        match precheck_tool_call(&context, call) {
            PrecheckDecision::Allow(auth) => classified.push(ClassifiedToolCall::Allowed {
                index,
                call: call.clone(),
                auth,
            }),
            PrecheckDecision::Deny(audit) => {
                emit_precheck_audit(&audit);
                classified.push(ClassifiedToolCall::Denied(index));
            }
        }
    }

    let mut ordered_results: Vec<Option<String>> = vec![None; calls.len()];
    let mut pending_reads: Vec<(usize, LlmToolCall, ToolAuthorizationContext)> = Vec::new();

    for item in classified {
        match item {
            ClassifiedToolCall::Denied(index) => {
                fill_tool_denied(&mut ordered_results, index);
            }
            ClassifiedToolCall::Allowed { index, call, auth } => {
                // Re-verify the policy snapshot at the tool invocation boundary; a stale snapshot
                // fails closed with a redacted precheck audit instead of executing under old auth.
                if !exec.policy_current().await? {
                    emit_precheck_audit(&policy_snapshot_stale_audit(
                        turn_auth.role,
                        &work.inbound.conversation_key,
                        &call,
                        &auth,
                    ));
                    fill_tool_denied(&mut ordered_results, index);
                    continue;
                }
                if auth.expected_mutability == ToolMutability::ReadOnly {
                    pending_reads.push((index, call, auth));
                    continue;
                }
                // Flush preceding read-only wave before executing any mutating tool serially.
                flush_read_wave(
                    registry,
                    exec,
                    &mut pending_reads,
                    read_concurrency,
                    &mut ordered_results,
                )
                .await?;
                // The read wave may outlive the snapshot; recheck after it drains.
                if !exec.policy_current().await? {
                    emit_precheck_audit(&policy_snapshot_stale_audit(
                        turn_auth.role,
                        &work.inbound.conversation_key,
                        &call,
                        &auth,
                    ));
                    fill_tool_denied(&mut ordered_results, index);
                    continue;
                }
                let text =
                    invoke_single_tool(registry, work, turn_auth, &call, auth, exec.cancel).await?;
                if let Some(slot) = ordered_results.get_mut(index) {
                    *slot = Some(text);
                }
            }
        }
    }

    flush_read_wave(
        registry,
        exec,
        &mut pending_reads,
        read_concurrency,
        &mut ordered_results,
    )
    .await?;

    Ok(ordered_results
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

async fn flush_read_wave(
    registry: &Arc<dyn ToolRegistryPort>,
    exec: &ToolExec<'_>,
    pending_reads: &mut Vec<(usize, LlmToolCall, ToolAuthorizationContext)>,
    read_concurrency: usize,
    ordered_results: &mut [Option<String>],
) -> Result<(), SolenError> {
    if pending_reads.is_empty() {
        return Ok(());
    }
    let batch = std::mem::take(pending_reads);
    if !exec.policy_current().await? {
        for (index, call, auth) in batch {
            emit_precheck_audit(&policy_snapshot_stale_audit(
                exec.auth.role,
                &exec.work.inbound.conversation_key,
                &call,
                &auth,
            ));
            fill_tool_denied(ordered_results, index);
        }
        return Ok(());
    }
    if batch.len() == 1 {
        if let Some((index, call, auth)) = batch.into_iter().next() {
            let text = invoke_single_tool(registry, exec.work, exec.auth, &call, auth, exec.cancel)
                .await?;
            if let Some(slot) = ordered_results.get_mut(index) {
                *slot = Some(text);
            }
        }
        return Ok(());
    }

    let limiter = Arc::new(Semaphore::new(read_concurrency.max(1)));
    let policy_guard = PolicyGuard::from_exec(exec);
    let mut join_set: JoinSet<Result<(usize, String), SolenError>> = JoinSet::new();
    for (index, call, auth) in batch {
        let reg = Arc::clone(registry);
        let sem = Arc::clone(&limiter);
        let guard = policy_guard.clone();
        let conv_key = exec.work.inbound.conversation_key.clone();
        let role = exec.auth.role;
        let caller_id = exec.work.inbound.sender_id.clone();
        let tok = exec.cancel.clone();
        join_set.spawn(async move {
            let permit = tokio::select! {
                biased;
                () = tok.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
                acquired = sem.acquire_owned() => match acquired {
                    Ok(p) => p,
                    Err(_closed) => return Err(SolenError::Cancelled { component: "engine" }),
                },
            };
            // Waiting for a read permit can outlive the snapshot; recheck before side effects.
            if !guard.current().await? {
                emit_precheck_audit(&policy_snapshot_stale_audit(role, &conv_key, &call, &auth));
                return Ok((index, TOOL_DENIED_TEXT.to_owned()));
            }
            let ctx = ToolCallContext {
                authorization: Some(auth),
                conversation_key: conv_key,
                caller_role: role,
                caller_id,
                max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
            };
            let adapter = EngineCancelAdapter { token: tok };
            let res = invoke_with_safe_mapping(&reg, &ctx, &call, &adapter).await;
            drop(permit);
            res.map(|text| (index, text))
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok((index, text))) => {
                if let Some(slot) = ordered_results.get_mut(index) {
                    *slot = Some(text);
                }
            }
            Ok(Err(err)) => {
                join_set.abort_all();
                return Err(err);
            }
            Err(_join_err) => {
                join_set.abort_all();
                return Err(SolenError::Internal {
                    component: "engine",
                    detail: "concurrent read-only tool task aborted unexpectedly".to_owned(),
                });
            }
        }
    }
    Ok(())
}

async fn invoke_single_tool(
    registry: &Arc<dyn ToolRegistryPort>,
    work: &TurnWork,
    turn_auth: &TurnAuth,
    call: &LlmToolCall,
    auth: ToolAuthorizationContext,
    cancel_token: &CancellationToken,
) -> Result<String, SolenError> {
    let ctx = ToolCallContext {
        authorization: Some(auth),
        conversation_key: work.inbound.conversation_key.clone(),
        caller_role: turn_auth.role,
        caller_id: work.inbound.sender_id.clone(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };
    let adapter = EngineCancelAdapter {
        token: cancel_token.clone(),
    };
    invoke_with_safe_mapping(registry, &ctx, call, &adapter).await
}

async fn invoke_with_safe_mapping(
    registry: &Arc<dyn ToolRegistryPort>,
    ctx: &ToolCallContext,
    call: &LlmToolCall,
    cancel: &dyn CancelTokenPort,
) -> Result<String, SolenError> {
    match registry
        .invoke_with_cancel(ctx, &call.tool_name, call.arguments.clone(), Some(cancel))
        .await
    {
        Ok(output) => {
            let (bounded, _) = truncate_utf8_bytes(&output.content, MAX_TOOL_OUTPUT_BYTES);
            Ok(bounded)
        }
        Err(err) if err.kind() == ErrorKind::Cancelled => Err(err),
        Err(SolenError::PolicyDenied { .. }) => {
            Ok("Tool invocation denied by access policy.".to_owned())
        }
        Err(err) => {
            aster_forge_logging::warn!(
                tool = %call.tool_name,
                error_kind = err.kind().as_str(),
                "tool invocation returned non-fatal error; feeding safe notice back to model"
            );
            Ok(format!("Tool error: {}", err.safe_user_message()))
        }
    }
}

#[cfg(test)]
pub(crate) mod audit_capture {
    use std::cell::RefCell;

    use solen_core::policy::RbacAuditRecord;

    thread_local! {
        static CAPTURED: RefCell<Vec<RbacAuditRecord>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn push(record: &RbacAuditRecord) {
        CAPTURED.with(|captured| captured.borrow_mut().push(record.clone()));
    }

    pub(crate) fn take() -> Vec<RbacAuditRecord> {
        CAPTURED.with(|captured| {
            let mut guard = captured.borrow_mut();
            std::mem::take(&mut *guard)
        })
    }
}

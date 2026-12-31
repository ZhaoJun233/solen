//! Consistent RBAC/conversation policy snapshots and batch authorization helpers.

use std::sync::Arc;

use solen_core::channel::ConversationKey;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::{
    DirectAllowlist, PrincipalRole, ToolAccessDecision, ToolAccessRequest, ToolGrant,
    ToolMutability, ToolVerification, evaluate_tool_access,
};
use solen_core::ports::{
    AccessRule, ConversationRecord, ConversationRepo, InboundMessage, ToolSpec,
};
use tokio_util::sync::CancellationToken;

use super::tool_loop::ToolExec;
use super::{ActorSharedContext, TurnOutcome, TurnWork};
use crate::guard::{IngressDecision, IngressGuard};

// Policy-relevant slice of a conversation record; activity timestamps are excluded so routine
// touch() writes do not invalidate an in-flight turn snapshot.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct ConversationPolicy {
    muted: bool,
    pacing_json: Option<String>,
    model_override: Option<String>,
    persona_id: Option<String>,
}

impl ConversationPolicy {
    fn from_record(record: Option<&ConversationRecord>) -> Self {
        Self {
            muted: record.is_some_and(|item| item.muted),
            pacing_json: record.and_then(|item| item.pacing_json.clone()),
            model_override: record.and_then(|item| item.model_override.clone()),
            persona_id: record.and_then(|item| item.persona_id.clone()),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SyncTokens {
    pub(super) access: Option<u64>,
    pub(super) conversation: Option<u64>,
}

// Tool side effects and external enrichment downloads both require zero-await proof from both
// policy repositories; a repository without a sync token cannot close the window between the
// last async read and tool startup or the next external download.
impl SyncTokens {
    pub(super) fn verifiable(self) -> bool {
        self.access.is_some() && self.conversation.is_some()
    }
}

#[derive(Clone)]
pub(super) struct PolicySnapshot {
    pub(super) access_revision: u64,
    pub(super) conversation_revision: Option<u64>,
    pub(super) conversation: ConversationPolicy,
    pub(super) sync: Box<SyncTokens>,
    // Present only when the access repository has no sync token; non-tool fallback checks compare
    // full rule contents after the last await.
    pub(super) access_rules: Option<Box<AccessRulesSnapshot>>,
}

#[derive(Clone)]
pub(super) struct AccessRulesSnapshot(pub(super) Vec<AccessRule>);

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ConversationView {
    pub(super) record: Option<ConversationRecord>,
    pub(super) revision: Option<u64>,
}

impl ConversationView {
    pub(super) fn policy(&self) -> ConversationPolicy {
        ConversationPolicy::from_record(self.record.as_ref())
    }
}

async fn load_conversation_view_with(
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    cancel: Option<&CancellationToken>,
) -> Result<ConversationView, SolenError> {
    let record = match cancel {
        Some(token) => tokio::select! {
            biased;
            () = token.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
            record = conversations.get(key) => record?,
        },
        None => conversations.get(key).await?,
    };
    let revision = match cancel {
        Some(token) => tokio::select! {
            biased;
            () = token.cancelled() => return Err(SolenError::Cancelled { component: "engine" }),
            revision = conversations.conversation_revision(key) => revision?,
        },
        None => conversations.conversation_revision(key).await?,
    };
    Ok(ConversationView { record, revision })
}

pub(super) async fn load_conversation_view(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    cancel: Option<&CancellationToken>,
) -> Result<ConversationView, SolenError> {
    load_conversation_view_with(&*shared.ports.conversations, key, cancel).await
}

pub(super) async fn load_conversation_cancellable(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    cancel: &CancellationToken,
) -> Result<Option<ConversationRecord>, SolenError> {
    Ok(load_conversation_view(shared, key, Some(cancel))
        .await?
        .record)
}

pub(super) async fn policy_snapshot_current_parts(
    ingress: &IngressGuard,
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    let access_before = ingress.access_revision(Some(cancel)).await?;
    if access_before != snapshot.access_revision {
        return Ok(false);
    }
    let view_before = load_conversation_view_with(conversations, key, Some(cancel)).await?;
    if !view_matches_snapshot(&view_before, snapshot) {
        return Ok(false);
    }
    // Both policy sources are re-read after their awaits so a rule or mute committed while
    // either read was suspended can never be accepted as a consistent snapshot.
    let access_mid = ingress.access_revision(Some(cancel)).await?;
    if access_mid != snapshot.access_revision {
        return Ok(false);
    }
    let view_after = load_conversation_view_with(conversations, key, Some(cancel)).await?;
    if view_after != view_before {
        return Ok(false);
    }
    let access_after = ingress.access_revision(Some(cancel)).await?;
    if access_after != snapshot.access_revision {
        return Ok(false);
    }
    // Repositories without a sync token need a final async re-read after the last access await;
    // sync double-reads below close the remaining window for repositories that do expose tokens.
    if snapshot.sync.conversation.is_none() {
        let view_final = load_conversation_view_with(conversations, key, Some(cancel)).await?;
        if !view_matches_snapshot(&view_final, snapshot) {
            return Ok(false);
        }
    }
    if snapshot.sync.access.is_none() {
        let rules = ingress.access_rules_snapshot(Some(cancel)).await?;
        if snapshot
            .access_rules
            .as_deref()
            .map(|stored| stored.0.as_slice())
            != Some(rules.as_slice())
        {
            return Ok(false);
        }
    }
    Ok(policy_sync_revisions_current(
        ingress,
        conversations,
        key,
        snapshot,
    ))
}

// Tool execution gate: fail closed unless both repositories expose zero-await sync tokens, then
// run the regular async bracket and zero-await double-read without any async fallback.
pub(super) async fn policy_tool_execution_current_parts(
    ingress: &IngressGuard,
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    if !snapshot.sync.verifiable() {
        return Ok(false);
    }
    policy_snapshot_current_parts(ingress, conversations, key, snapshot, cancel).await
}

/// Zero-await policy gate: double-read both repositories' sync revisions so a commit on the
/// other repository during any earlier await cannot be accepted as a consistent snapshot.
/// Missing tokens are tolerated here only for non-tool freshness checks and turn progression;
/// tool execution requires [`SyncTokens::verifiable`] first, and external enrichment skips all
/// downloads when it is false.
fn policy_sync_revisions_current(
    ingress: &IngressGuard,
    conversations: &dyn ConversationRepo,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
) -> bool {
    let sync = *snapshot.sync;
    let access_before = ingress.sync_access_revision();
    let conversation_before = conversations.sync_conversation_revision(key);
    let access_after = ingress.sync_access_revision();
    let conversation_after = conversations.sync_conversation_revision(key);
    sync_token_matches(sync.access, access_before, access_after)
        && sync_token_matches(sync.conversation, conversation_before, conversation_after)
}

fn sync_token_matches(expected: Option<u64>, before: Option<u64>, after: Option<u64>) -> bool {
    match (expected, before, after) {
        (Some(expected), Some(before), Some(after)) => before == expected && after == expected,
        (Some(_), _, _) => false,
        (None, _, _) => true,
    }
}

fn view_matches_snapshot(view: &ConversationView, snapshot: &PolicySnapshot) -> bool {
    view.revision == snapshot.conversation_revision && view.policy() == snapshot.conversation
}

pub(super) async fn policy_snapshot_current(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    policy_snapshot_current_parts(
        &shared.ingress,
        &*shared.ports.conversations,
        key,
        snapshot,
        cancel,
    )
    .await
}

pub(super) async fn policy_tool_execution_current(
    shared: &ActorSharedContext,
    key: &ConversationKey,
    snapshot: &PolicySnapshot,
    cancel: &CancellationToken,
) -> Result<bool, SolenError> {
    policy_tool_execution_current_parts(
        &shared.ingress,
        &*shared.ports.conversations,
        key,
        snapshot,
        cancel,
    )
    .await
}

#[derive(Clone)]
pub(super) struct PolicyGuard {
    ingress: Arc<IngressGuard>,
    conversations: Arc<dyn ConversationRepo>,
    key: ConversationKey,
    snapshot: PolicySnapshot,
    cancel: CancellationToken,
}

impl PolicyGuard {
    pub(super) fn from_exec(exec: &ToolExec<'_>) -> Self {
        Self {
            ingress: Arc::clone(&exec.shared.ingress),
            conversations: Arc::clone(&exec.shared.ports.conversations),
            key: exec.work.inbound.conversation_key.clone(),
            snapshot: exec.policy.clone(),
            cancel: exec.cancel.clone(),
        }
    }
    pub(super) async fn current(&self) -> Result<bool, SolenError> {
        policy_tool_execution_current_parts(
            &self.ingress,
            &*self.conversations,
            &self.key,
            &self.snapshot,
            &self.cancel,
        )
        .await
    }
}

#[derive(Clone)]
pub(super) struct TurnAuth {
    pub(super) role: PrincipalRole,
    pub(super) direct_allowlisted: bool,
    pub(super) allowed_tools: Vec<String>,
}

fn least_role(left: PrincipalRole, right: PrincipalRole) -> PrincipalRole {
    match (left, right) {
        (PrincipalRole::Blocked, _) | (_, PrincipalRole::Blocked) => PrincipalRole::Blocked,
        (PrincipalRole::Member, _) | (_, PrincipalRole::Member) => PrincipalRole::Member,
        (PrincipalRole::Admin, _) | (_, PrincipalRole::Admin) => PrincipalRole::Admin,
        (PrincipalRole::Owner, PrincipalRole::Owner) => PrincipalRole::Owner,
    }
}

// Revalidated grants can diverge while queued; the merged turn runs with the intersection of
// every member's current authorization so a downgraded source cannot ride higher privileges.
pub(super) fn batch_auth(head: &TurnWork, batch: &[TurnWork]) -> TurnAuth {
    let mut role = head.role;
    let mut direct_allowlisted = head.direct_allowlisted;
    for item in batch.iter().filter(|item| !std::ptr::eq(*item, head)) {
        role = least_role(role, item.role);
        direct_allowlisted = direct_allowlisted && item.direct_allowlisted;
    }
    let allowed_tools = head
        .allowed_tools
        .iter()
        .filter(|tool| {
            batch.iter().all(|item| {
                item.allowed_tools
                    .iter()
                    .any(|candidate| candidate == *tool)
            })
        })
        .cloned()
        .collect();
    TurnAuth {
        role,
        direct_allowlisted,
        allowed_tools,
    }
}

/// Whether mutating tools are permitted for the current turn's trigger kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ToolMutabilityGate {
    /// Standard direct/trusted-quote turn: follows normal RBAC rules.
    Standard,
    /// Unaddressed follow-up or interjection turn: strictly forbids mutating tools.
    ReadOnlyOnly,
}

pub(super) fn visible_tools_for_turn(
    shared: &ActorSharedContext,
    auth: &TurnAuth,
    merged_inbound: &InboundMessage,
    mutability_gate: ToolMutabilityGate,
) -> (u64, Vec<ToolSpec>) {
    let direct_allowlist = if auth.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    let Some(reg) = &shared.ports.tools else {
        return (0, Vec::new());
    };
    let (version, mut specs) =
        reg.list_for_scope_versioned(&merged_inbound.conversation_key, auth.role);
    specs.retain(|spec| {
        if mutability_gate == ToolMutabilityGate::ReadOnlyOnly
            && spec.mutability == ToolMutability::Mutating
        {
            return false;
        }
        let grant = if auth.allowed_tools.iter().any(|t| t == spec.name.as_str()) {
            ToolGrant::ExplicitlyAllowed
        } else {
            ToolGrant::NotGranted
        };
        evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &merged_inbound.conversation_key,
            role: auth.role,
            chat_visibility: merged_inbound.visibility,
            direct_allowlist,
            tool_mutability: spec.mutability,
            tool_grant: grant,
            tool_verification: ToolVerification::Verified,
        }) == ToolAccessDecision::Allow
    });
    (version, specs)
}

// Attribute authorization, enrichment and the outbound reply to the same explicit trigger:
// explicit `@Bot` mention > trusted self-quote > last ambient message.
pub(super) fn trigger_index(batch: &[TurnWork]) -> Option<usize> {
    batch
        .iter()
        .rposition(|w| w.inbound.mentions_bot)
        .or_else(|| batch.iter().rposition(|w| w.quotes_bot))
        .or_else(|| batch.len().checked_sub(1))
}
pub(super) fn trigger(batch: &[TurnWork]) -> Option<&TurnWork> {
    trigger_index(batch).and_then(|index| batch.get(index))
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RevalidateOutcome {
    Ready,
    Cancelled,
}

pub(super) async fn revalidate_batch(
    shared: &ActorSharedContext,
    batch: &mut Vec<TurnWork>,
) -> Result<RevalidateOutcome, SolenError> {
    let mut active = Vec::with_capacity(batch.len());
    let mut items = std::mem::take(batch).into_iter();
    while let Some(mut item) = items.next() {
        match shared
            .ingress
            .authorize_cancellable(&item.inbound, &item.turn_cancel)
            .await
        {
            Ok(IngressDecision::Admitted {
                role,
                direct_allowlisted,
                allowed_tools,
            }) => {
                item.role = role;
                item.direct_allowlisted = direct_allowlisted;
                item.allowed_tools = allowed_tools;
                active.push(item);
            }
            Ok(IngressDecision::Duplicate) => {
                item.turn_cancel.cancel();
                drop(item.reply_tx.send(Ok(TurnOutcome::Duplicate)));
            }
            Err(err) if err.kind() == ErrorKind::Cancelled => {
                active.push(item);
                active.extend(items);
                *batch = active;
                return Ok(RevalidateOutcome::Cancelled);
            }
            Err(err) => {
                item.turn_cancel.cancel();
                drop(item.reply_tx.send(Err(err)));
            }
        }
    }
    *batch = active;
    Ok(RevalidateOutcome::Ready)
}

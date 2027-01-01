//! Regression tests for per-turn budget sharing, delivery-status honesty, and precheck audit exits.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::EngineSettings;
use solen_core::error::SolenError;
use solen_core::policy::{
    ChatVisibility, DirectAllowlist, PrincipalRole, RbacAuditStage, ToolMutability,
    UNKNOWN_AUDIT_TOOL,
};
use solen_core::ports::{
    AccessRule, AccessRuleRepo, BoxFuture, CancelTokenPort, ChannelOutboundPort, ConversationRepo,
    DedupRepo, DeliveryStatus, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink,
    LlmToolCall, MemoryRepo, OutboundDeliveryReceipt, OutboundMessage, TokenUsage, ToolName,
    ToolRegistryPort, ToolSpec, TurnBudgetTracker,
};

use super::policy::ToolMutabilityGate;
use super::tool_loop::audit_capture::take;
use super::tool_loop::{PrecheckContext, PrecheckDecision, precheck_tool_call};
use super::{ConversationSupervisor, EnginePorts, ReplyPacingDefaults, TurnOutcome};
use crate::guard::{IngressGuard, IngressGuardConfig};
use crate::tests::{
    InMemoryRepos, MockLlm, MockLlmMode, MockToolRegistry, VirtualClock, build_tool_test_engine,
    local_msg, scoped_tool_msg,
};

mod context_limits;
mod generation;

fn build_supervisor_with_tools(
    settings: EngineSettings,
    repos: &Arc<InMemoryRepos>,
    llm: Arc<dyn LlmProviderPort>,
    channel: Arc<dyn ChannelOutboundPort>,
    tools: Option<Arc<dyn ToolRegistryPort>>,
    per_turn_max_tokens: Option<u64>,
) -> Arc<ConversationSupervisor> {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            max_inflight_turns: settings.max_inflight_turns,
            rate_limit_burst: 256,
            rate_limit_refill_per_sec: 256,
            ..IngressGuardConfig::default()
        },
        Arc::clone(repos) as Arc<dyn AccessRuleRepo>,
        Arc::clone(repos) as Arc<dyn DedupRepo>,
    ));
    let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
    channels.insert(ChannelKind::QqPrivate, channel.clone());
    channels.insert(ChannelKind::Local, channel);
    let ports = Arc::new(EnginePorts {
        conversations: Arc::clone(repos) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(repos) as Arc<dyn MemoryRepo>,
        llm,
        channels,
        tools,
        time_source: Arc::new(VirtualClock::new(1_700_000_000)),
    });
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    Arc::new(
        ConversationSupervisor::new(settings, pacing, guard, ports)
            .with_per_turn_max_tokens(per_turn_max_tokens),
    )
}

async fn seed_rule(
    repos: &Arc<InMemoryRepos>,
    scope: &str,
    principal: &str,
    allowed_tools: Vec<String>,
) {
    repos
        .upsert_rule(&AccessRule {
            scope_key: scope.to_owned(),
            principal_id: principal.to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools,
            updated_unix: 1,
        })
        .await
        .expect("seed access rule");
}

async fn run_local_turn(
    supervisor: &ConversationSupervisor,
    scope: &str,
    event_id: &str,
    principal: &str,
) -> TurnOutcome {
    supervisor
        .handle_message(
            scoped_tool_msg(ChannelKind::Local, scope, event_id, principal),
            None,
            None,
        )
        .await
        .expect("scoped local turn completes")
}

struct ReceiptChannel {
    status: DeliveryStatus,
    attempts: AtomicUsize,
}

impl ChannelOutboundPort for ReceiptChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        _message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move { Ok(None) })
    }

    fn send_with_receipt<'a>(
        &'a self,
        _message: &'a OutboundMessage,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<OutboundDeliveryReceipt, SolenError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let delivered_text = match self.status {
                DeliveryStatus::Delivered => "safe fallback [trace: tr-000001]".to_owned(),
                DeliveryStatus::PartialDelivered => "safe fallback".to_owned(),
                DeliveryStatus::Uncertain => String::new(),
            };
            Ok(OutboundDeliveryReceipt {
                status: self.status,
                primary_message_id: None,
                message_ids: Vec::new(),
                delivered_text,
            })
        })
    }
}

#[tokio::test]
async fn safe_error_delivery_requires_confirmed_delivery_status() {
    for (status, expected_failures) in [
        (DeliveryStatus::Delivered, 0_u64),
        (DeliveryStatus::PartialDelivered, 1_u64),
        (DeliveryStatus::Uncertain, 1_u64),
    ] {
        let repos = Arc::new(InMemoryRepos::default());
        let channel = Arc::new(ReceiptChannel {
            status,
            attempts: AtomicUsize::new(0),
        });
        let llm = Arc::new(MockLlm {
            mode: MockLlmMode::FailWithSecret,
            calls: AtomicUsize::new(0),
        });
        let supervisor = build_supervisor_with_tools(
            EngineSettings::default(),
            &repos,
            llm,
            Arc::clone(&channel) as Arc<dyn ChannelOutboundPort>,
            None,
            None,
        );
        let outcome = supervisor
            .handle_message(
                local_msg(
                    "local:receipt-status",
                    "receipt-1",
                    "hello",
                    ChatVisibility::Direct,
                    super::super::MentionKind::Addressed,
                ),
                None,
                None,
            )
            .await
            .expect("turn completes with explicit delivery outcome");
        match outcome {
            TurnOutcome::RepliedSafeError {
                trace_id,
                safe_message,
                ..
            } => {
                assert_eq!(status, DeliveryStatus::Delivered);
                assert!(trace_id.starts_with("tr-"));
                assert!(safe_message.contains("trace:"));
            }
            TurnOutcome::SafeErrorDeliveryIncomplete {
                trace_id,
                status: reported,
            } => {
                assert_ne!(status, DeliveryStatus::Delivered);
                assert_eq!(reported, status);
                assert!(trace_id.starts_with("tr-"));
            }
            TurnOutcome::Replied { .. }
            | TurnOutcome::Duplicate
            | TurnOutcome::Suppressed(_)
            | TurnOutcome::DroppedBackpressure
            | TurnOutcome::SafeErrorDeliveryFailed { .. }
            | TurnOutcome::Cancelled => panic!("unexpected outcome for {status:?}"),
        }
        assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
        assert_eq!(supervisor.ordinary_delivery_count(status), 0);
        assert_eq!(
            supervisor.safe_error_delivery_failure_count(),
            expected_failures
        );
        assert_eq!(supervisor.actor_death_count(), 0);
        supervisor.shutdown(Duration::from_secs(2)).await;
    }
}

#[tokio::test]
async fn ordinary_receipts_persist_and_count_only_confirmed_prefixes() {
    for (status, bytes, rows) in [
        (DeliveryStatus::Delivered, 32, 2),
        (DeliveryStatus::PartialDelivered, 13, 2),
        (DeliveryStatus::Uncertain, 0, 1),
    ] {
        let repos = Arc::new(InMemoryRepos::default());
        let channel = Arc::new(ReceiptChannel {
            status,
            attempts: AtomicUsize::new(0),
        });
        let supervisor = build_supervisor_with_tools(
            EngineSettings::default(),
            &repos,
            budget_llm(None, 0),
            channel.clone(),
            None,
            None,
        );
        let msg = local_msg(
            "local:receipt",
            "receipt",
            "hello",
            ChatVisibility::Direct,
            crate::MentionKind::Addressed,
        );
        let key = msg.conversation_key.clone();
        let TurnOutcome::Replied {
            status: reported,
            reply_text,
            ..
        } = supervisor
            .handle_message(msg, None, None)
            .await
            .expect("turn")
        else {
            panic!("expected ordinary receipt")
        };
        assert_eq!(reported, status);
        assert_eq!(reported.is_complete(), bytes == 32);
        assert_eq!(reply_text.len(), bytes);
        let history = repos.recent_messages(&key, 10).await.expect("history");
        assert_eq!(history.len(), rows);
        assert_eq!(
            history
                .iter()
                .find(|m| m.is_self)
                .map_or("", |m| m.content.as_str()),
            reply_text
        );
        assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
        assert_eq!(supervisor.ordinary_delivery_count(status), 1);
        assert_eq!(supervisor.safe_error_delivery_failure_count(), 0);
        supervisor.shutdown(Duration::from_secs(1)).await;
    }
}

#[tokio::test]
async fn dropped_receivers_count_one_merged_send_and_no_retry() {
    let repos = Arc::new(InMemoryRepos::default());
    let channel = Arc::new(ReceiptChannel {
        status: DeliveryStatus::Uncertain,
        attempts: AtomicUsize::new(0),
    });
    let supervisor = build_supervisor_with_tools(
        EngineSettings {
            group_debounce_ms: 500,
            group_debounce_max_messages: 2,
            ..EngineSettings::default()
        },
        &repos,
        budget_llm(None, 0),
        channel.clone(),
        None,
        None,
    );
    for id in ["first", "second"] {
        let msg = local_msg(
            "local:batch",
            id,
            "hello",
            ChatVisibility::Group,
            crate::MentionKind::Addressed,
        );
        drop(supervisor.submit(msg, None, None).await.expect("submit"));
    }
    supervisor.shutdown(Duration::from_secs(2)).await;
    assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
    assert_eq!(
        supervisor.ordinary_delivery_count(DeliveryStatus::Uncertain),
        1
    );
    assert_eq!(
        supervisor.ordinary_delivery_count(DeliveryStatus::Delivered),
        0
    );
    assert_eq!(supervisor.safe_error_delivery_failure_count(), 0);
}

struct BudgetSharingLlm {
    arguments: serde_json::Value,
    tool_to_call: Option<String>,
    reserve_tokens: u64,
    calls: AtomicUsize,
    rejections: AtomicUsize,
    trackers: Mutex<Vec<Option<Arc<TurnBudgetTracker>>>>,
}

impl LlmProviderPort for BudgetSharingLlm {
    fn has_model_alias(&self, alias: &str) -> bool {
        alias == "configured"
    }

    fn provider_id(&self) -> &'static str {
        "budget_sharing_llm"
    }

    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.complete_stream(request, None, None)
    }

    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        _sink: Option<&'a dyn LlmStreamSink>,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.trackers
                .lock()
                .expect("lock")
                .push(request.turn_budget.clone());
            let Some(tracker) = request.turn_budget.as_ref() else {
                return Err(SolenError::Internal {
                    component: "mock_llm",
                    detail: "turn budget tracker missing".to_owned(),
                });
            };
            if self.reserve_tokens > 0 && tracker.try_reserve(self.reserve_tokens).is_err() {
                self.rejections.fetch_add(1, Ordering::AcqRel);
                return Err(SolenError::PolicyDenied {
                    component: "mock_llm",
                    reason: "budget_rejected",
                });
            }
            let saw_tool = request
                .messages
                .iter()
                .any(|message| message.role == "tool");
            if !saw_tool && let Some(tool_name) = &self.tool_to_call {
                return Ok(LlmResponse {
                    provider_id: "budget_sharing_llm".to_owned(),
                    model: request.model_alias.clone(),
                    text: String::new(),
                    tool_calls: vec![LlmToolCall {
                        call_id: "call-budget-1".to_owned(),
                        tool_name: tool_name.clone(),
                        arguments: self.arguments.clone(),
                    }],
                    usage: TokenUsage::default(),
                });
            }
            Ok(LlmResponse {
                provider_id: "budget_sharing_llm".to_owned(),
                model: request.model_alias.clone(),
                text: "budget-final".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
        })
    }
}

fn budget_llm(tool_to_call: Option<&str>, reserve_tokens: u64) -> Arc<BudgetSharingLlm> {
    Arc::new(BudgetSharingLlm {
        arguments: serde_json::json!({}),
        tool_to_call: tool_to_call.map(str::to_owned),
        reserve_tokens,
        calls: AtomicUsize::new(0),
        rejections: AtomicUsize::new(0),
        trackers: Mutex::new(Vec::new()),
    })
}

fn build_budget_supervisor(
    settings: EngineSettings,
    repos: &Arc<InMemoryRepos>,
    llm: &Arc<BudgetSharingLlm>,
    registry: &Arc<MockToolRegistry>,
    per_turn_max_tokens: Option<u64>,
) -> Arc<ConversationSupervisor> {
    let channel = Arc::clone(repos) as Arc<dyn ChannelOutboundPort>;
    build_supervisor_with_tools(
        settings,
        repos,
        Arc::clone(llm) as Arc<dyn LlmProviderPort>,
        channel,
        Some(Arc::clone(registry) as Arc<dyn ToolRegistryPort>),
        per_turn_max_tokens,
    )
}

#[tokio::test]
async fn per_turn_budget_tracker_is_shared_across_tool_rounds_and_fresh_per_turn() {
    let repos = Arc::new(InMemoryRepos::default());
    seed_rule(&repos, "group:10004", "u4", vec!["read_secret".to_owned()]).await;
    let registry = Arc::new(MockToolRegistry::default());
    let llm = budget_llm(Some("read_secret"), 0);
    let supervisor = build_budget_supervisor(
        EngineSettings::default(),
        &repos,
        &llm,
        &registry,
        Some(2_000),
    );

    let first = run_local_turn(&supervisor, "group:10004", "budget-round-1", "u4").await;
    assert!(matches!(
        first,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "budget-final"
    ));
    assert_eq!(llm.calls.load(Ordering::Acquire), 2);
    assert_eq!(registry.invoked_tools.lock().expect("lock").len(), 1);
    {
        let trackers = llm.trackers.lock().expect("lock");
        let (first_round, second_round) = match trackers.as_slice() {
            [Some(first_round), Some(second_round)] => (first_round, second_round),
            other => panic!("expected two trackers, got {other:?}"),
        };
        assert!(Arc::ptr_eq(first_round, second_round));
        assert_eq!(first_round.limit_tokens(), Some(2_000));
        assert_eq!(first_round.spent_tokens(), 0);
    }

    let second = run_local_turn(&supervisor, "group:10004", "budget-round-2", "u4").await;
    assert!(matches!(second, TurnOutcome::Replied { .. }));
    {
        let trackers = llm.trackers.lock().expect("lock");
        let (first_turn, second_turn, second_turn_followup) = match trackers.as_slice() {
            [
                Some(first_turn),
                Some(_),
                Some(second_turn),
                Some(second_turn_followup),
            ] => (first_turn, second_turn, second_turn_followup),
            other => panic!("expected four trackers across two turns, got {other:?}"),
        };
        assert!(Arc::ptr_eq(second_turn, second_turn_followup));
        assert!(!Arc::ptr_eq(first_turn, second_turn));
    }
    supervisor.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn per_turn_budget_rejects_later_tool_round_when_first_call_consumes_limit() {
    let repos = Arc::new(InMemoryRepos::default());
    seed_rule(&repos, "group:10005", "u5", vec!["read_secret".to_owned()]).await;
    let registry = Arc::new(MockToolRegistry::default());
    let llm = budget_llm(Some("read_secret"), 1_500);
    let supervisor = build_budget_supervisor(
        EngineSettings::default(),
        &repos,
        &llm,
        &registry,
        Some(2_000),
    );

    let outcome = run_local_turn(&supervisor, "group:10005", "budget-reject-1", "u5").await;
    match outcome {
        TurnOutcome::RepliedSafeError { trace_id, .. } => assert!(trace_id.starts_with("tr-")),
        TurnOutcome::Replied { .. }
        | TurnOutcome::Duplicate
        | TurnOutcome::Suppressed(_)
        | TurnOutcome::DroppedBackpressure
        | TurnOutcome::SafeErrorDeliveryFailed { .. }
        | TurnOutcome::SafeErrorDeliveryIncomplete { .. }
        | TurnOutcome::Cancelled => {
            panic!("expected RepliedSafeError after budget rejection")
        }
    }
    assert_eq!(llm.calls.load(Ordering::Acquire), 2);
    assert_eq!(llm.rejections.load(Ordering::Acquire), 1);
    {
        let trackers = llm.trackers.lock().expect("lock");
        let (first_round, second_round) = match trackers.as_slice() {
            [Some(first_round), Some(second_round)] => (first_round, second_round),
            other => panic!("expected two trackers, got {other:?}"),
        };
        assert!(Arc::ptr_eq(first_round, second_round));
        assert_eq!(first_round.limit_tokens(), Some(2_000));
        assert_eq!(first_round.spent_tokens(), 1_500);
    }
    assert_eq!(registry.invoked_tools.lock().expect("lock").len(), 1);
    assert_eq!(supervisor.safe_error_delivery_failure_count(), 0);
    supervisor.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn per_turn_budget_tracker_is_shared_with_final_summary_after_round_limit() {
    let repos = Arc::new(InMemoryRepos::default());
    seed_rule(&repos, "group:10006", "u6", vec!["read_secret".to_owned()]).await;
    let registry = Arc::new(MockToolRegistry::default());
    let llm = budget_llm(Some("read_secret"), 0);
    let settings = EngineSettings {
        max_tool_rounds: 1,
        ..EngineSettings::default()
    };
    let supervisor = build_budget_supervisor(settings, &repos, &llm, &registry, Some(2_000));

    let outcome = run_local_turn(&supervisor, "group:10006", "budget-summary-1", "u6").await;
    assert!(matches!(
        outcome,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "budget-final"
    ));
    assert_eq!(llm.calls.load(Ordering::Acquire), 2);
    {
        let trackers = llm.trackers.lock().expect("lock");
        let (tool_round, final_summary) = match trackers.as_slice() {
            [Some(tool_round), Some(final_summary)] => (tool_round, final_summary),
            other => panic!("expected two trackers, got {other:?}"),
        };
        assert!(Arc::ptr_eq(tool_round, final_summary));
        assert_eq!(final_summary.limit_tokens(), Some(2_000));
    }
    supervisor.shutdown(Duration::from_secs(2)).await;
}

#[test]
fn precheck_official_unknown_tool_reports_unverified_without_leaks() {
    let official_key = ConversationKey::parse("official:group:10001").expect("official key");
    let available = vec![ToolSpec {
        name: ToolName::parse("read_doc").expect("tool"),
        description: "read".to_owned(),
        input_schema: serde_json::json!({"type": "object"}),
        mutability: ToolMutability::ReadOnly,
        timeout_ms: 1_000,
    }];
    let allowed = ["read_doc".to_owned()];
    let context = PrecheckContext {
        conversation_key: &official_key,
        role: PrincipalRole::Member,
        visibility: ChatVisibility::Group,
        direct_allowlist: DirectAllowlist::NotAllowlisted,
        allowed_tools: &allowed,
        available: &available,
        snapshot_version: 8,
        catalog: None,
        mutability_gate: ToolMutabilityGate::Standard,
    };
    let call = LlmToolCall {
        call_id: "call-official-unknown".to_owned(),
        tool_name: "mcp.lookup".to_owned(),
        arguments: serde_json::json!({"secret_arg": "sk-never-log-10001"}),
    };
    match precheck_tool_call(&context, &call) {
        PrecheckDecision::Deny(record) => {
            assert_eq!(record.stage, RbacAuditStage::Precheck);
            assert_eq!(record.reason, "unverified_tool");
            assert_eq!(record.verified_tool, UNKNOWN_AUDIT_TOOL);
            assert_eq!(record.verified_tool, "<unknown>");
            assert_eq!(record.mutability, None);
            assert_eq!(record.caller_role, PrincipalRole::Member);
            let json = record.to_json_value().to_string();
            assert!(!json.contains("official:group:10001"));
            assert!(!json.contains("mcp.lookup"));
            assert!(!json.contains("sk-never-log-10001"));
        }
        PrecheckDecision::Allow(_) => panic!("official unknown tool must be denied as unverified"),
    }
}

#[tokio::test]
async fn official_domain_unknown_tool_audits_unverified_tool_with_zero_plugin_execution() {
    let _ = take();
    let repos = Arc::new(InMemoryRepos::default());
    let scope = "official:group:10001";
    seed_rule(&repos, scope, "u4", Vec::new()).await;
    let registry = Arc::new(MockToolRegistry::default());
    let clock = Arc::new(VirtualClock::new(51_000));
    let engine = build_tool_test_engine(&repos, &registry, "mcp.lookup", clock);
    let outcome = engine
        .handle_message(
            scoped_tool_msg(ChannelKind::QqOfficial, scope, "official-unknown-1", "u4"),
            None,
            None,
        )
        .await
        .expect("official unknown tool turn completes");
    assert!(matches!(
        outcome,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
    ));
    assert!(
        registry.invoked_tools.lock().expect("lock").is_empty(),
        "official unknown tool must never invoke a plugin"
    );
    let audits = take();
    assert_eq!(audits.len(), 1);
    let audit = audits.first().expect("audit");
    assert_eq!(audit.stage, RbacAuditStage::Precheck);
    assert_eq!(audit.reason, "unverified_tool");
    assert_eq!(audit.verified_tool, "<unknown>");
    assert_eq!(audit.verified_tool, UNKNOWN_AUDIT_TOOL);
    assert_eq!(audit.mutability, None);
    assert_eq!(audit.caller_role, PrincipalRole::Member);
    assert_eq!(
        audit.redacted_scope,
        solen_core::redaction::redact_text_shape(scope)
    );
    let json = audit.to_json_value().to_string();
    assert!(!json.contains(scope));
    assert!(!json.contains("u4"));
    assert!(!json.contains("mcp.lookup"));
    engine.shutdown(Duration::from_secs(2)).await;
}

struct StalePolicyLlm {
    repos: Arc<InMemoryRepos>,
    key: ConversationKey,
    calls: AtomicUsize,
}

impl LlmProviderPort for StalePolicyLlm {
    fn provider_id(&self) -> &'static str {
        "stale_policy_llm"
    }

    fn complete<'a>(
        &'a self,
        request: &'a LlmRequest,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        self.complete_stream(request, None, None)
    }

    fn complete_stream<'a>(
        &'a self,
        request: &'a LlmRequest,
        _sink: Option<&'a dyn LlmStreamSink>,
        _cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
        Box::pin(async move {
            let call_index = self.calls.fetch_add(1, Ordering::AcqRel);
            if call_index == 0 {
                // Mutate the conversation policy revision after the turn snapshot was taken so the
                // dispatch-boundary recheck must fail closed with an audit record.
                self.repos
                    .touch(&self.key, ChannelKind::Local, "synthetic".to_owned(), 1)
                    .await?;
                return Ok(LlmResponse {
                    provider_id: "stale_policy_llm".to_owned(),
                    model: request.model_alias.clone(),
                    text: String::new(),
                    tool_calls: vec![LlmToolCall {
                        call_id: "call-stale-1".to_owned(),
                        tool_name: "read_secret".to_owned(),
                        arguments: serde_json::json!({}),
                    }],
                    usage: TokenUsage::default(),
                });
            }
            Ok(LlmResponse {
                provider_id: "stale_policy_llm".to_owned(),
                model: request.model_alias.clone(),
                text: "stale-final".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
        })
    }
}

#[tokio::test]
async fn stale_policy_at_tool_dispatch_emits_redacted_precheck_audit_and_blocks_execution() {
    let _ = take();
    let repos = Arc::new(InMemoryRepos::default());
    let scope = "group:10005";
    seed_rule(&repos, scope, "u5", vec!["read_secret".to_owned()]).await;
    let registry = Arc::new(MockToolRegistry::default());
    let llm = Arc::new(StalePolicyLlm {
        repos: Arc::clone(&repos),
        key: ConversationKey::parse(scope).expect("key"),
        calls: AtomicUsize::new(0),
    });
    let channel = Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>;
    let supervisor = build_supervisor_with_tools(
        EngineSettings::default(),
        &repos,
        llm,
        channel,
        Some(Arc::clone(&registry) as Arc<dyn ToolRegistryPort>),
        None,
    );
    let outcome = run_local_turn(&supervisor, scope, "stale-policy-1", "u5").await;
    assert!(matches!(
        outcome,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "stale-final"
    ));
    assert!(
        registry.invoked_tools.lock().expect("lock").is_empty(),
        "stale policy snapshot must block tool execution"
    );
    let audits = take();
    assert_eq!(
        audits.len(),
        1,
        "stale dispatch denial must emit exactly one precheck audit"
    );
    let audit = audits.first().expect("audit");
    assert_eq!(audit.stage, RbacAuditStage::Precheck);
    assert_eq!(audit.reason, "policy_snapshot_stale");
    assert_eq!(audit.verified_tool, "read_secret");
    assert_eq!(audit.mutability, Some(ToolMutability::ReadOnly));
    assert_eq!(audit.caller_role, PrincipalRole::Member);
    assert_eq!(
        audit.redacted_scope,
        solen_core::redaction::redact_text_shape(scope)
    );
    let json = audit.to_json_value().to_string();
    assert!(!json.contains(scope));
    assert!(!json.contains("u5"));
    supervisor.shutdown(Duration::from_secs(2)).await;
}

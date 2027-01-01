//! Deterministic regression tests for actor supervision, safe-error delivery, turn timeout,
//! and engine-precheck RBAC audit emission.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    DedupRepo, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink, LlmToolCall, MemoryRepo,
    OutboundMessage, TokenUsage, ToolName, ToolSpec,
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

fn build_supervisor(
    settings: EngineSettings,
    repos: &Arc<InMemoryRepos>,
    llm: Arc<dyn LlmProviderPort>,
    channel: Arc<dyn ChannelOutboundPort>,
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
    channels.insert(ChannelKind::Local, channel);
    let ports = Arc::new(EnginePorts {
        conversations: Arc::clone(repos) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(repos) as Arc<dyn MemoryRepo>,
        llm,
        channels,
        tools: None,
        time_source: Arc::new(VirtualClock::new(1_700_000_000)),
    });
    let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
    Arc::new(ConversationSupervisor::new(settings, pacing, guard, ports))
}

struct PanicOnceLlm {
    panic_once: AtomicBool,
}

impl LlmProviderPort for PanicOnceLlm {
    fn provider_id(&self) -> &'static str {
        "panic_once_llm"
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
            assert!(
                !self.panic_once.swap(false, Ordering::AcqRel),
                "synthetic conversation actor panic"
            );
            Ok(LlmResponse {
                provider_id: "panic_once_llm".to_owned(),
                model: request.model_alias.clone(),
                text: "recovered".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
        })
    }
}

struct SlowLlm;

impl LlmProviderPort for SlowLlm {
    fn provider_id(&self) -> &'static str {
        "slow_llm"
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
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(LlmResponse {
                provider_id: "slow_llm".to_owned(),
                model: request.model_alias.clone(),
                text: "late".to_owned(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
            })
        })
    }
}

#[derive(Default)]
struct FailingChannel {
    attempts: AtomicUsize,
}

impl ChannelOutboundPort for FailingChannel {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Local
    }

    fn send<'a>(
        &'a self,
        _message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            Err(SolenError::Transient {
                component: "channels",
                detail: "synthetic delivery outage".to_owned(),
            })
        })
    }
}

#[tokio::test]
async fn actor_panic_returns_internal_error_and_next_message_self_heals() {
    let repos = Arc::new(InMemoryRepos::default());
    let llm = Arc::new(PanicOnceLlm {
        panic_once: AtomicBool::new(true),
    });
    let channel = Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>;
    let supervisor = build_supervisor(EngineSettings::default(), &repos, llm, channel);

    let first = supervisor
        .handle_message(
            local_msg(
                "local:self-heal",
                "heal-1",
                "trigger panic",
                ChatVisibility::Direct,
                super::super::MentionKind::Addressed,
            ),
            None,
            None,
        )
        .await;
    match first {
        Err(SolenError::Internal { component, .. }) => assert_eq!(component, "engine"),
        other => panic!("expected explicit internal actor error, got {other:?}"),
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while supervisor.actor_death_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("actor death must be counted by supervision");

    let second = supervisor
        .handle_message(
            local_msg(
                "local:self-heal",
                "heal-2",
                "normal turn",
                ChatVisibility::Direct,
                super::super::MentionKind::Addressed,
            ),
            None,
            None,
        )
        .await
        .expect("next message must rebuild the actor and succeed");
    assert!(matches!(
        second,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "recovered"
    ));
    assert_eq!(supervisor.active_actor_count(), 1);
    assert_eq!(supervisor.actor_death_count(), 1);
    supervisor.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn safe_error_delivery_failure_is_explicit_and_counted() {
    let repos = Arc::new(InMemoryRepos::default());
    let channel = Arc::new(FailingChannel::default());
    let llm = Arc::new(MockLlm {
        mode: MockLlmMode::FailWithSecret,
        calls: AtomicUsize::new(0),
    });
    let supervisor = build_supervisor(
        EngineSettings::default(),
        &repos,
        llm,
        Arc::clone(&channel) as Arc<dyn ChannelOutboundPort>,
    );

    let outcome = supervisor
        .handle_message(
            local_msg(
                "local:delivery-fail",
                "df-1",
                "hello",
                ChatVisibility::Direct,
                super::super::MentionKind::Addressed,
            ),
            None,
            None,
        )
        .await
        .expect("turn completes with explicit delivery failure");
    match outcome {
        TurnOutcome::SafeErrorDeliveryFailed { trace_id } => {
            assert!(trace_id.starts_with("tr-"));
        }
        TurnOutcome::Replied { .. }
        | TurnOutcome::Duplicate
        | TurnOutcome::Suppressed(_)
        | TurnOutcome::DroppedBackpressure
        | TurnOutcome::RepliedSafeError { .. }
        | TurnOutcome::SafeErrorDeliveryIncomplete { .. }
        | TurnOutcome::Cancelled => panic!("expected SafeErrorDeliveryFailed"),
    }
    assert_eq!(channel.attempts.load(Ordering::Acquire), 1);
    assert_eq!(supervisor.safe_error_delivery_failure_count(), 1);
    assert_eq!(supervisor.actor_death_count(), 0);
    supervisor.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn turn_timeout_returns_timeout_safe_fallback_not_cancellation() {
    let repos = Arc::new(InMemoryRepos::default());
    let channel = Arc::clone(&repos) as Arc<dyn ChannelOutboundPort>;
    let supervisor = build_supervisor(
        EngineSettings {
            turn_budget_secs: 1,
            ..EngineSettings::default()
        },
        &repos,
        Arc::new(SlowLlm),
        channel,
    );

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        supervisor.handle_message(
            local_msg(
                "local:timeout",
                "to-1",
                "slow turn",
                ChatVisibility::Direct,
                super::super::MentionKind::Addressed,
            ),
            None,
            None,
        ),
    )
    .await
    .expect("outer timeout")
    .expect("timeout must surface as a safe fallback reply");
    match outcome {
        TurnOutcome::RepliedSafeError {
            safe_message,
            trace_id,
            ..
        } => {
            assert!(trace_id.starts_with("tr-"));
            assert!(safe_message.to_ascii_lowercase().contains("too long"));
        }
        TurnOutcome::Replied { .. }
        | TurnOutcome::Duplicate
        | TurnOutcome::Suppressed(_)
        | TurnOutcome::DroppedBackpressure
        | TurnOutcome::SafeErrorDeliveryFailed { .. }
        | TurnOutcome::SafeErrorDeliveryIncomplete { .. }
        | TurnOutcome::Cancelled => panic!("expected RepliedSafeError for turn timeout"),
    }
    assert_eq!(supervisor.safe_error_delivery_failure_count(), 0);
    supervisor.shutdown(Duration::from_secs(2)).await;
}

#[test]
fn precheck_audit_records_verified_mutability_or_unknown_tool_without_leaks() {
    let group_key = ConversationKey::parse("group:10001").expect("key");
    let available = vec![
        ToolSpec {
            name: ToolName::parse("read_doc").expect("tool"),
            description: "read".to_owned(),
            input_schema: serde_json::json!({"type": "object"}),
            mutability: ToolMutability::ReadOnly,
            timeout_ms: 1_000,
        },
        ToolSpec {
            name: ToolName::parse("write_doc").expect("tool"),
            description: "write".to_owned(),
            input_schema: serde_json::json!({"type": "object"}),
            mutability: ToolMutability::Mutating,
            timeout_ms: 1_000,
        },
    ];
    let secret_args = serde_json::json!({"secret_arg": "sk-never-log-10001"});
    let known_call = LlmToolCall {
        call_id: "call-1".to_owned(),
        tool_name: "read_doc".to_owned(),
        arguments: secret_args.clone(),
    };
    let context = PrecheckContext {
        conversation_key: &group_key,
        role: PrincipalRole::Member,
        visibility: ChatVisibility::Group,
        direct_allowlist: DirectAllowlist::NotAllowlisted,
        allowed_tools: &[],
        available: &available,
        snapshot_version: 7,
        catalog: None,
        mutability_gate: ToolMutabilityGate::Standard,
    };
    match precheck_tool_call(&context, &known_call) {
        PrecheckDecision::Deny(record) => {
            assert_eq!(record.stage, RbacAuditStage::Precheck);
            assert_eq!(record.reason, "tool_not_granted");
            assert_eq!(record.verified_tool, "read_doc");
            assert_eq!(record.mutability, Some(ToolMutability::ReadOnly));
            assert_eq!(record.caller_role, PrincipalRole::Member);
            let json = record.to_json_value().to_string();
            assert!(!json.contains("group:10001"));
            assert!(!json.contains("sk-never-log-10001"));
            assert!(!json.contains("secret_arg"));
        }
        PrecheckDecision::Allow(_) => panic!("ungranted known tool must be denied"),
    }

    let unknown_call = LlmToolCall {
        call_id: "call-2".to_owned(),
        tool_name: "unknown_tool".to_owned(),
        arguments: secret_args,
    };
    match precheck_tool_call(&context, &unknown_call) {
        PrecheckDecision::Deny(record) => {
            assert_eq!(record.reason, "tool_not_granted");
            assert_eq!(record.verified_tool, UNKNOWN_AUDIT_TOOL);
            assert_eq!(record.mutability, None);
            let json = record.to_json_value().to_string();
            assert!(!json.contains("group:10001"));
            assert!(!json.contains("unknown_tool"));
        }
        PrecheckDecision::Allow(_) => panic!("unknown tool must be denied"),
    }

    let official_key = ConversationKey::parse("official:group:10001").expect("official key");
    let official_ctx = PrecheckContext {
        conversation_key: &official_key,
        role: PrincipalRole::Member,
        visibility: ChatVisibility::Group,
        direct_allowlist: DirectAllowlist::NotAllowlisted,
        allowed_tools: &["write_doc".to_owned()],
        available: &available,
        snapshot_version: 8,
        catalog: None,
        mutability_gate: ToolMutabilityGate::Standard,
    };
    let mutating_call = LlmToolCall {
        call_id: "call-3".to_owned(),
        tool_name: "write_doc".to_owned(),
        arguments: serde_json::json!({}),
    };
    match precheck_tool_call(&official_ctx, &mutating_call) {
        PrecheckDecision::Deny(record) => {
            assert_eq!(record.reason, "official_domain_mutating_forbidden");
            assert_eq!(record.verified_tool, "write_doc");
            assert_eq!(record.mutability, Some(ToolMutability::Mutating));
        }
        PrecheckDecision::Allow(_) => panic!("official mutating tool must be denied"),
    }
}

#[tokio::test]
async fn engine_precheck_denies_filtered_tool_with_zero_plugin_execution_and_audit() {
    let _ = take();
    let repos = Arc::new(InMemoryRepos::default());
    let scope = "group:10003";
    repos
        .upsert_rule(&AccessRule {
            scope_key: scope.to_owned(),
            principal_id: "u3".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 1,
        })
        .await
        .expect("seed zero-grant rule");
    let registry = Arc::new(MockToolRegistry::default());
    let clock = Arc::new(VirtualClock::new(50_000));
    let engine = build_tool_test_engine(&repos, &registry, "read_secret", clock);
    let outcome = engine
        .handle_message(
            scoped_tool_msg(ChannelKind::QqPrivate, scope, "audit-1", "u3"),
            None,
            None,
        )
        .await
        .expect("denied tool turn completes");
    assert!(matches!(
        outcome,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
    ));
    assert!(
        registry.invoked_tools.lock().expect("lock").is_empty(),
        "denied precheck must never invoke the plugin"
    );
    let audits = take();
    assert_eq!(
        audits.len(),
        1,
        "exactly one precheck audit event must fire"
    );
    let audit = audits.first().expect("audit");
    assert_eq!(audit.stage, RbacAuditStage::Precheck);
    assert_eq!(audit.reason, "tool_not_granted");
    assert_eq!(audit.verified_tool, UNKNOWN_AUDIT_TOOL);
    assert_eq!(audit.mutability, None);
    assert_eq!(audit.caller_role, PrincipalRole::Member);
    assert_eq!(
        audit.redacted_scope,
        solen_core::redaction::redact_text_shape(scope)
    );
    let json = audit.to_json_value().to_string();
    assert!(!json.contains(scope));
    assert!(!json.contains("u3"));
    assert!(!json.contains("read_secret"));
    assert!(!json.contains("call tool"));
    engine.shutdown(Duration::from_secs(2)).await;
}

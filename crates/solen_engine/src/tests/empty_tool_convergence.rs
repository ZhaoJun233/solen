use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::EngineSettings;
use solen_core::content::ContentBlock;
use solen_core::error::{ChatFailure, ChatRejection, SolenError, UserNoticeLocale};
use solen_core::policy::{ChatVisibility, PrincipalRole, RbacAuditStage, ToolMutability};
use solen_core::ports::{
    AccessRule, AccessRuleRepo, BoxFuture, CancelTokenPort, ChannelOutboundPort, ConversationRepo,
    DedupRepo, InboundMessage, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink,
    LlmToolCall, MemoryRepo, TokenUsage, ToolCallContext, ToolName, ToolOutput, ToolRegistryPort,
    ToolSpec,
};

use super::{
    EnginePorts, EngineRuntime, InMemoryRepos, IngressGuard, IngressGuardConfig,
    ReplyPacingDefaults, TurnOutcome, VirtualClock,
};
use crate::context::{EMPTY_TOOL_CONVERGENCE_DIRECTIVE, assemble_context};
use crate::supervisor::tool_loop::audit_capture;

#[derive(Default)]
pub(crate) struct MockToolRegistry {
    pub(crate) callers: Mutex<Vec<String>>,
    pub(crate) invoked_tools: Mutex<Vec<String>>,
}

impl ToolRegistryPort for MockToolRegistry {
    fn list_for_scope_versioned(
        &self,
        key: &ConversationKey,
        role: PrincipalRole,
    ) -> (u64, Vec<ToolSpec>) {
        (17, self.list_for_scope(key, role))
    }

    fn list_for_scope(&self, _key: &ConversationKey, _role: PrincipalRole) -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: ToolName::parse("read_secret").expect("valid tool"),
                description: "Read-only synthetic tool".to_owned(),
                input_schema: serde_json::json!({"type": "object"}),
                mutability: ToolMutability::ReadOnly,
                timeout_ms: 5_000,
            },
            ToolSpec {
                name: ToolName::parse("mutate_secret").expect("valid tool"),
                description: "Mutating synthetic tool".to_owned(),
                input_schema: serde_json::json!({"type": "object"}),
                mutability: ToolMutability::Mutating,
                timeout_ms: 5_000,
            },
        ]
    }

    fn invoke<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        _args_json: serde_json::Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            let auth = ctx.authorization.as_ref().expect("proof");
            assert_eq!(auth.snapshot_version, 17);
            assert_eq!(
                auth.tool_grant,
                solen_core::policy::ToolGrant::ExplicitlyAllowed
            );
            assert_eq!(
                auth.expected_mutability,
                if tool_name == "read_secret" {
                    ToolMutability::ReadOnly
                } else {
                    ToolMutability::Mutating
                }
            );
            self.callers
                .lock()
                .expect("lock")
                .push(ctx.caller_id.clone());
            self.invoked_tools
                .lock()
                .expect("lock")
                .push(tool_name.to_owned());
            Ok(ToolOutput {
                content: format!("ran:{tool_name}"),
                is_error: false,
                truncated: false,
            })
        })
    }
}

pub(super) struct ToolCallingLlm {
    pub(super) tool_to_call: String,
}

fn has_convergence_directive(request: &LlmRequest) -> bool {
    request.messages.first().is_some_and(|msg| {
        msg.role == "system"
            && msg.blocks.iter().any(|block| {
                matches!(
                    block,
                    ContentBlock::Text { text }
                        if text.contains(EMPTY_TOOL_CONVERGENCE_DIRECTIVE.trim())
                )
            })
    })
}

impl LlmProviderPort for ToolCallingLlm {
    fn provider_id(&self) -> &'static str {
        "tool-llm"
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
            let already_saw_tool = request.messages.iter().any(|m| m.role == "tool");
            let converged = has_convergence_directive(request);
            if !already_saw_tool && !converged {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![LlmToolCall {
                        call_id: "call_1".to_owned(),
                        tool_name: self.tool_to_call.clone(),
                        arguments: serde_json::json!({}),
                    }],
                    usage: TokenUsage::default(),
                    provider_id: "tool-llm".to_owned(),
                    model: "mock".to_owned(),
                });
            }
            if converged {
                assert!(
                    !already_saw_tool
                        && request
                            .messages
                            .iter()
                            .all(|m| m.role != "assistant" || m.tool_calls.is_empty()),
                    "empty-tool convergence must not fabricate tool_calls or role:tool"
                );
                return Ok(LlmResponse {
                    text: "final:tool denied in empty-tool convergence".to_owned(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    provider_id: "tool-llm".to_owned(),
                    model: "mock".to_owned(),
                });
            }
            let tool_reply = request
                .messages
                .iter()
                .rev()
                .find(|m| m.role == "tool")
                .and_then(|m| m.blocks.first())
                .and_then(|b| match b {
                    ContentBlock::Text { text } => Some(text.clone()),
                    ContentBlock::Image { .. }
                    | ContentBlock::ImageRef { .. }
                    | ContentBlock::QuoteRef { .. } => None,
                })
                .unwrap_or_default();
            Ok(LlmResponse {
                text: format!("final:{tool_reply}"),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                provider_id: "tool-llm".to_owned(),
                model: "mock".to_owned(),
            })
        })
    }
}

struct DynamicCatalogRegistry {
    appear_after_list: AtomicBool,
    invoked: AtomicUsize,
}

impl ToolRegistryPort for DynamicCatalogRegistry {
    fn list_for_scope(
        &self,
        _conversation_key: &ConversationKey,
        _caller_role: PrincipalRole,
    ) -> Vec<ToolSpec> {
        // Initially empty when visible tools are computed, then appears in live catalog lookup.
        self.appear_after_list.store(true, Ordering::Release);
        Vec::new()
    }

    fn lookup_tool_mutability(&self, tool_name: &str) -> Option<ToolMutability> {
        if self.appear_after_list.load(Ordering::Acquire) && tool_name == "late_read" {
            Some(ToolMutability::ReadOnly)
        } else {
            None
        }
    }

    fn invoke<'a>(
        &'a self,
        _ctx: &'a ToolCallContext,
        _tool_name: &'a str,
        _arguments: serde_json::Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            self.invoked.fetch_add(1, Ordering::AcqRel);
            Ok(ToolOutput {
                content: "unexpected".to_owned(),
                is_error: false,
                truncated: false,
            })
        })
    }
}

struct RecordingHallucinationLlm {
    second_call_tool: bool,
    requests: Mutex<Vec<LlmRequest>>,
}

impl LlmProviderPort for RecordingHallucinationLlm {
    fn provider_id(&self) -> &'static str {
        "hallucination-llm"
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
            let call_num = {
                let mut guard = self.requests.lock().expect("lock");
                guard.push(request.clone());
                guard.len()
            };
            let call = LlmToolCall {
                call_id: format!("c{call_num}"),
                tool_name: "late_read".to_owned(),
                arguments: serde_json::json!({}),
            };
            if call_num == 1 || self.second_call_tool {
                Ok(LlmResponse {
                    text: "draft".to_owned(),
                    tool_calls: vec![call],
                    usage: TokenUsage::default(),
                    provider_id: "hallucination-llm".to_owned(),
                    model: "mock".to_owned(),
                })
            } else {
                Ok(LlmResponse {
                    text: "direct-final".to_owned(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    provider_id: "hallucination-llm".to_owned(),
                    model: "mock".to_owned(),
                })
            }
        })
    }
}

fn build_engine(
    repos: &Arc<InMemoryRepos>,
    llm: Arc<dyn LlmProviderPort>,
    tools: Option<Arc<dyn ToolRegistryPort>>,
    settings: EngineSettings,
) -> EngineRuntime {
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig::default(),
        Arc::clone(repos) as Arc<dyn AccessRuleRepo>,
        Arc::clone(repos) as Arc<dyn DedupRepo>,
    ));
    let channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::from([
        (
            ChannelKind::QqPrivate,
            Arc::clone(repos) as Arc<dyn ChannelOutboundPort>,
        ),
        (
            ChannelKind::Local,
            Arc::clone(repos) as Arc<dyn ChannelOutboundPort>,
        ),
    ]);
    let ports = Arc::new(EnginePorts {
        conversations: Arc::clone(repos) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(repos) as Arc<dyn MemoryRepo>,
        llm,
        tools,
        channels,
        time_source: Arc::new(VirtualClock::new(100_000)),
    });
    EngineRuntime::with_ports(settings, ReplyPacingDefaults::default(), guard, ports)
}

#[tokio::test]
async fn empty_tool_hint_applies_only_to_external_channels_with_no_visible_tools() {
    let repos = Arc::new(InMemoryRepos::default());
    let settings = EngineSettings::default();
    let qq_inbound = InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse("group:10001").expect("key"),
        event_id: "evt-ext".to_owned(),
        platform_msg_id: Some("m1".to_owned()),
        sender_id: "u1".to_owned(),
        sender_name: "U1".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "hi".to_owned(),
        }],
        model_alias: None,
    };
    let ext_ctx = assemble_context(
        &settings,
        None,
        &qq_inbound,
        Vec::new(),
        repos.as_ref(),
        repos.as_ref(),
    )
    .await
    .expect("ext context");
    let ext_sys = match ext_ctx
        .request
        .messages
        .first()
        .and_then(|m| m.blocks.first())
    {
        Some(ContentBlock::Text { text }) => text.as_str(),
        _ => panic!("missing system text"),
    };
    assert!(ext_sys.contains("No tools are available in this session."));

    let local_inbound = InboundMessage {
        channel: ChannelKind::Local,
        conversation_key: ConversationKey::parse("local:default").expect("key"),
        ..qq_inbound.clone()
    };
    let local_ctx = assemble_context(
        &settings,
        None,
        &local_inbound,
        Vec::new(),
        repos.as_ref(),
        repos.as_ref(),
    )
    .await
    .expect("local context");
    let local_sys = match local_ctx
        .request
        .messages
        .first()
        .and_then(|m| m.blocks.first())
    {
        Some(ContentBlock::Text { text }) => text.as_str(),
        _ => panic!("missing local system text"),
    };
    assert!(!local_sys.contains("No tools are available in this session."));

    // Non-empty visible tools never append the empty-tool hint.
    let tool = ToolSpec {
        name: ToolName::parse("demo_read").expect("name"),
        description: "demo".to_owned(),
        input_schema: serde_json::json!({"type":"object"}),
        mutability: ToolMutability::ReadOnly,
        timeout_ms: 1000,
    };
    let with_tools = assemble_context(
        &settings,
        None,
        &qq_inbound,
        vec![tool],
        repos.as_ref(),
        repos.as_ref(),
    )
    .await
    .expect("with tools");
    let with_tools_sys = match with_tools
        .request
        .messages
        .first()
        .and_then(|m| m.blocks.first())
    {
        Some(ContentBlock::Text { text }) => text.as_str(),
        _ => panic!("missing system text"),
    };
    assert!(!with_tools_sys.contains("No tools are available in this session."));
}

#[tokio::test]
async fn empty_tool_convergence_forces_deny_on_unexpected_live_catalog_allow_and_handles_exhaustion()
 {
    let _ = audit_capture::take();
    let repos = Arc::new(InMemoryRepos::default());
    let scope = "group:10099";
    repos
        .upsert_rule(&AccessRule {
            scope_key: scope.to_owned(),
            principal_id: "u1".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec!["late_read".to_owned()],
            updated_unix: 1,
        })
        .await
        .expect("rule");

    let registry = Arc::new(DynamicCatalogRegistry {
        appear_after_list: AtomicBool::new(false),
        invoked: AtomicUsize::new(0),
    });
    let llm = Arc::new(RecordingHallucinationLlm {
        second_call_tool: false,
        requests: Mutex::new(Vec::new()),
    });
    let engine = build_engine(
        &repos,
        Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
        Some(Arc::clone(&registry) as Arc<dyn ToolRegistryPort>),
        EngineSettings::default(),
    );
    let msg = InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse(scope).expect("key"),
        event_id: "evt-late-1".to_owned(),
        platform_msg_id: Some("pm-1".to_owned()),
        sender_id: "u1".to_owned(),
        sender_name: "U1".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "please check".to_owned(),
        }],
        model_alias: None,
    };
    let outcome = engine
        .handle_message(msg, None, None)
        .await
        .expect("converged");
    assert!(matches!(
        outcome,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "direct-final"
    ));
    assert_eq!(registry.invoked.load(Ordering::Acquire), 0);
    let requests = llm.requests.lock().expect("lock").clone();
    assert_eq!(requests.len(), 2);
    assert!(has_convergence_directive(requests.get(1).expect("second")));
    assert!(
        requests
            .get(1)
            .expect("second")
            .messages
            .iter()
            .all(|m| m.role != "tool" && m.tool_calls.is_empty())
    );
    let audits = audit_capture::take();
    assert_eq!(audits.len(), 1);
    let audit = audits.first().expect("audit");
    assert_eq!(audit.stage, RbacAuditStage::Precheck);
    assert_eq!(audit.reason, "tool_not_granted");
    assert_eq!(audit.verified_tool, "late_read");
    assert_eq!(audit.mutability, Some(ToolMutability::ReadOnly));
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn second_empty_tool_hallucination_maps_to_tool_rounds_exhausted_with_zh_notice() {
    let repos = Arc::new(InMemoryRepos::default());
    let scope = "group:10097";
    repos
        .upsert_rule(&AccessRule {
            scope_key: scope.to_owned(),
            principal_id: "u1".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 1,
        })
        .await
        .expect("rule");
    let registry = Arc::new(DynamicCatalogRegistry {
        appear_after_list: AtomicBool::new(false),
        invoked: AtomicUsize::new(0),
    });
    let llm_loop = Arc::new(RecordingHallucinationLlm {
        second_call_tool: true,
        requests: Mutex::new(Vec::new()),
    });
    let settings_zh = EngineSettings {
        user_notice_locale: UserNoticeLocale::Zh,
        include_error_trace_id: false,
        ..EngineSettings::default()
    };
    let engine_zh = build_engine(
        &repos,
        Arc::clone(&llm_loop) as Arc<dyn LlmProviderPort>,
        Some(Arc::clone(&registry) as Arc<dyn ToolRegistryPort>),
        settings_zh,
    );
    let msg2 = InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse(scope).expect("key"),
        event_id: "evt-late-2".to_owned(),
        platform_msg_id: Some("pm-2".to_owned()),
        sender_id: "u1".to_owned(),
        sender_name: "U1".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "still looping".to_owned(),
        }],
        model_alias: None,
    };
    let outcome2 = engine_zh
        .handle_message(msg2, None, None)
        .await
        .expect("safe error");
    let TurnOutcome::RepliedSafeError {
        reason,
        safe_message,
        trace_id,
    } = outcome2
    else {
        panic!("expected RepliedSafeError, got {outcome2:?}");
    };
    assert_eq!(reason, Some(ChatFailure::ToolRoundsExhausted));
    assert_eq!(
        safe_message,
        ChatFailure::ToolRoundsExhausted
            .safe_user_message_localized(UserNoticeLocale::Zh)
            .expect("zh")
    );
    assert!(!safe_message.contains("[trace:"));
    assert!(trace_id.starts_with("tr-"));
    assert_eq!(llm_loop.requests.lock().expect("lock").len(), 2);
    engine_zh.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn full_budget_empty_tool_convergence_fails_closed_without_overwriting_persona_or_replaying()
{
    let repos = Arc::new(InMemoryRepos::default());
    let scope = "group:10098";
    repos
        .upsert_rule(&AccessRule {
            scope_key: scope.to_owned(),
            principal_id: "u1".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 1,
        })
        .await
        .expect("rule");

    // Fill budget tightly with base persona + user so the convergence directive cannot fit.
    let persona = "P".repeat(900);
    let user_text = "U".repeat(120);
    let settings = EngineSettings {
        system_prompt: persona.clone(),
        context_token_budget: 256,
        user_notice_locale: UserNoticeLocale::Zh,
        include_error_trace_id: false,
        ..EngineSettings::default()
    };
    let llm = Arc::new(RecordingHallucinationLlm {
        second_call_tool: false,
        requests: Mutex::new(Vec::new()),
    });
    let registry = Arc::new(DynamicCatalogRegistry {
        appear_after_list: AtomicBool::new(false),
        invoked: AtomicUsize::new(0),
    });
    let engine = build_engine(
        &repos,
        Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
        Some(registry as Arc<dyn ToolRegistryPort>),
        settings,
    );
    let msg = InboundMessage {
        channel: ChannelKind::QqPrivate,
        conversation_key: ConversationKey::parse(scope).expect("key"),
        event_id: "evt-tight-1".to_owned(),
        platform_msg_id: Some("pm-tight".to_owned()),
        sender_id: "u1".to_owned(),
        sender_name: "U1".to_owned(),
        visibility: ChatVisibility::Group,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text { text: user_text }],
        model_alias: None,
    };
    let outcome = engine
        .handle_message(msg, None, None)
        .await
        .expect("budget rejection notice");
    let TurnOutcome::RepliedSafeError {
        safe_message,
        trace_id,
        ..
    } = outcome
    else {
        panic!("expected RepliedSafeError, got {outcome:?}");
    };
    assert_eq!(
        safe_message,
        ChatRejection::ContextBudgetExceeded.safe_user_message_localized(UserNoticeLocale::Zh)
    );
    assert!(!safe_message.contains("[trace:"));
    assert!(trace_id.starts_with("tr-"));
    // Never replayed the unmodified request!
    let requests = llm.requests.lock().expect("lock").clone();
    assert_eq!(requests.len(), 1);
    let first_sys = match requests
        .first()
        .and_then(|r| r.messages.first())
        .and_then(|m| m.blocks.first())
    {
        Some(ContentBlock::Text { text }) => text.as_str(),
        _ => panic!("missing system text"),
    };
    assert!(first_sys.starts_with(&persona));
    engine.shutdown(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn local_channel_keeps_english_notice_and_trace_even_when_zh_and_hide_trace_configured() {
    struct FailingLlm;
    impl LlmProviderPort for FailingLlm {
        fn provider_id(&self) -> &'static str {
            "fail-llm"
        }
        fn complete<'a>(
            &'a self,
            _request: &'a LlmRequest,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            Box::pin(async { Err(SolenError::Timeout { component: "llm" }) })
        }
        fn complete_stream<'a>(
            &'a self,
            request: &'a LlmRequest,
            _sink: Option<&'a dyn LlmStreamSink>,
            _cancel: Option<&'a dyn CancelTokenPort>,
        ) -> BoxFuture<'a, Result<LlmResponse, SolenError>> {
            self.complete(request)
        }
    }

    let repos = Arc::new(InMemoryRepos::default());
    let settings = EngineSettings {
        user_notice_locale: UserNoticeLocale::Zh,
        include_error_trace_id: false,
        ..EngineSettings::default()
    };
    let engine = build_engine(&repos, Arc::new(FailingLlm), None, settings);
    let local_msg = InboundMessage {
        channel: ChannelKind::Local,
        conversation_key: ConversationKey::parse("local:notice-test").expect("key"),
        event_id: "evt-local-notice".to_owned(),
        platform_msg_id: None,
        sender_id: "local-owner".to_owned(),
        sender_name: "Owner".to_owned(),
        visibility: ChatVisibility::Direct,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: "ping".to_owned(),
        }],
        model_alias: None,
    };
    let outcome = engine
        .handle_message(local_msg, None, None)
        .await
        .expect("local safe error");
    let TurnOutcome::RepliedSafeError {
        safe_message,
        trace_id,
        ..
    } = outcome
    else {
        panic!("expected RepliedSafeError, got {outcome:?}");
    };
    assert!(safe_message.contains("took too long"));
    assert!(safe_message.contains(&format!("[trace: {trace_id}]")));
    engine.shutdown(Duration::from_secs(2)).await;
}

//! T3 (M11): full-stack two-layer RBAC denial matrix and redacted audit assertions.
//!
//! Covers Owner / Admin / Member / `official:` / Blocked / empty-MCP-set across engine precheck
//! denial (synthetic model returns a filtered tool call -> zero plugin executions + precheck audit)
//! and plugin execution-time denial (stale registry snapshot, changed mutability, unknown tool,
//! missing authorization, blocked caller -> execution audit). Every assertion also proves that
//! message bodies, tool arguments, raw scope keys, sender identifiers, call IDs, and tokens never
//! reach the structured audit records or captured log stream.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_logging::test_support::{CapturedEvent, CapturedLogs};
use aster_forge_utils::time::SystemClock;
use serde_json::{Value, json};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{EngineSettings, StorageConfig, ToolsConfig};
use solen_core::content::ContentBlock;
use solen_core::error::SolenError;
use solen_core::policy::{
    ChatVisibility, DirectAllowlist, PrincipalRole, ToolGrant, ToolMutability, UNKNOWN_AUDIT_TOOL,
};
use solen_core::ports::{
    AccessRule, AccessRuleRepo, BoxFuture, CancelTokenPort, ChannelOutboundPort, ConversationRepo,
    DedupRepo, LlmProviderPort, LlmRequest, LlmResponse, LlmStreamSink, LlmToolCall, MemoryRepo,
    OutboundMessage, TokenUsage, ToolCallContext, ToolName, ToolOutput, ToolProvider,
    ToolRegistryPort, ToolSpec,
};
use solen_core::redaction::redact_text_shape;
use solen_engine::{
    ConversationSupervisor, EnginePorts, IngressGuard, IngressGuardConfig, ReplyPacingDefaults,
    TurnOutcome,
};
use solen_plugins::ToolRegistry;
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};
use tempfile::TempDir;

const MESSAGE_BODY: &str = "synthetic-message-body-10001-never-log";
const SECRET_ARG: &str = "sk-secret-arg-10001-never-log";
const SENDER_ID: &str = "sender-raw-10001";
const CALL_ID: &str = "call-raw-10001";
const PRECHECK_MESSAGE: &str = "tool call denied by engine RBAC precheck";
const EXECUTION_MESSAGE: &str = "tool execution denied by rbac";

fn tool_spec(name: &str, mutability: ToolMutability) -> ToolSpec {
    ToolSpec {
        name: ToolName::parse(name).expect("valid tool name"),
        description: "synthetic rbac tool".to_owned(),
        input_schema: json!({"type": "object"}),
        mutability,
        timeout_ms: 1_000,
    }
}

struct CountingProvider {
    specs: Vec<ToolSpec>,
    calls: AtomicUsize,
    invoked_tools: Mutex<Vec<String>>,
}

impl CountingProvider {
    fn new() -> Self {
        Self {
            specs: vec![
                tool_spec("read_tool", ToolMutability::ReadOnly),
                tool_spec("write_tool", ToolMutability::Mutating),
            ],
            calls: AtomicUsize::new(0),
            invoked_tools: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

impl ToolProvider for CountingProvider {
    fn provider_id(&self) -> &'static str {
        "builtin.synthetic"
    }

    fn list_tools(&self) -> &[ToolSpec] {
        &self.specs
    }

    fn call<'a>(
        &'a self,
        _ctx: &'a ToolCallContext,
        tool_name: &'a str,
        _arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut guard) = self.invoked_tools.lock() {
                guard.push(tool_name.to_owned());
            }
            Ok(ToolOutput {
                content: "synthetic-plugin-output".to_owned(),
                is_error: false,
                truncated: false,
            })
        })
    }
}

fn counting_registry(provider: &Arc<CountingProvider>) -> ToolRegistry {
    // Empty MCP provider vector exercises the "MCP empty set" registry shape.
    ToolRegistry::with_providers(
        &ToolsConfig::default(),
        vec![Arc::clone(provider) as Arc<dyn ToolProvider>],
        Vec::new(),
    )
    .expect("build registry")
}

const CONVERGENCE_MARKER: &str =
    "Do not call any tools; provide your final answer directly in plain text.";

struct ScriptedToolLlm {
    tool_name: String,
    arguments: Value,
    calls: AtomicUsize,
    offered_tools: Mutex<Vec<Vec<String>>>,
    saw_tool_messages: Mutex<Vec<bool>>,
    saw_assistant_tool_calls: Mutex<Vec<bool>>,
    saw_convergence_system: Mutex<Vec<bool>>,
}

impl ScriptedToolLlm {
    fn new(tool_name: &str, arguments: Value) -> Self {
        Self {
            tool_name: tool_name.to_owned(),
            arguments,
            calls: AtomicUsize::new(0),
            offered_tools: Mutex::new(Vec::new()),
            saw_tool_messages: Mutex::new(Vec::new()),
            saw_assistant_tool_calls: Mutex::new(Vec::new()),
            saw_convergence_system: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    fn offered_tools(&self) -> Vec<Vec<String>> {
        self.offered_tools
            .lock()
            .expect("offered tools lock")
            .clone()
    }
}

impl LlmProviderPort for ScriptedToolLlm {
    fn has_model_alias(&self, alias: &str) -> bool {
        alias == "default"
    }
    fn provider_id(&self) -> &'static str {
        "synthetic-scripted-llm"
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
            if let Ok(mut guard) = self.offered_tools.lock() {
                guard.push(
                    request
                        .tools
                        .iter()
                        .map(|spec| spec.name.as_str().to_owned())
                        .collect(),
                );
            }
            let had_tool_result = request.messages.iter().any(|msg| msg.role == "tool");
            let had_assistant_tool_call = request
                .messages
                .iter()
                .any(|msg| msg.role == "assistant" && !msg.tool_calls.is_empty());
            let had_convergence = request.messages.first().is_some_and(|msg| {
                msg.role == "system"
                    && msg.blocks.iter().any(|block| {
                        matches!(
                            block,
                            ContentBlock::Text { text } if text.contains(CONVERGENCE_MARKER)
                        )
                    })
            });
            if let Ok(mut guard) = self.saw_tool_messages.lock() {
                guard.push(had_tool_result);
            }
            if let Ok(mut guard) = self.saw_assistant_tool_calls.lock() {
                guard.push(had_assistant_tool_call);
            }
            if let Ok(mut guard) = self.saw_convergence_system.lock() {
                guard.push(had_convergence);
            }
            let ready_for_final = had_tool_result || had_convergence;
            let tool_calls = if ready_for_final {
                Vec::new()
            } else {
                vec![LlmToolCall {
                    call_id: CALL_ID.to_owned(),
                    tool_name: self.tool_name.clone(),
                    arguments: self.arguments.clone(),
                }]
            };
            Ok(LlmResponse {
                provider_id: self.provider_id().to_owned(),
                model: request.model_alias.clone(),
                text: if ready_for_final {
                    "final-after-tool".to_owned()
                } else {
                    String::new()
                },
                tool_calls,
                usage: TokenUsage::default(),
            })
        })
    }
}

struct CaptureChannel {
    kind: ChannelKind,
    delivered: Arc<Mutex<Vec<(ChannelKind, OutboundMessage)>>>,
}

impl ChannelOutboundPort for CaptureChannel {
    fn channel_kind(&self) -> ChannelKind {
        self.kind
    }

    fn send<'a>(
        &'a self,
        message: &'a OutboundMessage,
    ) -> BoxFuture<'a, Result<Option<String>, SolenError>> {
        Box::pin(async move {
            if let Ok(mut guard) = self.delivered.lock() {
                guard.push((self.kind, message.clone()));
            }
            Ok(Some("synthetic-outbound-id".to_owned()))
        })
    }
}

struct RuleSeed<'a> {
    scope: &'a str,
    principal: &'a str,
    role: PrincipalRole,
    direct_allowlisted: bool,
    tools: &'a [&'a str],
}

struct Harness {
    provider: Arc<CountingProvider>,
    llm: Arc<ScriptedToolLlm>,
    supervisor: Arc<ConversationSupervisor>,
    storage: Arc<SolenStorage>,
    delivered: Arc<Mutex<Vec<(ChannelKind, OutboundMessage)>>>,
    _tmp: TempDir,
}

impl Harness {
    async fn build(llm: ScriptedToolLlm, rules: &[RuleSeed<'_>]) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let options = StorageOpenOptions {
            master_key: MasterKeySource::Explicit(
                MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("key"),
            ),
            ..StorageOpenOptions::default()
        };
        let storage = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: tmp.path().to_path_buf(),
            },
            Arc::new(SystemClock),
            options,
        )
        .await
        .expect("open storage");
        for rule in rules {
            storage
                .upsert_rule(&AccessRule {
                    scope_key: rule.scope.to_owned(),
                    principal_id: rule.principal.to_owned(),
                    role: rule.role,
                    direct_allowlisted: rule.direct_allowlisted,
                    allowed_tools: rule.tools.iter().map(|tool| (*tool).to_owned()).collect(),
                    updated_unix: 1,
                })
                .await
                .expect("seed access rule");
        }
        let storage = Arc::new(storage);
        let provider = Arc::new(CountingProvider::new());
        let registry = Arc::new(counting_registry(&provider));
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
        for kind in [
            ChannelKind::Local,
            ChannelKind::QqPrivate,
            ChannelKind::QqOfficial,
        ] {
            channels.insert(
                kind,
                Arc::new(CaptureChannel {
                    kind,
                    delivered: Arc::clone(&delivered),
                }),
            );
        }
        let llm = Arc::new(llm);
        let ports = Arc::new(EnginePorts {
            conversations: Arc::clone(&storage) as Arc<dyn ConversationRepo>,
            memory: Arc::clone(&storage) as Arc<dyn MemoryRepo>,
            llm: Arc::clone(&llm) as Arc<dyn LlmProviderPort>,
            channels,
            tools: Some(registry as Arc<dyn ToolRegistryPort>),
            time_source: Arc::new(SystemClock),
        });
        let settings = EngineSettings {
            group_debounce_ms: 0,
            ..EngineSettings::default()
        };
        let guard = Arc::new(IngressGuard::new(
            IngressGuardConfig {
                rate_limit_burst: 100,
                rate_limit_refill_per_sec: 100,
                ..IngressGuardConfig::default()
            },
            Arc::clone(&storage) as Arc<dyn AccessRuleRepo>,
            Arc::clone(&storage) as Arc<dyn DedupRepo>,
        ));
        let pacing = ReplyPacingDefaults::from_engine_settings(&settings);
        let supervisor = Arc::new(
            ConversationSupervisor::new(settings, pacing, guard, ports)
                .with_per_turn_max_tokens(None),
        );
        Self {
            provider,
            llm,
            supervisor,
            storage,
            delivered,
            _tmp: tmp,
        }
    }

    async fn run_captured(
        &self,
        inbound: solen_core::ports::InboundMessage,
    ) -> (Result<TurnOutcome, SolenError>, Vec<CapturedEvent>, String) {
        let logs = CapturedLogs::new();
        let supervisor = Arc::clone(&self.supervisor);
        let outcome = logs
            .capture_future(async move { supervisor.handle_message(inbound, None, None).await })
            .await;
        let text = logs.text();
        (outcome, logs.events(), text)
    }

    async fn shutdown(self) {
        let Self {
            supervisor,
            storage,
            ..
        } = self;
        supervisor.shutdown(Duration::from_secs(2)).await;
        drop(supervisor);
        if let Ok(storage) = Arc::try_unwrap(storage) {
            let _closed = storage.checkpoint_and_close().await;
        }
    }
}

fn inbound(
    channel: ChannelKind,
    scope: &str,
    visibility: ChatVisibility,
    event_id: &str,
) -> solen_core::ports::InboundMessage {
    solen_core::ports::InboundMessage {
        channel,
        conversation_key: ConversationKey::parse(scope).expect("valid scope key"),
        event_id: event_id.to_owned(),
        platform_msg_id: Some(format!("pmid-{event_id}")),
        sender_id: SENDER_ID.to_owned(),
        sender_name: "Synthetic User".to_owned(),
        visibility,
        mentions_bot: true,
        blocks: vec![ContentBlock::Text {
            text: MESSAGE_BODY.to_owned(),
        }],
        model_alias: Some("default".to_owned()),
    }
}

fn audit_events<'a>(events: &'a [CapturedEvent], message: &str) -> Vec<&'a CapturedEvent> {
    events
        .iter()
        .filter(|event| event.message == message)
        .collect()
}

fn assert_no_leaks(text: &str, scope: &str) {
    for secret in [
        MESSAGE_BODY,
        SECRET_ARG,
        SENDER_ID,
        CALL_ID,
        scope,
        "never-log",
        "sk-secret",
    ] {
        assert!(
            !text.contains(secret),
            "captured logs leaked secret marker '{secret}': {text}"
        );
    }
}

fn secret_arguments() -> Value {
    json!({"secret_arg": SECRET_ARG, "raw_id": SENDER_ID})
}

struct PrecheckCase<'a> {
    label: &'a str,
    channel: ChannelKind,
    scope: &'a str,
    visibility: ChatVisibility,
    role: PrincipalRole,
    direct_allowlisted: bool,
    granted: &'a [&'a str],
    call_tool: &'a str,
    expected_reason: &'a str,
    expected_tool: &'a str,
    expected_mutability: &'a str,
    expected_role: &'a str,
    expected_offered: &'a [&'a str],
}

fn precheck_role_cases() -> Vec<PrecheckCase<'static>> {
    let read_only: &'static [&'static str] = &["write_tool"];
    let group_granted: &'static [&'static str] = &["read_tool", "write_tool"];
    vec![
        PrecheckCase {
            label: "owner_filtered_ungranted_read",
            channel: ChannelKind::Local,
            scope: "local:owner-10001",
            visibility: ChatVisibility::Direct,
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            granted: read_only,
            call_tool: "read_tool",
            expected_reason: "tool_not_granted",
            expected_tool: "read_tool",
            expected_mutability: "read_only",
            expected_role: "owner",
            expected_offered: &["write_tool"],
        },
        PrecheckCase {
            label: "admin_filtered_ungranted_mutating",
            channel: ChannelKind::QqPrivate,
            scope: "group:10001",
            visibility: ChatVisibility::Group,
            role: PrincipalRole::Admin,
            direct_allowlisted: false,
            granted: &["read_tool"],
            call_tool: "write_tool",
            expected_reason: "tool_not_granted",
            expected_tool: "write_tool",
            expected_mutability: "mutating",
            expected_role: "admin",
            expected_offered: &["read_tool"],
        },
        PrecheckCase {
            label: "member_mutating_filtered_in_group",
            channel: ChannelKind::QqPrivate,
            scope: "group:10002",
            visibility: ChatVisibility::Group,
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            granted: group_granted,
            call_tool: "write_tool",
            expected_reason: "mutating_requires_elevated_role",
            expected_tool: "write_tool",
            expected_mutability: "mutating",
            expected_role: "member",
            expected_offered: &["read_tool"],
        },
    ]
}

fn precheck_official_and_mcp_cases() -> Vec<PrecheckCase<'static>> {
    let group_granted: &'static [&'static str] = &["read_tool", "write_tool"];
    let no_tools: &'static [&'static str] = &[];
    vec![
        PrecheckCase {
            label: "official_mutating_filtered",
            channel: ChannelKind::QqOfficial,
            scope: "official:group:10001",
            visibility: ChatVisibility::Group,
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            granted: group_granted,
            call_tool: "write_tool",
            expected_reason: "official_domain_mutating_forbidden",
            expected_tool: "write_tool",
            expected_mutability: "mutating",
            expected_role: "member",
            expected_offered: &["read_tool"],
        },
        PrecheckCase {
            label: "official_ungranted_filtered",
            channel: ChannelKind::QqOfficial,
            scope: "official:group:10002",
            visibility: ChatVisibility::Group,
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            granted: no_tools,
            call_tool: "read_tool",
            expected_reason: "official_domain_requires_explicit_grant",
            expected_tool: "read_tool",
            expected_mutability: "read_only",
            expected_role: "member",
            expected_offered: &[],
        },
        PrecheckCase {
            label: "empty_mcp_set_unknown_tool",
            channel: ChannelKind::Local,
            scope: "local:mcp-empty-10001",
            visibility: ChatVisibility::Direct,
            role: PrincipalRole::Owner,
            direct_allowlisted: true,
            granted: no_tools,
            call_tool: "mcp.lookup",
            expected_reason: "tool_not_granted",
            expected_tool: "<unknown>",
            expected_mutability: "unverified",
            expected_role: "owner",
            expected_offered: &[],
        },
        PrecheckCase {
            label: "official_domain_unknown_tool_unverified",
            channel: ChannelKind::QqOfficial,
            scope: "official:group:10003",
            visibility: ChatVisibility::Group,
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            granted: no_tools,
            call_tool: "mcp.lookup",
            expected_reason: "unverified_tool",
            expected_tool: "<unknown>",
            expected_mutability: "unverified",
            expected_role: "member",
            expected_offered: &[],
        },
    ]
}

fn assert_precheck_convergence_shape(case: &PrecheckCase<'_>, llm: &ScriptedToolLlm) {
    let expect_empty_tool_convergence =
        case.channel != ChannelKind::Local && case.expected_offered.is_empty();
    let saw_tools = llm.saw_tool_messages.lock().expect("lock").clone();
    let saw_calls = llm.saw_assistant_tool_calls.lock().expect("lock").clone();
    let saw_conv = llm.saw_convergence_system.lock().expect("lock").clone();
    if expect_empty_tool_convergence {
        assert_eq!(saw_tools, vec![false, false], "{}", case.label);
        assert_eq!(saw_calls, vec![false, false], "{}", case.label);
        assert_eq!(saw_conv, vec![false, true], "{}", case.label);
    } else {
        assert_eq!(saw_tools, vec![false, true], "{}", case.label);
        assert_eq!(saw_calls, vec![false, true], "{}", case.label);
        assert_eq!(saw_conv, vec![false, false], "{}", case.label);
    }
}

async fn assert_precheck_case(index: usize, case: &PrecheckCase<'_>) {
    let llm = ScriptedToolLlm::new(case.call_tool, secret_arguments());
    let harness = Harness::build(
        llm,
        &[RuleSeed {
            scope: case.scope,
            principal: SENDER_ID,
            role: case.role,
            direct_allowlisted: case.direct_allowlisted,
            tools: case.granted,
        }],
    )
    .await;
    let event_id = format!("precheck-{index}-10001");
    let message = inbound(case.channel, case.scope, case.visibility, &event_id);
    let (outcome, events, text) = harness.run_captured(message).await;
    assert!(
        matches!(outcome, Ok(TurnOutcome::Replied { ref reply_text, .. }) if reply_text == "final-after-tool"),
        "{}: denial turn must complete with final reply, got {outcome:?}",
        case.label
    );
    assert_eq!(
        harness.provider.calls(),
        0,
        "{}: precheck denial must never invoke the plugin",
        case.label
    );
    assert_eq!(
        harness.llm.calls(),
        2,
        "{}: one tool round + final answer",
        case.label
    );
    let offered = harness.llm.offered_tools();
    assert_eq!(offered.len(), 2, "{}", case.label);
    for offered_round in &offered {
        assert_eq!(
            offered_round.as_slice(),
            case.expected_offered,
            "{}: visibility filter must expose only allowed tools",
            case.label
        );
    }
    assert_precheck_convergence_shape(case, &harness.llm);
    let audits = audit_events(&events, PRECHECK_MESSAGE);
    assert_eq!(
        audits.len(),
        1,
        "{}: exactly one precheck audit event",
        case.label
    );
    let audit = audits.first().expect("precheck audit");
    assert_eq!(audit.field("stage"), Some("precheck"), "{}", case.label);
    assert_eq!(
        audit.field("reason"),
        Some(case.expected_reason),
        "{}",
        case.label
    );
    assert_eq!(
        audit.field("verified_tool"),
        Some(case.expected_tool),
        "{}",
        case.label
    );
    assert_eq!(
        audit.field("mutability"),
        Some(case.expected_mutability),
        "{}",
        case.label
    );
    assert_eq!(
        audit.field("caller_role"),
        Some(case.expected_role),
        "{}",
        case.label
    );
    assert_eq!(
        audit.field("redacted_scope"),
        Some(redact_text_shape(case.scope).as_str()),
        "{}",
        case.label
    );
    assert_no_leaks(&text, case.scope);
    harness.shutdown().await;
}

#[tokio::test]
async fn engine_precheck_denials_cover_role_official_and_empty_mcp_matrix() {
    let cases = precheck_role_cases()
        .into_iter()
        .chain(precheck_official_and_mcp_cases());
    for (index, case) in cases.enumerate() {
        assert_precheck_case(index, &case).await;
    }
}

#[tokio::test]
async fn engine_precheck_allows_granted_mutating_tool_for_admin_positive_control() {
    let llm = ScriptedToolLlm::new("write_tool", secret_arguments());
    let harness = Harness::build(
        llm,
        &[RuleSeed {
            scope: "group:10010",
            principal: SENDER_ID,
            role: PrincipalRole::Admin,
            direct_allowlisted: false,
            tools: &["write_tool"],
        }],
    )
    .await;
    let message = inbound(
        ChannelKind::QqPrivate,
        "group:10010",
        ChatVisibility::Group,
        "precheck-positive-10001",
    );
    let (outcome, events, _text) = harness.run_captured(message).await;
    assert!(
        matches!(outcome, Ok(TurnOutcome::Replied { ref reply_text, .. }) if reply_text == "final-after-tool"),
        "positive control must complete, got {outcome:?}"
    );
    assert_eq!(
        harness.provider.calls(),
        1,
        "granted admin tool runs exactly once"
    );
    assert_eq!(
        harness
            .provider
            .invoked_tools
            .lock()
            .expect("lock")
            .as_slice(),
        ["write_tool"]
    );
    assert!(audit_events(&events, PRECHECK_MESSAGE).is_empty());
    harness.shutdown().await;
}

#[tokio::test]
async fn blocked_principal_is_rejected_at_ingress_with_zero_model_or_plugin_calls() {
    let llm = ScriptedToolLlm::new("read_tool", secret_arguments());
    let harness = Harness::build(
        llm,
        &[RuleSeed {
            scope: "group:10020",
            principal: SENDER_ID,
            role: PrincipalRole::Blocked,
            direct_allowlisted: false,
            tools: &["read_tool"],
        }],
    )
    .await;
    let message = inbound(
        ChannelKind::QqPrivate,
        "group:10020",
        ChatVisibility::Group,
        "blocked-10001",
    );
    let (outcome, events, text) = harness.run_captured(message).await;
    assert!(matches!(
        outcome,
        Err(SolenError::PolicyDenied {
            component: "engine",
            reason: "principal_blocked"
        })
    ));
    assert_eq!(
        harness.llm.calls(),
        0,
        "blocked principal must not reach the model"
    );
    assert_eq!(harness.provider.calls(), 0);
    assert!(harness.delivered.lock().expect("lock").is_empty());
    assert!(audit_events(&events, PRECHECK_MESSAGE).is_empty());
    assert_no_leaks(&text, "group:10020");
    harness.shutdown().await;
}

fn execution_ctx(
    registry: &ToolRegistry,
    scope: &str,
    role: PrincipalRole,
    expected_mutability: ToolMutability,
    grant: ToolGrant,
) -> ToolCallContext {
    let key = ConversationKey::parse(scope).expect("key");
    let (version, _tools) = registry.list_for_scope_versioned(&key, role);
    ToolCallContext {
        authorization: Some(solen_core::ports::ToolAuthorizationContext {
            snapshot_version: version,
            chat_visibility: ChatVisibility::Group,
            direct_allowlist: DirectAllowlist::NotAllowlisted,
            tool_grant: grant,
            expected_mutability,
        }),
        conversation_key: key,
        caller_role: role,
        caller_id: SENDER_ID.to_owned(),
        max_output_bytes: solen_core::ports::MAX_TOOL_OUTPUT_BYTES,
    }
}

async fn invoke_denied(
    registry: &ToolRegistry,
    ctx: &ToolCallContext,
    tool_name: &str,
    logs: &CapturedLogs,
) -> (SolenError, String) {
    let result = logs
        .capture_future(async { registry.invoke(ctx, tool_name, secret_arguments()).await })
        .await;
    let text = logs.text();
    match result {
        Err(err) => (err, text),
        Ok(output) => panic!("expected policy denial, got output {output:?}"),
    }
}

fn assert_execution_audit(
    events: &[CapturedEvent],
    expected: (&str, &str, &str, &str),
    scope: &str,
) {
    let (reason, verified_tool, mutability, caller_role) = expected;
    let audits = audit_events(events, EXECUTION_MESSAGE);
    assert_eq!(audits.len(), 1, "exactly one execution audit event");
    let audit = audits.first().expect("execution audit");
    assert_eq!(audit.field("stage"), Some("execution"));
    assert_eq!(audit.field("reason"), Some(reason));
    assert_eq!(audit.field("verified_tool"), Some(verified_tool));
    assert_eq!(audit.field("mutability"), Some(mutability));
    assert_eq!(audit.field("caller_role"), Some(caller_role));
    assert_eq!(
        audit.field("redacted_scope"),
        Some(redact_text_shape(scope).as_str())
    );
}

async fn expect_execution_denial(
    registry: &ToolRegistry,
    ctx: &ToolCallContext,
    tool_name: &str,
    scope: &str,
    expected_error_reason: &'static str,
    expected_audit: (&str, &str, &str, &str),
) {
    let logs = CapturedLogs::new();
    let (err, text) = invoke_denied(registry, ctx, tool_name, &logs).await;
    assert!(matches!(
        err,
        SolenError::PolicyDenied {
            component: "plugins",
            reason,
        } if reason == expected_error_reason
    ));
    assert_execution_audit(&logs.events(), expected_audit, scope);
    assert_no_leaks(&text, scope);
}

#[tokio::test]
async fn plugin_execution_denials_emit_redacted_execution_audit_records() {
    let provider = Arc::new(CountingProvider::new());
    let registry = counting_registry(&provider);
    let scope = "group:10001";
    let redacted = redact_text_shape(scope);
    assert!(!redacted.contains(scope));
    let ctx = execution_ctx(
        &registry,
        scope,
        PrincipalRole::Member,
        ToolMutability::ReadOnly,
        ToolGrant::ExplicitlyAllowed,
    );
    expect_execution_denial(
        &registry,
        &ctx,
        "mcp.lookup",
        scope,
        "unknown_tool",
        ("unknown_tool", UNKNOWN_AUDIT_TOOL, "unverified", "member"),
    )
    .await;

    let mut changed = ctx.clone();
    changed
        .authorization
        .as_mut()
        .expect("authorization")
        .expected_mutability = ToolMutability::Mutating;
    expect_execution_denial(
        &registry,
        &changed,
        "read_tool",
        scope,
        "tool_mutability_changed",
        (
            "tool_mutability_changed",
            "read_tool",
            "read_only",
            "member",
        ),
    )
    .await;

    let blocked = execution_ctx(
        &registry,
        scope,
        PrincipalRole::Blocked,
        ToolMutability::ReadOnly,
        ToolGrant::ExplicitlyAllowed,
    );
    expect_execution_denial(
        &registry,
        &blocked,
        "read_tool",
        scope,
        "tool_access_denied",
        ("tool_access_denied", "read_tool", "read_only", "blocked"),
    )
    .await;

    let mut unauth = ctx.clone();
    unauth.authorization = None;
    expect_execution_denial(
        &registry,
        &unauth,
        "read_tool",
        scope,
        "missing_tool_authorization",
        (
            "missing_tool_authorization",
            UNKNOWN_AUDIT_TOOL,
            "unverified",
            "member",
        ),
    )
    .await;

    registry
        .reload_mcp_providers(Vec::new())
        .await
        .expect("reload bumps registry generation");
    expect_execution_denial(
        &registry,
        &ctx,
        "read_tool",
        scope,
        "tool_snapshot_stale",
        (
            "tool_snapshot_stale",
            UNKNOWN_AUDIT_TOOL,
            "unverified",
            "member",
        ),
    )
    .await;

    assert_eq!(
        provider.calls(),
        0,
        "no denied invocation may execute a provider"
    );
}

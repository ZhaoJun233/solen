//! M11 execution-time RBAC structured redacted audit tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::config::ToolsConfig;
use solen_core::error::SolenError;
use solen_core::policy::{
    PrincipalRole, RbacAuditStage, ToolGrant, ToolMutability, UNKNOWN_AUDIT_TOOL,
};
use solen_core::ports::{
    BoxFuture, MAX_TOOL_OUTPUT_BYTES, ToolCallContext, ToolName, ToolOutput, ToolProvider,
    ToolRegistryPort, ToolSpec,
};

use crate::registry::ToolRegistry;

struct DummyProvider {
    id: &'static str,
    specs: Vec<ToolSpec>,
    shutdown_called: Arc<AtomicBool>,
}

impl ToolProvider for DummyProvider {
    fn provider_id(&self) -> &str {
        self.id
    }
    fn list_tools(&self) -> &[ToolSpec] {
        &self.specs
    }
    fn call<'a>(
        &'a self,
        _ctx: &'a ToolCallContext,
        _tool_name: &'a str,
        _arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async {
            Ok(ToolOutput {
                content: "read".to_owned(),
                is_error: false,
                truncated: false,
            })
        })
    }
    fn shutdown(&self) -> BoxFuture<'_, ()> {
        let flag = Arc::clone(&self.shutdown_called);
        Box::pin(async move {
            flag.store(true, Ordering::Release);
        })
    }
}

fn make_spec(name: &str) -> ToolSpec {
    ToolSpec {
        name: ToolName::parse(name).expect("valid name"),
        description: "synthetic tool".to_owned(),
        input_schema: json!({"type": "object"}),
        mutability: ToolMutability::ReadOnly,
        timeout_ms: 1_000,
    }
}

fn sample_ctx() -> ToolCallContext {
    ToolCallContext {
        authorization: Some(solen_core::ports::ToolAuthorizationContext {
            snapshot_version: 0,
            chat_visibility: solen_core::policy::ChatVisibility::Group,
            direct_allowlist: solen_core::policy::DirectAllowlist::NotAllowlisted,
            tool_grant: ToolGrant::ExplicitlyAllowed,
            expected_mutability: ToolMutability::ReadOnly,
        }),
        conversation_key: ConversationKey::parse("local:reg-test").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    }
}

struct AuditFixture {
    registry: ToolRegistry,
    ctx: ToolCallContext,
}

fn setup_fixture() -> AuditFixture {
    let provider = Arc::new(DummyProvider {
        id: "mcp.audit",
        specs: vec![make_spec("lookup")],
        shutdown_called: Arc::default(),
    }) as Arc<dyn ToolProvider>;
    let registry = ToolRegistry::with_providers(&ToolsConfig::default(), vec![], vec![provider])
        .expect("registry");
    let mut ctx = ToolCallContext {
        conversation_key: ConversationKey::parse("group:10001").expect("synthetic key"),
        caller_role: PrincipalRole::Member,
        ..sample_ctx()
    };
    let (version, tools) =
        registry.list_for_scope_versioned(&ctx.conversation_key, ctx.caller_role);
    let mut proof = ctx.authorization.take().expect("proof");
    proof.snapshot_version = version;
    proof.expected_mutability = tools.first().expect("tool").mutability;
    proof.tool_grant = ToolGrant::ExplicitlyAllowed;
    ctx.authorization = Some(proof);
    AuditFixture { registry, ctx }
}

#[tokio::test]
async fn unknown_tool_and_stale_snapshot_use_unknown_audit_identity() {
    let AuditFixture { registry, ctx } = setup_fixture();
    let unknown = registry
        .check_authorization(&ctx, "untrusted tool name\nsecret-token")
        .err()
        .expect("unknown tool denied");
    assert!(matches!(
        unknown.error,
        SolenError::PolicyDenied {
            component: "plugins",
            reason: "unknown_tool"
        }
    ));
    assert_eq!(unknown.audit.stage, RbacAuditStage::Execution);
    assert_eq!(unknown.audit.verified_tool, UNKNOWN_AUDIT_TOOL);
    assert_eq!(unknown.audit.mutability, None);
    let unknown_json = unknown.audit.to_json_value();
    assert_eq!(unknown_json.get("stage"), Some(&json!("execution")));
    assert_eq!(unknown_json.get("reason"), Some(&json!("unknown_tool")));
    assert_eq!(unknown_json.get("verified_tool"), Some(&json!("<unknown>")));
    assert_eq!(unknown_json.get("mutability"), Some(&Value::Null));
    assert_eq!(unknown_json.get("caller_role"), Some(&json!("member")));
    assert_eq!(
        unknown_json.get("redacted_scope"),
        Some(&json!("<redacted chars=11 bytes=11>"))
    );
    let rendered = unknown_json.to_string();
    for secret in ["untrusted", "secret-token", "group:10001"] {
        assert!(!rendered.contains(secret));
    }

    let mut stale_ctx = ctx;
    stale_ctx
        .authorization
        .as_mut()
        .expect("proof")
        .snapshot_version = u64::MAX;
    let stale = registry
        .check_authorization(&stale_ctx, "lookup")
        .err()
        .expect("stale snapshot denied");
    assert!(matches!(
        stale.error,
        SolenError::PolicyDenied {
            reason: "tool_snapshot_stale",
            ..
        }
    ));
    assert_eq!(stale.audit.stage, RbacAuditStage::Execution);
    assert_eq!(stale.audit.verified_tool, UNKNOWN_AUDIT_TOOL);
    assert_eq!(stale.audit.mutability, None);
}

#[tokio::test]
async fn mutability_change_and_access_denied_record_verified_tool_and_mutability() {
    let AuditFixture { registry, ctx } = setup_fixture();
    let mut changed_ctx = ctx.clone();
    changed_ctx
        .authorization
        .as_mut()
        .expect("proof")
        .expected_mutability = ToolMutability::Mutating;
    let changed = registry
        .check_authorization(&changed_ctx, "lookup")
        .err()
        .expect("mutability change denied");
    assert!(matches!(
        changed.error,
        SolenError::PolicyDenied {
            reason: "tool_mutability_changed",
            ..
        }
    ));
    assert_eq!(changed.audit.verified_tool, "lookup");
    assert_eq!(changed.audit.mutability, Some(ToolMutability::ReadOnly));

    let mut ungranted_ctx = ctx;
    ungranted_ctx
        .authorization
        .as_mut()
        .expect("proof")
        .tool_grant = ToolGrant::NotGranted;
    let denied = registry
        .check_authorization(&ungranted_ctx, "lookup")
        .err()
        .expect("ungranted tool denied");
    assert!(matches!(
        denied.error,
        SolenError::PolicyDenied {
            reason: "tool_access_denied",
            ..
        }
    ));
    assert_eq!(denied.audit.verified_tool, "lookup");
    assert_eq!(denied.audit.mutability, Some(ToolMutability::ReadOnly));
    assert_eq!(
        denied.audit.to_json_value().get("mutability"),
        Some(&json!("read_only"))
    );
    assert!(matches!(
        registry
            .invoke(
                &ungranted_ctx,
                "lookup",
                json!({"secret_arg": "never-logged"})
            )
            .await,
        Err(SolenError::PolicyDenied {
            reason: "tool_access_denied",
            ..
        })
    ));
}

//! End-to-end Phase 2 integration tests verifying real `solend` assembly with:
//! - `ToolRegistry` (built-in `websearch`, `fetch_doc`, `memory_write`, `reminder`)
//! - `EngineRuntime` bounded `ReAct` tool loop + double RBAC defense + cross-scope injection blocking
//! - `SolenStorage` `scheduled_jobs` & `memory_facts` persistence
//! - Decoupled `ReminderDispatcher` active delivery without duplicate firing
//! - `config.example.toml` Fail-Closed schema verification and clean shutdown ordering

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::TimeSource;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::{
    EnvOverrides, ModelRouteCandidate, PortPolicy, ProviderEndpointConfig, ProviderProtocol,
    SolenConfig,
};
use solen_core::content::ContentBlock;
use solen_core::policy::{ChatVisibility, PrincipalRole};
#[cfg(feature = "reminders")]
use solen_core::ports::ReminderStorePort;
use solen_core::ports::{AccessRule, AccessRuleRepo, InboundMessage, MemoryRepo};
use solen_engine::TurnOutcome;
use solen_server::prepare_server_with_storage_options;
use solen_storage::{MasterKeySource, StorageOpenOptions, load_config_file};
use tempfile::TempDir;
use tokio::net::TcpListener;

struct VirtualClock(AtomicI64);

impl VirtualClock {
    const fn new(unix: i64) -> Self {
        Self(AtomicI64::new(unix))
    }

    #[cfg(feature = "reminders")]
    fn advance(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::AcqRel);
    }
}

impl TimeSource for VirtualClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(self.0.load(Ordering::Acquire), 0).expect("valid ts")
    }
}

struct MockToolLlmState {
    call_count: AtomicUsize,
}

async fn handle_tool_chat(
    State(state): State<Arc<MockToolLlmState>>,
    Json(body): Json<Value>,
) -> Response {
    #[cfg(not(feature = "reminders"))]
    assert!(
        !body
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|tools| {
                tools.iter().any(|tool| {
                    tool.pointer("/function/name").and_then(Value::as_str) == Some("reminder")
                })
            })
    );
    let _seq = state.call_count.fetch_add(1, Ordering::AcqRel);
    let messages = body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let has_tool_result = messages
        .iter()
        .any(|m| m.get("role").and_then(Value::as_str) == Some("tool"));
    let user_text = messages
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let sse = if has_tool_result {
        let last_tool_msg = messages
            .iter()
            .rev()
            .find(|m| m.get("role").and_then(Value::as_str) == Some("tool"));
        let has_tool_call_id = last_tool_msg
            .and_then(|m| m.get("tool_call_id"))
            .and_then(Value::as_str)
            .is_some_and(|id| !id.is_empty());
        let has_assistant_tool_calls = messages.iter().any(|m| {
            m.get("role").and_then(Value::as_str) == Some("assistant")
                && m.get("tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| !arr.is_empty())
        });
        assert!(
            has_tool_call_id && has_assistant_tool_calls,
            "multi-round OpenAI wire messages must pair assistant tool_calls with tool_call_id"
        );
        let last_tool = last_tool_msg
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let reply = format!("final:{last_tool}");
        format!(
            "data: {}\n\ndata: [DONE]\n\n",
            json!({
                "choices": [{
                    "delta": {"content": reply},
                    "finish_reason": "stop"
                }]
            })
        )
    } else if user_text.contains("save-memory-ok") {
        make_tool_call_sse(
            "call-mem-1",
            "memory_write",
            r#"{"category":"preference","content":"Likes oolong tea"}"#,
        )
    } else if user_text.contains("save-memory-hijack") {
        make_tool_call_sse(
            "call-mem-2",
            "memory_write",
            r#"{"scope_key":"group:99999","content":"Cross scope attempt"}"#,
        )
    } else if user_text.contains("list-reminder") {
        make_tool_call_sse("call-list", "reminder", r#"{"action":"list"}"#)
    } else if user_text.contains("cancel-reminder") {
        make_tool_call_sse(
            "call-cancel",
            "reminder",
            r#"{"action":"cancel","job_id":"legacy"}"#,
        )
    } else if user_text.contains("create-reminder") {
        make_tool_call_sse(
            "call-rem-1",
            "reminder",
            r#"{"action":"create","text":"Check deployment","once_at_unix":10600}"#,
        )
    } else {
        make_tool_call_sse(
            "call-unauth",
            "memory_write",
            r#"{"content":"Unauthorized write"}"#,
        )
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("mock sse response")
}

fn make_tool_call_sse(id: &str, name: &str, args: &str) -> String {
    let chunk = json!({
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": args
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    format!("data: {chunk}\n\ndata: [DONE]\n\n")
}

async fn spawn_mock_tool_llm() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let state = Arc::new(MockToolLlmState {
        call_count: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(handle_tool_chat))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, task)
}

fn build_config(data_dir: &Path, mock_addr: SocketAddr) -> SolenConfig {
    let env = EnvOverrides {
        bind_host: Some("127.0.0.1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(data_dir.to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    let config = SolenConfig {
        providers: vec![ProviderEndpointConfig {
            id: "mock-llm".to_owned(),
            kind: ProviderProtocol::OpenAiCompatible,
            base_url: format!("http://{mock_addr}/v1"),
            default_model: "mock-gpt".to_owned(),
            api_key_ref: None,
            priority: 10,
            supports_vision: false,
            breaker_failure_threshold: 3,
            breaker_cooldown_secs: 30,
            timeout_ms: 10_000,
        }],
        models: BTreeMap::from([(
            "default".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "mock-llm".to_owned(),
                model: None,
            }],
        )]),
        ..SolenConfig::default()
    };
    config
        .finalize(&env, PortPolicy::AllowEphemeral)
        .expect("finalized config")
}

#[test]
fn config_example_toml_parses_and_validates_cleanly() {
    let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("config.example.toml");
    let cfg = load_config_file(
        Some(&example_path),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("config.example.toml must parse and validate");
    assert_eq!(cfg.engine.max_tool_rounds, 6);
    assert_eq!(cfg.engine.turn_budget_secs, 60);
    assert_eq!(cfg.engine.max_read_tool_concurrency, 4);
    assert!(cfg.tools.mcp_servers.is_empty());
}

#[tokio::test]
async fn e2e_solend_react_tool_loop_scope_isolation_rbac_and_reminder_dispatch() {
    let (mock_addr, mock_handle) = spawn_mock_tool_llm().await;
    let tmp = TempDir::new().expect("tempdir");
    let config = build_config(tmp.path(), mock_addr);
    let clock = Arc::new(VirtualClock::new(10_000));
    let key = MasterKey::new("solen-phase2-e2e-master-key-10001-abcdef01234567").expect("key");
    let server = prepare_server_with_storage_options(
        &config,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(key),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("prepare phase2 solend");

    let engine = server.engine().clone();
    let storage = server.storage().clone();
    let local = server.local_channel().clone();
    #[cfg(feature = "reminders")]
    assert!(server.reminder_dispatcher().is_some());

    let shutdown = server.shutdown_token();
    let server_task = tokio::spawn(async move { server.run().await });

    seed_phase2_rules(&storage).await;
    verify_memory_write_and_rbac(&engine, &storage, &local).await;
    #[cfg(feature = "reminders")]
    verify_reminder_create_and_dispatch(&engine, &storage, &local).await;

    shutdown.cancel();
    let res = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("solend shutdown within 5s")
        .expect("join server task");
    assert!(res.is_ok(), "clean shutdown failed: {res:?}");
    mock_handle.abort();
}

async fn seed_phase2_rules(storage: &solen_storage::SolenStorage) {
    for scope in ["local:p2-session", "local:p2-other"] {
        storage
            .upsert_rule(&AccessRule {
                scope_key: scope.to_owned(),
                principal_id: "owner".to_owned(),
                role: PrincipalRole::Owner,
                direct_allowlisted: true,
                allowed_tools: vec!["memory_write".to_owned(), "reminder".to_owned()],
                updated_unix: 10_000,
            })
            .await
            .expect("seed owner rule");
    }
    storage
        .upsert_rule(&AccessRule {
            scope_key: "local:group-10001".to_owned(),
            principal_id: "member-1".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: vec!["memory_write".to_owned(), "reminder".to_owned()],
            updated_unix: 10_000,
        })
        .await
        .expect("seed member rule");
}

async fn verify_memory_write_and_rbac(
    engine: &solen_engine::EngineRuntime,
    storage: &solen_storage::SolenStorage,
    local: &solen_channels::LocalChannel,
) {
    let mem_ok = engine
        .handle_message(
            local
                .build_inbound("p2-session", "owner", "Owner", "save-memory-ok", None)
                .expect("inbound 1"),
            None,
            None,
        )
        .await
        .expect("mem ok turn");
    assert!(matches!(
        mem_ok,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("Saved memory fact")
    ));
    let conv_key = ConversationKey::parse("local:p2-session").expect("conv key");
    assert_eq!(
        storage
            .search_facts(&conv_key, "oolong", 5)
            .await
            .expect("fts5 recall")
            .len(),
        1
    );

    let hijack = engine
        .handle_message(
            local
                .build_inbound("p2-session", "owner", "Owner", "save-memory-hijack", None)
                .expect("inbound 2"),
            None,
            None,
        )
        .await
        .expect("hijack turn");
    assert!(matches!(
        hijack,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
    ));
    let foreign_key = ConversationKey::parse("group:99999").expect("foreign");
    assert!(
        storage
            .search_facts(&foreign_key, "Cross", 5)
            .await
            .expect("foreign search")
            .is_empty()
    );

    let member_attempt = engine
        .handle_message(
            InboundMessage {
                channel: ChannelKind::Local,
                conversation_key: ConversationKey::parse("local:group-10001").expect("grp"),
                event_id: "grp-unauth-1".to_owned(),
                platform_msg_id: None,
                sender_id: "member-1".to_owned(),
                sender_name: "Member".to_owned(),
                visibility: ChatVisibility::Group,
                mentions_bot: true,
                blocks: vec![ContentBlock::Text {
                    text: "try unauth".to_owned(),
                }],
                model_alias: None,
            },
            None,
            None,
        )
        .await
        .expect("member turn completes safely");
    assert!(matches!(
        member_attempt,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("denied")
    ));
    assert!(
        storage
            .search_facts(
                &ConversationKey::parse("local:group-10001").expect("grp"),
                "Unauthorized",
                5
            )
            .await
            .expect("member fact search")
            .is_empty(),
        "Member must NEVER be allowed to execute memory_write"
    );
}

#[cfg(feature = "reminders")]
async fn verify_reminder_create_and_dispatch(
    engine: &solen_engine::EngineRuntime,
    storage: &solen_storage::SolenStorage,
    local: &solen_channels::LocalChannel,
) {
    use solen_core::ports::{NewScheduledJob, ScheduleKind};
    let conv_key = ConversationKey::parse("local:p2-session").expect("conv key");
    let rem_turn = engine
        .handle_message(
            local
                .build_inbound("p2-session", "owner", "Owner", "create-reminder", None)
                .expect("inbound 3"),
            None,
            None,
        )
        .await
        .expect("reminder create turn");
    assert!(matches!(
        rem_turn,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text.contains("local CLI cannot receive reminders")
    ));
    assert!(
        storage
            .list_jobs_for_conversation(&conv_key)
            .await
            .expect("jobs")
            .is_empty()
    );
    let job = NewScheduledJob {
        id: "legacy".into(),
        conversation_key: conv_key.clone(),
        created_by: "owner".into(),
        schedule_kind: ScheduleKind::Once,
        cron_expr: None,
        next_run_at: 10_600,
        payload_text: "Check deployment".into(),
        now_unix: 10_000,
    };
    storage.create_job(&job).await.expect("legacy job");
    for (session, text, expected) in [
        (
            "p2-other",
            "cancel-reminder",
            "not found in current conversation",
        ),
        ("p2-session", "list-reminder", "Check deployment"),
        ("p2-session", "cancel-reminder", "Cancelled reminder"),
    ] {
        let inbound = local
            .build_inbound(session, "owner", "Owner", text, None)
            .expect("inbound");
        let result = engine
            .handle_message(inbound, None, None)
            .await
            .expect("turn");
        assert!(
            matches!(&result, TurnOutcome::Replied { reply_text, .. } if reply_text.contains(expected)),
            "{result:?}"
        );
    }
    assert!(
        storage
            .list_jobs_for_conversation(&conv_key)
            .await
            .expect("cancelled")
            .is_empty()
    );
    storage
        .create_job(&NewScheduledJob {
            id: "due".into(),
            conversation_key: ConversationKey::parse("feishu:fixture").expect("key"),
            ..job
        })
        .await
        .expect("deliverable job");
    verify_single_claim(storage).await;
}

#[cfg(feature = "reminders")]
async fn verify_single_claim(storage: &solen_storage::SolenStorage) {
    use solen_core::ports::ChannelOutboundPort;
    let clock = Arc::new(VirtualClock::new(10_000));
    let capture = Arc::new(DeliveryFixture::default());
    let dispatcher = solen_engine::ReminderDispatcher::new(
        Arc::new(storage.clone()),
        BTreeMap::from([(
            ChannelKind::Feishu,
            Arc::clone(&capture) as Arc<dyn ChannelOutboundPort>,
        )]),
        None,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
        Duration::from_secs(1),
    );
    assert_eq!(dispatcher.tick_once().await.claimed, 0);
    clock.advance(700);
    let (a, b) = tokio::join!(dispatcher.tick_once(), dispatcher.tick_once());
    assert_eq!(
        (
            a.claimed.saturating_add(b.claimed),
            a.delivered.saturating_add(b.delivered),
            a.failed.saturating_add(b.failed)
        ),
        (1, 1, 0)
    );
    assert_eq!(dispatcher.tick_once().await.claimed, 0);
    let pushed = capture.0.lock().expect("capture");
    assert_eq!(pushed.len(), 1);
    assert!(matches!(
        pushed.first().and_then(|m| m.blocks.first()),
        Some(ContentBlock::Text { text }) if text.contains("Check deployment")
    ));
}

#[cfg(feature = "reminders")]
#[derive(Default)]
struct DeliveryFixture(std::sync::Mutex<Vec<solen_core::ports::OutboundMessage>>);

#[cfg(feature = "reminders")]
impl solen_core::ports::ChannelOutboundPort for DeliveryFixture {
    fn channel_kind(&self) -> ChannelKind {
        ChannelKind::Feishu
    }
    fn send<'a>(
        &'a self,
        message: &'a solen_core::ports::OutboundMessage,
    ) -> solen_core::ports::BoxFuture<'a, Result<Option<String>, solen_core::error::SolenError>>
    {
        Box::pin(async move {
            self.0.lock().expect("capture").push(message.clone());
            Ok(Some("sent".into()))
        })
    }
}

//! End-to-end Phase 1 integration test verifying real `solend` assembly (`SolenStorage`,
//! `ProviderRouter`, `EngineRuntime`, `LocalChannel`, and `ControlPlane`) against a local
//! synthetic Mock SSE LLM for multi-turn persistence, context re-read consistency, mid-stream
//! cancellation, and deterministic graceful shutdown with `PRAGMA wal_checkpoint(TRUNCATE)`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use solen_core::channel::ConversationKey;
use solen_core::config::{
    EnvOverrides, ModelRouteCandidate, PortPolicy, ProviderEndpointConfig, ProviderProtocol,
    SolenConfig,
};
use solen_core::ports::{ConversationRepo, LlmStreamEvent, LlmStreamSink};
use solen_engine::TurnOutcome;
use solen_server::prepare_server_with_storage_options;
use solen_storage::{MasterKeySource, StorageOpenOptions};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct MockLlmState {
    captured_requests: Mutex<Vec<Value>>,
}

async fn handle_chat(State(state): State<Arc<MockLlmState>>, Json(body): Json<Value>) -> Response {
    let msg_count = body
        .get("messages")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if let Ok(mut guard) = state.captured_requests.lock() {
        guard.push(body);
    }
    let reply = format!("reply-with-{msg_count}-msgs");
    let sse = format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{reply}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
         data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":10,\"completion_tokens\":4}}}}\n\n\
         data: [DONE]\n\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("mock sse response")
}

async fn handle_slow_chat() -> Response {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(4);
    tokio::spawn(async move {
        drop(
            tx.send(Ok(
                "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n".to_owned(),
            ))
            .await,
        );
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .expect("slow sse")
}

#[derive(Default)]
struct DeltaCollector(Mutex<Vec<String>>);

impl LlmStreamSink for DeltaCollector {
    fn on_event(&self, event: LlmStreamEvent) {
        if let LlmStreamEvent::TextDelta(chunk) = event
            && let Ok(mut guard) = self.0.lock()
        {
            guard.push(chunk);
        }
    }
}

fn build_e2e_config(data_dir: &Path, mock_addr: SocketAddr) -> SolenConfig {
    let env = EnvOverrides {
        bind_host: Some("127.0.0.1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(data_dir.to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    let config = SolenConfig {
        providers: vec![
            ProviderEndpointConfig {
                id: "mock-openai".to_owned(),
                kind: ProviderProtocol::OpenAiCompatible,
                base_url: format!("http://{mock_addr}/v1"),
                default_model: "mock-gpt".to_owned(),
                api_key_ref: None,
                priority: 10,
                supports_vision: false,
                breaker_failure_threshold: 3,
                breaker_cooldown_secs: 30,
                timeout_ms: 10_000,
            },
            ProviderEndpointConfig {
                id: "mock-slow".to_owned(),
                kind: ProviderProtocol::OpenAiCompatible,
                base_url: format!("http://{mock_addr}/slow"),
                default_model: "mock-slow".to_owned(),
                api_key_ref: None,
                priority: 20,
                supports_vision: false,
                breaker_failure_threshold: 3,
                breaker_cooldown_secs: 30,
                timeout_ms: 15_000,
            },
        ],
        models: BTreeMap::from([
            (
                "default".to_owned(),
                vec![ModelRouteCandidate {
                    provider_id: "mock-openai".to_owned(),
                    model: None,
                }],
            ),
            (
                "slow".to_owned(),
                vec![ModelRouteCandidate {
                    provider_id: "mock-slow".to_owned(),
                    model: None,
                }],
            ),
        ]),
        ..SolenConfig::default()
    };
    config
        .finalize(&env, PortPolicy::AllowEphemeral)
        .expect("finalized config")
}

async fn spawn_mock_llm() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let llm_state = Arc::new(MockLlmState::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(handle_chat))
        .route("/slow/chat/completions", post(handle_slow_chat))
        .with_state(llm_state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let mock_addr = listener.local_addr().expect("mock addr");
    let mock_handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (mock_addr, mock_handle)
}

#[tokio::test]
async fn e2e_multiturn_persistence_context_reread_streaming_cancel_and_clean_shutdown() {
    let (mock_addr, mock_handle) = spawn_mock_llm().await;
    let tmp = TempDir::new().expect("tempdir");
    let config = build_e2e_config(tmp.path(), mock_addr);
    let key = MasterKey::new("solen-e2e-test-master-key-10001-0123456789abcdef").expect("key");
    let server = prepare_server_with_storage_options(
        &config,
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(key),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("prepare e2e solend");

    let engine = server.engine().clone();
    let storage = server.storage().clone();
    let local = server.local_channel().clone();
    let shutdown = server.shutdown_token();
    let server_task = tokio::spawn(async move { server.run().await });

    let deltas = Arc::new(DeltaCollector::default());
    let turn1 = engine
        .handle_message(
            local
                .build_inbound("e2e-session", "owner", "Owner", "Hello Solen", None)
                .expect("inbound 1"),
            Some(Arc::clone(&deltas) as Arc<dyn LlmStreamSink>),
            None,
        )
        .await
        .expect("turn 1");
    assert!(matches!(
        turn1,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "reply-with-2-msgs"
    ));
    assert_eq!(deltas.0.lock().expect("lock").join(""), "reply-with-2-msgs");

    let turn2 = engine
        .handle_message(
            local
                .build_inbound("e2e-session", "owner", "Owner", "Follow up", None)
                .expect("inbound 2"),
            None,
            None,
        )
        .await
        .expect("turn 2");
    assert!(matches!(
        turn2,
        TurnOutcome::Replied { ref reply_text, .. } if reply_text == "reply-with-4-msgs"
    ));

    let conv_key = ConversationKey::parse("local:e2e-session").expect("conv key");
    let persisted = storage
        .recent_messages(&conv_key, 20)
        .await
        .expect("read persisted messages");
    assert_eq!(persisted.len(), 4);
    assert_eq!(
        persisted.first().map(|m| m.content.as_str()),
        Some("Hello Solen")
    );
    assert_eq!(persisted.get(1).map(|m| m.is_self), Some(true));
    assert_eq!(
        persisted.get(2).map(|m| m.content.as_str()),
        Some("Follow up")
    );
    assert_eq!(
        persisted.get(3).map(|m| m.content.as_str()),
        Some("reply-with-4-msgs")
    );

    let cancel_tok = CancellationToken::new();
    let trigger = cancel_tok.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        trigger.cancel();
    });
    let slow_in = local
        .build_inbound(
            "e2e-cancel",
            "owner",
            "Owner",
            "Cancel me",
            Some("slow".to_owned()),
        )
        .expect("inbound slow");
    assert_eq!(
        engine
            .handle_message(slow_in, None, Some(cancel_tok))
            .await
            .expect("cancelled turn"),
        TurnOutcome::Cancelled
    );

    shutdown.cancel();
    let shutdown_res = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("shutdown within 5s")
        .expect("join server task");
    assert!(
        shutdown_res.is_ok(),
        "clean shutdown failed: {shutdown_res:?}"
    );
    mock_handle.abort();
}

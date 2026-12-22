//! Shared synthetic mock LLM and daemon harness for UDS regression tests.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::{SystemClock, TimeSource};
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use solen_channels::local_ipc::{
    FrameReadOutcome, decode_response_body, read_bounded_frame, send_local_ipc_request,
};
use solen_core::config::{
    EnvOverrides, ModelRouteCandidate, PortPolicy, ProviderEndpointConfig, ProviderProtocol,
    SolenConfig,
};
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, LocalIpcChatRequest, LocalIpcRequest, LocalIpcResponse,
    local_ipc_socket_path,
};
use solen_engine::EngineRuntime;
use solen_plugins::ToolRegistry;
use solen_providers::ProviderRouter;
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::PreparedServer;
use crate::ServerError;
use crate::uds::{LocalIpcLimits, LocalIpcState};

const TEST_MASTER_KEY: &str = "solen-uds-test-master-key-10001-abcdef0123456789";

/// Synthetic storage options shared by UDS tests.
pub(crate) fn storage_options() -> StorageOpenOptions {
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(
            MasterKey::new(TEST_MASTER_KEY).expect("valid synthetic master key"),
        ),
        ..StorageOpenOptions::default()
    }
}

/// Deterministic mock LLM response behavior.
#[derive(Clone)]
pub(crate) enum MockMode {
    /// Sleeps for `delay` then echoes the last user text as `echo:<text>`.
    Echo {
        /// Artificial latency to force concurrent overlap.
        delay: Duration,
    },
    /// Waits until `release` is notified before echoing the last user text.
    Block {
        /// Gate released by the test to unblock all handlers.
        release: Arc<Notify>,
    },
    /// Blocks only requests whose user text starts with `block_prefix` until `release`.
    BlockMatching {
        /// User text prefix routed to the blocked branch.
        block_prefix: String,
        /// Gate released by the test to unblock matching handlers.
        release: Arc<Notify>,
    },
    /// Never replies within the test window, used for timeout and cancellation probes.
    Slow,
}

/// Captured request state for one synthetic mock LLM server.
pub(crate) struct MockState {
    mode: MockMode,
    requests: Mutex<Vec<Value>>,
    active: AtomicUsize,
    max_active: AtomicUsize,
    started: Notify,
}

impl MockState {
    /// Returns how many upstream requests reached the mock server.
    pub(crate) fn request_count(&self) -> usize {
        self.requests.lock().map_or(0, |guard| guard.len())
    }

    /// Returns captured last-user texts in arrival order.
    pub(crate) fn user_texts(&self) -> Vec<String> {
        self.requests.lock().map_or_else(
            |_| Vec::new(),
            |guard| guard.iter().map(user_text).collect(),
        )
    }

    /// Returns the current number of in-flight mock handlers.
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Returns the peak observed concurrent handler count.
    pub(crate) fn max_active(&self) -> usize {
        self.max_active.load(Ordering::Acquire)
    }

    /// Waits until at least one request has started.
    pub(crate) async fn wait_started(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.started.notified())
            .await
            .expect("mock request start timeout");
    }
}

struct ActiveGuard(Arc<MockState>);

impl ActiveGuard {
    fn enter(state: Arc<MockState>) -> Self {
        let now = state
            .active
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let mut peak = state.max_active.load(Ordering::Acquire);
        while now > peak {
            match state
                .max_active
                .compare_exchange(peak, now, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(observed) => peak = observed,
            }
        }
        Self(state)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn user_text(body: &Value) -> String {
    body.get("messages")
        .and_then(Value::as_array)
        .and_then(|messages| {
            messages
                .iter()
                .rev()
                .find(|message| message.get("role").and_then(Value::as_str) == Some("user"))
        })
        .and_then(|message| message.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("no-user-text")
        .to_owned()
}

async fn handle_chat(State(state): State<Arc<MockState>>, Json(body): Json<Value>) -> Response {
    if let Ok(mut guard) = state.requests.lock() {
        guard.push(body.clone());
    }
    let active = ActiveGuard::enter(Arc::clone(&state));
    state.started.notify_one();
    let text = user_text(&body);
    let reply = match &state.mode {
        MockMode::Echo { delay } => {
            if !delay.is_zero() {
                tokio::time::sleep(*delay).await;
            }
            format!("echo:{text}")
        }
        MockMode::Block { release } => {
            release.notified().await;
            format!("echo:{text}")
        }
        MockMode::BlockMatching {
            block_prefix,
            release,
        } => {
            if text.starts_with(block_prefix.as_str()) {
                release.notified().await;
            }
            format!("echo:{text}")
        }
        MockMode::Slow => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            format!("echo:{text}")
        }
    };
    drop(active);
    let payload = json!({"choices":[{"delta":{"content":reply},"finish_reason":"stop"}]});
    let usage = json!({"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":4}});
    let sse = format!("data: {payload}\n\ndata: {usage}\n\ndata: [DONE]\n\n");
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("synthetic sse response")
}

/// Starts one local synthetic mock LLM HTTP server.
pub(crate) async fn spawn_mock_llm(
    mode: MockMode,
) -> (SocketAddr, tokio::task::JoinHandle<()>, Arc<MockState>) {
    let state = Arc::new(MockState {
        mode,
        requests: Mutex::new(Vec::new()),
        active: AtomicUsize::new(0),
        max_active: AtomicUsize::new(0),
        started: Notify::new(),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(handle_chat))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let addr = listener.local_addr().expect("mock llm address");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, handle, state)
}

/// Builds a validated test configuration pointed at the synthetic mock LLM.
pub(crate) fn build_config(data_dir: &Path, mock_addr: SocketAddr) -> SolenConfig {
    let env = EnvOverrides {
        bind_host: Some("127.0.0.1".to_owned()),
        port: Some("0".to_owned()),
        data_dir: Some(data_dir.to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };
    let config = SolenConfig {
        providers: vec![ProviderEndpointConfig {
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
        }],
        models: BTreeMap::from([(
            "default".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "mock-openai".to_owned(),
                model: None,
            }],
        )]),
        ..SolenConfig::default()
    };
    config
        .finalize(&env, PortPolicy::AllowEphemeral)
        .expect("finalized uds test config")
}

/// Running `solend` instance bound to a temp data directory.
pub(crate) struct ManagedServer {
    /// Finalized daemon configuration.
    pub(crate) config: SolenConfig,
    /// Data directory shared with storage and the private UDS runtime directory.
    pub(crate) data_dir: PathBuf,
    /// Private socket path.
    pub(crate) socket: PathBuf,
    /// Test-visible storage handle.
    pub(crate) storage: SolenStorage,
    /// Test-visible engine handle.
    pub(crate) engine: EngineRuntime,
    /// Test-visible tool registry handle.
    pub(crate) tools: Arc<ToolRegistry>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<Result<(), ServerError>>,
}

/// Starts a real `solend` composition root on a synthetic temp data directory.
pub(crate) async fn start_server(tmp: &TempDir, mock_addr: SocketAddr) -> ManagedServer {
    let data_dir = tmp.path().join("data");
    let config = build_config(&data_dir, mock_addr);
    let server: PreparedServer = crate::prepare_server_with_storage_options(
        &config,
        Arc::new(SystemClock),
        storage_options(),
    )
    .await
    .expect("prepare solend");
    let socket = local_ipc_socket_path(&data_dir);
    let storage = server.storage().clone();
    let engine = server.engine().clone();
    let tools = Arc::clone(server.tool_registry());
    let shutdown = server.shutdown_token();
    let task = tokio::spawn(server.run());
    ManagedServer {
        config,
        data_dir,
        socket,
        storage,
        engine,
        tools,
        shutdown,
        task,
    }
}

impl ManagedServer {
    /// Grants an explicit session rule for the server-fixed local principal.
    pub(crate) async fn allow_session(&self, scope: &str, role: PrincipalRole) {
        self.storage
            .upsert_rule(&AccessRule {
                scope_key: scope.to_owned(),
                principal_id: super::super::chat::LOCAL_IPC_PRINCIPAL_ID.to_owned(),
                role,
                direct_allowlisted: false,
                allowed_tools: Vec::new(),
                updated_unix: 1,
            })
            .await
            .expect("upsert access rule");
    }

    /// Builds a direct handler state with custom limits for deterministic timeout/gate tests.
    pub(crate) fn direct_state(&self, limits: LocalIpcLimits) -> Arc<LocalIpcState> {
        let providers = Arc::new(ProviderRouter::new());
        let time_source: Arc<dyn TimeSource> = Arc::new(SystemClock);
        let reload = Arc::new(crate::reload::ReloadGate::new(
            self.config
                .tools
                .mcp_servers
                .iter()
                .filter(|server| server.enabled)
                .count(),
        ));
        Arc::new(
            LocalIpcState::new(
                Arc::new(self.storage.clone()),
                Arc::new(self.engine.clone()),
                &self.tools,
                &providers,
                Arc::new(self.config.clone()),
                &time_source,
                &reload,
            )
            .with_limits(limits),
        )
    }

    /// Gracefully cancels and joins the daemon.
    pub(crate) async fn stop(self) {
        self.shutdown.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("server shutdown timeout")
            .expect("join server task");
        joined.expect("server run result");
    }
}

/// Sends one typed local IPC request and awaits the decoded response.
pub(crate) async fn ipc_request(socket: &Path, request: &LocalIpcRequest) -> LocalIpcResponse {
    send_local_ipc_request(socket, request, Duration::from_secs(10))
        .await
        .expect("local IPC exchange")
}

/// Sends raw frame bytes (newline appended when absent) and decodes the response frame.
pub(crate) async fn raw_request(socket: &Path, payload: &[u8]) -> LocalIpcResponse {
    let mut stream = UnixStream::connect(socket)
        .await
        .expect("connect raw client");
    let mut frame = payload.to_vec();
    if frame.last() != Some(&b'\n') {
        frame.push(b'\n');
    }
    stream.write_all(&frame).await.expect("write raw request");
    stream.flush().await.expect("flush raw request");
    let outcome = read_bounded_frame(&mut stream, 262_144)
        .await
        .expect("read raw response");
    let FrameReadOutcome::Frame { body, .. } = outcome else {
        panic!("expected raw response frame");
    };
    decode_response_body(&body).expect("decode raw response")
}

/// Builds one Chat request frame value.
pub(crate) fn chat_request(conversation_key: &str, text: &str) -> LocalIpcRequest {
    LocalIpcRequest::Chat(LocalIpcChatRequest {
        conversation_key: conversation_key.to_owned(),
        text: text.to_owned(),
        model_alias: None,
        request_id: None,
    })
}

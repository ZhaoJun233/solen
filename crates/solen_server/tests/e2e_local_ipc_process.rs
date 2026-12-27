//! End-to-end Unix UDS tests with a real `solend` listener and real `solen chat` child
//! processes against a synthetic local mock LLM: cross-process concurrency without crosstalk,
//! same-session serialization, and upstream cancellation after killing an in-flight chat child.
#![cfg(unix)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use solen_core::config::StorageConfig;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{AccessRule, AccessRuleRepo, local_ipc_socket_path};
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};
use tempfile::TempDir;
use tokio::net::TcpListener;

const MASTER_KEY: &str = "solen-e2e-local-ipc-master-key-10001-abcdef0123456789";
const CLI_OWNER_PRINCIPAL_ID: &str = "cli-owner";
const CLEAN_ENV: &[&str] = &[
    "SOLEN_CONFIG",
    "SOLEN_MASTER_KEY",
    "SOLEN_CONTROL_TOKEN",
    "SOLEN_CONTROL_TOKEN_REF",
    "SOLEN_BIND_HOST",
    "SOLEN_PORT",
    "SOLEN_DATA_DIR",
    "SOLEN_LOG_LEVEL",
];

struct MockState {
    delay_ms: u64,
    texts: Mutex<Vec<String>>,
    active: AtomicUsize,
    max_active: AtomicUsize,
    started: tokio::sync::Notify,
}

impl MockState {
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn max_active(&self) -> usize {
        self.max_active.load(Ordering::Acquire)
    }

    fn texts(&self) -> Vec<String> {
        self.texts
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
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

fn last_user_text(body: &Value) -> String {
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

async fn handle_mock_chat(
    State(state): State<Arc<MockState>>,
    Json(body): Json<Value>,
) -> Response {
    let text = last_user_text(&body);
    if let Ok(mut guard) = state.texts.lock() {
        guard.push(text.clone());
    }
    let active = ActiveGuard::enter(Arc::clone(&state));
    state.started.notify_one();
    if text.starts_with("slow-cancel") {
        tokio::time::sleep(Duration::from_secs(30)).await;
    } else {
        tokio::time::sleep(Duration::from_millis(state.delay_ms)).await;
    }
    drop(active);
    let payload = if text == "show-model" {
        serde_json::json!({"choices":[{"delta":{"content":body.get("model")},"finish_reason":"stop"}]})
    } else if matches!(text.as_str(), "create-reminder" | "list-reminders") {
        reminder_payload(&body, &text)
    } else {
        serde_json::json!({
            "choices": [{"delta": {"content": format!("echo:{text}")}, "finish_reason": "stop"}]
        })
    };
    let usage = serde_json::json!({
        "choices": [],
        "usage": {"prompt_tokens": 10, "completion_tokens": 4}
    });
    let sse = format!("data: {payload}\n\ndata: {usage}\n\ndata: [DONE]\n\n");
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from(sse))
        .expect("synthetic mock sse response")
}

fn reminder_payload(body: &Value, text: &str) -> Value {
    use serde_json::json;
    if let Some(last) = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|m| m.last())
        && last.get("role").and_then(Value::as_str) == Some("tool")
    {
        return json!({"choices":[{"delta":{"content":last.get("content")},"finish_reason":"stop"}]});
    }
    let args = if text == "create-reminder" {
        json!({"action":"create","text":"synthetic","once_at_unix":4_000_000_000_i64})
    } else {
        json!({"action":"list"})
    };
    json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"rem-call","type":"function","function":{"name":"reminder","arguments":args.to_string()}}]},"finish_reason":"tool_calls"}]})
}

async fn spawn_mock_llm(
    delay_ms: u64,
) -> (SocketAddr, tokio::task::JoinHandle<()>, Arc<MockState>) {
    let state = Arc::new(MockState {
        delay_ms,
        texts: Mutex::new(Vec::new()),
        active: AtomicUsize::new(0),
        max_active: AtomicUsize::new(0),
        started: tokio::sync::Notify::new(),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(handle_mock_chat))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock llm");
    let addr = listener.local_addr().expect("mock llm addr");
    let handle = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, handle, state)
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn try_wait(&mut self) -> Option<ExitStatus> {
        self.child
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten())
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

struct DaemonHarness {
    child: ChildGuard,
    mock_handle: tokio::task::JoinHandle<()>,
    mock: Arc<MockState>,
    tmp: TempDir,
    config_path: PathBuf,
    socket_path: PathBuf,
}

impl DaemonHarness {
    fn stop(mut self) {
        self.child.kill_and_wait();
        self.mock_handle.abort();
    }
}

async fn seed_access_rules(data_dir: &Path, sessions: &[&str]) {
    let storage_config = StorageConfig {
        data_dir: data_dir.to_path_buf(),
    };
    let storage = SolenStorage::open_with_options(
        &storage_config,
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(MasterKey::new(MASTER_KEY).expect("key")),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open seed storage");
    for session in sessions {
        storage
            .upsert_rule(&AccessRule {
                scope_key: format!("local:{session}"),
                principal_id: CLI_OWNER_PRINCIPAL_ID.to_owned(),
                role: PrincipalRole::Owner,
                direct_allowlisted: false,
                allowed_tools: vec!["reminder".into()],
                updated_unix: 1,
            })
            .await
            .expect("upsert access rule");
    }
    storage
        .checkpoint_and_close()
        .await
        .expect("close seed storage");
}

fn reserve_explicit_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    listener.local_addr().expect("reserved port").port()
}

fn write_config(tmp: &TempDir, data_dir: &Path, mock_addr: SocketAddr, port: u16) -> PathBuf {
    let config_path = tmp.path().join("config.toml");
    let data_dir = data_dir.to_string_lossy().replace('\\', "/");
    let body = format!(
        "[server]\nport = {port}\n\n\
         [storage]\ndata_dir = \"{data_dir}\"\n\n\
         [[providers]]\nid = \"mock\"\nkind = \"openai_compatible\"\n\
         base_url = \"http://{mock_addr}/v1\"\ndefault_model = \"mock-1\"\n\n\
         [models]\nsecondary = [{{ provider_id = \"mock\", model = \"B\" }}]\n"
    );
    std::fs::write(&config_path, body).expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .expect("config mode");
    }
    config_path
}

fn clean_command(program: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(cwd);
    for name in CLEAN_ENV {
        cmd.env_remove(name);
    }
    cmd
}

async fn wait_socket_ready(harness: &mut DaemonHarness, log_path: &Path) {
    let started = Instant::now();
    loop {
        if let Some(status) = harness.child.try_wait() {
            let log = std::fs::read_to_string(log_path).unwrap_or_default();
            panic!("solend exited before UDS readiness ({status}): {log}");
        }
        let ready = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::UnixStream::connect(&harness.socket_path),
        )
        .await;
        if matches!(ready, Ok(Ok(_stream))) {
            return;
        }
        if started.elapsed() > Duration::from_secs(10) {
            let log = std::fs::read_to_string(log_path).unwrap_or_default();
            panic!(
                "solend UDS socket {} did not become ready: {log}",
                harness.socket_path.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn start_daemon(sessions: &[&str], delay_ms: u64) -> DaemonHarness {
    let (mock_addr, mock_handle, mock) = spawn_mock_llm(delay_ms).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    seed_access_rules(&data_dir, sessions).await;
    let port = reserve_explicit_port();
    let config_path = write_config(&tmp, &data_dir, mock_addr, port);
    let log_path = tmp.path().join("solend.log");
    let log_file = std::fs::File::create(&log_path).expect("create solend log");
    let log_stderr = log_file.try_clone().expect("clone solend log");
    let mut cmd = clean_command(Path::new(env!("CARGO_BIN_EXE_solend")), tmp.path());
    cmd.env("SOLEN_MASTER_KEY", MASTER_KEY);
    cmd.args(["--config", config_path.to_string_lossy().as_ref()]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_stderr));
    let child = cmd.spawn().expect("spawn solend");
    let socket_path = local_ipc_socket_path(&data_dir);
    let mut harness = DaemonHarness {
        child: ChildGuard::new(child),
        mock_handle,
        mock,
        tmp,
        config_path,
        socket_path,
    };
    wait_socket_ready(&mut harness, &log_path).await;
    harness
}

fn solen_cli_binary() -> PathBuf {
    let solend = Path::new(env!("CARGO_BIN_EXE_solend"));
    let candidate = solend.with_file_name(format!("solen{}", std::env::consts::EXE_SUFFIX));
    assert!(
        candidate.is_file(),
        "solen CLI binary missing at {}; build it with `cargo build -p solen_cli --bin solen`",
        candidate.display()
    );
    candidate
}

fn chat_command(harness: &DaemonHarness, session: &str, message: &str) -> Command {
    let mut cmd = clean_command(&solen_cli_binary(), harness.tmp.path());
    let cfg = harness.config_path.to_string_lossy().into_owned();
    cmd.args([
        "chat",
        "--config",
        &cfg,
        "--session",
        session,
        "--message",
        message,
    ]);
    cmd
}

fn assert_reply(output: &Output, expected: &str, forbidden: &str) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.lines().last(),
        Some(expected),
        "unexpected chat stdout: {stdout}"
    );
    if !forbidden.is_empty() {
        assert!(
            !stdout.contains(forbidden),
            "chat stdout contained another session's reply: {stdout}"
        );
    }
}

async fn run_turn(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().expect("chat"))
        .await
        .expect("join")
}

#[tokio::test]
async fn rejected_chat_exits_nonzero_without_upstream_traffic() {
    let harness = start_daemon(&["allowed"], 0).await;
    let mut unknown = chat_command(&harness, "allowed", "test");
    unknown.args(["--model", "default"]);
    for (cmd, reason) in [
        (chat_command(&harness, "blocked", "denied"), "policy_denied"),
        (unknown, "unknown_model_alias"),
        (
            chat_command(&harness, "allowed", &"x".repeat(26000)),
            "context_budget_exceeded",
        ),
    ] {
        let output = run_turn(cmd).await;
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(reason),
            "{output:?}"
        );
        assert!(harness.mock.texts().is_empty());
    }
    let output = run_turn(chat_command(&harness, "allowed", "authorized")).await;
    assert_reply(&output, "echo:authorized", "denied");
    assert_eq!(harness.mock.texts(), ["authorized"]);
    let mut secondary = chat_command(&harness, "allowed", "show-model");
    secondary.args(["--model", "secondary"]);
    assert_reply(&run_turn(secondary).await, "B", "mock-1");
    assert_reply(
        &run_turn(chat_command(&harness, "allowed", "show-model")).await,
        "mock-1",
        "B",
    );
    harness.stop();
}

#[cfg(feature = "reminders")]
#[tokio::test]
async fn local_reminder_is_rejected_before_persistence_across_disconnects() {
    use solen_core::ports::ReminderStorePort;
    let mut harness = start_daemon(&["tasks"], 0).await;
    for (text, expected) in [
        ("list-reminders", "\"count\":0"),
        ("create-reminder", "local CLI cannot receive reminders"),
        ("list-reminders", "\"count\":0"),
    ] {
        let output = run_turn(chat_command(&harness, "tasks", text)).await;
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(expected),
            "{output:?}"
        );
    }
    harness.child.kill_and_wait();
    let storage = SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: harness.tmp.path().join("data"),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(MasterKey::new(MASTER_KEY).expect("key")),
            ..Default::default()
        },
    )
    .await
    .expect("reopen");
    let key = solen_core::channel::ConversationKey::parse("local:tasks").expect("key");
    assert!(
        storage
            .list_jobs_for_conversation(&key)
            .await
            .expect("list")
            .is_empty()
    );
    storage.checkpoint_and_close().await.expect("close");
    harness.stop();
}

#[tokio::test]
async fn concurrent_chat_processes_do_not_crosstalk() {
    let harness = start_daemon(&["alpha", "beta"], 600).await;
    let mut cmd_alpha = chat_command(&harness, "alpha", "alpha-msg");
    let mut cmd_beta = chat_command(&harness, "beta", "beta-msg");
    let (alpha_out, beta_out) = tokio::join!(
        tokio::task::spawn_blocking(move || cmd_alpha.output().expect("run alpha chat")),
        tokio::task::spawn_blocking(move || cmd_beta.output().expect("run beta chat")),
    );
    let alpha_out = alpha_out.expect("join alpha chat");
    let beta_out = beta_out.expect("join beta chat");
    assert_reply(&alpha_out, "echo:alpha-msg", "echo:beta-msg");
    assert_reply(&beta_out, "echo:beta-msg", "echo:alpha-msg");
    assert!(
        harness.mock.max_active() >= 2,
        "distinct sessions must overlap upstream; peak={}",
        harness.mock.max_active()
    );
    let mut texts = harness.mock.texts();
    texts.sort();
    assert_eq!(texts, vec!["alpha-msg".to_owned(), "beta-msg".to_owned()]);
    harness.stop();
}

#[tokio::test]
async fn same_session_chat_processes_are_serialized() {
    let harness = start_daemon(&["serial"], 250).await;
    let mut cmd_one = chat_command(&harness, "serial", "serial-one");
    let mut cmd_two = chat_command(&harness, "serial", "serial-two");
    let (one_out, two_out) = tokio::join!(
        tokio::task::spawn_blocking(move || cmd_one.output().expect("run serial one")),
        tokio::task::spawn_blocking(move || cmd_two.output().expect("run serial two")),
    );
    let one_out = one_out.expect("join serial one");
    let two_out = two_out.expect("join serial two");
    assert_reply(&one_out, "echo:serial-one", "echo:serial-two");
    assert_reply(&two_out, "echo:serial-two", "echo:serial-one");
    assert_eq!(
        harness.mock.max_active(),
        1,
        "same-session child processes must be serialized"
    );
    let mut texts = harness.mock.texts();
    texts.sort();
    assert_eq!(
        texts,
        vec!["serial-one".to_owned(), "serial-two".to_owned()]
    );
    harness.stop();
}

#[tokio::test]
async fn killing_chat_process_cancels_inflight_upstream_request() {
    let harness = start_daemon(&["cancel", "after"], 250).await;
    let mut child = ChildGuard::new(
        chat_command(&harness, "cancel", "slow-cancel-prompt")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cancel chat"),
    );
    let started = Instant::now();
    while harness.mock.active() != 1 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "chat request never reached mock upstream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    child
        .child
        .as_mut()
        .expect("live child")
        .kill()
        .expect("kill in-flight chat child");
    let status =
        tokio::task::spawn_blocking(move || child.child.as_mut().expect("live child").wait())
            .await
            .expect("join killed child wait")
            .expect("wait killed chat child");
    assert!(!status.success());
    let started = Instant::now();
    while harness.mock.active() != 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "server did not cancel upstream after child death; active={}",
            harness.mock.active()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(harness.mock.texts(), vec!["slow-cancel-prompt".to_owned()]);
    let mut follow_up = chat_command(&harness, "after", "after-cancel");
    let follow_up_out =
        tokio::task::spawn_blocking(move || follow_up.output().expect("run follow-up chat"))
            .await
            .expect("join follow-up chat");
    assert_reply(&follow_up_out, "echo:after-cancel", "");
    harness.stop();
}

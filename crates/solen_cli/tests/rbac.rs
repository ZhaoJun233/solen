//! End-to-end `solen rbac` online (mock loopback control plane) and `--offline` tests.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use aster_forge_utils::time::SystemClock;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::config::StorageConfig;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{AccessRule, AccessRuleRepo};
use solen_storage::{MasterKeySource, SecretCipher, SolenStorage, StorageOpenOptions};

const TOKEN: &str = "synthetic-rbac-token-10001";
const CLEAN_ENV: &[&str] = &[
    "SOLEN_CONFIG",
    "SOLEN_MASTER_KEY",
    "SOLEN_CONTROL_TOKEN",
    "SOLEN_CONTROL_TOKEN_REF",
    "SOLEN_BIND_HOST",
    "SOLEN_PORT",
    "SOLEN_DATA_DIR",
    "SOLEN_LOG_LEVEL",
    "SYNTHETIC_TEST_TOKEN",
];

fn solen(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_solen"));
    cmd.current_dir(cwd);
    for name in CLEAN_ENV {
        cmd.env_remove(name);
    }
    cmd
}

fn stdout_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_no_secret_leak(out: &Output) {
    for stream in [stdout_text(out), stderr_text(out)] {
        assert!(!stream.contains(TOKEN), "token leaked: {stream}");
    }
}

async fn open_local_storage(data_dir: &Path) -> SolenStorage {
    let vars = BTreeMap::new();
    SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: data_dir.to_path_buf(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::EnvOrKeyFile,
            env_lookup: Some(SecretCipher::map_env_lookup(vars)),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open storage")
}

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    query: BTreeMap<String, String>,
    authorization: Option<String>,
    content_type: Option<String>,
    body: Option<Value>,
}

struct MockState {
    token: String,
    rules: Mutex<Vec<Value>>,
    requests: Mutex<Vec<Recorded>>,
}

impl MockState {
    fn record(&self, recorded: Recorded) {
        self.requests.lock().expect("lock").push(recorded);
    }

    fn last_request(&self) -> Recorded {
        self.requests
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .expect("recorded request")
    }
}

fn authorized(state: &MockState, headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {}", state.token);
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected)
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error":{"code":"unauthorized","kind":"policy_denied","message":"x"}})),
    )
        .into_response()
}

async fn get_rules(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state.record(Recorded {
        method: "GET".to_owned(),
        query: query.clone(),
        authorization: auth,
        content_type: None,
        body: None,
    });
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    let rules = state.rules.lock().expect("lock").clone();
    let items: Vec<Value> = match query.get("scope_key") {
        Some(scope) => rules
            .into_iter()
            .filter(|rule| rule.get("scope_key").and_then(Value::as_str) == Some(scope.as_str()))
            .collect(),
        None => rules,
    };
    (StatusCode::OK, Json(json!({"items": items}))).into_response()
}

async fn put_rule(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state.record(Recorded {
        method: "PUT".to_owned(),
        query: BTreeMap::new(),
        authorization: auth,
        content_type,
        body: Some(body.clone()),
    });
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    let scope = body
        .get("scope_key")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if scope == "official:denied" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":{"code":"official_domain_forbidden","kind":"policy_denied","message":"x"}})),
        )
            .into_response();
    }
    let principal = body
        .get("principal_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut stored = body;
    if let Some(object) = stored.as_object_mut() {
        object.insert("updated_unix".to_owned(), json!(100));
    }
    let mut rules = state.rules.lock().expect("lock");
    rules.retain(|rule| {
        !(rule.get("scope_key").and_then(Value::as_str) == Some(scope.as_str())
            && rule.get("principal_id").and_then(Value::as_str) == Some(principal.as_str()))
    });
    rules.push(stored);
    (StatusCode::OK, Json(json!({"stored": true}))).into_response()
}

async fn delete_rule(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state.record(Recorded {
        method: "DELETE".to_owned(),
        query: query.clone(),
        authorization: auth,
        content_type: None,
        body: None,
    });
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    let scope = query.get("scope_key").cloned().unwrap_or_default();
    let principal = query.get("principal_id").cloned().unwrap_or_default();
    let mut rules = state.rules.lock().expect("lock");
    let before = rules.len();
    rules.retain(|rule| {
        !(rule.get("scope_key").and_then(Value::as_str) == Some(scope.as_str())
            && rule.get("principal_id").and_then(Value::as_str) == Some(principal.as_str()))
    });
    if rules.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(
                json!({"error":{"code":"access_rule_not_found","kind":"permanent","message":"x"}}),
            ),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({"deleted": true}))).into_response()
}

async fn start_mock(state: Arc<MockState>) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/api/v1/access-rules",
            get(get_rules).put(put_rule).delete(delete_rule),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("mock serve");
    });
    (format!("http://{addr}"), handle)
}

fn seeded_state() -> Arc<MockState> {
    Arc::new(MockState {
        token: TOKEN.to_owned(),
        rules: Mutex::new(vec![
            json!({
                "scope_key": "group:sensitive-scope",
                "principal_id": "sensitive-principal",
                "role": "member",
                "direct_allowlisted": false,
                "allowed_tools": ["fetch_doc"],
                "updated_unix": 111,
            }),
            json!({
                "scope_key": "dm:sensitive-dm",
                "principal_id": "*",
                "role": "admin",
                "direct_allowlisted": false,
                "allowed_tools": [],
                "updated_unix": 222,
            }),
        ]),
        requests: Mutex::new(Vec::new()),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "single online contract walkthrough across all four actions"
)]
async fn rbac_online_list_set_block_delete_follow_control_contract_and_mask() {
    let state = seeded_state();
    let (base, server) = start_mock(Arc::clone(&state)).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();

    // Default list masks sensitive scope keys and principal identifiers.
    let list_default = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args(["rbac", "--url", &base, "list"])
        .output()
        .expect("list default");
    assert!(
        list_default.status.success(),
        "list failed: {}",
        stderr_text(&list_default)
    );
    assert_no_secret_leak(&list_default);
    let rendered = stdout_text(&list_default);
    assert!(rendered.contains("<redacted"), "{rendered}");
    assert!(rendered.contains("role=member"), "{rendered}");
    assert!(!rendered.contains("sensitive-scope"), "{rendered}");
    assert!(!rendered.contains("sensitive-principal"), "{rendered}");
    assert!(!rendered.contains("sensitive-dm"), "{rendered}");
    let recorded = state.last_request();
    assert_eq!(recorded.method, "GET");
    assert!(recorded.query.is_empty());
    assert_eq!(
        recorded.authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str())
    );

    // Explicit --show-raw exposes raw identifiers.
    let raw_list = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args(["rbac", "--url", &base, "list", "--show-raw"])
        .output()
        .expect("list raw");
    assert!(raw_list.status.success());
    let raw_rendered = stdout_text(&raw_list);
    assert!(
        raw_rendered.contains("group:sensitive-scope"),
        "{raw_rendered}"
    );
    assert!(
        raw_rendered.contains("sensitive-principal"),
        "{raw_rendered}"
    );

    // JSON list is masked by default too.
    let json_list = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args(["rbac", "--url", &base, "list", "--format", "json"])
        .output()
        .expect("list json");
    assert!(json_list.status.success());
    assert_no_secret_leak(&json_list);
    let parsed: Value = serde_json::from_slice(&json_list.stdout).expect("list json body");
    let items = parsed
        .get("items")
        .and_then(Value::as_array)
        .expect("items");
    assert_eq!(items.len(), 2);
    let first_scope = items
        .first()
        .expect("first")
        .get("scope_key")
        .and_then(Value::as_str)
        .expect("scope");
    assert!(first_scope.starts_with("<redacted"), "{first_scope}");
    assert!(!stdout_text(&json_list).contains("sensitive"));

    // Filtered list sends the decoded scope query parameter.
    let filtered = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "--url",
            &base,
            "list",
            "--scope-key",
            "group:sensitive-scope",
            "--show-raw",
            "--format",
            "json",
        ])
        .output()
        .expect("list filtered");
    assert!(filtered.status.success());
    let filtered_json: Value = serde_json::from_slice(&filtered.stdout).expect("filtered json");
    let filtered_items = filtered_json
        .get("items")
        .and_then(Value::as_array)
        .expect("items");
    assert_eq!(filtered_items.len(), 1);
    assert_eq!(
        filtered_items.first().expect("first").get("scope_key"),
        Some(&Value::from("group:sensitive-scope"))
    );
    assert_eq!(
        state
            .last_request()
            .query
            .get("scope_key")
            .map(String::as_str),
        Some("group:sensitive-scope")
    );

    // Set sends a complete rule payload (no server-owned updated_unix).
    let set = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "set",
            "--url",
            &base,
            "--scope-key",
            "group:new-scope",
            "--principal-id",
            "new-principal",
            "--role",
            "admin",
            "--direct-allowlisted",
            "--tool",
            "fetch_doc",
            "--tool",
            "memory_write",
            "--format",
            "json",
        ])
        .output()
        .expect("rbac set");
    assert!(set.status.success(), "set failed: {}", stderr_text(&set));
    assert_no_secret_leak(&set);
    let set_receipt: Value = serde_json::from_slice(&set.stdout).expect("set json");
    assert_eq!(set_receipt.get("action"), Some(&Value::from("set")));
    assert_eq!(set_receipt.get("role"), Some(&Value::from("admin")));
    assert_eq!(
        set_receipt.get("direct_allowlisted"),
        Some(&Value::from(true))
    );
    assert!(!stdout_text(&set).contains("group:new-scope"));
    assert!(!stdout_text(&set).contains("new-principal"));
    let put = state.last_request();
    assert_eq!(put.method, "PUT");
    assert_eq!(
        put.authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert!(
        put.content_type
            .as_deref()
            .is_some_and(|value| value.starts_with("application/json")),
        "{:?}",
        put.content_type
    );
    let body = put.body.expect("put body");
    let body_object = body.as_object().expect("json object");
    let body_keys: BTreeSet<&str> = body_object.keys().map(String::as_str).collect();
    let expected_keys: BTreeSet<&str> = [
        "scope_key",
        "principal_id",
        "role",
        "direct_allowlisted",
        "allowed_tools",
    ]
    .into_iter()
    .collect();
    assert_eq!(body_keys, expected_keys);
    assert_eq!(body.get("scope_key"), Some(&Value::from("group:new-scope")));
    assert_eq!(
        body.get("principal_id"),
        Some(&Value::from("new-principal"))
    );
    assert_eq!(body.get("role"), Some(&Value::from("admin")));
    assert_eq!(body.get("direct_allowlisted"), Some(&Value::from(true)));
    assert_eq!(
        body.get("allowed_tools"),
        Some(&json!(["fetch_doc", "memory_write"]))
    );

    // Block writes a minimal blocked rule.
    let block = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "block",
            "--url",
            &base,
            "--scope-key",
            "group:new-scope",
            "--principal-id",
            "new-principal",
        ])
        .output()
        .expect("rbac block");
    assert!(
        block.status.success(),
        "block failed: {}",
        stderr_text(&block)
    );
    assert_no_secret_leak(&block);
    assert!(!stdout_text(&block).contains("new-principal"));
    let block_put = state.last_request();
    let block_body = block_put.body.expect("block body");
    assert_eq!(block_body.get("role"), Some(&Value::from("blocked")));
    assert_eq!(
        block_body.get("direct_allowlisted"),
        Some(&Value::from(false))
    );
    assert_eq!(block_body.get("allowed_tools"), Some(&json!([])));

    // Delete uses encoded query parameters and removes the rule.
    let delete = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "--url",
            &base,
            "delete",
            "--scope-key",
            "group:new-scope",
            "--principal-id",
            "new-principal",
            "--format",
            "json",
        ])
        .output()
        .expect("rbac delete");
    assert!(
        delete.status.success(),
        "delete failed: {}",
        stderr_text(&delete)
    );
    assert_no_secret_leak(&delete);
    let delete_receipt: Value = serde_json::from_slice(&delete.stdout).expect("delete json");
    assert_eq!(delete_receipt.get("action"), Some(&Value::from("delete")));
    assert_eq!(delete_receipt.get("ok"), Some(&Value::from(true)));
    let delete_request = state.last_request();
    assert_eq!(delete_request.method, "DELETE");
    assert_eq!(
        delete_request.query.get("scope_key").map(String::as_str),
        Some("group:new-scope")
    );
    assert_eq!(
        delete_request.query.get("principal_id").map(String::as_str),
        Some("new-principal")
    );
    let after_delete = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "--url",
            &base,
            "list",
            "--show-raw",
            "--format",
            "json",
        ])
        .output()
        .expect("list after delete");
    assert!(after_delete.status.success());
    let after_json: Value = serde_json::from_slice(&after_delete.stdout).expect("after json");
    let after_items = after_json
        .get("items")
        .and_then(Value::as_array)
        .expect("items");
    assert!(
        after_items
            .iter()
            .all(|item| item.get("scope_key") != Some(&Value::from("group:new-scope")))
    );

    // Deleting a missing rule fails explicitly.
    let missing = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "--url",
            &base,
            "delete",
            "--scope-key",
            "group:new-scope",
            "--principal-id",
            "new-principal",
        ])
        .output()
        .expect("delete missing");
    assert!(!missing.status.success());
    assert!(stderr_text(&missing).contains("access rule not found"));

    // Remote policy errors surface the server error code and never the token.
    let denied = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args([
            "rbac",
            "--url",
            &base,
            "set",
            "--scope-key",
            "official:denied",
            "--principal-id",
            "10001",
            "--role",
            "member",
            "--tool",
            "fetch_doc",
        ])
        .output()
        .expect("denied set");
    assert!(!denied.status.success());
    assert_no_secret_leak(&denied);
    assert!(stderr_text(&denied).contains("official_domain_forbidden"));

    // Custom token environment variable name is honored.
    let custom_env = solen(cwd)
        .env("SYNTHETIC_TEST_TOKEN", TOKEN)
        .args([
            "rbac",
            "--url",
            &base,
            "list",
            "--token-env",
            "SYNTHETIC_TEST_TOKEN",
        ])
        .output()
        .expect("custom token env");
    assert!(
        custom_env.status.success(),
        "custom token env failed: {}",
        stderr_text(&custom_env)
    );
    assert_eq!(
        state.last_request().authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str())
    );

    // Missing token and invalid/conflicting URL options fail before contacting the server.
    let no_token = solen(cwd)
        .args(["rbac", "--url", &base, "list"])
        .output()
        .expect("no token list");
    assert!(!no_token.status.success());
    assert!(stderr_text(&no_token).contains("SOLEN_CONTROL_TOKEN"));
    let bad_url = solen(cwd)
        .env("SOLEN_CONTROL_TOKEN", TOKEN)
        .args(["rbac", "--url", "file:///tmp", "list"])
        .output()
        .expect("bad url");
    assert!(!bad_url.status.success());
    assert!(stderr_text(&bad_url).contains("base URL"));
    let conflict = solen(cwd)
        .args(["rbac", "list", "--offline", "--url", &base])
        .output()
        .expect("conflict");
    assert!(!conflict.status.success());

    server.abort();
}

fn init_offline_fixture(tmp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let out = solen(tmp.path())
        .args([
            "init",
            "--config",
            cfg.display().to_string().as_str(),
            "--data-dir",
            data.display().to_string().as_str(),
            "--owner",
            "owner-40001",
            "--non-interactive",
        ])
        .output()
        .expect("init fixture");
    assert!(out.status.success(), "{}", stderr_text(&out));
    (cfg, data)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "single offline lifecycle walkthrough covering policy, lock, and persistence"
)]
async fn rbac_offline_writes_directly_locks_exclusively_and_fails_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_offline_fixture(&tmp);
    let cfg_arg = cfg.display().to_string();

    let list = solen(tmp.path())
        .args([
            "rbac",
            "list",
            "--offline",
            "--config",
            &cfg_arg,
            "--format",
            "json",
        ])
        .output()
        .expect("offline list");
    assert!(list.status.success(), "{}", stderr_text(&list));
    let parsed: Value = serde_json::from_slice(&list.stdout).expect("list json");
    let items = parsed
        .get("items")
        .and_then(Value::as_array)
        .expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(
        items.first().expect("first").get("role"),
        Some(&Value::from("owner"))
    );
    assert!(!stdout_text(&list).contains("owner-40001"));

    let raw_list = solen(tmp.path())
        .args([
            "rbac",
            "list",
            "--offline",
            "--config",
            &cfg_arg,
            "--show-raw",
            "--format",
            "json",
        ])
        .output()
        .expect("offline raw list");
    assert!(raw_list.status.success());
    let raw_json: Value = serde_json::from_slice(&raw_list.stdout).expect("raw json");
    let raw_items = raw_json
        .get("items")
        .and_then(Value::as_array)
        .expect("items");
    assert_eq!(raw_items.len(), 1);
    assert_eq!(
        raw_items.first().expect("first").get("scope_key"),
        Some(&Value::from("*"))
    );
    assert_eq!(
        raw_items.first().expect("first").get("principal_id"),
        Some(&Value::from("owner-40001"))
    );

    // Offline official-scope rules with tools cannot be verified without the dynamic registry.
    let rejected = solen(tmp.path())
        .args([
            "rbac",
            "set",
            "--offline",
            "--config",
            &cfg_arg,
            "--scope-key",
            "official:group:10001",
            "--principal-id",
            "10001",
            "--role",
            "member",
            "--tool",
            "fetch_doc",
        ])
        .output()
        .expect("official offline rejected");
    assert!(!rejected.status.success());
    let rejected_err = stderr_text(&rejected);
    assert!(rejected_err.contains("official"), "{rejected_err}");
    assert!(
        rejected_err.contains("dynamic tool registry"),
        "{rejected_err}"
    );
    let storage = open_local_storage(&data).await;
    assert_eq!(storage.list_rules().await.expect("rules").len(), 1);
    storage.checkpoint_and_close().await.expect("close");

    // Official scope without tools passes static validation.
    let official_empty = solen(tmp.path())
        .args([
            "rbac",
            "set",
            "--offline",
            "--config",
            &cfg_arg,
            "--scope-key",
            "official:group:10001",
            "--principal-id",
            "10001",
            "--role",
            "member",
        ])
        .output()
        .expect("official empty tools");
    assert!(
        official_empty.status.success(),
        "{}",
        stderr_text(&official_empty)
    );

    let set = solen(tmp.path())
        .args([
            "rbac",
            "set",
            "--offline",
            "--config",
            &cfg_arg,
            "--scope-key",
            "group:10001",
            "--principal-id",
            "10001",
            "--role",
            "member",
            "--tool",
            "fetch_doc",
        ])
        .output()
        .expect("offline set");
    assert!(set.status.success(), "{}", stderr_text(&set));
    assert!(!stdout_text(&set).contains("group:10001"));
    assert!(!stdout_text(&set).contains("10001"));

    let block = solen(tmp.path())
        .args([
            "rbac",
            "block",
            "--offline",
            "--config",
            &cfg_arg,
            "--scope-key",
            "group:10001",
            "--principal-id",
            "10002",
        ])
        .output()
        .expect("offline block");
    assert!(block.status.success(), "{}", stderr_text(&block));
    assert!(!stdout_text(&block).contains("10002"));

    let storage = open_local_storage(&data).await;
    let group = ConversationKey::parse("group:10001").expect("group key");
    let member = storage
        .resolve_access(&group, "10001")
        .await
        .expect("resolve")
        .expect("member rule");
    assert_eq!(member.role, PrincipalRole::Member);
    assert_eq!(member.allowed_tools, vec!["fetch_doc".to_owned()]);
    assert!(member.updated_unix > 0);
    let blocked = storage
        .resolve_access(&group, "10002")
        .await
        .expect("resolve")
        .expect("blocked rule");
    assert_eq!(blocked.role, PrincipalRole::Blocked);

    // Both async and sync access revisions advance after a committed rule mutation.
    let rev_before = storage.access_revision().await.expect("rev before");
    let sync_before = storage.sync_access_revision().expect("sync before");
    storage
        .upsert_rule(&AccessRule {
            scope_key: "dm:10001".to_owned(),
            principal_id: "10003".to_owned(),
            role: PrincipalRole::Member,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 9,
        })
        .await
        .expect("direct upsert");
    let rev_after = storage.access_revision().await.expect("rev after");
    let sync_after = storage.sync_access_revision().expect("sync after");
    assert_ne!(rev_before, rev_after);
    assert_ne!(sync_before, sync_after);
    storage.checkpoint_and_close().await.expect("close");

    // Restart re-read observes the persisted rule written through the offline CLI path.
    let reopened = open_local_storage(&data).await;
    let rules = reopened.list_rules().await.expect("reopen rules");
    assert!(
        rules
            .iter()
            .any(|rule| rule.scope_key == "dm:10001" && rule.principal_id == "10003")
    );
    let dm = ConversationKey::parse("dm:10001").expect("dm key");
    let dm_rule = reopened
        .resolve_access(&dm, "10003")
        .await
        .expect("resolve dm")
        .expect("dm rule");
    assert_eq!(dm_rule.role, PrincipalRole::Member);
    reopened.checkpoint_and_close().await.expect("close reopen");

    // Delete existing rule, then refuse deleting it again.
    let delete = solen(tmp.path())
        .args([
            "rbac",
            "delete",
            "--offline",
            "--config",
            &cfg_arg,
            "--scope-key",
            "group:10001",
            "--principal-id",
            "10001",
        ])
        .output()
        .expect("offline delete");
    assert!(delete.status.success(), "{}", stderr_text(&delete));
    let delete_missing = solen(tmp.path())
        .args([
            "rbac",
            "delete",
            "--offline",
            "--config",
            &cfg_arg,
            "--scope-key",
            "group:10001",
            "--principal-id",
            "10001",
        ])
        .output()
        .expect("offline delete missing");
    assert!(!delete_missing.status.success());
    assert!(stderr_text(&delete_missing).contains("access rule not found"));

    // Holding the storage lock blocks another offline CLI process explicitly.
    let holding = open_local_storage(&data).await;
    let contended = solen(tmp.path())
        .args(["rbac", "list", "--offline", "--config", &cfg_arg])
        .output()
        .expect("offline contended");
    assert!(!contended.status.success());
    let contended_err = stderr_text(&contended);
    assert!(
        contended_err.contains("locked"),
        "unexpected lock error: {contended_err}"
    );
    holding.checkpoint_and_close().await.expect("close holding");

    // Missing master.key refuses to silently generate a replacement key.
    let no_key_data = tmp.path().join("no-key-data");
    std::fs::create_dir_all(&no_key_data).expect("mkdir");
    std::fs::copy(data.join("solen.db"), no_key_data.join("solen.db")).expect("copy db");
    let no_key_cfg = tmp.path().join("no-key.toml");
    let no_key_toml = format!(
        "[server]\nbind_host = \"127.0.0.1\"\nport = 19457\n\n[storage]\ndata_dir = \"{}\"\n",
        no_key_data.display().to_string().replace('\\', "/")
    );
    std::fs::write(&no_key_cfg, no_key_toml).expect("write no-key config");
    let no_key = solen(tmp.path())
        .args([
            "rbac",
            "list",
            "--offline",
            "--config",
            no_key_cfg.display().to_string().as_str(),
        ])
        .output()
        .expect("offline missing key");
    assert!(!no_key.status.success());
    let no_key_err = stderr_text(&no_key);
    assert!(
        no_key_err.contains("master.key"),
        "unexpected missing key error: {no_key_err}"
    );
    assert!(!no_key_data.join("master.key").exists());

    // Missing database refuses without creating directories or files.
    let missing_data = tmp.path().join("missing-data");
    let missing_cfg = tmp.path().join("missing-db.toml");
    let missing_toml = format!(
        "[server]\nbind_host = \"127.0.0.1\"\nport = 19458\n\n[storage]\ndata_dir = \"{}\"\n",
        missing_data.display().to_string().replace('\\', "/")
    );
    std::fs::write(&missing_cfg, missing_toml).expect("write missing config");
    let missing = solen(tmp.path())
        .args([
            "rbac",
            "list",
            "--offline",
            "--config",
            missing_cfg.display().to_string().as_str(),
        ])
        .output()
        .expect("offline missing db");
    assert!(!missing.status.success());
    assert!(stderr_text(&missing).contains("not initialized"));
    assert!(!missing_data.exists());
}

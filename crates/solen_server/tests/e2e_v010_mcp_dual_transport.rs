//! T1 MCP dual-transport E2E through the `solen_server` assembly boundary.
//!
//! - stdio lifecycle (runs in both default and `--no-default-features` variants): real child script,
//!   startup discovery, tool invocation, hot reload replacement, timeout -> `SolenError::Timeout`,
//!   and process-tree cleanup.
//! - HTTP + stdio dual transport (runs in both default and `--no-default-features` variants):
//!   origin-routed in-memory HTTP transport through `solen_server` assembly and the control-plane
//!   `POST /api/v1/tools/reload-mcp` hot reload, live read-only health probes, plus real
//!   production-path SSRF rejection for loopback/private/IMDS MCP HTTP endpoints.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::config::{
    BuiltinToolsConfig, FetchDocToolConfig, McpServerConfig, McpTransportConfig,
    MemoryWriteToolConfig, RemindersConfig, SolenConfig, ToolsConfig, WebSearchToolConfig,
};
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::{
    ChatVisibility, DirectAllowlist, PrincipalRole, ToolGrant, ToolMutability,
};
use solen_core::ports::{
    MAX_TOOL_OUTPUT_BYTES, ToolAuthorizationContext, ToolCallContext, ToolName, ToolRegistryPort,
};
use solen_plugins::{BuiltinToolDeps, SsrfSafeHttpClient, ToolRegistry, build_tool_registry};
use solen_server::prepare_server_with_config_path;
use solen_storage::{MasterKeySource, SecretCipher, StorageOpenOptions};
use tempfile::TempDir;

const CONTROL_TOKEN: &str = "synthetic-t1-control-10001";
const MASTER_KEY: &str = "synthetic-t1-master-key-10001-abcdef0123456789";

const STDIO_SCRIPT: &str = r#"import json, os, subprocess, sys, time

variant = "alpha"
if "--variant" in sys.argv:
    idx = sys.argv.index("--variant")
    if idx + 1 < len(sys.argv):
        variant = sys.argv[idx + 1]

pid_env = os.environ.get("SOLEN_T1_PID_FILE")
if pid_env:
    with open(pid_env, "a", encoding="utf-8") as fh:
        fh.write(f"{os.getpid()}\n")

def tool_names():
    names = ["stdio.echo", "stdio.hang"]
    if variant in ("alpha", "beta"):
        names.append("stdio." + variant)
    return names

while True:
    line = sys.stdin.readline()
    if not line:
        break
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method", "")
    if rid is None:
        continue
    if variant == method:
        time.sleep(60)
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-03-26"}}
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {"name": name, "description": "Synthetic " + name, "inputSchema": {"type": "object"}}
                    for name in tool_names()
                ]
            },
        }
    elif method == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        if name == "stdio.echo":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "echo:" + str(args.get("value", ""))}]}}
        elif name == "stdio.hang":
            pid_file = args["pid_file"]
            gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            with open(pid_file, "w", encoding="utf-8") as fh:
                fh.write(f"{os.getpid()},{gc.pid}")
            time.sleep(60)
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "done"}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "variant:" + name}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
    if method == "tools/list" and pid_env:
        with open(pid_env + '.ready', 'w', encoding='utf-8') as fh:
            fh.write(str(os.getpid()))
"#;

fn python_executable() -> String {
    for candidate in ["python3", "python"] {
        if let Ok(out) = std::process::Command::new(candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            && out.status.success()
        {
            let resolved = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !resolved.is_empty() {
                return resolved;
            }
        }
    }
    "python".to_owned()
}

fn base_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in [
        "PATH",
        "Path",
        "SYSTEMROOT",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
    ] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_owned(), val);
        }
    }
    env
}

fn storage_options(token: Option<&str>) -> StorageOpenOptions {
    let mut vars = BTreeMap::new();
    if let Some(token) = token {
        vars.insert("SOLEN_CONTROL_TOKEN".to_owned(), token.to_owned());
    }
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(MasterKey::new(MASTER_KEY).expect("master key")),
        env_lookup: Some(SecretCipher::map_env_lookup(vars)),
        ..StorageOpenOptions::default()
    }
}

fn tools_config(
    servers: Vec<McpServerConfig>,
    default_timeout_ms: u64,
    max_timeout_ms: u64,
) -> ToolsConfig {
    let builtin = BuiltinToolsConfig {
        websearch: WebSearchToolConfig {
            enabled: false,
            ..WebSearchToolConfig::default()
        },
        fetch_doc: FetchDocToolConfig {
            enabled: false,
            ..FetchDocToolConfig::default()
        },
        memory_write: MemoryWriteToolConfig {
            enabled: false,
            ..MemoryWriteToolConfig::default()
        },
    };
    let reminders = RemindersConfig {
        enabled: false,
        ..RemindersConfig::default()
    };
    ToolsConfig {
        default_timeout_ms,
        max_timeout_ms,
        builtin,
        reminders,
        mcp_servers: servers,
        ..ToolsConfig::default()
    }
}

fn stdio_server_config(
    id: &str,
    python: &str,
    script: &Path,
    variant: &str,
    timeout_ms: u64,
    allowed: &[&str],
    pid_env_file: &Path,
) -> McpServerConfig {
    let mut env_allowlist = base_env();
    env_allowlist.insert(
        "SOLEN_T1_PID_FILE".to_owned(),
        pid_env_file.to_string_lossy().into_owned(),
    );
    McpServerConfig {
        id: id.to_owned(),
        enabled: true,
        transport: McpTransportConfig::Stdio {
            command: python.to_owned(),
            args: vec![
                "-u".to_owned(),
                script.to_string_lossy().into_owned(),
                "--variant".to_owned(),
                variant.to_owned(),
            ],
            env_allowlist,
            env_secret_refs: BTreeMap::new(),
            timeout_ms: Some(timeout_ms),
            max_frame_bytes: Some(64 * 1024),
        },
        allowed_tools: allowed
            .iter()
            .map(|name| ToolName::parse(name).expect("tool name"))
            .collect(),
        read_only_tools: allowed
            .iter()
            .map(|name| ToolName::parse(name).expect("tool name"))
            .collect(),
    }
}

fn toml_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn write_mcp_config_file(path: &Path, servers: &[&McpServerConfig]) {
    let mut content = String::from(
        "[tools]\n\
         default_timeout_ms = 15000\n\
         max_timeout_ms = 60000\n\
         [tools.builtin.websearch]\n\
         enabled = false\n\
         [tools.builtin.fetch_doc]\n\
         enabled = false\n\
         [tools.builtin.memory_write]\n\
         enabled = false\n\
         [tools.reminders]\n\
         enabled = false\n",
    );
    for server in servers {
        let allowed = server
            .allowed_tools
            .iter()
            .map(|name| toml_string(name.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            content,
            "[[tools.mcp_servers]]\nid = {id}\nenabled = true\nallowed_tools = [{allowed}]\nread_only_tools = [{allowed}]",
            id = toml_string(&server.id),
        )
        .expect("write mcp server header");
        match &server.transport {
            McpTransportConfig::Stdio {
                command,
                args,
                env_allowlist,
                timeout_ms,
                max_frame_bytes,
                ..
            } => {
                let args_toml = args
                    .iter()
                    .map(|arg| toml_string(arg))
                    .collect::<Vec<_>>()
                    .join(", ");
                let mut env_toml = String::new();
                for (key, value) in env_allowlist {
                    writeln!(env_toml, "{} = {}", toml_string(key), toml_string(value))
                        .expect("write env toml");
                }
                writeln!(
                    content,
                    "[tools.mcp_servers.transport]\nkind = \"stdio\"\ncommand = {command}\nargs = [{args_toml}]\ntimeout_ms = {timeout_ms}\nmax_frame_bytes = {max_frame_bytes}\n[tools.mcp_servers.transport.env_allowlist]\n{env_toml}",
                    command = toml_string(command),
                    timeout_ms = timeout_ms.unwrap_or(15_000),
                    max_frame_bytes = max_frame_bytes.unwrap_or(64 * 1024),
                )
                .expect("write stdio transport");
            }
            McpTransportConfig::StreamableHttp {
                url, timeout_ms, ..
            } => {
                writeln!(
                    content,
                    "[tools.mcp_servers.transport]\nkind = \"streamable_http\"\nurl = {url}\ntimeout_ms = {timeout_ms}",
                    url = toml_string(url),
                    timeout_ms = timeout_ms.unwrap_or(15_000),
                )
                .expect("write http transport");
            }
        }
    }
    std::fs::write(path, content).expect("write mcp config file");
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .is_ok_and(|out| out.status.success())
    }
    #[cfg(windows)]
    {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains(&pid.to_string()))
    }
}

async fn wait_for_pids_in_file(path: &Path, expected: usize) -> Vec<u32> {
    for _ in 0..80 {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let pids: Vec<u32> = raw
                .lines()
                .filter_map(|line| line.trim().parse::<u32>().ok())
                .collect();
            if pids.len() >= expected {
                return pids;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {expected} child pid(s)");
}

async fn wait_for_pid_pair(path: &Path) -> (u32, u32) {
    for _ in 0..80 {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let mut parts = raw.trim().split(',');
            if let (Some(child), Some(grandchild)) = (parts.next(), parts.next())
                && let (Ok(child_pid), Ok(gc_pid)) =
                    (child.parse::<u32>(), grandchild.parse::<u32>())
            {
                return (child_pid, gc_pid);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for child,grandchild pid pair");
}

async fn assert_pid_dead(pid: u32, label: &str) {
    let mut alive = is_pid_alive(pid);
    for _ in 0..25 {
        if !alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        alive = is_pid_alive(pid);
    }
    assert!(!alive, "{label} process {pid} survived (orphan leak)");
}

fn tool_ctx(snapshot_version: u64, expected_mutability: ToolMutability) -> ToolCallContext {
    ToolCallContext {
        authorization: Some(ToolAuthorizationContext {
            snapshot_version,
            chat_visibility: ChatVisibility::Group,
            direct_allowlist: DirectAllowlist::NotAllowlisted,
            tool_grant: ToolGrant::ExplicitlyAllowed,
            expected_mutability,
        }),
        conversation_key: ConversationKey::parse("local:t1-mcp-e2e").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    }
}

fn tool_names(registry: &ToolRegistry) -> Vec<String> {
    let key = ConversationKey::parse("local:t1-mcp-e2e").expect("key");
    let (_, specs) = registry.list_for_scope_versioned(&key, PrincipalRole::Owner);
    specs
        .iter()
        .map(|spec| spec.name.as_str().to_owned())
        .collect()
}

fn snapshot_for(registry: &ToolRegistry, tool_name: &str) -> (u64, ToolMutability) {
    let key = ConversationKey::parse("local:t1-mcp-e2e").expect("key");
    let (version, _specs) = registry.list_for_scope_versioned(&key, PrincipalRole::Owner);
    let mutability = registry
        .lookup_tool_mutability(tool_name)
        .expect("tool mutability");
    (version, mutability)
}

fn assert_tool_set(registry: &ToolRegistry, present: &[&str], absent: &[&str]) {
    let names = tool_names(registry);
    for name in present {
        assert!(names.iter().any(|item| item == name), "missing tool {name}");
    }
    for name in absent {
        assert!(
            !names.iter().any(|item| item == name),
            "unexpected tool {name}"
        );
    }
}

async fn invoke_registry_tool(registry: &ToolRegistry, name: &str, args: Value) -> String {
    let (version, mutability) = snapshot_for(registry, name);
    registry
        .invoke(&tool_ctx(version, mutability), name, args)
        .await
        .unwrap_or_else(|err| panic!("call {name} failed: {err:?}"))
        .content
}

async fn request_reload(base: &str, client: &reqwest::Client) -> Value {
    let response = client
        .post(format!("{base}/tools/reload-mcp"))
        .bearer_auth(CONTROL_TOKEN)
        .json(&json!({}))
        .send()
        .await
        .expect("reload request");
    assert_eq!(response.status(), 200);
    response.json().await.expect("reload json")
}

#[tokio::test]
async fn stdio_mcp_server_assembly_lifecycle_discovery_reload_and_cleanup() {
    let tmp = TempDir::new().expect("tempdir");
    let script = tmp.path().join("t1_stdio_mcp.py");
    std::fs::write(&script, STDIO_SCRIPT).expect("write stdio script");
    let python = python_executable();
    let pid_file = tmp.path().join("lifecycle_pids.txt");
    let config_path = tmp.path().join("config.toml");

    let alpha = stdio_server_config(
        "stdio_alpha",
        &python,
        &script,
        "alpha",
        5_000,
        &["stdio.alpha", "stdio.echo"],
        &pid_file,
    );
    write_mcp_config_file(&config_path, &[&alpha]);

    let mut config = SolenConfig::default();
    config.storage.data_dir = tmp.path().join("data");
    config.server.port = 0;
    config.tools = tools_config(vec![alpha], 15_000, 60_000);

    let server = prepare_server_with_config_path(
        &config,
        Arc::new(SystemClock),
        storage_options(Some(CONTROL_TOKEN)),
        Some(&config_path),
    )
    .await
    .expect("prepare server with stdio MCP");
    let registry = server.tool_registry().clone();
    assert_eq!(registry.mcp_provider_count(), 1);
    assert_tool_set(&registry, &["stdio.alpha", "stdio.echo"], &["stdio.beta"]);
    let (version, mutability) = snapshot_for(&registry, "stdio.echo");
    assert_eq!(mutability, ToolMutability::ReadOnly);
    assert_eq!(
        invoke_registry_tool(&registry, "stdio.echo", json!({"value": "solend"})).await,
        "echo:solend"
    );
    let first_pids = wait_for_pids_in_file(&pid_file, 1).await;
    let first_pid = first_pids.first().copied().expect("first child pid");
    assert!(is_pid_alive(first_pid), "active stdio child must be alive");

    let base = format!("http://{}/api/v1", server.local_addr());
    let shutdown = server.shutdown_token();
    let server_task = tokio::spawn(server.run());

    let beta = stdio_server_config(
        "stdio_beta",
        &python,
        &script,
        "beta",
        5_000,
        &["stdio.beta", "stdio.echo"],
        &pid_file,
    );
    write_mcp_config_file(&config_path, &[&beta]);
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let reload_body = request_reload(&base, &client).await;
    assert_eq!(reload_body.get("reloaded"), Some(&json!(true)));
    assert_eq!(reload_body.get("mcp_servers_active"), Some(&json!(1)));

    assert_tool_set(&registry, &["stdio.beta", "stdio.echo"], &["stdio.alpha"]);
    assert_eq!(registry.mcp_provider_count(), 1);
    assert_pid_dead(first_pid, "retired stdio child").await;
    let pids_after_reload = wait_for_pids_in_file(&pid_file, 2).await;
    let second_pid = pids_after_reload
        .get(1)
        .copied()
        .expect("reloaded child pid");
    assert_ne!(first_pid, second_pid);

    let (new_version, _) = snapshot_for(&registry, "stdio.beta");
    assert!(new_version > version);
    assert_eq!(
        invoke_registry_tool(&registry, "stdio.beta", json!({})).await,
        "variant:stdio.beta"
    );

    shutdown.cancel();
    let run_result = tokio::time::timeout(Duration::from_secs(8), server_task)
        .await
        .expect("shutdown within 8s")
        .expect("join server task");
    assert!(run_result.is_ok(), "clean shutdown failed: {run_result:?}");
    assert_pid_dead(second_pid, "active stdio child after shutdown").await;
}

#[tokio::test]
async fn stdio_mcp_timeout_maps_to_solen_timeout_and_kills_process_tree() {
    let tmp = TempDir::new().expect("tempdir");
    let script = tmp.path().join("t1_stdio_mcp.py");
    std::fs::write(&script, STDIO_SCRIPT).expect("write stdio script");
    let python = python_executable();
    let lifecycle_pids = tmp.path().join("timeout_lifecycle_pids.txt");
    let hang_pids = tmp.path().join("hang_pids.txt");

    let hang = stdio_server_config(
        "stdio_hang",
        &python,
        &script,
        "hang",
        10_000,
        &["stdio.hang", "stdio.echo"],
        &lifecycle_pids,
    );
    let tools = tools_config(vec![hang], 2_000, 2_000);
    let registry = build_tool_registry(
        &tools,
        BuiltinToolDeps {
            http: SsrfSafeHttpClient::new(),
            secret_store: None,
            memory_repo: None,
            #[cfg(feature = "reminders")]
            reminder_store: None,
            time_source: Arc::new(SystemClock),
        },
    )
    .await
    .expect("build tool registry with stdio MCP");
    let initial_pids = wait_for_pids_in_file(&lifecycle_pids, 1).await;
    let initial_pid = initial_pids.first().copied().expect("initial child pid");

    let (version, mutability) = snapshot_for(&registry, "stdio.hang");
    assert_eq!(mutability, ToolMutability::ReadOnly);
    let ready = lifecycle_pids.with_extension("txt.ready");
    assert_eq!(wait_for_pids_in_file(&ready, 1).await, [initial_pid]);
    let ctx = tool_ctx(version, mutability);
    let call = registry.invoke(
        &ctx,
        "stdio.hang",
        json!({"pid_file": hang_pids.to_string_lossy()}),
    );
    tokio::pin!(call);
    let (child_pid, gc_pid) = tokio::select! {
        pair = wait_for_pid_pair(&hang_pids) => pair,
        result = &mut call => panic!("finished before hang entry: {result:?}"),
    };
    assert_eq!(child_pid, initial_pid);
    let err = tokio::time::timeout(Duration::from_secs(4), call)
        .await
        .expect("registry call deadline")
        .expect_err("hanging stdio tool must time out");
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert!(
        matches!(
            err,
            SolenError::Timeout {
                component: "tool_registry"
            }
        ),
        "expected SolenError::Timeout, got {err:?}"
    );
    assert_pid_dead(child_pid, "timed-out stdio child").await;
    assert_pid_dead(gc_pid, "timed-out stdio grandchild").await;
    assert_pid_dead(initial_pid, "initial stdio child").await;

    let recovered = registry
        .invoke(
            &tool_ctx(version, mutability),
            "stdio.echo",
            json!({"value": "recovered"}),
        )
        .await
        .expect("stdio MCP must lazily respawn after timeout");
    assert_eq!(recovered.content, "echo:recovered");
    let pids_after_respawn = wait_for_pids_in_file(&lifecycle_pids, 2).await;
    let respawned_pid = pids_after_respawn
        .get(1)
        .copied()
        .expect("respawned child pid");
    assert_ne!(initial_pid, respawned_pid);

    registry.shutdown().await;
    assert_pid_dead(respawned_pid, "respawned stdio child after shutdown").await;
}

#[path = "e2e_v010_mcp_dual_transport/stages.rs"]
mod stages;

mod http_dual_transport {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use aster_forge_utils::time::SystemClock;
    use http::header::{HeaderMap, HeaderName, HeaderValue};
    use http::{Method, StatusCode};
    use serde_json::{Value, json};
    use solen_core::config::{McpServerConfig, McpTransportConfig, SolenConfig};
    use solen_core::error::SolenError;
    use solen_core::ports::{BoxFuture, ToolName};
    use solen_plugins::test_support::{clear_origin_transports, register_origin_transport};
    use solen_plugins::{
        PluginHostBuildError, SsrfError, SsrfTestHop, SsrfTestHopReply, TestHttpTransport,
    };
    use solen_server::{
        ServerError, prepare_server_with_config_path, prepare_server_with_storage_options,
    };
    use tempfile::TempDir;

    use super::{
        CONTROL_TOKEN, assert_pid_dead, assert_tool_set, invoke_registry_tool, python_executable,
        request_reload, snapshot_for, stdio_server_config, storage_options, tools_config,
        wait_for_pids_in_file, write_mcp_config_file,
    };

    fn fake_reply(status: StatusCode, headers: &[(&str, &str)], body: &str) -> SsrfTestHopReply {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        SsrfTestHopReply {
            status,
            headers: map,
            body: body.as_bytes().to_vec(),
        }
    }

    struct SyntheticMcpHttp {
        tools: Mutex<Vec<String>>,
        session_id: String,
        requests: AtomicUsize,
        deletes: AtomicUsize,
        healthy: AtomicBool,
    }

    impl SyntheticMcpHttp {
        fn new(tools: &[&str], session_id: &str) -> Arc<Self> {
            Arc::new(Self {
                tools: Mutex::new(tools.iter().map(|name| (*name).to_owned()).collect()),
                session_id: session_id.to_owned(),
                requests: AtomicUsize::new(0),
                deletes: AtomicUsize::new(0),
                healthy: AtomicBool::new(true),
            })
        }

        fn handle(&self, hop: &SsrfTestHop) -> SsrfTestHopReply {
            if hop.method == Method::DELETE {
                self.deletes.fetch_add(1, Ordering::AcqRel);
                return fake_reply(StatusCode::OK, &[], "");
            }
            self.requests.fetch_add(1, Ordering::AcqRel);
            if !self.healthy.load(Ordering::Acquire) {
                return fake_reply(StatusCode::SERVICE_UNAVAILABLE, &[], "");
            }
            let Some(request) = hop
                .body
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
            else {
                return fake_reply(StatusCode::BAD_REQUEST, &[], "");
            };
            let Some(id) = request.get("id").cloned() else {
                return fake_reply(StatusCode::OK, &[], "");
            };
            let method = request.get("method").and_then(Value::as_str).unwrap_or("");
            let result = match method {
                "initialize" => json!({"protocolVersion": "2025-03-26"}),
                "tools/list" => {
                    let guard = self.tools.lock().expect("tools lock");
                    let tools = guard
                        .iter()
                        .map(|name| {
                            json!({
                                "name": name,
                                "description": format!("Synthetic {name}"),
                                "inputSchema": {"type": "object"}
                            })
                        })
                        .collect::<Vec<_>>();
                    json!({"tools": tools})
                }
                "tools/call" => {
                    let tool = request
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let value = request
                        .pointer("/params/arguments/value")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    json!({"content": [{"type": "text", "text": format!("http:{tool}:{value}")}]})
                }
                _ => json!({}),
            };
            let payload = json!({"jsonrpc": "2.0", "id": id, "result": result});
            fake_reply(
                StatusCode::OK,
                &[
                    ("content-type", "application/json"),
                    ("mcp-session-id", &self.session_id),
                ],
                &payload.to_string(),
            )
        }
    }

    impl TestHttpTransport for SyntheticMcpHttp {
        fn send_hop(&self, hop: SsrfTestHop) -> BoxFuture<'_, Result<SsrfTestHopReply, SsrfError>> {
            Box::pin(async move { Ok(self.handle(&hop)) })
        }
    }

    fn http_server_config(id: &str, url: &str, allowed: &[&str]) -> McpServerConfig {
        McpServerConfig {
            id: id.to_owned(),
            enabled: true,
            transport: McpTransportConfig::StreamableHttp {
                url: url.to_owned(),
                bearer_token_ref: None,
                timeout_ms: Some(5_000),
            },
            allowed_tools: allowed
                .iter()
                .map(|name| ToolName::parse(name).expect("tool name"))
                .collect(),
            read_only_tools: allowed
                .iter()
                .map(|name| ToolName::parse(name).expect("tool name"))
                .collect(),
        }
    }

    fn stdio_fixture() -> (TempDir, PathBuf, String, PathBuf) {
        let tmp = TempDir::new().expect("tempdir");
        let script = tmp.path().join("dual_stdio_mcp.py");
        std::fs::write(&script, super::STDIO_SCRIPT).expect("write stdio script");
        let python = python_executable();
        let pid_file = tmp.path().join("dual_stdio_pids.txt");
        (tmp, script, python, pid_file)
    }

    const HTTP_V1: &str = "https://93.184.216.34/mcp";
    const HTTP_V2: &str = "https://93.184.216.34:8443/mcp";

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirrors one dual-transport config file variant"
    )]
    fn write_dual_tools(
        config_path: &Path,
        python: &str,
        script: &Path,
        pid_file: &Path,
        variant: &str,
        http_url: &str,
        http_tool: &str,
        stdio_tools: &[&str],
    ) -> solen_core::config::ToolsConfig {
        let http_cfg = http_server_config("dual_http", http_url, &[http_tool]);
        let stdio_cfg = stdio_server_config(
            "dual_stdio",
            python,
            script,
            variant,
            5_000,
            stdio_tools,
            pid_file,
        );
        write_mcp_config_file(config_path, &[&http_cfg, &stdio_cfg]);
        tools_config(vec![http_cfg, stdio_cfg], 15_000, 60_000)
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end dual-transport startup, control-plane reload, live probe, and cleanup"
    )]
    async fn dual_transport_assembly_discovers_calls_and_hot_reloads_offline() {
        let (tmp, script, python, pid_file) = stdio_fixture();
        let http_v1 = SyntheticMcpHttp::new(&["http.echo"], "sess-10001");
        let http_v2 = SyntheticMcpHttp::new(&["http.beta"], "sess-20002");
        register_origin_transport(HTTP_V1, Arc::clone(&http_v1) as Arc<dyn TestHttpTransport>)
            .expect("route v1");
        register_origin_transport(HTTP_V2, Arc::clone(&http_v2) as Arc<dyn TestHttpTransport>)
            .expect("route v2");

        let config_path = tmp.path().join("dual_config.toml");
        let initial_tools = write_dual_tools(
            &config_path,
            &python,
            &script,
            &pid_file,
            "alpha",
            HTTP_V1,
            "http.echo",
            &["stdio.alpha", "stdio.echo"],
        );
        let mut config = SolenConfig::default();
        config.storage.data_dir = tmp.path().join("data");
        config.server.port = 0;
        config.tools = initial_tools;
        let server = prepare_server_with_config_path(
            &config,
            Arc::new(SystemClock),
            storage_options(Some(CONTROL_TOKEN)),
            Some(&config_path),
        )
        .await
        .expect("assemble HTTP + stdio MCP server");
        let registry = server.tool_registry().clone();
        assert_eq!(registry.mcp_provider_count(), 2);
        assert_tool_set(
            &registry,
            &["http.echo", "stdio.alpha", "stdio.echo"],
            &["http.beta", "stdio.beta"],
        );
        let (version, _) = snapshot_for(&registry, "http.echo");
        assert_eq!(
            invoke_registry_tool(&registry, "http.echo", json!({"value": "v1"})).await,
            "http:http.echo:v1"
        );
        assert_eq!(
            invoke_registry_tool(&registry, "stdio.echo", json!({"value": "from-e2e"})).await,
            "echo:from-e2e"
        );
        let first_pids = wait_for_pids_in_file(&pid_file, 1).await;
        let first_stdio_pid = first_pids.first().copied().expect("first stdio pid");
        let healthy = registry.probe_mcp_health().await;
        assert_eq!(healthy.probes.len(), 2);
        assert!(
            healthy.probes.iter().all(|probe| probe.healthy),
            "initial live probe must be healthy: {healthy:?}"
        );

        let base = format!("http://{}/api/v1", server.local_addr());
        let shutdown = server.shutdown_token();
        let server_task = tokio::spawn(server.run());
        let _beta_tools = write_dual_tools(
            &config_path,
            &python,
            &script,
            &pid_file,
            "beta",
            HTTP_V2,
            "http.beta",
            &["stdio.beta", "stdio.echo"],
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        let reload_body = request_reload(&base, &client).await;
        assert_eq!(reload_body.get("reloaded"), Some(&json!(true)));
        assert_eq!(reload_body.get("mcp_servers_active"), Some(&json!(2)));
        assert_eq!(http_v1.deletes.load(Ordering::Acquire), 1);
        assert_pid_dead(first_stdio_pid, "retired dual stdio child").await;
        let pids_after_reload = wait_for_pids_in_file(&pid_file, 2).await;
        let second_stdio_pid = pids_after_reload.get(1).copied().expect("second stdio pid");

        assert_tool_set(
            &registry,
            &["http.beta", "stdio.beta", "stdio.echo"],
            &["http.echo", "stdio.alpha"],
        );
        let (reloaded_version, _) = snapshot_for(&registry, "http.beta");
        assert!(reloaded_version > version);
        assert_eq!(
            invoke_registry_tool(&registry, "http.beta", json!({"value": "v2"})).await,
            "http:http.beta:v2"
        );
        assert_eq!(
            invoke_registry_tool(&registry, "stdio.beta", json!({})).await,
            "variant:stdio.beta"
        );
        assert!(http_v2.requests.load(Ordering::Acquire) > 0);

        http_v2.healthy.store(false, Ordering::Release);
        let unhealthy = registry.probe_mcp_health().await;
        assert!(
            unhealthy
                .probes
                .iter()
                .any(|probe| !probe.healthy && probe.code == "probe_unreachable"),
            "unhealthy HTTP MCP must be detected: {unhealthy:?}"
        );
        http_v2.healthy.store(true, Ordering::Release);

        shutdown.cancel();
        let run_result = tokio::time::timeout(Duration::from_secs(8), server_task)
            .await
            .expect("shutdown within 8s")
            .expect("join server task");
        assert!(run_result.is_ok(), "clean shutdown failed: {run_result:?}");
        assert_eq!(http_v2.deletes.load(Ordering::Acquire), 1);
        assert_pid_dead(second_stdio_pid, "reloaded dual stdio child").await;
        clear_origin_transports();
    }

    #[tokio::test]
    async fn production_assembly_rejects_loopback_private_and_imds_mcp_http_urls() {
        for url in [
            "http://127.0.0.1:9/mcp",
            "http://10.0.0.1/mcp",
            "http://192.168.1.1/mcp",
            "http://169.254.169.254/latest/meta-data/mcp",
            "http://[::1]:9/mcp",
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let mut config = SolenConfig::default();
            config.storage.data_dir = tmp.path().join("data");
            config.server.port = 0;
            config.tools = tools_config(
                vec![http_server_config("prod_http", url, &["http.echo"])],
                15_000,
                60_000,
            );
            let err = match prepare_server_with_storage_options(
                &config,
                Arc::new(SystemClock),
                storage_options(None),
            )
            .await
            {
                Ok(_server) => panic!("production SSRF guard must reject MCP HTTP"),
                Err(err) => err,
            };
            let ServerError::Plugins(PluginHostBuildError::McpConnect { server_id, source }) = err
            else {
                panic!("expected Plugins(McpConnect), got {err:?}");
            };
            assert_eq!(server_id, "prod_http");
            let SolenError::PolicyDenied { component, reason } = source else {
                panic!("expected ssrf PolicyDenied, got {source:?}");
            };
            assert_eq!(component, "mcp_http");
            assert_eq!(reason, "ssrf_blocked");
        }
    }
}

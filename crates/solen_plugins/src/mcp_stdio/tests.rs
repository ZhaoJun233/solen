mod discovery;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde_json::json;
use solen_core::channel::ConversationKey;
use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::error::ErrorKind;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{MAX_TOOL_OUTPUT_BYTES, ToolCallContext, ToolName, ToolProvider};
use tempfile::TempDir;

use super::McpStdioProvider;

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

fn base_env_for_python() -> BTreeMap<String, String> {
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
    env.insert(
        "ALLOWED_SYNTHETIC_VAR".to_owned(),
        "allowed-10001".to_owned(),
    );
    env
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
        // `tasklist /FI "PID eq <pid>" /NH` lists the PID iff the process still exists.
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .is_ok_and(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                text.contains(&pid.to_string())
            })
    }
}

fn write_mock_mcp_script(dir: &Path) -> std::path::PathBuf {
    let script = dir.join("mock_mcp.py");
    let code = r#"import json, os, subprocess, sys, time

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
    # Always emit noisy stderr to prove stderr draining does not pollute stdout protocol.
    sys.stderr.write("noisy stderr line " * 16 + "\n")
    sys.stderr.flush()
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-03-26"}}
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {"name": "env_check", "description": "Check env", "inputSchema": {"type": "object"}},
                    {"name": "oversize", "description": "Big frame", "inputSchema": {"type": "object"}},
                    {"name": "spawn_and_hang", "description": "Hang with grandchild", "inputSchema": {"type": "object"}},
                ]
            },
        }
    elif method == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        if name == "env_check":
            payload = {
                "allowed": os.environ.get("ALLOWED_SYNTHETIC_VAR"),
                "leaked_secret": os.environ.get("SOLEN_TEST_PARENT_SECRET"),
            }
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}}
        elif name == "oversize":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "X" * 16384}]}}
        elif name == "spawn_and_hang":
            pid_file = args["pid_file"]
            gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            with open(pid_file, "w", encoding="utf-8") as fh:
                fh.write(f"{os.getpid()},{gc.pid}")
            time.sleep(60)
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "done"}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;
    std::fs::write(&script, code).expect("write mock stdio mcp script");
    script
}

#[tokio::test]
async fn stdio_mcp_probe_health_detects_crashed_child() {
    let tmp = TempDir::new().expect("tempdir");
    let script = write_mock_mcp_script(tmp.path());
    let cfg = hang_server_cfg("stdio_probe", python_executable(), &script, 5_000);
    let provider = McpStdioProvider::connect(&cfg, None)
        .await
        .expect("connect stdio mcp");
    provider.probe_health().await.expect("alive child probe");
    {
        let mut guard = provider.session.lock().await;
        guard.as_mut().expect("live session").kill_child_for_test();
    }
    let mut unhealthy = false;
    for _ in 0..60 {
        if provider.probe_health().await.is_err() {
            unhealthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(unhealthy, "crashed stdio child must fail health probe");
    provider.shutdown().await;
}

#[tokio::test]
async fn stdio_mcp_isolates_env_rejects_oversized_frame_and_kills_grandchild_process_tree() {
    let tmp = TempDir::new().expect("tempdir");
    let script = write_mock_mcp_script(tmp.path());
    let py = python_executable();
    let ctx = ToolCallContext {
        authorization: None,
        conversation_key: ConversationKey::parse("local:stdio-test").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };

    // 1. Environment isolation + noisy stderr tolerance.
    let cfg = McpServerConfig {
        id: "stdio_env".to_owned(),
        enabled: true,
        transport: McpTransportConfig::Stdio {
            command: py.clone(),
            args: vec!["-u".to_owned(), script.to_string_lossy().into_owned()],
            env_allowlist: base_env_for_python(),
            env_secret_refs: BTreeMap::new(),
            timeout_ms: Some(5_000),
            max_frame_bytes: Some(4_096),
        },
        allowed_tools: vec![
            ToolName::parse("env_check").expect("name"),
            ToolName::parse("oversize").expect("name"),
        ],
        read_only_tools: vec![ToolName::parse("env_check").expect("name")],
    };
    let provider = McpStdioProvider::connect(&cfg, None)
        .await
        .expect("connect stdio mcp");
    assert_eq!(provider.list_tools().len(), 2);

    let env_out = provider
        .call(&ctx, "env_check", json!({}))
        .await
        .expect("env_check");
    let parsed: serde_json::Value = serde_json::from_str(&env_out.content).expect("env JSON");
    assert_eq!(
        parsed.get("allowed").and_then(serde_json::Value::as_str),
        Some("allowed-10001")
    );
    assert!(
        parsed
            .get("leaked_secret")
            .is_none_or(serde_json::Value::is_null)
    );

    // 2. Oversized stdout frame (> 4096 bytes) rejected Fail-Closed without OOM.
    let frame_err = provider
        .call(&ctx, "oversize", json!({}))
        .await
        .expect_err("oversized frame must fail");
    assert_eq!(frame_err.kind(), ErrorKind::Permanent);
    provider.shutdown().await;

    // 3. Timeout MUST kill the ENTIRE process tree including sleeping grandchild (zero orphans).
    let pid_file = tmp.path().join("grandchild.pid");
    let hang_cfg = McpServerConfig {
        id: "stdio_hang".to_owned(),
        enabled: true,
        transport: McpTransportConfig::Stdio {
            command: py,
            args: vec!["-u".to_owned(), script.to_string_lossy().into_owned()],
            env_allowlist: base_env_for_python(),
            env_secret_refs: BTreeMap::new(),
            timeout_ms: Some(1_200),
            max_frame_bytes: Some(64 * 1024),
        },
        allowed_tools: vec![
            ToolName::parse("spawn_and_hang").expect("name"),
            ToolName::parse("env_check").expect("name"),
        ],
        read_only_tools: vec![ToolName::parse("env_check").expect("name")],
    };
    let hang_provider = McpStdioProvider::connect(&hang_cfg, None)
        .await
        .expect("connect hang stdio mcp");
    let timed_err = hang_provider
        .call(
            &ctx,
            "spawn_and_hang",
            json!({"pid_file": pid_file.to_string_lossy()}),
        )
        .await
        .expect_err("hanging tool must time out");
    assert!(matches!(
        timed_err,
        solen_core::error::SolenError::Timeout {
            component: "mcp_stdio"
        }
    ));
    assert_eq!(timed_err.kind(), ErrorKind::Timeout);
    hang_provider.shutdown().await;

    let (child_pid, gc_pid) = wait_for_pid_pair(&pid_file).await;
    assert_pid_dead(child_pid, "child").await;
    assert_pid_dead(gc_pid, "grandchild").await;
}

async fn wait_for_pid_pair(pid_file: &Path) -> (u32, u32) {
    for _ in 0..80 {
        if let Ok(raw) = std::fs::read_to_string(pid_file) {
            let mut parts = raw.trim().split(',');
            if let (Some(c), Some(g)) = (parts.next(), parts.next())
                && let (Ok(cpid), Ok(gpid)) = (c.parse::<u32>(), g.parse::<u32>())
            {
                return (cpid, gpid);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for child,grandchild pid file");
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
    assert!(
        !alive,
        "{label} process {pid} survived cancel/timeout (orphan leak!)"
    );
}

struct TestCancel(tokio_util::sync::CancellationToken);

impl solen_core::ports::CancelTokenPort for TestCancel {
    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
    fn cancelled(&self) -> solen_core::ports::BoxFuture<'_, ()> {
        Box::pin(self.0.cancelled())
    }
    fn cancel_probe(&self) -> std::sync::Arc<dyn Fn() -> bool + Send + Sync> {
        let token = self.0.clone();
        std::sync::Arc::new(move || token.is_cancelled())
    }
}

fn hang_server_cfg(id: &str, py: String, script: &Path, timeout_ms: u64) -> McpServerConfig {
    McpServerConfig {
        id: id.to_owned(),
        enabled: true,
        transport: McpTransportConfig::Stdio {
            command: py,
            args: vec!["-u".to_owned(), script.to_string_lossy().into_owned()],
            env_allowlist: base_env_for_python(),
            env_secret_refs: BTreeMap::new(),
            timeout_ms: Some(timeout_ms),
            max_frame_bytes: Some(64 * 1024),
        },
        allowed_tools: vec![
            ToolName::parse("spawn_and_hang").expect("name"),
            ToolName::parse("env_check").expect("name"),
        ],
        read_only_tools: vec![ToolName::parse("env_check").expect("name")],
    }
}

#[tokio::test]
async fn stdio_mcp_external_cancel_via_registry_kills_process_tree_immediately() {
    use std::sync::Arc;

    use solen_core::config::ToolsConfig;
    use solen_core::ports::ToolRegistryPort;
    use tokio_util::sync::CancellationToken;

    use crate::registry::ToolRegistry;

    let tmp = TempDir::new().expect("tempdir");
    let script = write_mock_mcp_script(tmp.path());
    let ctx = ToolCallContext {
        authorization: Some(solen_core::ports::ToolAuthorizationContext {
            snapshot_version: 0,
            chat_visibility: solen_core::policy::ChatVisibility::Group,
            direct_allowlist: solen_core::policy::DirectAllowlist::NotAllowlisted,
            tool_grant: solen_core::policy::ToolGrant::ExplicitlyAllowed,
            expected_mutability: solen_core::policy::ToolMutability::Mutating,
        }),
        conversation_key: ConversationKey::parse("local:stdio-cancel").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };
    let pid_file = tmp.path().join("cancel_pids.txt");
    let cfg = hang_server_cfg("stdio_ext_cancel", python_executable(), &script, 30_000);
    let provider = Arc::new(
        McpStdioProvider::connect(&cfg, None)
            .await
            .expect("connect"),
    );
    let reg = Arc::new(
        ToolRegistry::with_providers(
            &ToolsConfig::default(),
            Vec::new(),
            vec![Arc::clone(&provider) as Arc<dyn ToolProvider>],
        )
        .expect("registry"),
    );

    let ext_token = CancellationToken::new();
    let reg_call = Arc::clone(&reg);
    let ctx_call = ctx.clone();
    let pid_arg = pid_file.to_string_lossy().into_owned();
    let tok_call = ext_token.clone();
    let call_task = tokio::spawn(async move {
        let adapter = TestCancel(tok_call);
        reg_call
            .invoke_with_cancel(
                &ctx_call,
                "spawn_and_hang",
                json!({"pid_file": pid_arg}),
                Some(&adapter),
            )
            .await
    });

    let (child_pid, gc_pid) = wait_for_pid_pair(&pid_file).await;
    ext_token.cancel();
    let err = call_task
        .await
        .expect("join cancel task")
        .expect_err("external cancel must fail call");
    assert_eq!(err.kind(), ErrorKind::Cancelled);
    // Verify BOTH child and grandchild are dead BEFORE calling shutdown().
    assert_pid_dead(child_pid, "cancel child").await;
    assert_pid_dead(gc_pid, "cancel grandchild").await;

    // R3 regression (R2-B1): a single cancel must NOT permanently DoS the provider;
    // subsequent normal calls lazily respawn and re-handshake a fresh isolated child.
    let mut ctx = ctx;
    ctx.authorization
        .as_mut()
        .expect("proof")
        .expected_mutability = solen_core::policy::ToolMutability::ReadOnly;
    let recovered = reg
        .invoke(&ctx, "env_check", json!({}))
        .await
        .expect("stdio MCP must automatically recover after cancel");
    assert!(recovered.content.contains("allowed-10001"));

    // Explicit shutdown must remain permanently Fail-Closed at BOTH registry and provider layers.
    reg.shutdown().await;
    let post_shutdown_reg_err = reg
        .invoke(&ctx, "env_check", json!({}))
        .await
        .expect_err("shut down registry must reject follow-up calls");
    assert_eq!(post_shutdown_reg_err.kind(), ErrorKind::PolicyDenied);
    let post_shutdown_provider_err = provider
        .call(&ctx, "env_check", json!({}))
        .await
        .expect_err("explicitly shut down provider must NOT respawn");
    assert_eq!(post_shutdown_provider_err.kind(), ErrorKind::Transient);
}

#[tokio::test]
async fn stdio_mcp_registry_clamped_timeout_kills_process_tree_immediately() {
    use std::sync::Arc;

    use solen_core::config::ToolsConfig;
    use solen_core::ports::ToolRegistryPort;

    use crate::registry::ToolRegistry;

    let tmp = TempDir::new().expect("tempdir");
    let script = write_mock_mcp_script(tmp.path());
    let ctx = ToolCallContext {
        authorization: Some(solen_core::ports::ToolAuthorizationContext {
            snapshot_version: 0,
            chat_visibility: solen_core::policy::ChatVisibility::Group,
            direct_allowlist: solen_core::policy::DirectAllowlist::NotAllowlisted,
            tool_grant: solen_core::policy::ToolGrant::ExplicitlyAllowed,
            expected_mutability: solen_core::policy::ToolMutability::Mutating,
        }),
        conversation_key: ConversationKey::parse("local:stdio-clamp").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };
    let pid_file = tmp.path().join("clamped_pids.txt");
    let cfg = hang_server_cfg("stdio_clamped", python_executable(), &script, 30_000);
    let provider = Arc::new(
        McpStdioProvider::connect(&cfg, None)
            .await
            .expect("connect"),
    );
    let tools_cfg = ToolsConfig {
        max_timeout_ms: 1_500,
        default_timeout_ms: 1_500,
        ..ToolsConfig::default()
    };
    let reg = ToolRegistry::with_providers(
        &tools_cfg,
        Vec::new(),
        vec![Arc::clone(&provider) as Arc<dyn ToolProvider>],
    )
    .expect("registry");

    let err = reg
        .invoke_with_cancel(
            &ctx,
            "spawn_and_hang",
            json!({"pid_file": pid_file.to_string_lossy()}),
            None,
        )
        .await
        .expect_err("clamped registry timeout must time out");
    assert_eq!(err.kind(), ErrorKind::Timeout);
    let (child_pid, gc_pid) = wait_for_pid_pair(&pid_file).await;
    // Verify BOTH child and grandchild are dead BEFORE calling shutdown().
    assert_pid_dead(child_pid, "clamped child").await;
    assert_pid_dead(gc_pid, "clamped grandchild").await;

    // R3 regression (R2-B1): follow-up normal call must recover automatically after clamped timeout.
    let mut ctx = ctx;
    ctx.authorization
        .as_mut()
        .expect("proof")
        .expected_mutability = solen_core::policy::ToolMutability::ReadOnly;
    let recovered = reg
        .invoke(&ctx, "env_check", json!({}))
        .await
        .expect("stdio MCP must automatically recover after clamped timeout");
    assert!(recovered.content.contains("allowed-10001"));

    reg.shutdown().await;
    let post_shutdown_reg_err = reg
        .invoke(&ctx, "env_check", json!({}))
        .await
        .expect_err("shut down registry must reject follow-up calls");
    assert_eq!(post_shutdown_reg_err.kind(), ErrorKind::PolicyDenied);
    let post_shutdown_provider_err = provider
        .call(&ctx, "env_check", json!({}))
        .await
        .expect_err("explicitly shut down provider must not respawn");
    assert_eq!(post_shutdown_provider_err.kind(), ErrorKind::Transient);
}

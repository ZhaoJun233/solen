//! Optional stdio MCP client (`feature = "mcp-stdio"`) with environment isolation (`env_clear()`),
//! bounded stdout JSON-RPC framing (OOM protection), isolated stderr draining, and OS process-tree
//! containment (`ProcessGroup` on Unix, `JobObject` on Windows) ensuring zero orphan processes.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use serde_json::{Value, json};
use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::error::SolenError;
use solen_core::policy::ToolMutability;
use solen_core::ports::{
    BoxFuture, CancelTokenPort, DEFAULT_TOOL_TIMEOUT_MS, SecretStore, ToolCallContext, ToolName,
    ToolOutput, ToolProvider, ToolSpec,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::mcp_http::{extract_jsonrpc_result, parse_mcp_tool_output, resolve_optional_secret};

/// Default hard byte ceiling for a single newline-delimited JSON-RPC frame on stdout (`512 KiB`).
pub const DEFAULT_MAX_STDIO_FRAME_BYTES: usize = 512 * 1024;
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

struct StdioSession {
    child: Box<dyn ChildWrapper>,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_task: Option<JoinHandle<()>>,
}

impl Drop for StdioSession {
    fn drop(&mut self) {
        // Synchronously kill the whole process tree (Unix ProcessGroup / Windows JobObject) so
        // unexpected drops (e.g. startup errors or aborted futures) never leak grandchildren.
        drop(self.stdin.take());
        drop(self.child.start_kill());
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }
}

/// Ensures an externally dropped in-flight stdio RPC future immediately tears down the child
/// process tree and clears the session slot, preventing orphan leaks and stdio pipe desync.
struct SessionKillOnDrop<'a> {
    slot: tokio::sync::MutexGuard<'a, Option<StdioSession>>,
    armed: bool,
}

impl<'a> SessionKillOnDrop<'a> {
    const fn new(slot: tokio::sync::MutexGuard<'a, Option<StdioSession>>) -> Self {
        Self { slot, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionKillOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            drop(self.slot.take());
        }
    }
}

impl StdioSession {
    async fn terminate_tree(mut self) {
        drop(self.stdin.take());
        if let Err(err) = Box::into_pin(self.child.kill()).await {
            aster_forge_logging::debug!(
                error = %err,
                "stdio mcp child process tree kill returned non-fatal status"
            );
        }
        let _reaped = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        if let Some(task) = self.stderr_task.take() {
            task.abort();
            let _joined = task.await;
        }
    }
}

/// Immutable spawn specification retained for automatic post-cancel/timeout session recovery.
/// Kept private and excluded from `Debug` output so resolved secret env vars are never leaked.
struct StdioSpawnSpec {
    server_id: String,
    command: String,
    args: Vec<String>,
    env_pairs: BTreeMap<String, String>,
}

/// Persistent stdio MCP [`ToolProvider`] with strict env isolation and process-tree containment.
pub struct McpStdioProvider {
    provider_id: String,
    spawn_spec: StdioSpawnSpec,
    timeout: Duration,
    max_frame_bytes: usize,
    allowed_tools: BTreeSet<String>,
    specs: Vec<ToolSpec>,
    session: Mutex<Option<StdioSession>>,
    closed: AtomicBool,
    next_id: AtomicU64,
}

impl std::fmt::Debug for McpStdioProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpStdioProvider")
            .field("provider_id", &self.provider_id)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("exposed_tools", &self.specs.len())
            .finish_non_exhaustive()
    }
}

impl McpStdioProvider {
    /// Spawns the configured stdio MCP child inside an isolated environment and OS process-tree
    /// container, completes `initialize` + `tools/list`, and filters strictly by `allowed_tools`.
    ///
    /// # Errors
    /// Returns [`SolenError`] if spawning, secret resolution, framing, timeout, or handshake fails.
    pub async fn connect(
        config: &McpServerConfig,
        secret_store: Option<&Arc<dyn SecretStore>>,
    ) -> Result<Self, SolenError> {
        let McpTransportConfig::Stdio {
            command,
            args,
            env_allowlist,
            env_secret_refs,
            timeout_ms,
            max_frame_bytes,
        } = &config.transport
        else {
            return Err(SolenError::Permanent {
                component: "mcp_stdio",
                detail: format!("server '{}' is not configured for stdio", config.id),
            });
        };

        let mut env_pairs: BTreeMap<String, String> = env_allowlist.clone();
        for (env_key, secret_ref) in env_secret_refs {
            let resolved = resolve_optional_secret(Some(secret_ref.as_str()), secret_store).await?;
            let Some(secret) = resolved else {
                return Err(SolenError::Permanent {
                    component: "mcp_stdio",
                    detail: format!(
                        "mcp stdio server '{}' secret env '{env_key}' could not be resolved",
                        config.id
                    ),
                });
            };
            env_pairs.insert(env_key.clone(), secret.expose().to_owned());
        }

        let timeout = Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_TOOL_TIMEOUT_MS).max(1));
        let frame_cap = max_frame_bytes
            .unwrap_or(DEFAULT_MAX_STDIO_FRAME_BYTES)
            .max(1024);
        let allowed_tools: BTreeSet<String> = config
            .allowed_tools
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect();
        let read_only_tools: BTreeSet<String> = config
            .read_only_tools
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect();

        let spawn_spec = StdioSpawnSpec {
            server_id: config.id.clone(),
            command: command.clone(),
            args: args.clone(),
            env_pairs,
        };
        let session = spawn_isolated_stdio(
            &spawn_spec.command,
            &spawn_spec.args,
            &spawn_spec.env_pairs,
            &spawn_spec.server_id,
        )?;

        let mut provider = Self {
            provider_id: format!("mcp.{}", config.id),
            spawn_spec,
            timeout,
            max_frame_bytes: frame_cap,
            allowed_tools,
            specs: Vec::new(),
            session: Mutex::new(Some(session)),
            closed: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
        };

        let init_res = provider.initialize_existing_session().await;
        if let Err(err) = init_res {
            provider.kill_session().await;
            return Err(err);
        }

        let list_result = match provider.rpc_call("tools/list", json!({})).await {
            Ok(val) => val,
            Err(err) => {
                provider.kill_session().await;
                return Err(err);
            }
        };

        provider.specs = filter_stdio_tools(
            &list_result,
            &provider.allowed_tools,
            &read_only_tools,
            timeout,
        );
        Ok(provider)
    }

    async fn initialize_existing_session(&self) -> Result<(), SolenError> {
        let mut guard = self.session.lock().await;
        let Some(sess) = guard.as_mut() else {
            return Err(SolenError::Transient {
                component: "mcp_stdio",
                detail: "stdio MCP session closed before handshake".to_owned(),
            });
        };
        let req_id = self.next_id.fetch_add(1, Ordering::AcqRel);
        handshake_session(
            sess,
            req_id,
            self.timeout,
            self.max_frame_bytes,
            &self.provider_id,
            None,
        )
        .await
    }

    async fn kill_session(&self) {
        let taken = {
            let mut guard = self.session.lock().await;
            guard.take()
        };
        if let Some(session) = taken {
            session.terminate_tree().await;
        }
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, SolenError> {
        self.rpc_call_with_cancel(method, params, None).await
    }

    async fn rpc_call_with_cancel(
        &self,
        method: &str,
        params: Value,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<Value, SolenError> {
        if cancel.is_some_and(CancelTokenPort::is_cancelled) {
            return Err(SolenError::Cancelled {
                component: "mcp_stdio",
            });
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(SolenError::Transient {
                component: "mcp_stdio",
                detail: "stdio MCP provider has been shut down".to_owned(),
            });
        }

        let guard = if let Some(tok) = cancel {
            tokio::select! {
                biased;
                () = tok.cancelled() => {
                    return Err(SolenError::Cancelled {
                        component: "mcp_stdio",
                    });
                }
                g = self.session.lock() => g,
            }
        } else {
            self.session.lock().await
        };

        let mut session_guard = SessionKillOnDrop::new(guard);
        if self.closed.load(Ordering::Acquire) {
            session_guard.disarm();
            return Err(SolenError::Transient {
                component: "mcp_stdio",
                detail: "stdio MCP provider has been shut down".to_owned(),
            });
        }

        if session_guard.slot.is_none()
            && let Err(err) = self
                .respawn_and_handshake_locked(&mut session_guard.slot, cancel)
                .await
        {
            session_guard.disarm();
            if let Some(dead) = session_guard.slot.take() {
                dead.terminate_tree().await;
            }
            return Err(err);
        }

        let req_id = self.next_id.fetch_add(1, Ordering::AcqRel);
        let payload = encode_jsonrpc_request(req_id, method, &params)?;
        let exchange_res = {
            let Some(sess) = session_guard.slot.as_mut() else {
                session_guard.disarm();
                return Err(SolenError::Transient {
                    component: "mcp_stdio",
                    detail: "stdio MCP session is unavailable".to_owned(),
                });
            };
            let exchange = perform_stdio_exchange(
                sess,
                payload.as_bytes(),
                req_id,
                self.max_frame_bytes,
                &self.provider_id,
            );
            race_stdio_timeout_and_cancel(self.timeout, cancel, exchange).await
        };
        session_guard.disarm();

        match exchange_res {
            Ok(value) => Ok(value),
            Err(err) => {
                // Hard kill and reap the entire process tree on timeout, cancel, framing, or pipe error.
                // Subsequent calls lazily respawn a clean session unless `shutdown()` has been called.
                if let Some(dead) = session_guard.slot.take() {
                    dead.terminate_tree().await;
                }
                Err(err)
            }
        }
    }

    async fn respawn_and_handshake_locked(
        &self,
        slot: &mut Option<StdioSession>,
        cancel: Option<&dyn CancelTokenPort>,
    ) -> Result<(), SolenError> {
        let fresh = spawn_isolated_stdio(
            &self.spawn_spec.command,
            &self.spawn_spec.args,
            &self.spawn_spec.env_pairs,
            &self.spawn_spec.server_id,
        )?;
        *slot = Some(fresh);
        let Some(sess) = slot.as_mut() else {
            return Err(SolenError::Internal {
                component: "mcp_stdio",
                detail: "failed to store respawned stdio MCP session".to_owned(),
            });
        };
        let req_id = self.next_id.fetch_add(1, Ordering::AcqRel);
        handshake_session(
            sess,
            req_id,
            self.timeout,
            self.max_frame_bytes,
            &self.provider_id,
            cancel,
        )
        .await
    }
}

fn encode_jsonrpc_request(req_id: u64, method: &str, params: &Value) -> Result<String, SolenError> {
    let line = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params,
    }))
    .map_err(|_ser| SolenError::Internal {
        component: "mcp_stdio",
        detail: "failed to encode stdio MCP request".to_owned(),
    })?;
    Ok(format!("{line}\n"))
}

async fn handshake_session(
    sess: &mut StdioSession,
    init_req_id: u64,
    timeout: Duration,
    max_frame_bytes: usize,
    provider_id: &str,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<(), SolenError> {
    let init_payload = encode_jsonrpc_request(
        init_req_id,
        "initialize",
        &json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "solen",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }),
    )?;
    let init_fut = perform_stdio_exchange(
        sess,
        init_payload.as_bytes(),
        init_req_id,
        max_frame_bytes,
        provider_id,
    );
    let _init_result = race_stdio_timeout_and_cancel(timeout, cancel, init_fut).await?;

    let notify_line = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {},
    }))
    .map_err(|_ser| SolenError::Internal {
        component: "mcp_stdio",
        detail: "failed to encode stdio MCP notification".to_owned(),
    })?;
    let notify_payload = format!("{notify_line}\n");
    let write_notify = async {
        let Some(stdin) = sess.stdin.as_mut() else {
            return Err(SolenError::Transient {
                component: "mcp_stdio",
                detail: "stdio MCP stdin closed".to_owned(),
            });
        };
        stdin
            .write_all(notify_payload.as_bytes())
            .await
            .map_err(|err| SolenError::Transient {
                component: "mcp_stdio",
                detail: format!("stdio write failed ({})", err.kind()),
            })?;
        stdin.flush().await.map_err(|err| SolenError::Transient {
            component: "mcp_stdio",
            detail: format!("stdio flush failed ({})", err.kind()),
        })?;
        Ok(Value::Null)
    };
    let _notified = race_stdio_timeout_and_cancel(timeout, cancel, write_notify).await?;
    Ok(())
}

async fn perform_stdio_exchange(
    sess: &mut StdioSession,
    payload: &[u8],
    req_id: u64,
    max_bytes: usize,
    provider_id: &str,
) -> Result<Value, SolenError> {
    let Some(stdin) = sess.stdin.as_mut() else {
        return Err(SolenError::Transient {
            component: "mcp_stdio",
            detail: "stdio MCP stdin closed".to_owned(),
        });
    };
    stdin
        .write_all(payload)
        .await
        .map_err(|err| SolenError::Transient {
            component: "mcp_stdio",
            detail: format!("stdio write failed ({})", err.kind()),
        })?;
    stdin.flush().await.map_err(|err| SolenError::Transient {
        component: "mcp_stdio",
        detail: format!("stdio flush failed ({})", err.kind()),
    })?;

    // Read newline-delimited frames, skipping asynchronous server notifications until matching id arrives.
    for _ in 0..64 {
        let raw_line = read_bounded_line(&mut sess.stdout, max_bytes).await?;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value =
            serde_json::from_str(trimmed).map_err(|_json_err| SolenError::Permanent {
                component: "mcp_stdio",
                detail: "stdio MCP emitted invalid JSON frame".to_owned(),
            })?;
        if val.get("id").and_then(Value::as_u64) == Some(req_id) {
            return extract_jsonrpc_result(&val, provider_id);
        }
    }
    Err(SolenError::Permanent {
        component: "mcp_stdio",
        detail: "stdio MCP exceeded frame scan limit without matching response id".to_owned(),
    })
}

async fn race_stdio_timeout_and_cancel<F>(
    timeout: Duration,
    cancel: Option<&dyn CancelTokenPort>,
    fut: F,
) -> Result<Value, SolenError>
where
    F: std::future::Future<Output = Result<Value, SolenError>>,
{
    let timed = tokio::time::timeout(timeout, fut);
    if let Some(tok) = cancel {
        tokio::select! {
            biased;
            () = tok.cancelled() => Err(SolenError::Cancelled {
                component: "mcp_stdio",
            }),
            res = timed => match res {
                Ok(inner) => inner,
                Err(_elapsed) => Err(SolenError::Cancelled {
                    component: "mcp_stdio",
                }),
            },
        }
    } else {
        match timed.await {
            Ok(inner) => inner,
            Err(_elapsed) => Err(SolenError::Cancelled {
                component: "mcp_stdio",
            }),
        }
    }
}

impl ToolProvider for McpStdioProvider {
    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn list_tools(&self) -> &[ToolSpec] {
        &self.specs
    }

    fn call<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        self.call_with_cancel(ctx, tool_name, arguments, None)
    }

    fn call_with_cancel<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            if !self.allowed_tools.contains(tool_name) {
                return Err(SolenError::PolicyDenied {
                    component: "mcp_stdio",
                    reason: "mcp_tool_not_allowed",
                });
            }
            let result = self
                .rpc_call_with_cancel(
                    "tools/call",
                    json!({
                        "name": tool_name,
                        "arguments": arguments,
                    }),
                    cancel,
                )
                .await?;
            Ok(parse_mcp_tool_output(&result, ctx.max_output_bytes))
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Mark permanently closed before terminating so follow-up calls fail closed
            // instead of respawning a child after explicit shutdown or hot-reload eviction.
            self.closed.store(true, Ordering::Release);
            self.kill_session().await;
        })
    }
}

fn spawn_isolated_stdio(
    command: &str,
    args: &[String],
    env_pairs: &BTreeMap<String, String>,
    server_id: &str,
) -> Result<StdioSession, SolenError> {
    let mut wrapped = CommandWrap::with_new(command, |cmd| {
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .envs(env_pairs.iter());
    });
    wrapped.wrap(KillOnDrop);
    #[cfg(unix)]
    {
        wrapped.wrap(ProcessGroup::leader());
    }
    #[cfg(windows)]
    {
        wrapped.wrap(JobObject);
    }

    let mut child = wrapped.spawn().map_err(|err| SolenError::Permanent {
        component: "mcp_stdio",
        detail: format!("failed to spawn stdio MCP '{server_id}': {}", err.kind()),
    })?;

    let Some(stdin) = child.stdin().take() else {
        drop(child.start_kill());
        return Err(SolenError::Internal {
            component: "mcp_stdio",
            detail: "stdio MCP child missing stdin pipe".to_owned(),
        });
    };
    let Some(stdout) = child.stdout().take() else {
        drop(child.start_kill());
        return Err(SolenError::Internal {
            component: "mcp_stdio",
            detail: "stdio MCP child missing stdout pipe".to_owned(),
        });
    };
    let stderr = child.stderr().take();

    let sid_label = server_id.to_owned();
    let stderr_task = tokio::spawn(async move {
        let Some(mut err_pipe) = stderr else {
            return;
        };
        let mut buf = [0_u8; 4096];
        let mut logged_once = false;
        loop {
            match err_pipe.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !logged_once {
                        logged_once = true;
                        aster_forge_logging::debug!(
                            mcp_server = %sid_label,
                            stderr_bytes = n,
                            "draining stdio MCP stderr (discarded to protect protocol stream)"
                        );
                    }
                }
            }
        }
    });

    Ok(StdioSession {
        child,
        stdin: Some(stdin),
        stdout: BufReader::new(stdout),
        stderr_task: Some(stderr_task),
    })
}

fn filter_stdio_tools(
    list_result: &Value,
    allowed_tools: &BTreeSet<String>,
    read_only_tools: &BTreeSet<String>,
    timeout: Duration,
) -> Vec<ToolSpec> {
    let raw_tools = list_result
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);
    let mut exposed = Vec::new();
    for item in raw_tools {
        let Some(raw_name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !allowed_tools.contains(raw_name) {
            continue;
        }
        let Ok(name) = ToolName::parse(raw_name) else {
            continue;
        };
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("External stdio MCP tool")
            .chars()
            .take(crate::MAX_TOOL_DESCRIPTION_CHARS.saturating_add(1))
            .collect::<String>();
        let input_schema = item
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({"type": "object"}));
        let mutability = if read_only_tools.contains(raw_name) {
            ToolMutability::ReadOnly
        } else {
            ToolMutability::Mutating
        };
        exposed.push(ToolSpec {
            name,
            description,
            input_schema,
            mutability,
            timeout_ms,
        });
    }
    exposed
}

/// Reads a single `\n`-terminated UTF-8 line from `reader` without ever allocating past `max_bytes`.
async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
) -> Result<String, SolenError> {
    let mut acc = Vec::with_capacity(max_bytes.min(4096));
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|err| SolenError::Transient {
                component: "mcp_stdio",
                detail: format!("stdio stdout read failed ({})", err.kind()),
            })?;
        if available.is_empty() {
            return Err(SolenError::Transient {
                component: "mcp_stdio",
                detail: "stdio MCP child closed stdout unexpectedly".to_owned(),
            });
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos.saturating_add(1);
            let next_total = acc.len().saturating_add(chunk_len);
            if next_total > max_bytes {
                return Err(SolenError::Permanent {
                    component: "mcp_stdio",
                    detail: format!("stdio MCP stdout frame exceeded {max_bytes} byte limit"),
                });
            }
            if let Some(chunk) = available.get(..chunk_len) {
                acc.extend_from_slice(chunk);
            }
            reader.consume(chunk_len);
            break;
        }
        let avail_len = available.len();
        let next_total = acc.len().saturating_add(avail_len);
        if next_total > max_bytes {
            return Err(SolenError::Permanent {
                component: "mcp_stdio",
                detail: format!("stdio MCP stdout frame exceeded {max_bytes} byte limit"),
            });
        }
        acc.extend_from_slice(available);
        reader.consume(avail_len);
    }

    String::from_utf8(acc).map_err(|_utf8_err| SolenError::Permanent {
        component: "mcp_stdio",
        detail: "stdio MCP stdout frame was not valid UTF-8".to_owned(),
    })
}

#[cfg(test)]
mod tests {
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
        assert_eq!(timed_err.kind(), ErrorKind::Cancelled);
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
            .expect_err("clamped registry timeout must cancel");
        assert_eq!(err.kind(), ErrorKind::Cancelled);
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
}

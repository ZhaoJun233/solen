//! Optional stdio MCP client (`feature = "mcp-stdio"`) with environment isolation (`env_clear()`),
//! bounded stdout JSON-RPC framing (OOM protection), isolated stderr draining, and OS process-tree
//! containment (`ProcessGroup` on Unix, `JobObject` on Windows) ensuring zero orphan processes.

mod process;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::error::SolenError;
use solen_core::policy::ToolMutability;
use solen_core::ports::{
    BoxFuture, CancelTokenPort, DEFAULT_TOOL_TIMEOUT_MS, SecretStore, ToolCallContext, ToolName,
    ToolOutput, ToolProvider, ToolSpec,
};
use tokio::sync::Mutex;

use crate::mcp_http::{parse_mcp_tool_output, resolve_optional_secret};
use process::{
    SessionKillOnDrop, StdioSession, encode_jsonrpc_request, handshake_session,
    perform_stdio_exchange, race_stdio_timeout_and_cancel, spawn_isolated_stdio,
};

/// Default hard byte ceiling for a single newline-delimited JSON-RPC frame on stdout (`512 KiB`).
pub const DEFAULT_MAX_STDIO_FRAME_BYTES: usize = 512 * 1024;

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

    fn probe_health(&self) -> BoxFuture<'_, Result<(), SolenError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(SolenError::Transient {
                    component: "mcp_stdio",
                    detail: "stdio MCP provider has been shut down".to_owned(),
                });
            }
            let mut guard = tokio::time::timeout(self.timeout, self.session.lock())
                .await
                .map_err(|_elapsed| SolenError::Timeout {
                    component: "mcp_stdio",
                })?;
            let Some(sess) = guard.as_mut() else {
                return Err(SolenError::Transient {
                    component: "mcp_stdio",
                    detail: "stdio MCP session is not running".to_owned(),
                });
            };
            match sess.is_running() {
                Ok(true) => Ok(()),
                Ok(false) => Err(SolenError::Transient {
                    component: "mcp_stdio",
                    detail: "stdio MCP child process exited".to_owned(),
                }),
                Err(_err) => Err(SolenError::Transient {
                    component: "mcp_stdio",
                    detail: "stdio MCP child status unavailable".to_owned(),
                }),
            }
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

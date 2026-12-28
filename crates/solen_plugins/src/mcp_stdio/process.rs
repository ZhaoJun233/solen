//! stdio child process spawning, OS process-tree containment, and newline-delimited framing.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use serde_json::{Value, json};
use solen_core::error::SolenError;
use solen_core::ports::CancelTokenPort;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::task::JoinHandle;

use crate::mcp_http::extract_jsonrpc_result;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub(super) struct StdioSession {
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
pub(super) struct SessionKillOnDrop<'a> {
    pub(super) slot: tokio::sync::MutexGuard<'a, Option<StdioSession>>,
    armed: bool,
}

impl<'a> SessionKillOnDrop<'a> {
    pub(super) const fn new(slot: tokio::sync::MutexGuard<'a, Option<StdioSession>>) -> Self {
        Self { slot, armed: true }
    }

    pub(super) const fn disarm(&mut self) {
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
    /// Returns `Ok(true)` while the child process is running; an exited child is reaped.
    pub(super) fn is_running(&mut self) -> std::io::Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    /// Test-only: signals the child without clearing the session slot to simulate a crash.
    #[cfg(test)]
    pub(super) fn kill_child_for_test(&mut self) {
        drop(self.child.start_kill());
    }

    pub(super) async fn terminate_tree(mut self) {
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

pub(super) fn encode_jsonrpc_request(
    req_id: u64,
    method: &str,
    params: &Value,
) -> Result<String, SolenError> {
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

pub(super) async fn handshake_session(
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
        None,
    );
    let _init_result =
        race_stdio_timeout_and_cancel("mcp_stdio_initialize", timeout, cancel, init_fut).await?;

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
    let _notified =
        race_stdio_timeout_and_cancel("mcp_stdio_initialize", timeout, cancel, write_notify)
            .await?;
    Ok(())
}

pub(super) async fn perform_stdio_exchange(
    sess: &mut StdioSession,
    payload: &[u8],
    req_id: u64,
    max_bytes: usize,
    provider_id: &str,
    mut budget: Option<&mut crate::mcp_discovery::ResponseBudget>,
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
        let limit = budget.as_ref().map_or(max_bytes, |b| b.cap(max_bytes));
        let raw_line = read_bounded_line(&mut sess.stdout, limit).await?;
        if let Some(budget) = &mut budget {
            budget.charge(raw_line.len())?;
        }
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

pub(super) async fn race_stdio_timeout_and_cancel<F>(
    component: &'static str,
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
                Err(_elapsed) => Err(SolenError::Timeout { component }),
            },
        }
    } else {
        match timed.await {
            Ok(inner) => inner,
            Err(_elapsed) => Err(SolenError::Timeout { component }),
        }
    }
}

pub(super) fn spawn_isolated_stdio(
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

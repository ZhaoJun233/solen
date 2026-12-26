//! Core Streamable HTTP JSON-RPC client, bounded body/SSE decoding, and header application.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue};
use serde_json::{Value, json};
use solen_core::config::{McpServerConfig, McpTransportConfig, parse_env_var_ref};
use solen_core::error::SolenError;
use solen_core::policy::ToolMutability;
use solen_core::ports::{
    BoxFuture, CancelTokenPort, DEFAULT_TOOL_TIMEOUT_MS, SecretStore, SecretValue, ToolCallContext,
    ToolName, ToolOutput, ToolProvider, ToolSpec,
};

use crate::ssrf::{SsrfError, SsrfRequest, SsrfSafeHttpClient, SsrfStreamingResponse};

/// Hard ceiling for a single Streamable HTTP MCP response body (`1 MiB`) preventing OOM.
pub const MAX_MCP_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
/// MCP protocol revision advertised during `initialize`.
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";

/// Streamable HTTP MCP [`ToolProvider`] backed by [`SsrfSafeHttpClient`].
pub struct McpHttpProvider {
    provider_id: String,
    endpoint_url: String,
    bearer_token: Option<SecretValue>,
    timeout: Duration,
    http: SsrfSafeHttpClient,
    allowed_tools: BTreeSet<String>,
    specs: Vec<ToolSpec>,
    session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for McpHttpProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpHttpProvider")
            .field("provider_id", &self.provider_id)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("exposed_tools", &self.specs.len())
            .finish_non_exhaustive()
    }
}

impl McpHttpProvider {
    /// Connects to a Streamable HTTP MCP server, performs `initialize` and `tools/list`, and
    /// retains ONLY tools explicitly listed in `config.allowed_tools` (empty = Fail-Closed zero tools).
    ///
    /// # Errors
    /// Returns [`SolenError`] if configuration, secret resolution, SSRF validation, or MCP handshake fails.
    pub async fn connect(
        config: &McpServerConfig,
        http: SsrfSafeHttpClient,
        secret_store: Option<&Arc<dyn SecretStore>>,
    ) -> Result<Self, SolenError> {
        Self::connect_until_shutdown(
            config,
            http,
            secret_store,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
    }

    pub(crate) async fn connect_until_shutdown(
        config: &McpServerConfig,
        http: SsrfSafeHttpClient,
        secret_store: Option<&Arc<dyn SecretStore>>,
        shutdown: &tokio_util::sync::CancellationToken,
    ) -> Result<Self, SolenError> {
        let McpTransportConfig::StreamableHttp {
            url,
            bearer_token_ref,
            timeout_ms,
        } = &config.transport
        else {
            return Err(SolenError::Permanent {
                component: "mcp_http",
                detail: format!(
                    "server '{}' is not configured for streamable_http",
                    config.id
                ),
            });
        };

        let bearer_token =
            resolve_optional_secret(bearer_token_ref.as_deref(), secret_store).await?;
        let timeout = Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_TOOL_TIMEOUT_MS).max(1));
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

        let mut provider = Self {
            provider_id: format!("mcp.{}", config.id),
            endpoint_url: url.clone(),
            bearer_token,
            timeout,
            http,
            allowed_tools,
            specs: Vec::new(),
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
        };

        let handshake = shutdown
            .run_until_cancelled(provider.initialize())
            .await
            .unwrap_or(Err(SolenError::Cancelled {
                component: "mcp_http",
            }));
        let list_result = match handshake {
            Ok(result) => result,
            Err(err) => {
                provider.shutdown().await;
                return Err(err);
            }
        };
        provider.specs = provider.exposed_tools(&list_result, &read_only_tools);
        Ok(provider)
    }

    async fn initialize(&self) -> Result<Value, SolenError> {
        // 1. JSON-RPC 2.0 `initialize`
        let init_params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "solen",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });
        let _init_result = self.rpc_call("initialize", init_params).await?;

        // 2. Best-effort `notifications/initialized` notification (no id).
        let _notify = self
            .rpc_notify("notifications/initialized", json!({}))
            .await;

        // 3. `tools/list` filtered strictly by `allowed_tools` (Fail-Closed when empty).
        self.rpc_call("tools/list", json!({})).await
    }

    fn exposed_tools(
        &self,
        list_result: &Value,
        read_only_tools: &BTreeSet<String>,
    ) -> Vec<ToolSpec> {
        let raw_tools = list_result
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut exposed = Vec::new();
        for item in raw_tools {
            let Some(raw_name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !self.allowed_tools.contains(raw_name) {
                continue;
            }
            let Ok(name) = ToolName::parse(raw_name) else {
                continue;
            };
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("External MCP tool")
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
                timeout_ms: u64::try_from(self.timeout.as_millis())
                    .unwrap_or(DEFAULT_TOOL_TIMEOUT_MS),
            });
        }
        exposed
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
        let req_id = self.next_id.fetch_add(1, Ordering::AcqRel);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&payload).map_err(|_ser_err| SolenError::Internal {
            component: "mcp_http",
            detail: "failed to encode MCP JSON-RPC request".to_owned(),
        })?;

        let mut req = SsrfRequest::post(self.endpoint_url.clone(), body);
        req.timeout = self.timeout;
        self.apply_headers(&mut req)?;

        let response = self
            .http
            .send_streaming_response(req, cancel)
            .await
            .map_err(|err| err.into_solen_error("mcp_http"))?;

        if method == "initialize"
            && let Some(sid) = response
                .headers()
                .get(HEADER_MCP_SESSION_ID)
                .and_then(|v| v.to_str().ok())
            && !sid.trim().is_empty()
            && let Ok(mut guard) = self.session_id.lock()
        {
            *guard = Some(sid.trim().to_owned());
        }

        let status = response.status();
        if !status.is_success() {
            let status_code = status.as_u16();
            // Never include response body or Authorization token in error strings.
            return Err(if status.is_server_error() || status_code == 429 {
                SolenError::Transient {
                    component: "mcp_http",
                    detail: format!(
                        "mcp provider '{}' returned HTTP {status_code}",
                        self.provider_id
                    ),
                }
            } else {
                SolenError::Permanent {
                    component: "mcp_http",
                    detail: format!(
                        "mcp provider '{}' rejected request with HTTP {status_code}",
                        self.provider_id
                    ),
                }
            });
        }

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_owned();
        let frame = if content_type
            .to_ascii_lowercase()
            .contains("text/event-stream")
        {
            read_sse_jsonrpc_streaming(response, req_id, MAX_MCP_HTTP_RESPONSE_BYTES, cancel)
                .await?
        } else {
            let raw_body =
                read_bounded_http_body(response, MAX_MCP_HTTP_RESPONSE_BYTES, cancel).await?;
            decode_mcp_http_payload(&content_type, &raw_body, req_id)?
        };
        extract_jsonrpc_result(&frame, &self.provider_id)
    }

    async fn rpc_notify(&self, method: &str, params: Value) -> Result<(), SolenError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&payload).map_err(|_ser_err| SolenError::Internal {
            component: "mcp_http",
            detail: "failed to encode MCP notification".to_owned(),
        })?;
        let mut req = SsrfRequest::post(self.endpoint_url.clone(), body);
        req.timeout = self.timeout;
        self.apply_headers(&mut req)?;
        let _resp = self
            .http
            .send_buffered(req, 64 * 1024, None)
            .await
            .map_err(|err| err.into_solen_error("mcp_http"))?;
        Ok(())
    }

    fn apply_headers(&self, req: &mut SsrfRequest) -> Result<(), SolenError> {
        req.headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        req.headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Some(secret) = &self.bearer_token {
            let value = HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(
                |_hdr_err| SolenError::Permanent {
                    component: "mcp_http",
                    detail: format!(
                        "mcp provider '{}' bearer token contains invalid HTTP header bytes",
                        self.provider_id
                    ),
                },
            )?;
            req.headers.insert(AUTHORIZATION, value);
        }
        if let Ok(guard) = self.session_id.lock()
            && let Some(sid) = guard.as_deref()
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            req.headers
                .insert(HeaderName::from_static(HEADER_MCP_SESSION_ID), val);
        }
        Ok(())
    }
}

impl ToolProvider for McpHttpProvider {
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
                    component: "mcp_http",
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
            // MCP `ping` is a read-only liveness exchange with no tool or session mutation.
            let _result = self.rpc_call_with_cancel("ping", json!({}), None).await?;
            Ok(())
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let sid = self
                .session_id
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(session_id) = sid {
                let mut req = SsrfRequest {
                    method: Method::DELETE,
                    url: self.endpoint_url.clone(),
                    headers: http::HeaderMap::new(),
                    body: None,
                    timeout: Duration::from_secs(3),
                };
                if self.apply_headers(&mut req).is_ok()
                    && let Ok(val) = HeaderValue::from_str(&session_id)
                {
                    req.headers
                        .insert(HeaderName::from_static(HEADER_MCP_SESSION_ID), val);
                    if !self
                        .http
                        .send_buffered(req, 16 * 1024, None)
                        .await
                        .is_ok_and(|r| r.status.is_success())
                    {
                        aster_forge_logging::warn!("MCP HTTP session cleanup failed");
                    }
                }
            }
        })
    }
}

/// Resolves an optional dual-track secret reference (`${ENV_VAR}` or encrypted `secrets` name).
/// Fails closed if a reference is configured but cannot be resolved.
pub(crate) async fn resolve_optional_secret(
    secret_ref: Option<&str>,
    secret_store: Option<&Arc<dyn SecretStore>>,
) -> Result<Option<SecretValue>, SolenError> {
    let Some(raw_ref) = secret_ref.map(str::trim) else {
        return Ok(None);
    };
    if raw_ref.is_empty() {
        return Err(SolenError::Permanent {
            component: "plugins",
            detail: "configured secret reference must not be blank".to_owned(),
        });
    }
    let env_var = parse_env_var_ref(raw_ref);
    if raw_ref.starts_with("${") && env_var.is_none() {
        return Err(SolenError::Permanent {
            component: "plugins",
            detail: "invalid environment secret reference".to_owned(),
        });
    }
    if let Some(store) = secret_store {
        if let Some(secret) = store.resolve(raw_ref).await?
            && !secret.expose().trim().is_empty()
        {
            return Ok(Some(secret));
        }
    } else if let Some(var_name) = env_var
        && let Ok(val) = std::env::var(var_name)
        && !val.trim().is_empty()
    {
        return Ok(Some(SecretValue::new(val)));
    }
    Err(SolenError::Permanent {
        component: "plugins",
        detail: "configured secret reference could not be resolved".to_owned(),
    })
}

fn map_stream_error(error: SsrfError, context: &str) -> SolenError {
    match error {
        SsrfError::Transport(transport) => {
            crate::ssrf::map_http_transport_error("mcp_http", &transport, context)
        }
        other @ (SsrfError::InvalidUrl { .. }
        | SsrfError::DisallowedScheme { .. }
        | SsrfError::DowngradeRedirectBlocked
        | SsrfError::EmbeddedCredentialsForbidden
        | SsrfError::NonPublicIpBlocked { .. }
        | SsrfError::DnsResolutionFailed { .. }
        | SsrfError::EmptyDnsResolution
        | SsrfError::TooManyRedirects { .. }
        | SsrfError::InvalidRedirectLocation
        | SsrfError::HttpClientBuild(_)
        | SsrfError::BodyTooLarge { .. }
        | SsrfError::Cancelled) => other.into_solen_error("mcp_http"),
    }
}

async fn read_bounded_http_body(
    mut response: SsrfStreamingResponse,
    max_bytes: usize,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<Vec<u8>, SolenError> {
    if let Some(declared) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        let too_large = match usize::try_from(declared) {
            Ok(length) => length > max_bytes,
            Err(_) => true,
        };
        if too_large {
            return Err(SolenError::Permanent {
                component: "mcp_http",
                detail: format!("MCP HTTP response exceeded {max_bytes} bytes"),
            });
        }
    }
    let read_fut = async {
        let mut body = Vec::with_capacity(max_bytes.min(4096));
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| map_stream_error(err, "MCP HTTP body transport error"))?
        {
            let next_len = body.len().saturating_add(chunk.len());
            if next_len > max_bytes {
                return Err(SolenError::Permanent {
                    component: "mcp_http",
                    detail: format!("MCP HTTP response exceeded {max_bytes} bytes"),
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    };
    if let Some(tok) = cancel {
        tokio::select! {
            biased;
            () = tok.cancelled() => Err(SolenError::Cancelled { component: "mcp_http" }),
            res = read_fut => res,
        }
    } else {
        read_fut.await
    }
}

/// Incrementally parses a bounded `text/event-stream` response, returning immediately as soon as
/// the JSON-RPC frame matching `expected_id` arrives (so keep-alive SSE streams never block).
async fn read_sse_jsonrpc_streaming(
    mut response: SsrfStreamingResponse,
    expected_id: u64,
    max_bytes: usize,
    cancel: Option<&dyn CancelTokenPort>,
) -> Result<Value, SolenError> {
    let mut total_bytes: usize = 0;
    let mut pending = Vec::<u8>::new();
    let mut current_data = Vec::<String>::new();
    let mut last_parsed: Option<Value> = None;
    loop {
        let next_chunk = if let Some(tok) = cancel {
            tokio::select! {
                biased;
                () = tok.cancelled() => {
                    return Err(SolenError::Cancelled { component: "mcp_http" });
                }
                chunk = response.chunk() => chunk,
            }
        } else {
            response.chunk().await
        };

        let chunk_opt = next_chunk.map_err(|err| map_stream_error(err, "MCP SSE stream error"))?;
        let Some(chunk) = chunk_opt else {
            break;
        };

        total_bytes = total_bytes.saturating_add(chunk.len());
        if total_bytes > max_bytes {
            return Err(SolenError::Permanent {
                component: "mcp_http",
                detail: format!("MCP SSE response exceeded {max_bytes} bytes"),
            });
        }
        pending.extend_from_slice(&chunk);

        if let Some(matched) = drain_sse_lines(
            &mut pending,
            &mut current_data,
            &mut last_parsed,
            expected_id,
        )? {
            return Ok(matched);
        }
    }

    if !pending.is_empty() {
        let trailing = String::from_utf8(pending).map_err(|_utf8| SolenError::Permanent {
            component: "mcp_http",
            detail: "MCP SSE response is not valid UTF-8".to_owned(),
        })?;
        feed_sse_line(trailing.trim_end_matches('\r'), &mut current_data);
    }
    if let Some(matched) = flush_sse_event(&mut current_data, &mut last_parsed, expected_id) {
        return Ok(matched);
    }

    last_parsed.ok_or_else(|| SolenError::Permanent {
        component: "mcp_http",
        detail: "MCP SSE stream contained no JSON-RPC response frame".to_owned(),
    })
}

fn drain_sse_lines(
    pending: &mut Vec<u8>,
    current_data: &mut Vec<String>,
    last_parsed: &mut Option<Value>,
    expected_id: u64,
) -> Result<Option<Value>, SolenError> {
    while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
        let raw_line: Vec<u8> = pending.drain(..=nl_pos).collect();
        let line_str = std::str::from_utf8(&raw_line).map_err(|_utf8| SolenError::Permanent {
            component: "mcp_http",
            detail: "MCP SSE response is not valid UTF-8".to_owned(),
        })?;
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if let Some(matched) = flush_sse_event(current_data, last_parsed, expected_id) {
                return Ok(Some(matched));
            }
        } else {
            feed_sse_line(trimmed, current_data);
        }
    }
    Ok(None)
}

fn feed_sse_line(line: &str, current_data: &mut Vec<String>) {
    if let Some(rest) = line.strip_prefix("data:") {
        current_data.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
    }
}

fn flush_sse_event(
    current_data: &mut Vec<String>,
    last_parsed: &mut Option<Value>,
    expected_id: u64,
) -> Option<Value> {
    if current_data.is_empty() {
        return None;
    }
    let joined = current_data.join("\n");
    current_data.clear();
    if let Ok(val) = serde_json::from_str::<Value>(&joined) {
        if val.get("id").and_then(Value::as_u64) == Some(expected_id) {
            return Some(val);
        }
        *last_parsed = Some(val);
    }
    None
}

/// Parses a Streamable HTTP MCP body supporting both `application/json` and bounded `text/event-stream`.
pub(crate) fn decode_mcp_http_payload(
    content_type: &str,
    body: &[u8],
    expected_id: u64,
) -> Result<Value, SolenError> {
    let lower_ct = content_type.to_ascii_lowercase();
    if lower_ct.contains("text/event-stream") {
        let text = std::str::from_utf8(body).map_err(|_utf8_err| SolenError::Permanent {
            component: "mcp_http",
            detail: "MCP SSE response is not valid UTF-8".to_owned(),
        })?;
        return extract_sse_jsonrpc_frame(text, expected_id);
    }
    serde_json::from_slice::<Value>(body).map_err(|_json_err| SolenError::Permanent {
        component: "mcp_http",
        detail: "MCP HTTP response is not valid JSON".to_owned(),
    })
}

fn extract_sse_jsonrpc_frame(sse_text: &str, expected_id: u64) -> Result<Value, SolenError> {
    let mut current_data: Vec<&str> = Vec::new();
    let mut last_parsed: Option<Value> = None;

    for raw_line in sse_text.lines().chain(std::iter::once("")) {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !current_data.is_empty() {
                let joined = current_data.join("\n");
                current_data.clear();
                if let Ok(val) = serde_json::from_str::<Value>(&joined) {
                    if val.get("id").and_then(Value::as_u64) == Some(expected_id) {
                        return Ok(val);
                    }
                    last_parsed = Some(val);
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            current_data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    last_parsed.ok_or_else(|| SolenError::Permanent {
        component: "mcp_http",
        detail: "MCP SSE stream contained no JSON-RPC response frame".to_owned(),
    })
}

/// Validates JSON-RPC 2.0 response envelope and extracts `result` without leaking secrets.
pub(crate) fn extract_jsonrpc_result(
    frame: &Value,
    provider_id: &str,
) -> Result<Value, SolenError> {
    if let Some(err_obj) = frame.get("error") {
        let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(-1);
        return Err(SolenError::Permanent {
            component: "mcp",
            detail: format!("mcp provider '{provider_id}' returned JSON-RPC error code {code}"),
        });
    }
    frame
        .get("result")
        .cloned()
        .ok_or_else(|| SolenError::Permanent {
            component: "mcp",
            detail: format!("mcp provider '{provider_id}' response missing result field"),
        })
}

/// Extracts bounded text content from an MCP `tools/call` `result` object.
pub(crate) fn parse_mcp_tool_output(result: &Value, max_output_bytes: usize) -> ToolOutput {
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut parts = Vec::new();
    if let Some(items) = result.get("content").and_then(Value::as_array) {
        for item in items {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                parts.push(text.to_owned());
            } else if let Ok(serialized) = serde_json::to_string(item) {
                parts.push(serialized);
            }
        }
    }
    let combined = if parts.is_empty() {
        serde_json::to_string(result).unwrap_or_default()
    } else {
        parts.join("\n")
    };
    if is_error {
        ToolOutput::err_bounded(&combined, max_output_bytes)
    } else {
        ToolOutput::ok_bounded(&combined, max_output_bytes)
    }
}

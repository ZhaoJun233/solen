//! Standard Streamable HTTP MCP client over [`SsrfSafeHttpClient`].
//!
//! Implements JSON-RPC 2.0 `initialize`, `notifications/initialized`, `tools/list`, and `tools/call`
//! with compatibility for both `application/json` and bounded `text/event-stream` SSE responses,
//! write-only Bearer authentication (zero secret leakage), and Fail-Closed `allowed_tools` gating.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use serde_json::{Value, json};
use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::error::SolenError;
use solen_core::policy::ToolMutability;
use solen_core::ports::{
    BoxFuture, DEFAULT_TOOL_TIMEOUT_MS, SecretStore, SecretValue, ToolCallContext, ToolName,
    ToolOutput, ToolProvider, ToolSpec,
};

use crate::ssrf::{SsrfRequest, SsrfSafeHttpClient};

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

        // 1. JSON-RPC 2.0 `initialize`
        let init_params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "solen",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });
        let _init_result = provider.rpc_call("initialize", init_params).await?;

        // 2. Best-effort `notifications/initialized` notification (no id).
        let _notify = provider
            .rpc_notify("notifications/initialized", json!({}))
            .await;

        // 3. `tools/list` filtered strictly by `allowed_tools` (Fail-Closed when empty).
        let list_result = provider.rpc_call("tools/list", json!({})).await?;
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
            if !provider.allowed_tools.contains(raw_name) {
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
                .take(400)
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
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(DEFAULT_TOOL_TIMEOUT_MS),
            });
        }
        provider.specs = exposed;
        Ok(provider)
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, SolenError> {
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

        let resp = self
            .http
            .send_buffered(req, MAX_MCP_HTTP_RESPONSE_BYTES, None)
            .await
            .map_err(|err| err.into_solen_error("mcp_http"))?;

        if let Some(sid) = resp
            .headers
            .get(HEADER_MCP_SESSION_ID)
            .and_then(|v| v.to_str().ok())
            && !sid.trim().is_empty()
            && let Ok(mut guard) = self.session_id.lock()
        {
            *guard = Some(sid.trim().to_owned());
        }

        if !resp.status.is_success() {
            let status_code = resp.status.as_u16();
            // Never include response body or Authorization token in error strings.
            return Err(if resp.status.is_server_error() || status_code == 429 {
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

        let content_type = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json");
        let frame = decode_mcp_http_payload(content_type, &resp.body, req_id)?;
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
        Box::pin(async move {
            if !self.allowed_tools.contains(tool_name) {
                return Err(SolenError::PolicyDenied {
                    component: "mcp_http",
                    reason: "mcp_tool_not_allowed",
                });
            }
            let result = self
                .rpc_call(
                    "tools/call",
                    json!({
                        "name": tool_name,
                        "arguments": arguments,
                    }),
                )
                .await?;
            Ok(parse_mcp_tool_output(&result, ctx.max_output_bytes))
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
                    drop(self.http.send_buffered(req, 16 * 1024, None).await);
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
    let Some(raw_ref) = secret_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Some(store) = secret_store {
        let resolved = store.resolve(raw_ref).await?;
        if let Some(secret) = resolved {
            return Ok(Some(secret));
        }
    } else if let Some(var_name) = raw_ref
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        && !var_name.is_empty()
        && let Ok(val) = std::env::var(var_name)
        && !val.is_empty()
    {
        return Ok(Some(SecretValue::new(val)));
    }
    Err(SolenError::Permanent {
        component: "plugins",
        detail: "configured secret reference could not be resolved".to_owned(),
    })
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::Router;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::Response;
    use axum::routing::post;
    use serde_json::{Value, json};
    use solen_core::channel::ConversationKey;
    use solen_core::config::{McpServerConfig, McpTransportConfig};
    use solen_core::error::{ErrorKind, SolenError};
    use solen_core::policy::{PrincipalRole, ToolMutability};
    use solen_core::ports::{
        BoxFuture, MAX_TOOL_OUTPUT_BYTES, SecretStore, SecretValue, ToolCallContext, ToolName,
        ToolProvider,
    };
    use tokio::net::TcpListener;

    use super::McpHttpProvider;
    use crate::ssrf::SsrfSafeHttpClient;

    struct StaticSecretStore(BTreeMap<String, String>);

    impl SecretStore for StaticSecretStore {
        fn resolve<'a>(
            &'a self,
            secret_ref: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            let found = self.0.get(secret_ref).cloned().map(SecretValue::new);
            Box::pin(async move { Ok(found) })
        }
        fn put<'a>(
            &'a self,
            _name: &'a str,
            _value: &'a SecretValue,
            _updated_unix: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[derive(Default)]
    struct MockMcpState {
        last_auth: Mutex<Option<String>>,
        sse_mode: bool,
        fail_status: Option<StatusCode>,
    }

    async fn mock_mcp_handler(
        State(state): State<Arc<MockMcpState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        *state.last_auth.lock().expect("lock") = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if let Some(code) = state.fail_status {
            return Response::builder()
                .status(code)
                .body(Body::from("unauthorized bearer sk-mcp-secret-10001"))
                .expect("err response");
        }
        let id = body.get("id").cloned().unwrap_or(json!(null));
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "mock-mcp", "version": "1.0"}
            }),
            "tools/list" => json!({
                "tools": [
                    {
                        "name": "docs.search",
                        "description": "Search docs",
                        "inputSchema": {"type": "object"}
                    },
                    {
                        "name": "docs.delete",
                        "description": "Delete docs",
                        "inputSchema": {"type": "object"}
                    }
                ]
            }),
            "tools/call" => {
                let tool = body
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let big = if tool == "docs.search" {
                    "文档".repeat(9_000) // > 24 KiB UTF-8
                } else {
                    "ok".to_owned()
                };
                json!({
                    "content": [{"type": "text", "text": big}],
                    "isError": false
                })
            }
            _ => json!({}),
        };
        let payload = json!({"jsonrpc": "2.0", "id": id, "result": result});
        if state.sse_mode {
            let sse = format!("event: message\ndata: {payload}\n\n");
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .header("mcp-session-id", "sess-10001")
                .body(Body::from(sse))
                .expect("sse resp")
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .header("mcp-session-id", "sess-10001")
                .body(Body::from(payload.to_string()))
                .expect("json resp")
        }
    }

    async fn spawn_mock_mcp(state: Arc<MockMcpState>) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route("/mcp", post(mock_mcp_handler))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            drop(axum::serve(listener, app).await);
        });
        (format!("http://{addr}/mcp"), task)
    }

    fn test_mcp_cfg(
        id: &str,
        url: String,
        allowed: &[&str],
        read_only: &[&str],
    ) -> McpServerConfig {
        McpServerConfig {
            id: id.to_owned(),
            enabled: true,
            transport: McpTransportConfig::StreamableHttp {
                url,
                bearer_token_ref: Some("mcp_tok".to_owned()),
                timeout_ms: Some(5_000),
            },
            allowed_tools: allowed
                .iter()
                .map(|n| ToolName::parse(n).expect("name"))
                .collect(),
            read_only_tools: read_only
                .iter()
                .map(|n| ToolName::parse(n).expect("name"))
                .collect(),
        }
    }

    #[tokio::test]
    async fn mcp_http_supports_json_sse_fail_closed_allowlist_and_zero_secret_leak() {
        let mut secrets = BTreeMap::new();
        secrets.insert("mcp_tok".to_owned(), "sk-mcp-secret-10001".to_owned());
        let secret_store: Arc<dyn SecretStore> = Arc::new(StaticSecretStore(secrets));

        let json_state = Arc::new(MockMcpState::default());
        let (json_url, json_task) = spawn_mock_mcp(Arc::clone(&json_state)).await;
        let empty_cfg = test_mcp_cfg("docs_empty", json_url, &[], &[]);
        let empty_provider = McpHttpProvider::connect(
            &empty_cfg,
            SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
            Some(&secret_store),
        )
        .await
        .expect("connect json mcp");
        assert!(empty_provider.list_tools().is_empty());
        assert_eq!(
            json_state.last_auth.lock().expect("lock").as_deref(),
            Some("Bearer sk-mcp-secret-10001")
        );
        assert!(!format!("{empty_provider:?}").contains("sk-mcp-secret-10001"));

        let ctx = ToolCallContext {
            conversation_key: ConversationKey::parse("local:mcp-test").expect("key"),
            caller_role: PrincipalRole::Owner,
            caller_id: "owner".to_owned(),
            max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
        };
        assert_eq!(
            empty_provider
                .call(&ctx, "docs.search", json!({}))
                .await
                .expect_err("empty allowlist must fail closed")
                .kind(),
            ErrorKind::PolicyDenied
        );

        let sse_state = Arc::new(MockMcpState {
            sse_mode: true,
            ..MockMcpState::default()
        });
        let (sse_url, sse_task) = spawn_mock_mcp(sse_state).await;
        let allowed_cfg = test_mcp_cfg("docs_sse", sse_url, &["docs.search"], &["docs.search"]);
        let sse_provider = McpHttpProvider::connect(
            &allowed_cfg,
            SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
            Some(&secret_store),
        )
        .await
        .expect("connect sse mcp");
        assert_eq!(sse_provider.list_tools().len(), 1);
        assert_eq!(
            sse_provider.list_tools().first().map(|s| s.mutability),
            Some(ToolMutability::ReadOnly)
        );
        let out = sse_provider
            .call(&ctx, "docs.search", json!({"q": "rust"}))
            .await
            .expect("call docs.search over SSE");
        assert!(out.truncated && out.content.len() <= MAX_TOOL_OUTPUT_BYTES);
        assert!(out.content.ends_with("\n[truncated]"));

        let err_state = Arc::new(MockMcpState {
            fail_status: Some(StatusCode::UNAUTHORIZED),
            ..MockMcpState::default()
        });
        let (err_url, err_task) = spawn_mock_mcp(err_state).await;
        let err_cfg = test_mcp_cfg("docs_err", err_url, &["docs.search"], &[]);
        let err = McpHttpProvider::connect(
            &err_cfg,
            SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
            Some(&secret_store),
        )
        .await
        .expect_err("401 must fail");
        assert!(!err.to_string().contains("sk-mcp-secret-10001"));
        assert!(!format!("{err:?}").contains("sk-mcp-secret-10001"));

        let ssrf_err =
            McpHttpProvider::connect(&empty_cfg, SsrfSafeHttpClient::new(), Some(&secret_store))
                .await
                .expect_err("production SSRF client must reject loopback MCP");
        assert_eq!(ssrf_err.kind(), ErrorKind::PolicyDenied);

        json_task.abort();
        sse_task.abort();
        err_task.abort();
    }
}

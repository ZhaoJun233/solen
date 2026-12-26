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

#[tokio::test]
async fn configured_blank_reference_is_not_an_anonymous_request() {
    assert!(
        super::resolve_optional_secret(None, None)
            .await
            .unwrap()
            .is_none()
    );
    let store: Arc<dyn SecretStore> = Arc::new(StaticSecretStore(BTreeMap::from([
        (String::new(), "test-token".to_owned()),
        ("blank-value".to_owned(), " \t".to_owned()),
    ])));
    for blank in ["", " \t", "blank-value"] {
        for backend in [Some(&store), None] {
            assert!(matches!(
                super::resolve_optional_secret(Some(blank), backend).await,
                Err(SolenError::Permanent { .. })
            ));
        }
    }
}

#[tokio::test]
async fn malformed_env_refs_never_fall_back_to_secret_names() {
    let invalid = ["${", "${KEY", "${}", "${1A}", "${A-B}", "${A}tail", "${é}"];
    let store: Arc<dyn SecretStore> = Arc::new(StaticSecretStore(
        invalid
            .into_iter()
            .chain(["${VALID_1}"])
            .map(|key| (key.to_owned(), "test-token".to_owned()))
            .collect(),
    ));
    for key in invalid {
        let padded = format!("  {key}  ");
        for backend in [None, Some(&store)] {
            let err = super::resolve_optional_secret(Some(&padded), backend)
                .await
                .expect_err("invalid reference");
            assert!(
                matches!(err, SolenError::Permanent { detail, .. } if detail == "invalid environment secret reference")
            );
        }
    }
    assert!(
        super::resolve_optional_secret(Some(" ${VALID_1} "), Some(&store))
            .await
            .expect("valid reference")
            .is_some()
    );
}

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
    last_session: Mutex<Option<String>>,
    last_auth: Mutex<Option<String>>,
    sse_mode: bool,
    fail_status: Option<StatusCode>,
    fail_ping: std::sync::atomic::AtomicBool,
}

async fn mock_mcp_handler(
    State(state): State<Arc<MockMcpState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    *state.last_session.lock().expect("lock") = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    *state.last_auth.lock().expect("lock") = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if body.get("method").and_then(Value::as_str) == Some("ping")
        && state.fail_ping.load(std::sync::atomic::Ordering::Acquire)
    {
        return Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::empty())
            .expect("ping failure response");
    }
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
            .header(
                "mcp-session-id",
                if method == "ping" {
                    "changed"
                } else {
                    "sess-10001"
                },
            )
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

fn test_mcp_cfg(id: &str, url: String, allowed: &[&str], read_only: &[&str]) -> McpServerConfig {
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
        authorization: None,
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

#[tokio::test]
async fn mcp_http_probe_health_pings_and_detects_outage() {
    let mut secrets = BTreeMap::new();
    secrets.insert("mcp_tok".to_owned(), "sk-mcp-secret-10001".to_owned());
    let secret_store: Arc<dyn SecretStore> = Arc::new(StaticSecretStore(secrets));
    let state = Arc::new(MockMcpState::default());
    let (url, task) = spawn_mock_mcp(Arc::clone(&state)).await;
    let cfg = test_mcp_cfg("probe_http", url, &["docs.search"], &["docs.search"]);
    let provider = McpHttpProvider::connect(
        &cfg,
        SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
        Some(&secret_store),
    )
    .await
    .expect("connect probe mcp");
    provider.probe_health().await.expect("healthy ping");
    state
        .fail_ping
        .store(true, std::sync::atomic::Ordering::Release);
    let err = provider
        .probe_health()
        .await
        .expect_err("unreachable HTTP MCP must fail probe");
    assert_eq!(err.kind(), ErrorKind::Transient);
    assert_eq!(
        state.last_session.lock().expect("lock").as_deref(),
        Some("sess-10001")
    );
    task.abort();
}

async fn spawn_keepalive_sse_mcp_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body_str = req_text.split("\r\n\r\n").nth(1).unwrap_or("");
                let Ok(req_json) = serde_json::from_str::<serde_json::Value>(body_str) else {
                    return;
                };
                let rid = req_json.get("id").and_then(serde_json::Value::as_u64);
                let method = req_json
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if method == "tools/call" {
                    let event = format!(
                        "event: message\ndata: {}\n\n",
                        json!({
                            "jsonrpc": "2.0",
                            "id": rid.unwrap_or(0),
                            "result": { "content": [{ "type": "text", "text": "fast-sse-ok" }] }
                        })
                    );
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                    drop(sock.write_all(headers.as_bytes()).await);
                    drop(sock.write_all(chunk.as_bytes()).await);
                    drop(sock.flush().await);
                    // Hold SSE open for 30s without EOF to prove incremental return.
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    return;
                }
                let resp_body = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": { "protocolVersion": "2025-03-26" }
                    })
                    .to_string(),
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "tools": [{
                                "name": "live.ping",
                                "description": "Keep-alive SSE test",
                                "inputSchema": { "type": "object" }
                            }]
                        }
                    })
                    .to_string(),
                    _ => json!({"jsonrpc": "2.0", "id": rid, "result": {}}).to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                drop(sock.write_all(resp.as_bytes()).await);
                drop(sock.flush().await);
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn mcp_http_keepalive_sse_returns_immediately_without_waiting_for_eof() {
    let (addr, server_task) = spawn_keepalive_sse_mcp_server().await;
    let cfg = McpServerConfig {
        id: "keepalive_sse".to_owned(),
        enabled: true,
        transport: McpTransportConfig::StreamableHttp {
            url: format!("http://{addr}/mcp"),
            bearer_token_ref: None,
            timeout_ms: Some(10_000),
        },
        allowed_tools: vec![ToolName::parse("live.ping").expect("name")],
        read_only_tools: vec![ToolName::parse("live.ping").expect("name")],
    };
    let provider = McpHttpProvider::connect(
        &cfg,
        SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
        None,
    )
    .await
    .expect("connect keepalive sse mcp");
    let ctx = ToolCallContext {
        authorization: None,
        conversation_key: ConversationKey::parse("local:sse-keepalive").expect("key"),
        caller_role: PrincipalRole::Owner,
        caller_id: "owner".to_owned(),
        max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
    };
    let started = std::time::Instant::now();
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        provider.call(&ctx, "live.ping", json!({})),
    )
    .await
    .expect("keep-alive SSE must return immediately without blocking for EOF")
    .expect("sse call ok");
    assert_eq!(out.content, "fast-sse-ok");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    server_task.abort();
}

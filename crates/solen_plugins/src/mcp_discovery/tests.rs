use super::*;
use crate::{McpHttpProvider, SsrfSafeHttpClient};
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use solen_core::{
    channel::ConversationKey,
    config::{McpServerConfig, McpTransportConfig},
    policy::PrincipalRole,
    ports::{MAX_TOOL_OUTPUT_BYTES, ToolCallContext, ToolProvider},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expected {
    Callable,
    Empty,
    Reject,
    Timeout,
}

pub(crate) fn cases() -> Vec<(Vec<Value>, Expected)> {
    let tool = json!({"name":"second", "inputSchema":{"type":"object"}});
    let first = json!({"tools":[{"name":"hidden","inputSchema":{"type":"object"}}],"nextCursor":" opaque+== "});
    let last = json!({"tools":[tool]});
    let mut cases = vec![
        (vec![last.clone()], Expected::Callable),
        (vec![first.clone(), last], Expected::Callable),
        (vec![json!({"tools":[]})], Expected::Empty),
        (vec![first.clone(), json!({})], Expected::Reject),
        (vec![json!({"tools":"bad"})], Expected::Reject),
        (vec![json!({"tools":[{"name":"hidden"}]})], Expected::Reject),
        (
            vec![json!({"tools":[{"name":"bad name", "inputSchema":{"type":"object"}}]})],
            Expected::Reject,
        ),
        (
            vec![json!({"tools":[{"name":"hidden", "inputSchema":{"type":"array"}}]})],
            Expected::Reject,
        ),
        (
            vec![first.clone(), json!({"tools":first.get("tools").unwrap()})],
            Expected::Reject,
        ),
        (
            vec![
                first.clone(),
                json!({"tools":[], "nextCursor":first.get("nextCursor").unwrap()}),
            ],
            Expected::Reject,
        ),
        (
            (0..MAX_PAGES)
                .map(|index| json!({"tools":[],"nextCursor":index.to_string()}))
                .collect(),
            Expected::Reject,
        ),
        (vec![first, Value::Null], Expected::Timeout),
    ];
    for cursor in [json!(null), json!(1), json!(" ")] {
        cases.push((
            vec![json!({"tools":[],"nextCursor":cursor})],
            Expected::Reject,
        ));
    }
    cases
}

pub(crate) fn config(transport: McpTransportConfig) -> McpServerConfig {
    McpServerConfig {
        id: "catalog".into(),
        enabled: true,
        transport,
        allowed_tools: vec![ToolName::parse("second").unwrap()],
        read_only_tools: vec![ToolName::parse("second").unwrap()],
    }
}

pub(crate) async fn verify<T: ToolProvider + std::fmt::Debug>(
    result: Result<T, SolenError>,
    expected: Expected,
    component: &str,
) {
    match expected {
        Expected::Reject => assert!(
            matches!(
                result,
                Err(SolenError::Permanent {
                    component: "mcp_discovery",
                    ..
                })
            ),
            "{result:?}"
        ),
        Expected::Timeout => assert!(
            matches!(result,Err(SolenError::Timeout{component:c}) if c == component),
            "{result:?}"
        ),
        Expected::Callable | Expected::Empty => {
            let provider = result.unwrap();
            if expected == Expected::Empty {
                assert!(provider.list_tools().is_empty());
            } else {
                let [spec] = provider.list_tools() else {
                    panic!("expected only second")
                };
                assert_eq!(spec.name.as_str(), "second");
                assert_eq!(spec.mutability, ToolMutability::ReadOnly);
                let ctx = ToolCallContext {
                    authorization: None,
                    conversation_key: ConversationKey::parse("local:catalog").unwrap(),
                    caller_role: PrincipalRole::Owner,
                    caller_id: "owner".into(),
                    max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
                };
                let output = provider.call(&ctx, "second", json!({})).await.unwrap();
                assert_eq!(output.content, "ok");
            }
            provider.shutdown().await;
        }
    }
}

#[tokio::test]
async fn http_directory_transaction_and_delete() {
    for (pages, expected) in cases() {
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let total = pages.len();
        let deleted = Arc::new(AtomicBool::new(false));
        let closed = deleted.clone();
        let route = post(move |Json(req): Json<Value>| {
            let pages = pages.clone();
            let calls = calls.clone();
            async move {
                let result = match req.get("method").unwrap().as_str().unwrap() {
                    "tools/list" => {
                        let index = calls.fetch_add(1, Ordering::SeqCst);
                        let params = index.checked_sub(1).map_or_else(
                            || json!({}),
                            |prev| json!({"cursor":pages.get(prev).unwrap().get("nextCursor").unwrap()}),
                        );
                        assert_eq!(req.get("params"), Some(&params));
                        let page = pages.get(index).unwrap().clone();
                        if page.is_null() {
                            std::future::pending::<()>().await;
                        }
                        page
                    }
                    "tools/call" => json!({"content":[{"type":"text","text":"ok"}]}),
                    _ => json!({}),
                };
                (
                    [("mcp-session-id", "catalog")],
                    Json(json!({"jsonrpc":"2.0","id":req.get("id"),"result":result})),
                )
            }
        })
        .delete(move |headers: HeaderMap| async move {
            assert_eq!(headers.get("mcp-session-id").unwrap(), "catalog");
            closed.store(true, Ordering::SeqCst);
            StatusCode::NO_CONTENT
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/mcp", route))
                .await
                .unwrap();
        });
        let cfg = config(McpTransportConfig::StreamableHttp {
            url,
            bearer_token_ref: None,
            timeout_ms: Some(if expected == Expected::Timeout {
                1000
            } else {
                5000
            }),
        });
        verify(
            McpHttpProvider::connect(
                &cfg,
                SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
                None,
            )
            .await,
            expected,
            "mcp_http",
        )
        .await;
        assert_eq!(count.load(Ordering::SeqCst), total);
        assert!(deleted.load(Ordering::SeqCst));
        task.abort();
    }
}

#[test]
fn connect_future_is_send_for_reload() {
    fn assert_send(_: impl Send) {}
    assert_send(crate::connect_mcp_providers(
        &[],
        &SsrfSafeHttpClient::new(),
        None,
    ));
}

#[tokio::test(start_paused = true)]
async fn later_pages_cannot_reset_the_deadline() {
    let empty = BTreeSet::new();
    let mut calls = 0_u8;
    let result = discover(
        "test",
        Duration::from_secs(90),
        &empty,
        &empty,
        |_, budget| {
            calls = calls.saturating_add(1);
            let cursor = calls.to_string();
            async move {
                tokio::time::sleep(Duration::from_secs(35)).await;
                Ok((json!({"tools":[], "nextCursor":cursor}), budget))
            }
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(SolenError::Timeout { component: "test" })
    ));
    assert_eq!(calls, 2);
}

#[tokio::test]
async fn cumulative_directory_limits() {
    let empty = BTreeSet::new();
    for (key, value) in [
        ("padding", json!("x".repeat(MAX_DIRECTORY_BYTES / 2))),
        (
            "tools",
            Value::Array(
                (0..MAX_TOOLS)
                    .map(|i| json!({"name":format!("tool{i}"),"inputSchema":{"type":"object"}}))
                    .collect(),
            ),
        ),
    ] {
        let mut second = json!({"tools":[]});
        second.as_object_mut().unwrap().insert(key.into(), value);
        let first = json!({"tools":[{"name":"first","inputSchema":{"type":"object"}}],"padding":"x".repeat(MAX_DIRECTORY_BYTES / 2),"nextCursor":"next"});
        let mut pages = [first, second].into_iter();
        let result = discover("test", MAX_DURATION, &empty, &empty, |_, mut budget| {
            let page = pages.next().unwrap();
            async move {
                budget.charge(serde_json::to_vec(&page).unwrap().len())?;
                Ok((page, budget))
            }
        })
        .await;
        assert!(matches!(result, Err(SolenError::Permanent { .. })));
        assert_eq!(pages.len(), 0);
    }
}

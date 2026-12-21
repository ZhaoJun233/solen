//! Regression tests: MCP HTTP body/SSE read timeouts surface as `Timeout`, never `Transient`.

use std::time::Duration;

use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::ToolName;

use crate::mcp_http::McpHttpProvider;
use crate::ssrf::SsrfSafeHttpClient;

async fn spawn_stalling_mcp_server(
    content_type: &'static str,
    body_prefix: &'static str,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let Ok((mut socket, _peer)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 4096];
        drop(socket.read(&mut buf).await);
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
        );
        drop(socket.write_all(headers.as_bytes()).await);
        drop(socket.write_all(body_prefix.as_bytes()).await);
        drop(socket.flush().await);
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    (addr, task)
}

fn stalling_config(addr: std::net::SocketAddr) -> McpServerConfig {
    McpServerConfig {
        id: "stalling_mcp".to_owned(),
        enabled: true,
        transport: McpTransportConfig::StreamableHttp {
            url: format!("http://{addr}/mcp"),
            bearer_token_ref: None,
            timeout_ms: Some(150),
        },
        allowed_tools: vec![ToolName::parse("live.ping").expect("name")],
        read_only_tools: vec![ToolName::parse("live.ping").expect("name")],
    }
}

async fn assert_connect_timeout(content_type: &'static str, body_prefix: &'static str) {
    let (addr, server_task) = spawn_stalling_mcp_server(content_type, body_prefix).await;
    let cfg = stalling_config(addr);
    let err = McpHttpProvider::connect(
        &cfg,
        SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
        None,
    )
    .await
    .expect_err("stalled MCP HTTP response must time out");
    assert!(
        matches!(
            err,
            SolenError::Timeout {
                component: "mcp_http"
            }
        ),
        "expected mcp_http timeout, got {err:?}"
    );
    assert_eq!(err.kind(), ErrorKind::Timeout);
    server_task.abort();
}

#[tokio::test]
async fn stalled_json_body_maps_to_timeout() {
    assert_connect_timeout("application/json", "{\"jsonrpc\":").await;
}

#[tokio::test]
async fn stalled_sse_stream_maps_to_timeout() {
    assert_connect_timeout("text/event-stream", ": keepalive\n\n").await;
}

//! Advance the transport clock only once MCP has received the response prefix.

use std::cell::RefCell;
use std::time::Duration;

use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::error::{ErrorKind, SolenError};
use solen_core::ports::ToolName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::oneshot;

use crate::mcp_http::McpHttpProvider;
use crate::ssrf::SsrfSafeHttpClient;

struct Prefix {
    remaining: &'static [u8],
    received: Option<oneshot::Sender<()>>,
}

tokio::task_local! { static PREFIX: RefCell<Prefix>; }

pub(super) fn observe_body(bytes: &[u8]) {
    if let Ok(Some(received)) = PREFIX.try_with(|prefix| {
        let mut prefix = prefix.borrow_mut();
        prefix.remaining = prefix
            .remaining
            .strip_prefix(bytes)
            .expect("unexpected response bytes");
        prefix
            .remaining
            .is_empty()
            .then(|| prefix.received.take().expect("first prefix"))
    }) {
        received.send(()).expect("clock receiver");
    }
}

async fn assert_connect_timeout(content_type: &'static str, body_prefix: &'static str) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (release, finish) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buf = [0_u8; 4096];
        assert!(socket.read(&mut buf).await.expect("read request") > 0);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{body_prefix}"
        );
        socket
            .write_all(response.as_bytes())
            .await
            .expect("write prefix");
        socket.flush().await.expect("flush prefix");
        finish.await.expect("release stalled body");
    });
    let cfg = McpServerConfig {
        id: "stalling_mcp".to_owned(),
        enabled: true,
        transport: McpTransportConfig::StreamableHttp {
            url: format!("http://{addr}/mcp"),
            bearer_token_ref: None,
            timeout_ms: Some(60_000),
        },
        allowed_tools: vec![ToolName::parse("live.ping").expect("name")],
        read_only_tools: vec![ToolName::parse("live.ping").expect("name")],
    };
    let (received, ready) = oneshot::channel();
    let prefix = RefCell::new(Prefix {
        remaining: body_prefix.as_bytes(),
        received: Some(received),
    });
    let connect = PREFIX.scope(
        prefix,
        McpHttpProvider::connect(
            &cfg,
            SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
            None,
        ),
    );
    let (result, observed) = tokio::join!(connect, async {
        ready.await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        Ok::<_, oneshot::error::RecvError>(())
    });
    let released = release.send(());
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server stalled before receiving request")
        .expect("server join");
    released.expect("server waiting for client");
    observed.expect("client received headers and complete prefix");
    let err = result.expect_err("stalled MCP HTTP response must time out");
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
}

#[tokio::test]
async fn stalled_json_body_maps_to_timeout() {
    assert_connect_timeout("application/json", "{\"jsonrpc\":").await;
}

#[tokio::test]
async fn stalled_sse_stream_maps_to_timeout() {
    assert_connect_timeout("text/event-stream", ": keepalive\n\n").await;
}

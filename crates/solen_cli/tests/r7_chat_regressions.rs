//! Process boundaries for generation failures and online error receipts.
use axum::{Json, Router};
use serde_json::Value;
use std::process::{Command, Output};

enum Mode {
    Standalone,
    #[cfg(unix)]
    Online,
}

async fn chat(root: &std::path::Path, mode: Mode) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_solen"));
    command
        .current_dir(root)
        .args(["chat", "--config", "config.toml", "--message", "hello"]);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("SOLEN_") {
            command.env_remove(key);
        }
    }
    if matches!(mode, Mode::Standalone) {
        command
            .arg("--standalone")
            .env("SOLEN_MASTER_KEY", "synthetic".repeat(5));
    }
    tokio::task::spawn_blocking(move || command.output().expect("chat"))
        .await
        .expect("join")
}

fn assert_failure(output: &Output, code: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(diagnostic.contains(code), "{diagnostic}");
    assert!(!diagnostic.contains("private-marker"));
}

#[tokio::test]
async fn standalone_never_prints_unfinished_or_hidden_content() {
    let tool = br#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call","type":"function","function":{"name":"lookup","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}

data: [DONE]

"#;
    let thought = br#"data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"private-marker"}]},"finishReason":"STOP"}],"usageMetadata":{"totalTokenCount":17}}

"#;
    for (kind, payload, code) in [
        ("openai_compatible", &tool[..], "incomplete_generation"),
        (
            "openai_compatible",
            b"data: private-marker\xff\n\n",
            "invalid_stream_encoding",
        ),
        ("gemini", thought, "incomplete_generation"),
    ] {
        let root = tempfile::tempdir().expect("root");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = Router::new().fallback(move |Json(body): Json<Value>| async move {
            assert!(body.get("tools").is_none());
            ([("content-type", "text/event-stream")], payload)
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("mock");
        });
        std::fs::write(root.path().join("config.toml"), format!("[storage]\ndata_dir='data'\n[[providers]]\nid='mock'\nkind='{kind}'\nbase_url='http://{addr}/v1'\ndefault_model='mock'\n")).expect("config");
        assert_failure(&chat(root.path(), Mode::Standalone).await, code);
        server.abort();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn online_chat_preserves_exhausted_code_over_unix_socket() {
    use solen_channels::local_ipc::{FrameReadOutcome, encode_response_frame, read_bounded_frame};
    use solen_core::ports::{
        LocalIpcErrorResponse, LocalIpcResponse, local_ipc_run_dir, local_ipc_socket_path,
    };
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncWriteExt;
    let root = tempfile::tempdir().expect("root");
    let data = root.path().join("data");
    let run = local_ipc_run_dir(&data);
    std::fs::create_dir_all(&run).expect("run");
    for dir in [&data, &run] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
    }
    let socket = local_ipc_socket_path(&data);
    let listener = tokio::net::UnixListener::bind(&socket).expect("bind");
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).expect("mode");
    std::fs::write(
        root.path().join("config.toml"),
        format!("[storage]\ndata_dir='{}'\n", data.display()),
    )
    .expect("config");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        assert!(matches!(
            read_bounded_frame(&mut stream, 65_536).await.expect("read"),
            FrameReadOutcome::Frame { .. }
        ));
        let frame = encode_response_frame(&LocalIpcResponse::Error(LocalIpcErrorResponse {
            code: "tool_rounds_exhausted".into(),
            detail: "private-marker".into(),
            trace_id: "trace".into(),
        }))
        .expect("frame");
        stream.write_all(&frame).await.expect("write");
    });
    assert_failure(
        &chat(root.path(), Mode::Online).await,
        "tool_rounds_exhausted",
    );
    server.await.expect("receipt");
}

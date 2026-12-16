//! Run the actual CLI against an isolated HTTP listener, including exit status and output checks.
use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    response::Redirect,
    routing::get,
};
use std::{
    process::{Command, Output},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::net::TcpListener;

const TOKEN: &str = "synthetic-status-token-10001";
async fn run(port: u16, args: &[&str], env_name: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_solen"));
    command
        .arg("status")
        .args(args)
        .env_remove("SOLEN_CONTROL_TOKEN")
        .env("SOLEN_PORT", port.to_string());
    if let Some(name) = env_name {
        command.env(name, TOKEN);
    }
    let output = tokio::task::spawn_blocking(move || command.output().expect("execute"))
        .await
        .expect("join");
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(TOKEN));
    }
    output
}
async fn serve(app: Router) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let port = listener.local_addr().expect("address").port();
    (
        port,
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        }),
    )
}
async fn public(headers: HeaderMap) -> StatusCode {
    if headers.contains_key("authorization") {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    }
}
#[tokio::test]
async fn native_probes_send_credentials_only_for_status_and_filter_output() {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let app=Router::new().route("/healthz",get(public)).route("/readyz",get(public)).route("/api/v1/status",get(move|headers:HeaderMap|async move {
        count.fetch_add(1,Ordering::SeqCst);
        if headers.get("authorization").and_then(|v|v.to_str().ok())!=Some(&format!("Bearer {TOKEN}")){return (StatusCode::UNAUTHORIZED,String::new());}
        (StatusCode::OK,serde_json::json!({"ready":true,"runtime":{"active_actors":3,"secret":TOKEN},"api_key_ref":TOKEN}).to_string())
    }));
    let (port, task) = serve(app).await;
    for probe in ["healthz", "readyz"] {
        let out = run(port, &["--probe", probe], Some("SOLEN_CONTROL_TOKEN")).await;
        assert_eq!(out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&out.stdout).contains(probe));
    }
    assert_eq!(run(port, &[], None).await.status.code(), Some(1));
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    let output = run(port, &["--format", "json"], Some("SOLEN_CONTROL_TOKEN")).await;
    assert_eq!(output.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(
        parsed.pointer("/runtime/active_actors"),
        Some(&serde_json::json!(3))
    );
    let url = format!("http://127.0.0.1:{port}/");
    let output = run(
        port,
        &[
            "--probe",
            "status",
            "--url",
            &url,
            "--token-env",
            "SYNTHETIC_TEST_TOKEN",
        ],
        Some("SYNTHETIC_TEST_TOKEN"),
    )
    .await;
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("ready=true"));
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    task.abort();
}
#[tokio::test]
async fn redirects_large_bodies_bad_schemes_non_success_and_closed_ports_fail() {
    let app = Router::new()
        .route("/readyz", get(|| async { StatusCode::SERVICE_UNAVAILABLE }))
        .route("/healthz", get(|| async { "x".repeat(1_048_577) }))
        .route(
            "/api/v1/status",
            get(|| async { Redirect::temporary("/target") }),
        )
        .route("/target", get(|| async { r#"{"ready":true}"# }));
    let (port, task) = serve(app).await;
    for probe in ["healthz", "readyz", "status"] {
        assert_eq!(
            run(port, &["--probe", probe], Some("SOLEN_CONTROL_TOKEN"))
                .await
                .status
                .code(),
            Some(1)
        );
    }
    for url in [
        "file:///test",
        "https://user@example.com",
        "http://example.com/?x=1",
    ] {
        assert_eq!(
            run(port, &["--url", url], Some("SOLEN_CONTROL_TOKEN"))
                .await
                .status
                .code(),
            Some(1)
        );
    }
    for timeout in ["199", "30001"] {
        assert!(
            !run(port, &["--timeout-ms", timeout], None)
                .await
                .status
                .success()
        );
    }
    task.abort();
    drop(task.await);
    assert_eq!(
        run(port, &["--probe", "readyz"], None).await.status.code(),
        Some(1)
    );
}

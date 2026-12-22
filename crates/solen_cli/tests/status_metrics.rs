//! `solen status` runtime telemetry projections: RSS, token budget, and provider circuit states.
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::{Value, json};
use std::process::{Command, Output};
use tokio::net::TcpListener;

const TOKEN: &str = "synthetic-status-metrics-token-10001";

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

async fn run_status(port: u16, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_solen"));
    command
        .arg("status")
        .args(args)
        .env_remove("SOLEN_CONTROL_TOKEN")
        .env_remove("SOLEN_CONFIG")
        .env("SOLEN_PORT", port.to_string())
        .env("SOLEN_CONTROL_TOKEN", TOKEN);
    tokio::task::spawn_blocking(move || command.output().expect("execute"))
        .await
        .expect("join")
}

fn require_token(headers: &HeaderMap) -> Result<(), StatusCode> {
    if headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        == Some(&format!("Bearer {TOKEN}"))
    {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[tokio::test]
async fn status_projects_null_rss_disabled_budget_and_all_circuit_states() {
    let app = Router::new().route(
        "/api/v1/status",
        get(move |headers: HeaderMap| async move {
            if require_token(&headers).is_err() {
                return (StatusCode::UNAUTHORIZED, Json(json!(null)));
            }
            (
                StatusCode::OK,
                Json(json!({
                    "ready": true,
                    "runtime": {
                        "active_actors": 2,
                        "channel_count": 1,
                        "provider_count": 4,
                        "tool_count": 3,
                        "reminders_compiled": false,
                        "reminders_enabled": false,
                        "backpressure": {"dropped_turns": 4, "mailbox_full": 9},
                        "rss_kib": null,
                        "token_budget": null,
                        "secret_extra": TOKEN
                    },
                    "providers": [
                        {"id": "p-closed", "kind": "openai_compatible", "default_model": "m1", "priority": 10, "supports_vision": false, "circuit_state": "closed", "api_key_ref": TOKEN},
                        {"id": "p-open", "kind": "anthropic", "default_model": "m2", "priority": 20, "supports_vision": true, "circuit_state": "open"},
                        {"id": "p-half", "kind": "gemini", "default_model": "m3", "priority": 30, "supports_vision": false, "circuit_state": "half_open"},
                        {"id": "p-unknown", "kind": "openai_compatible", "default_model": "m4", "priority": 40, "supports_vision": false, "circuit_state": "unknown"}
                    ],
                    "channels": [{"kind": "local", "label": "Synthetic Local Channel"}],
                    "api_key_ref": TOKEN
                })),
            )
        }),
    );
    let (port, task) = serve(app).await;
    let text = run_status(port, &[]).await;
    assert_eq!(text.status.code(), Some(0));
    let rendered = String::from_utf8_lossy(&text.stdout);
    for expected in [
        "ready=true",
        "rss_kib=N/A",
        "token_budget=disabled",
        "id=p-closed,circuit_state=closed",
        "id=p-open,circuit_state=open",
        "id=p-half,circuit_state=half_open",
        "id=p-unknown,circuit_state=unknown",
    ] {
        assert!(
            rendered.contains(expected),
            "missing {expected:?} in {rendered}"
        );
    }
    assert!(!rendered.contains(TOKEN));

    let json_out = run_status(port, &["--format", "json"]).await;
    assert_eq!(json_out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&json_out.stdout).contains(TOKEN));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("status json");
    assert_eq!(parsed.pointer("/runtime/rss_kib"), Some(&Value::Null));
    assert_eq!(parsed.pointer("/runtime/token_budget"), Some(&Value::Null));
    assert_eq!(
        parsed.pointer("/runtime/backpressure/dropped_turns"),
        Some(&json!(4))
    );
    assert!(parsed.pointer("/runtime/secret_extra").is_none());
    let states: Vec<&str> = parsed
        .pointer("/providers")
        .and_then(Value::as_array)
        .expect("providers array")
        .iter()
        .filter_map(|provider| provider.get("circuit_state").and_then(Value::as_str))
        .collect();
    assert_eq!(states, vec!["closed", "open", "half_open", "unknown"]);
    assert_eq!(
        parsed.pointer("/channels/0/label"),
        Some(&json!("Synthetic Local Channel"))
    );
    task.abort();
}

#[tokio::test]
async fn status_projects_rss_and_full_token_budget_window_fields() {
    let app = Router::new().route(
        "/api/v1/status",
        get(move |headers: HeaderMap| async move {
            if require_token(&headers).is_err() {
                return (StatusCode::UNAUTHORIZED, Json(json!(null)));
            }
            (
                StatusCode::OK,
                Json(json!({
                    "service": "solen",
                    "version": "0.1.0-alpha.1",
                    "timestamp_unix": 1_700_000_000,
                    "ready": true,
                    "components": {"engine": true, "storage": true},
                    "runtime": {
                        "active_actors": 1,
                        "rss_kib": 2048,
                        "token_budget": {
                            "window_utc_day": "2026-12-21",
                            "daily_limit": 1000,
                            "used_tokens": 300,
                            "reserved_tokens": 100,
                            "settled_tokens": 150,
                            "unresolved_tokens": 50,
                            "remaining_tokens": 700,
                            "active_reserved_attempts": 1,
                            "unresolved_attempts": 1,
                            "per_turn_max_tokens": 500,
                            "max_output_tokens_per_call": 256,
                            "secret_extra": TOKEN
                        }
                    },
                    "providers": [
                        {"id": "p1", "kind": "openai_compatible", "default_model": "m1", "priority": 10, "supports_vision": false, "circuit_state": "unknown"}
                    ],
                    "channels": []
                })),
            )
        }),
    );
    let (port, task) = serve(app).await;
    let text = run_status(port, &[]).await;
    assert_eq!(text.status.code(), Some(0));
    let rendered = String::from_utf8_lossy(&text.stdout);
    for expected in [
        "rss_kib=2048",
        "token_budget=day=2026-12-21,limit=1000,used=300,reserved=100,settled=150,unresolved=50,remaining=700,active_reserved_attempts=1,unresolved_attempts=1,per_turn_max_tokens=500,max_output_tokens_per_call=256",
        "circuit_state=unknown",
    ] {
        assert!(
            rendered.contains(expected),
            "missing {expected:?} in {rendered}"
        );
    }
    assert!(!rendered.contains(TOKEN));

    let json_out = run_status(port, &["--format", "json"]).await;
    assert_eq!(json_out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&json_out.stdout).contains(TOKEN));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("status json");
    assert_eq!(parsed.pointer("/version"), Some(&json!("0.1.0-alpha.1")));
    assert_eq!(
        parsed.pointer("/timestamp_unix"),
        Some(&json!(1_700_000_000))
    );
    assert_eq!(parsed.pointer("/components/engine"), Some(&json!(true)));
    assert_eq!(parsed.pointer("/runtime/rss_kib"), Some(&json!(2048)));
    for (path, expected) in [
        ("/runtime/token_budget/window_utc_day", json!("2026-12-21")),
        ("/runtime/token_budget/daily_limit", json!(1000)),
        ("/runtime/token_budget/used_tokens", json!(300)),
        ("/runtime/token_budget/reserved_tokens", json!(100)),
        ("/runtime/token_budget/settled_tokens", json!(150)),
        ("/runtime/token_budget/unresolved_tokens", json!(50)),
        ("/runtime/token_budget/remaining_tokens", json!(700)),
        ("/runtime/token_budget/active_reserved_attempts", json!(1)),
        ("/runtime/token_budget/unresolved_attempts", json!(1)),
        ("/runtime/token_budget/per_turn_max_tokens", json!(500)),
        (
            "/runtime/token_budget/max_output_tokens_per_call",
            json!(256),
        ),
    ] {
        assert_eq!(parsed.pointer(path), Some(&expected), "mismatch at {path}");
    }
    assert!(
        parsed
            .pointer("/runtime/token_budget/secret_extra")
            .is_none()
    );
    assert_eq!(
        parsed.pointer("/providers/0/circuit_state"),
        Some(&json!("unknown"))
    );
    task.abort();
}

#[tokio::test]
async fn status_projects_exact_mixed_reserved_and_unresolved_tokens() {
    let app = Router::new().route(
        "/api/v1/status",
        get(move |headers: HeaderMap| async move {
            if require_token(&headers).is_err() {
                return (StatusCode::UNAUTHORIZED, Json(json!(null)));
            }
            (
                StatusCode::OK,
                Json(json!({
                    "service": "solen",
                    "version": "0.1.0-alpha.1",
                    "timestamp_unix": 1_700_000_000,
                    "ready": true,
                    "components": {"engine": true, "storage": true},
                    "runtime": {
                        "active_actors": 1,
                        "rss_kib": 2048,
                        "token_budget": {
                            "window_utc_day": "2026-12-21",
                            "daily_limit": 5000,
                            "used_tokens": 1100,
                            "reserved_tokens": 1000,
                            "settled_tokens": 0,
                            "unresolved_tokens": 100,
                            "remaining_tokens": 3900,
                            "active_reserved_attempts": 1,
                            "unresolved_attempts": 1,
                            "per_turn_max_tokens": 500,
                            "max_output_tokens_per_call": 256
                        }
                    },
                    "providers": [],
                    "channels": []
                })),
            )
        }),
    );
    let (port, task) = serve(app).await;
    let text = run_status(port, &[]).await;
    assert_eq!(text.status.code(), Some(0));
    let rendered = String::from_utf8_lossy(&text.stdout);
    for expected in [
        "reserved=1000",
        "unresolved=100",
        "used=1100",
        "remaining=3900",
    ] {
        assert!(
            rendered.contains(expected),
            "missing {expected:?} in {rendered}"
        );
    }

    let json_out = run_status(port, &["--format", "json"]).await;
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("status json");
    assert_eq!(
        parsed.pointer("/runtime/token_budget/reserved_tokens"),
        Some(&json!(1000))
    );
    assert_eq!(
        parsed.pointer("/runtime/token_budget/unresolved_tokens"),
        Some(&json!(100))
    );
    task.abort();
}

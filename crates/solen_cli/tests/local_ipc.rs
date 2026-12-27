//! CLI local IPC, standalone no-tools boundary, hot backup delegation, and online doctor tests.
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

use std::sync::{Arc, Mutex};

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};
use tokio::net::TcpListener;

const CLEAN_ENV: &[&str] = &[
    "SOLEN_CONFIG",
    "SOLEN_MASTER_KEY",
    "SOLEN_CONTROL_TOKEN",
    "SOLEN_CONTROL_TOKEN_REF",
    "SOLEN_BIND_HOST",
    "SOLEN_PORT",
    "SOLEN_DATA_DIR",
    "SOLEN_LOG_LEVEL",
];
const SYNTHETIC_KEY: &str = "solen-cli-local-ipc-key-10001-abcdef0123456789";

fn solen(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_solen"));
    cmd.current_dir(cwd);
    for name in CLEAN_ENV {
        cmd.env_remove(name);
    }
    cmd
}

fn toml_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn write_minimal_config(tmp: &Path, data_dir: &Path) -> String {
    let cfg = tmp.join("config.toml");
    let body = format!("[storage]\ndata_dir = \"{}\"\n", toml_path(data_dir));
    std::fs::write(&cfg, body).expect("write config");
    cfg.to_string_lossy().into_owned()
}

#[derive(Default)]
struct Captured(Mutex<Vec<Value>>);

async fn spawn_capturing_mock() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<Captured>,
) {
    let captured = Arc::new(Captured::default());
    let state = Arc::clone(&captured);
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |State(()): State<()>, Json(body): Json<Value>| {
                let state = Arc::clone(&state);
                async move {
                    if let Ok(mut guard) = state.0.lock() {
                        guard.push(body);
                    }
                    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"standalone-reply-10001\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(sse))
                        .expect("mock sse")
                }
            }),
        )
        .with_state(());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });
    (addr, server, captured)
}

#[tokio::test]
async fn chat_standalone_enforces_zero_tools_boundary() {
    let (addr, server, captured) = spawn_capturing_mock().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let cfg = tmp.path().join("config.toml");
    let body = format!(
        "[storage]\ndata_dir = \"{}\"\n\n[[providers]]\nid = \"mock\"\nkind = \"openai_compatible\"\nbase_url = \"http://{addr}/v1\"\ndefault_model = \"mock-1\"\n",
        toml_path(&data_dir)
    );
    std::fs::write(&cfg, body).expect("write config");

    let tmp_path = tmp.path().to_path_buf();
    let cfg_arg = cfg.to_string_lossy().into_owned();
    let output = tokio::task::spawn_blocking(move || {
        solen(&tmp_path)
            .env("SOLEN_MASTER_KEY", SYNTHETIC_KEY)
            .args([
                "chat",
                "--standalone",
                "--config",
                &cfg_arg,
                "--session",
                "pipe1",
                "--message",
                "Hello standalone",
            ])
            .output()
            .expect("run standalone chat")
    })
    .await
    .expect("join");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout, "standalone-reply-10001\n");

    let requests = captured.0.lock().expect("lock captured");
    assert_eq!(requests.len(), 1);
    let request = requests.first().expect("captured request");
    assert!(
        request.get("tools").is_none(),
        "tool definitions leaked: {request}"
    );
    assert!(request.get("tool_choice").is_none());
    drop(requests);
    server.abort();
}

#[tokio::test]
async fn standalone_rejections_never_call_the_provider() {
    let (addr, server, captured) = spawn_capturing_mock().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    std::fs::write(&cfg, format!("[engine]\ncontext_token_budget = 256\n[storage]\ndata_dir = \"{}\"\n[[providers]]\nid = \"mock\"\nkind = \"openai_compatible\"\nbase_url = \"http://{addr}/v1\"\ndefault_model = \"mock-1\"\n", toml_path(&tmp.path().join("data")))).expect("config");
    for (text, alias, code) in [
        ("x".repeat(2048), None, "context_budget_exceeded"),
        ("test".into(), Some("default"), "unknown_model_alias"),
    ] {
        let mut cmd = solen(tmp.path());
        cmd.env("SOLEN_MASTER_KEY", SYNTHETIC_KEY)
            .args(["chat", "--standalone", "--config"])
            .arg(&cfg)
            .args(["--message", &text]);
        if let Some(alias) = alias {
            cmd.args(["--model", alias]);
        }
        let output = tokio::task::spawn_blocking(move || cmd.output().expect("chat"))
            .await
            .expect("join");
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(code),
            "{output:?}"
        );
        assert!(captured.0.lock().expect("capture").is_empty());
    }
    server.abort();
}

#[tokio::test]
async fn chat_standalone_reports_lock_conflict_guidance() {
    let (addr, server, _captured) = spawn_capturing_mock().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let cfg = tmp.path().join("config.toml");
    let body = format!(
        "[storage]\ndata_dir = \"{}\"\n\n[[providers]]\nid = \"mock\"\nkind = \"openai_compatible\"\nbase_url = \"http://{addr}/v1\"\ndefault_model = \"mock-1\"\n",
        toml_path(&data_dir)
    );
    std::fs::write(&cfg, body).expect("write config");
    let mut loaded = solen_core::config::SolenConfig::default();
    loaded.storage.data_dir = data_dir;
    let storage = SolenStorage::open_with_options(
        &loaded.storage,
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(MasterKey::new(SYNTHETIC_KEY).expect("key")),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open lock holder");
    let tmp_path = tmp.path().to_path_buf();
    let cfg_arg = cfg.to_string_lossy().into_owned();
    let conflicted = tokio::task::spawn_blocking(move || {
        solen(&tmp_path)
            .env("SOLEN_MASTER_KEY", SYNTHETIC_KEY)
            .args([
                "chat",
                "--standalone",
                "--config",
                &cfg_arg,
                "--message",
                "Hi",
            ])
            .output()
            .expect("run locked standalone chat")
    })
    .await
    .expect("join");
    assert!(!conflicted.status.success());
    let stderr = String::from_utf8_lossy(&conflicted.stderr);
    assert!(stderr.contains("solen.lock"), "{stderr}");
    assert!(stderr.contains("--standalone"), "{stderr}");
    assert!(stderr.contains("UDS"), "{stderr}");
    storage
        .checkpoint_and_close()
        .await
        .expect("close lock holder");
    server.abort();
}

#[cfg(not(unix))]
#[tokio::test]
async fn chat_without_standalone_fails_explicitly_on_non_linux() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let cfg = write_minimal_config(tmp.path(), &data_dir);
    let tmp_path = tmp.path().to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        solen(&tmp_path)
            .args(["chat", "--config", &cfg, "--message", "Hi"])
            .output()
            .expect("run online chat")
    })
    .await
    .expect("join");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--standalone"), "{stderr}");
    assert!(stderr.contains("Linux"), "{stderr}");
}

#[tokio::test]
async fn backup_offline_subprocess_writes_verified_artifact() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let cfg = write_minimal_config(tmp.path(), &data_dir);
    let target = tmp.path().join("offline-backup.db");
    let tmp_path = tmp.path().to_path_buf();
    let target_arg = target.to_string_lossy().into_owned();
    let output: Output = tokio::task::spawn_blocking(move || {
        solen(&tmp_path)
            .env("SOLEN_MASTER_KEY", SYNTHETIC_KEY)
            .args(["backup", "--config", &cfg, "--output", &target_arg])
            .output()
            .expect("run offline backup")
    })
    .await
    .expect("join");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("backup ok:"), "{stdout}");
    assert!(target.is_file(), "offline backup artifact missing");
}

#[cfg(unix)]
mod unix_tests {
    use super::{SYNTHETIC_KEY, solen, toml_path};
    use serde_json::Value;
    use solen_channels::local_ipc::{
        FrameReadOutcome, decode_request_body, encode_response_frame, read_bounded_frame,
    };
    use solen_core::ports::{
        LocalIpcBackupRequest, LocalIpcBackupResponse, LocalIpcChatRequest, LocalIpcRequest,
        LocalIpcResponse, OnlineDoctorCheck, OnlineDoctorProbeRequest, OnlineDoctorReport,
        OnlineDoctorStatus, local_ipc_run_dir, local_ipc_socket_path,
    };
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{UnixListener, UnixStream};

    const KEY: &str = SYNTHETIC_KEY;

    fn prepare_fake_socket(data_dir: &Path) -> (UnixListener, PathBuf) {
        let run_dir = local_ipc_run_dir(data_dir);
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))
            .expect("data dir mode");
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))
            .expect("run dir mode");
        let socket = local_ipc_socket_path(data_dir);
        if socket.exists() {
            std::fs::remove_file(&socket).expect("remove previous fake socket");
        }
        let listener = UnixListener::bind(&socket).expect("bind fake socket");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .expect("socket mode");
        (listener, socket)
    }

    async fn read_request(stream: &mut UnixStream) -> LocalIpcRequest {
        let outcome = read_bounded_frame(stream, 65_536)
            .await
            .expect("read frame");
        let FrameReadOutcome::Frame { body, .. } = outcome else {
            panic!("expected request frame");
        };
        decode_request_body(&body).expect("decode request")
    }

    async fn write_response(stream: &mut UnixStream, response: &LocalIpcResponse) {
        let frame = encode_response_frame(response).expect("encode response");
        stream.write_all(&frame).await.expect("write response");
        stream.flush().await.expect("flush response");
    }

    fn write_config(tmp: &Path) -> (String, PathBuf) {
        let data_dir = tmp.join("data");
        let cfg = tmp.join("config.toml");
        std::fs::write(
            &cfg,
            format!("[storage]\ndata_dir = \"{}\"\n", toml_path(&data_dir)),
        )
        .expect("write config");
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600))
            .expect("config mode");
        (cfg.to_string_lossy().into_owned(), data_dir)
    }

    #[tokio::test]
    async fn chat_online_defaults_to_uds_single_message() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (cfg, data_dir) = write_config(tmp.path());
        let (listener, _socket) = prepare_fake_socket(&data_dir);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept single");
            let request = read_request(&mut stream).await;
            write_response(
                &mut stream,
                &LocalIpcResponse::Chat(solen_core::ports::LocalIpcChatResponse::replied(
                    "uds-reply-10001",
                    "trace-10001",
                )),
            )
            .await;
            request
        });
        let tmp_path = tmp.path().to_path_buf();
        let output = tokio::task::spawn_blocking(move || {
            solen(&tmp_path)
                .args([
                    "chat",
                    "--config",
                    &cfg,
                    "--session",
                    "cli",
                    "--message",
                    "Hello UDS",
                ])
                .output()
                .expect("run uds chat")
        })
        .await
        .expect("join");
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("uds-reply-10001"), "{stdout}");
        assert!(!stdout.contains("[standalone]"), "{stdout}");
        let request = server.await.expect("server join");
        assert_eq!(
            request,
            LocalIpcRequest::Chat(LocalIpcChatRequest {
                conversation_key: "local:cli".to_owned(),
                text: "Hello UDS".to_owned(),
                model_alias: None,
                request_id: None,
            })
        );
    }

    #[tokio::test]
    async fn chat_failures_are_nonzero_and_never_print_a_reply() {
        use solen_core::ports::{LocalIpcChatCode as Code, LocalIpcChatResponse};
        for (code, detail) in [
            (Code::Duplicate, None),
            (Code::Suppressed, None),
            (Code::Cancelled, None),
            (Code::Backpressure, None),
            (Code::Timeout, None),
            (Code::PolicyDenied, None),
            (Code::InternalError, None),
            (Code::SafeErrorDeliveryFailed, None),
            (Code::SafeErrorDeliveryIncomplete, None),
            (Code::InternalError, Some("safe_error_delivered")),
            (Code::InternalError, Some("delivery_incomplete")),
            (Code::Replied, None),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (cfg, data_dir) = write_config(tmp.path());
            let (listener, _socket) = prepare_fake_socket(&data_dir);
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let _request = read_request(&mut stream).await;
                let mut receipt = LocalIpcChatResponse::new(code, "trace");
                receipt.error_code = detail.map(str::to_owned);
                receipt.detail = Some("uncertain".into());
                if code != Code::Replied {
                    receipt.reply = Some("fallback".into());
                }
                write_response(&mut stream, &LocalIpcResponse::Chat(receipt)).await;
            });
            let mut cmd = solen(tmp.path());
            cmd.args(["chat", "--config", &cfg, "--message", "hello"]);
            let output = tokio::task::spawn_blocking(move || cmd.output().expect("chat"))
                .await
                .expect("join");
            server.await.expect("server");
            assert!(
                !output.status.success() && output.stdout.is_empty(),
                "{output:?}"
            );
            let reason = if code == Code::Replied {
                "empty_reply"
            } else {
                detail.unwrap_or(code.as_str())
            };
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(reason), "{output:?}");
            if detail == Some("delivery_incomplete") {
                assert!(stderr.contains("uncertain"));
            }
        }
    }

    #[tokio::test]
    async fn chat_online_interactive_opens_one_request_per_line_and_stops_on_exit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (cfg, data_dir) = write_config(tmp.path());
        let (listener, _socket) = prepare_fake_socket(&data_dir);
        let interactive = tokio::spawn(async move {
            let mut requests = Vec::new();
            let (mut stream, _) = listener.accept().await.expect("first denied");
            requests.push(read_request(&mut stream).await);
            write_response(
                &mut stream,
                &LocalIpcResponse::Chat(solen_core::ports::LocalIpcChatResponse::new(
                    solen_core::ports::LocalIpcChatCode::PolicyDenied,
                    "trace",
                )),
            )
            .await;
            drop(stream);
            for reply in ["first-reply-10001", "second-reply-10002"] {
                let (mut stream, _) = listener.accept().await.expect("accept interactive");
                requests.push(read_request(&mut stream).await);
                write_response(
                    &mut stream,
                    &LocalIpcResponse::Chat(solen_core::ports::LocalIpcChatResponse::replied(
                        reply,
                        "trace-10001",
                    )),
                )
                .await;
            }
            requests
        });
        let tmp_path = tmp.path().to_path_buf();
        let output = tokio::task::spawn_blocking(move || {
            let mut child = solen(&tmp_path)
                .args(["chat", "--config", &cfg, "--session", "cli"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn interactive chat");
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(b"denied\nfirst line\nsecond line\n/exit\n")
                    .expect("write stdin");
            }
            child.wait_with_output().expect("wait interactive")
        })
        .await
        .expect("join");
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("first-reply-10001"), "{stdout}");
        assert!(stdout.contains("second-reply-10002"), "{stdout}");
        let requests = interactive.await.expect("interactive join");
        assert!(String::from_utf8_lossy(&output.stderr).contains("policy_denied"));
        assert_eq!(requests.len(), 3);
        let second = requests.get(2).expect("second request");
        assert!(matches!(
            second,
            LocalIpcRequest::Chat(request) if request.text == "second line"
        ));
    }

    #[tokio::test]
    async fn backup_delegates_to_running_daemon_over_uds_when_socket_present() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (cfg, data_dir) = write_config(tmp.path());
        let (listener, _socket) = prepare_fake_socket(&data_dir);
        let target = tmp.path().join("online-backup.db");
        let target_path = toml_path(&target);
        let expected_target = target_path.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept backup");
            let request = read_request(&mut stream).await;
            write_response(
                &mut stream,
                &LocalIpcResponse::Backup(LocalIpcBackupResponse {
                    target_path: expected_target,
                    size_bytes: 42,
                    integrity_verified: true,
                }),
            )
            .await;
            request
        });
        let tmp_path = tmp.path().to_path_buf();
        let cfg_arg = cfg.clone();
        let target_arg = target_path.clone();
        let output = tokio::task::spawn_blocking(move || {
            solen(&tmp_path)
                .args(["backup", "--config", &cfg_arg, "--output", &target_arg])
                .output()
                .expect("run online backup")
        })
        .await
        .expect("join");
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("backup ok:"), "{stdout}");
        assert!(stdout.contains(&target_path), "{stdout}");
        let request = server.await.expect("backup server join");
        assert_eq!(
            request,
            LocalIpcRequest::Backup(LocalIpcBackupRequest { target_path })
        );
    }

    #[tokio::test]
    async fn doctor_online_collects_daemon_report_without_duplicating_probes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (cfg, data_dir) = write_config(tmp.path());
        let (listener, _socket) = prepare_fake_socket(&data_dir);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept doctor");
            let request = read_request(&mut stream).await;
            let report = OnlineDoctorReport::new(
                "0.1.0",
                1_700_000_000,
                vec![
                    OnlineDoctorCheck::new(
                        "storage",
                        OnlineDoctorStatus::Pass,
                        "storage_ready",
                        "live storage handle is ready",
                    ),
                    OnlineDoctorCheck::new(
                        "mcp",
                        OnlineDoctorStatus::Pass,
                        "mcp_ok",
                        "0 MCP server(s) active",
                    ),
                    OnlineDoctorCheck::new(
                        "model_probe",
                        OnlineDoctorStatus::Warn,
                        "model_probe_unconfigured",
                        "no LLM providers configured; non-billing probe skipped",
                    ),
                ],
            );
            write_response(&mut stream, &LocalIpcResponse::Doctor(report)).await;
            request
        });
        let tmp_path = tmp.path().to_path_buf();
        let cfg_arg = cfg.clone();
        let output = tokio::task::spawn_blocking(move || {
            solen(&tmp_path)
                .env("SOLEN_MASTER_KEY", KEY)
                .args(["doctor", "--config", &cfg_arg, "--format", "json"])
                .output()
                .expect("run online doctor")
        })
        .await
        .expect("join");
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: Value = serde_json::from_slice(&output.stdout).expect("doctor json");
        assert_eq!(parsed.get("mode"), Some(&Value::from("online")));
        let checks = parsed
            .get("checks")
            .and_then(Value::as_array)
            .expect("checks array");
        let find = |name: &str| {
            checks
                .iter()
                .find(|item| item.get("name") == Some(&Value::from(name)))
                .expect("online check")
        };
        assert_eq!(
            find("online.storage").get("status"),
            Some(&Value::from("pass"))
        );
        assert_eq!(
            find("online.model_probe").get("status"),
            Some(&Value::from("warn"))
        );
        assert_eq!(find("online.mcp").get("code"), Some(&Value::from("mcp_ok")));
        let request = server.await.expect("doctor server join");
        assert_eq!(
            request,
            LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::all())
        );
    }
}

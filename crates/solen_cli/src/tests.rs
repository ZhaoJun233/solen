use std::io::Cursor;
use std::path::PathBuf;

use aster_forge_crypto::MasterKey;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use clap::Parser;
use serde_json::Value;
use solen_core::config::EnvOverrides;
use solen_storage::{MasterKeySource, StorageOpenOptions};
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::{Cli, CliError, execute, execute_async};

fn test_storage_options() -> StorageOpenOptions {
    let key = MasterKey::new("solen-cli-test-master-key-10001-abcdef0123456789")
        .expect("valid master key");
    StorageOpenOptions {
        master_key: MasterKeySource::Explicit(key),
        ..StorageOpenOptions::default()
    }
}

#[test]
fn config_check_succeeds_on_defaults_ipv6_and_rejects_bad_env() {
    let cli = Cli::try_parse_from(["solen", "config", "check"]).expect("parse cli");
    let mut buf = Vec::new();
    execute(cli, &EnvOverrides::default(), &mut buf).expect("default config ok");
    let output = String::from_utf8(buf).expect("utf-8 output");
    assert!(output.contains("config ok: bind=127.0.0.1:18245"));
    assert!(output.contains("solen.db"));
    assert!(output.contains("log_level=info"));

    let cli_v6 = Cli::try_parse_from(["solen", "config", "check"]).expect("parse ipv6 cli");
    let v6_env = EnvOverrides {
        bind_host: Some("::1".to_owned()),
        port: Some("19456".to_owned()),
        ..EnvOverrides::default()
    };
    let mut buf_v6 = Vec::new();
    execute(cli_v6, &v6_env, &mut buf_v6).expect("ipv6 config ok");
    let output_v6 = String::from_utf8(buf_v6).expect("utf-8 ipv6 output");
    assert!(
        output_v6.contains("config ok: bind=[::1]:19456"),
        "expected bracketed IPv6 display, got: {output_v6}"
    );

    let cli2 = Cli::try_parse_from(["solen", "config", "check"]).expect("parse cli");
    let bad_env = EnvOverrides {
        port: Some("invalid".to_owned()),
        ..EnvOverrides::default()
    };
    let mut buf2 = Vec::new();
    assert!(matches!(
        execute(cli2, &bad_env, &mut buf2),
        Err(CliError::ConfigLoad(_))
    ));
}

#[test]
fn migrate_command_rejects_missing_and_non_sqlite_sources_in_both_modes() {
    let cli = Cli::try_parse_from([
        "solen",
        "migrate-from-botagent",
        "--source-db",
        "missing-legacy.db",
        "--output-dir",
        "out-dir",
    ])
    .expect("parse migrate cli");
    let mut buf = Vec::new();
    assert!(matches!(
        execute(cli, &EnvOverrides::default(), &mut buf),
        Err(CliError::Migration(_))
    ));

    let existing_file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let out_dir = PathBuf::from("solen-cli-test-out-never-created");
    let cli_ok = Cli::try_parse_from([
        "solen",
        "migrate-from-botagent",
        "--source-db",
        existing_file.to_str().expect("manifest path str"),
        "--output-dir",
        out_dir.to_str().expect("out path str"),
    ])
    .expect("parse valid migrate cli");
    let mut out_buf = Vec::new();
    let res = execute(cli_ok, &EnvOverrides::default(), &mut out_buf);
    assert!(matches!(res, Err(CliError::Migration(_))));
    assert!(out_buf.is_empty());
    assert!(!out_dir.exists());

    let cli_apply = Cli::try_parse_from([
        "solen",
        "migrate-from-botagent",
        "--source-db",
        existing_file.to_str().expect("manifest path str"),
        "--output-dir",
        out_dir.to_str().expect("out path str"),
        "--apply",
    ])
    .expect("parse apply migrate cli");
    let mut apply_buf = Vec::new();
    let apply_res = execute(cli_apply, &EnvOverrides::default(), &mut apply_buf);
    assert!(
        matches!(apply_res, Err(CliError::Migration(_))),
        "--apply must reject invalid sources: {apply_res:?}"
    );
    assert!(apply_buf.is_empty());
    assert!(!out_dir.exists());
}

#[tokio::test]
async fn secrets_set_list_delete_and_backup_cli_commands_work_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let env = EnvOverrides {
        data_dir: Some(tmp.path().to_string_lossy().into_owned()),
        ..EnvOverrides::default()
    };

    let mut empty_in = Cursor::new(Vec::<u8>::new());
    let mut out = Vec::new();
    let set_cli = Cli::try_parse_from([
        "solen",
        "secrets",
        "set",
        "--name",
        "openai_key",
        "--value",
        "sk-cli-secret-10001",
    ])
    .expect("parse secrets set");
    execute_async(
        set_cli,
        &env,
        &mut empty_in,
        &mut out,
        test_storage_options(),
    )
    .await
    .expect("secrets set");
    let set_out = String::from_utf8(out).expect("utf-8");
    assert!(set_out.contains("secret stored: openai_key"));
    assert!(!set_out.contains("sk-cli-secret-10001"));

    let mut list_out = Vec::new();
    let list_cli = Cli::try_parse_from(["solen", "secrets", "list"]).expect("parse list");
    execute_async(
        list_cli,
        &env,
        &mut empty_in,
        &mut list_out,
        test_storage_options(),
    )
    .await
    .expect("secrets list");
    assert_eq!(
        String::from_utf8(list_out).expect("utf-8").trim(),
        "openai_key"
    );

    let backup_dir = TempDir::new().expect("backup dir");
    let backup_file = backup_dir.path().join("snapshot.db");
    let mut backup_out = Vec::new();
    let backup_cli = Cli::try_parse_from([
        "solen",
        "backup",
        "--output",
        backup_file.to_str().expect("backup str"),
    ])
    .expect("parse backup");
    execute_async(
        backup_cli,
        &env,
        &mut empty_in,
        &mut backup_out,
        test_storage_options(),
    )
    .await
    .expect("backup command");
    assert!(backup_file.is_file());

    let mut del_out = Vec::new();
    let del_cli = Cli::try_parse_from(["solen", "secrets", "delete", "--name", "openai_key"])
        .expect("parse delete");
    execute_async(
        del_cli,
        &env,
        &mut empty_in,
        &mut del_out,
        test_storage_options(),
    )
    .await
    .expect("secrets delete");
    assert!(
        String::from_utf8(del_out)
            .expect("utf-8")
            .contains("secret deleted: openai_key")
    );
}

#[tokio::test]
async fn chat_supports_single_message_pipe_and_interactive_multiturn_modes() {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            let count = body
                .get("messages")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let sse = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":\"cli-reply-{count}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from(sse))
                .expect("sse")
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        drop(axum::serve(listener, app).await);
    });

    let tmp = TempDir::new().expect("tempdir");
    let cfg_path = tmp.path().join("config.toml");
    let data_dir = tmp.path().join("data");
    let cfg_toml = format!(
        "[storage]\ndata_dir = \"{}\"\n\n[[providers]]\nid = \"mock\"\nkind = \"openai_compatible\"\nbase_url = \"http://{addr}/v1\"\ndefault_model = \"mock-1\"\n",
        data_dir.to_string_lossy().replace('\\', "/")
    );
    std::fs::write(&cfg_path, cfg_toml).expect("write config.toml");

    // 1. Single-turn `--message` pipe mode.
    let mut empty_in = Cursor::new(Vec::<u8>::new());
    let mut pipe_out = Vec::new();
    let pipe_cli = Cli::try_parse_from([
        "solen",
        "chat",
        "--standalone",
        "--config",
        cfg_path.to_str().expect("cfg str"),
        "--session",
        "pipe1",
        "--message",
        "Hello CLI",
    ])
    .expect("parse chat --message");
    execute_async(
        pipe_cli,
        &EnvOverrides::default(),
        &mut empty_in,
        &mut pipe_out,
        test_storage_options(),
    )
    .await
    .expect("pipe chat ok");
    let pipe_text = String::from_utf8(pipe_out).expect("utf-8");
    assert!(
        pipe_text.contains("[standalone] offline single-process mode: zero tools enabled"),
        "{pipe_text}"
    );
    assert_eq!(pipe_text.lines().last(), Some("cli-reply-2"));

    // 2. Interactive mode continuing the same session across 2 lines then `/exit`.
    let mut repl_in = Cursor::new(b"Second turn\n/exit\n".to_vec());
    let mut repl_out = Vec::new();
    let repl_cli = Cli::try_parse_from([
        "solen",
        "chat",
        "--standalone",
        "--config",
        cfg_path.to_str().expect("cfg str"),
        "--session",
        "pipe1",
    ])
    .expect("parse interactive chat");
    execute_async(
        repl_cli,
        &EnvOverrides::default(),
        &mut repl_in,
        &mut repl_out,
        test_storage_options(),
    )
    .await
    .expect("interactive chat ok");
    // Re-reads Turn 1 from SQLite -> system + 2 history + current = 4 messages!
    let repl_text = String::from_utf8(repl_out).expect("utf-8");
    assert!(repl_text.contains("[standalone]"));
    assert_eq!(repl_text.lines().last(), Some("cli-reply-4"));

    server.abort();
}

#[test]
fn cli_help_and_version_parse_cleanly() {
    let help = Cli::try_parse_from(["solen", "--help"]);
    assert!(help.is_err());
    if let Err(err) = help {
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    }

    let ver = Cli::try_parse_from(["solen", "--version"]);
    assert!(ver.is_err());
    if let Err(err) = ver {
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
    }
}

//! Offline CLI contract with synthetic inputs, no process environment credentials.
use aster_forge_db::{DatabaseConfig, ExecuteSql};
use aster_forge_utils::url::CredentialedUrl;
use serde_json::Value;
use std::{fs, process::Command};

#[tokio::test]
async fn cli_default_preflight_apply_and_refusal() {
    let root = tempfile::tempdir().expect("root");
    let source = root.path().join("legacy/fixture.db");
    let env = root.path().join("fixture.env");
    let output = root.path().join("output");
    fs::create_dir(root.path().join("legacy")).expect("legacy");
    let config = DatabaseConfig {
        url: CredentialedUrl::from(format!("sqlite://{}?mode=rwc", source.display())),
        pool_size: 1,
        retry_count: 1,
    };
    let db = config.opener().open().await.expect("fixture");
    for sql in [
        "PRAGMA user_version=14",
        "CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)",
        "INSERT INTO meta VALUES('startup_count','4')",
    ] {
        db.writer().execute_sql(sql).await.expect("seed");
    }
    db.close().await.expect("close");
    fs::write(&env,"OPENAI_API_KEY=test-hidden\nOPENAI_BASE_URL=https://example.com\nOPENAI_MODEL=test-model\nBOTAGENT_QQ_ONEBOT_TOKEN=test-hidden\n").expect("env");
    let invoke = |args: &[&str]| {
        #[cfg(unix)]
        let mut command = {
            let mut shell = Command::new("sh");
            shell.args([
                "-c",
                r#"umask 0022 && exec "$@""#,
                "sh",
                env!("CARGO_BIN_EXE_solen"),
            ]);
            shell
        };
        #[cfg(not(unix))]
        let mut command = Command::new(env!("CARGO_BIN_EXE_solen"));
        command
            .env_remove("SOLEN_MASTER_KEY")
            .arg("migrate-from-botagent")
            .arg("--source-db")
            .arg(&source)
            .arg("--source-env")
            .arg(&env)
            .arg("--output-dir")
            .arg(&output)
            .args(args)
            .output()
            .expect("invoke")
    };
    let dry = invoke(&[]);
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(String::from_utf8_lossy(&dry.stdout).contains("logical_read_only_preflight"));
    assert!(!invoke(&["--apply", "--dry-run"]).status.success());
    assert!(!output.exists());
    for mode in ["--dry-run", "--apply"] {
        let run = invoke(&[
            mode,
            "--include-archived",
            "--skip-unreadable-secrets",
            "--format",
            "json",
        ]);
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        let report: Value = serde_json::from_slice(&run.stdout).expect("report");
        assert_eq!(report.get("source_unchanged"), Some(&Value::Bool(true)));
        assert_eq!(output.exists(), mode == "--apply");
        assert!(!run.stdout.windows(11).any(|w| w == b"test-hidden"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(output.join("data"))
            .expect("data")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let doctor = Command::new(env!("CARGO_BIN_EXE_solen"))
            .current_dir(&output)
            .env_remove("SOLEN_MASTER_KEY")
            .args(["doctor", "--offline", "--config", "./config.toml"])
            .output()
            .expect("doctor");
        assert!(doctor.status.success(), "{doctor:?}");
    }
    let toml = fs::read_to_string(output.join("config.toml")).expect("config");
    assert!(!toml.contains("test-hidden"));
    assert!(toml.contains("${BOTAGENT_API_KEY}"));
    let refused = invoke(&["--apply"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("OutputDirAlreadyExists"));
}

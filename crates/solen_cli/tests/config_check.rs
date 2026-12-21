//! End-to-end `solen config check` path-priority contract tests with isolated synthetic roots.
use std::path::Path;
use std::process::{Command, Output};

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

fn solen(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_solen"));
    cmd.current_dir(cwd);
    for name in CLEAN_ENV {
        cmd.env_remove(name);
    }
    cmd
}

fn stdout_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write_config(path: &Path, port: u16, data_dir: &Path) {
    let data_toml = data_dir.display().to_string().replace('\\', "/");
    let toml = format!(
        "[server]\nbind_host = \"127.0.0.1\"\nport = {port}\ncontrol_token_ref = \"control_token\"\nmetrics_require_auth = true\n\n[storage]\ndata_dir = \"{data_toml}\"\n\n[logging]\nlevel = \"info\"\n"
    );
    std::fs::write(path, toml).expect("write config");
}

#[test]
fn config_check_uses_solen_config_env_and_rejects_bad_toml() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("env-config.toml");
    let data = tmp.path().join("data");
    write_config(&cfg, 19438, &data);

    let from_env = solen(tmp.path())
        .env("SOLEN_CONFIG", &cfg)
        .args(["config", "check"])
        .output()
        .expect("config check via SOLEN_CONFIG");
    assert!(
        from_env.status.success(),
        "config check failed: {}",
        stderr_text(&from_env)
    );
    let rendered = stdout_text(&from_env);
    assert!(rendered.contains("bind=127.0.0.1:19438"), "{rendered}");
    assert!(!rendered.contains("18245"), "{rendered}");

    let bad = tmp.path().join("bad-env.toml");
    std::fs::write(&bad, b"[server\nport = 19438\n").expect("write bad toml");
    let rejected = solen(tmp.path())
        .env("SOLEN_CONFIG", &bad)
        .args(["config", "check"])
        .output()
        .expect("config check bad env");
    assert_eq!(
        rejected.status.code(),
        Some(1),
        "bad TOML via SOLEN_CONFIG must exit 1: {}",
        stdout_text(&rejected)
    );
    assert!(
        stderr_text(&rejected).contains("solen error"),
        "missing error output: {}",
        stderr_text(&rejected)
    );

    // Explicit --config still takes precedence over SOLEN_CONFIG.
    let explicit = solen(tmp.path())
        .env("SOLEN_CONFIG", &bad)
        .args(["config", "check", "--config", &cfg.display().to_string()])
        .output()
        .expect("config check explicit");
    assert!(
        explicit.status.success(),
        "explicit --config must win over SOLEN_CONFIG: {}",
        stderr_text(&explicit)
    );
    assert!(stdout_text(&explicit).contains("bind=127.0.0.1:19438"));
}

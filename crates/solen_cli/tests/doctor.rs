//! End-to-end `solen doctor --offline` diagnostics tests.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::SystemTime;

use serde_json::Value;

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

fn init_fixture(tmp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let out = solen(tmp.path())
        .args([
            "init",
            "--config",
            cfg.display().to_string().as_str(),
            "--data-dir",
            data.display().to_string().as_str(),
            "--owner",
            "owner-10001",
            "--non-interactive",
        ])
        .output()
        .expect("run init");
    assert!(
        out.status.success(),
        "fixture init failed: {}",
        stderr_text(&out)
    );
    (cfg, data)
}

#[derive(Debug, PartialEq, Eq)]
struct SnapshotEntry {
    path: String,
    is_dir: bool,
    len: u64,
    modified: Option<SystemTime>,
}

fn snapshot(root: &Path) -> Vec<SnapshotEntry> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<SnapshotEntry>) {
        let entries = std::fs::read_dir(dir).expect("read dir");
        for entry in entries {
            let entry = entry.expect("entry");
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            let rel = path
                .strip_prefix(root)
                .expect("relative")
                .to_string_lossy()
                .replace('\\', "/");
            out.push(SnapshotEntry {
                path: rel,
                is_dir: meta.is_dir(),
                len: meta.len(),
                modified: meta.modified().ok(),
            });
            if meta.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort_by(|left, right| left.path.cmp(&right.path));
    out
}

#[test]
fn doctor_offline_has_zero_write_side_effects_and_reports_checks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture(&tmp);
    let before = snapshot(tmp.path());
    let cfg_arg = cfg.display().to_string();

    let text = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor text");
    assert!(
        text.status.success(),
        "doctor failed: {} {}",
        stdout_text(&text),
        stderr_text(&text)
    );
    let rendered = stdout_text(&text);
    assert!(rendered.contains("[PASS] config"), "{rendered}");
    assert!(rendered.contains("[PASS] storage"), "{rendered}");
    assert!(rendered.contains("[WARN] control_auth"), "{rendered}");
    assert!(rendered.contains("control_auth_unconfigured"), "{rendered}");
    assert!(rendered.contains("[PASS] master_key"), "{rendered}");
    assert_eq!(snapshot(tmp.path()), before);

    let json_run = solen(tmp.path())
        .args([
            "doctor",
            "--offline",
            "--config",
            &cfg_arg,
            "--format",
            "json",
        ])
        .output()
        .expect("doctor json");
    assert!(json_run.status.success());
    let report: Value = serde_json::from_slice(&json_run.stdout).expect("doctor json body");
    assert_eq!(report.get("mode"), Some(&Value::from("offline")));
    let checks = report
        .get("checks")
        .and_then(Value::as_array)
        .expect("checks");
    let storage_check = checks
        .iter()
        .find(|item| item.get("name") == Some(&Value::from("storage")))
        .expect("storage check");
    assert_eq!(storage_check.get("status"), Some(&Value::from("pass")));
    assert!(checks.iter().any(|item| {
        item.get("code") == Some(&Value::from("control_auth_unconfigured"))
            && item.get("status") == Some(&Value::from("warn"))
    }));
    assert_eq!(snapshot(tmp.path()), before);

    // The placeholder check must never create or modify database state.
    let wal_files: Vec<String> = snapshot(&data)
        .into_iter()
        .map(|entry| entry.path)
        .collect();
    assert!(
        !wal_files
            .iter()
            .any(|name| name.ends_with("-wal") || name.ends_with("-shm")),
        "doctor created sqlite sidecar files: {wal_files:?}"
    );
}

#[test]
fn doctor_offline_reports_bad_config_and_requires_explicit_offline_flag() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("bad.toml");
    std::fs::write(&cfg, b"[server\nbind_host = \n").expect("write bad config");
    let before = snapshot(tmp.path());
    let out = solen(tmp.path())
        .args([
            "doctor",
            "--offline",
            "--config",
            cfg.display().to_string().as_str(),
        ])
        .output()
        .expect("doctor bad config");
    assert!(!out.status.success());
    let rendered = stdout_text(&out);
    assert!(rendered.contains("config_invalid"), "{rendered}");
    assert_eq!(snapshot(tmp.path()), before);

    let good = tmp.path().join("good.toml");
    let data = tmp.path().join("data");
    let init = solen(tmp.path())
        .args([
            "init",
            "--config",
            good.display().to_string().as_str(),
            "--data-dir",
            data.display().to_string().as_str(),
            "--owner",
            "owner-10001",
            "--non-interactive",
        ])
        .output()
        .expect("init");
    assert!(init.status.success());
    let missing_flag = solen(tmp.path())
        .args(["doctor", "--config", good.display().to_string().as_str()])
        .output()
        .expect("doctor without offline");
    assert!(!missing_flag.status.success());
    assert!(stderr_text(&missing_flag).contains("--offline"));
}

#[test]
fn doctor_offline_reports_missing_and_present_stdio_mcp_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data");
    let config_path = tmp.path().join("mcp.toml");
    let missing = tmp.path().join("missing-helper-10001");
    let missing_toml = missing.display().to_string().replace('\\', "/");
    let data_toml = data.display().to_string().replace('\\', "/");
    let template = |command: &str| {
        format!(
            "[server]\nbind_host = \"127.0.0.1\"\nport = 18245\nmetrics_require_auth = true\n\n[storage]\ndata_dir = \"{data_toml}\"\n\n[[tools.mcp_servers]]\nid = \"probe\"\nenabled = true\nallowed_tools = []\nread_only_tools = []\n\n[tools.mcp_servers.transport]\nkind = \"stdio\"\ncommand = \"{command}\"\n"
        )
    };
    std::fs::write(&config_path, template(&missing_toml)).expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod config");
    }
    let cfg_arg = config_path.display().to_string();
    let out = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor missing stdio");
    assert!(!out.status.success());
    let rendered = stdout_text(&out);
    assert!(rendered.contains("mcp_stdio_missing"), "{rendered}");
    assert!(rendered.contains("missing-helper-10001"), "{rendered}");
    assert!(rendered.contains("mcp_stdio[probe]"), "{rendered}");
    assert!(!data.exists(), "doctor must not create the data directory");

    let present = tmp.path().join("present-helper-10001");
    std::fs::write(&present, b"#!/bin/sh\nexit 0\n").expect("write helper");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&present, std::fs::Permissions::from_mode(0o755))
            .expect("chmod helper");
    }
    let present_toml = present.display().to_string().replace('\\', "/");
    std::fs::write(&config_path, template(&present_toml)).expect("rewrite config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod config");
    }
    let ok = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor present stdio");
    assert!(
        ok.status.success(),
        "doctor should only warn: {} {}",
        stdout_text(&ok),
        stderr_text(&ok)
    );
    let rendered_ok = stdout_text(&ok);
    assert!(rendered_ok.contains("mcp_stdio_ok"), "{rendered_ok}");
    assert!(
        rendered_ok.contains("[PASS] mcp_stdio[probe]"),
        "{rendered_ok}"
    );
    assert!(!data.exists());
}

#[cfg(unix)]
#[test]
fn doctor_offline_flags_insecure_generated_credential_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture(&tmp);
    let cfg_arg = cfg.display().to_string();
    let key_path = data.join("master.key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
        .expect("loosen key perms");
    let insecure = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor insecure");
    assert!(!insecure.status.success());
    let rendered = stdout_text(&insecure);
    assert!(rendered.contains("insecure_permissions"), "{rendered}");
    assert!(rendered.contains("master.key"), "{rendered}");
    assert!(rendered.contains("[FAIL] permissions"), "{rendered}");

    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore key perms");
    let ok = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor restored");
    assert!(ok.status.success(), "{}", stdout_text(&ok));
    assert!(stdout_text(&ok).contains("[PASS] permissions"));
}

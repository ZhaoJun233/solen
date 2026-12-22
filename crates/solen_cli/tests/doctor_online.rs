//! Online `solen doctor` mode when no daemon is running (explicit `skipped` projection).
use serde_json::Value;
use std::path::Path;
use std::process::Command;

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

#[test]
fn doctor_online_without_daemon_reports_explicit_skipped_online_check() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    std::fs::write(
        &cfg,
        format!(
            "[storage]\ndata_dir = \"{}\"\n",
            data.to_string_lossy().replace('\\', "/")
        ),
    )
    .expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600))
            .expect("config mode");
    }
    let text_out = solen(tmp.path())
        .args(["doctor", "--config", cfg.to_string_lossy().as_ref()])
        .output()
        .expect("doctor online");
    assert_eq!(
        text_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let rendered = String::from_utf8_lossy(&text_out.stdout);
    assert!(rendered.contains("doctor (online)"), "{rendered}");
    assert!(rendered.contains("[SKIP] online:"), "{rendered}");
    let expected_code = if cfg!(unix) {
        "daemon_offline"
    } else {
        "online_unix_only"
    };
    assert!(rendered.contains(expected_code), "{rendered}");

    let json_out = solen(tmp.path())
        .args([
            "doctor",
            "--format",
            "json",
            "--config",
            cfg.to_string_lossy().as_ref(),
        ])
        .output()
        .expect("doctor online json");
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report: Value = serde_json::from_slice(&json_out.stdout).expect("doctor json");
    assert_eq!(report.get("mode"), Some(&Value::from("online")));
    let online = report
        .get("checks")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("name") == Some(&Value::from("online")))
        })
        .expect("online check present");
    assert_eq!(online.get("status"), Some(&Value::from("skipped")));
    assert_eq!(online.get("code"), Some(&Value::from(expected_code)));

    // `--offline` remains strictly offline: no online check is emitted.
    let offline_out = solen(tmp.path())
        .args([
            "doctor",
            "--offline",
            "--format",
            "json",
            "--config",
            cfg.to_string_lossy().as_ref(),
        ])
        .output()
        .expect("doctor offline json");
    let offline: Value = serde_json::from_slice(&offline_out.stdout).expect("offline json");
    assert_eq!(offline.get("mode"), Some(&Value::from("offline")));
    assert!(
        offline
            .get("checks")
            .and_then(Value::as_array)
            .is_some_and(|items| !items
                .iter()
                .any(|item| item.get("name") == Some(&Value::from("online")))),
        "offline doctor must not emit online checks"
    );
}

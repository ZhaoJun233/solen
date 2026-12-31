//! End-to-end `solen doctor --offline` diagnostics tests.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::SystemTime;

use aster_forge_db::ExecuteSql;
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
    contents: Option<Vec<u8>>,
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
            let contents = (!meta.is_dir()).then(|| std::fs::read(&path).expect("read snapshot"));
            out.push(SnapshotEntry {
                path: rel,
                is_dir: meta.is_dir(),
                len: meta.len(),
                modified: meta.modified().ok(),
                contents,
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

fn remove_sidecars(data: &Path) {
    for name in ["solen.db-wal", "solen.db-shm"] {
        let path = data.join(name);
        if path.exists() {
            std::fs::remove_file(&path).expect("remove sidecar");
        }
    }
}

fn sidecar_names(data: &Path) -> Vec<String> {
    snapshot(data)
        .into_iter()
        .map(|entry| entry.path)
        .filter(|name| name.ends_with("-wal") || name.ends_with("-shm"))
        .collect()
}

#[test]
fn doctor_offline_has_zero_write_side_effects_without_sidecars() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture(&tmp);
    // Normalize the initial state: this case covers the deterministic no-sidecar baseline.
    remove_sidecars(&data);
    assert!(sidecar_names(&data).is_empty());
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
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "doctor text run changed files or bytes"
    );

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
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "doctor json run changed files or bytes"
    );
    assert!(
        sidecar_names(&data).is_empty(),
        "doctor created sqlite sidecar files: {:?}",
        sidecar_names(&data)
    );
}

#[tokio::test]
async fn doctor_offline_preserves_preexisting_sqlite_sidecars_byte_for_byte() {
    use aster_forge_db::DatabaseConfig;
    use aster_forge_utils::url::CredentialedUrl;

    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture(&tmp);
    remove_sidecars(&data);
    let database_path = data.join("solen.db");
    let db_config = DatabaseConfig {
        url: CredentialedUrl::from(format!("sqlite://{}?mode=rwc", database_path.display())),
        pool_size: 1,
        retry_count: 1,
    };
    let db = db_config
        .opener()
        .open()
        .await
        .expect("open raw sqlite writer");
    db.writer()
        .execute_sql("PRAGMA journal_mode=WAL")
        .await
        .expect("enable wal");
    db.writer()
        .execute_sql("PRAGMA wal_autocheckpoint=0")
        .await
        .expect("disable autocheckpoint");
    db.writer()
        .execute_sql(
            "INSERT INTO meta(key, value, updated_unix) VALUES('synthetic_wal_probe', '1', 0)",
        )
        .await
        .expect("commit synthetic row inside WAL");
    let wal = data.join("solen.db-wal");
    let shm = data.join("solen.db-shm");
    assert!(std::fs::metadata(&wal).expect("wal sidecar").len() > 0);
    assert!(shm.exists(), "live WAL must keep its shm sidecar");
    let before = snapshot(tmp.path());
    let cfg_arg = cfg.display().to_string();

    let text = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor text with sidecars");
    assert!(
        text.status.success(),
        "doctor failed: {} {}",
        stdout_text(&text),
        stderr_text(&text)
    );
    let rendered = stdout_text(&text);
    assert!(rendered.contains("[PASS] config"), "{rendered}");
    assert!(rendered.contains("[PASS] storage"), "{rendered}");
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "doctor text run modified pre-existing sidecars"
    );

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
        .expect("doctor json with sidecars");
    assert!(json_run.status.success());
    let report: Value = serde_json::from_slice(&json_run.stdout).expect("doctor json body");
    let storage_check = report
        .get("checks")
        .and_then(Value::as_array)
        .expect("checks")
        .iter()
        .find(|item| item.get("name") == Some(&Value::from("storage")))
        .expect("storage check");
    assert_eq!(storage_check.get("status"), Some(&Value::from("pass")));
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "doctor json run modified pre-existing sidecars"
    );
    assert!(wal.exists(), "pre-existing wal sidecar must survive");
    assert!(shm.exists(), "pre-existing shm sidecar must survive");
    db.close().await.expect("close raw sqlite writer");
}

#[test]
fn doctor_offline_reports_bad_config_and_online_skips_when_daemon_absent() {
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
    let online = solen(tmp.path())
        .args(["doctor", "--config", good.display().to_string().as_str()])
        .output()
        .expect("doctor online without daemon");
    assert!(online.status.success(), "{}", stderr_text(&online));
    assert!(
        stdout_text(&online).contains("[SKIP] online:"),
        "{}",
        stdout_text(&online)
    );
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

#[tokio::test]
async fn doctor_offline_reads_uncheckpointed_wal_schema_version_without_mutation() {
    use aster_forge_db::DatabaseConfig;
    use aster_forge_utils::url::CredentialedUrl;

    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture(&tmp);
    remove_sidecars(&data);
    let database_path = data.join("solen.db");
    let db_config = DatabaseConfig {
        url: CredentialedUrl::from(format!("sqlite://{}?mode=rwc", database_path.display())),
        pool_size: 1,
        retry_count: 1,
    };
    let db = db_config
        .opener()
        .open()
        .await
        .expect("open raw sqlite writer");
    for pragma in ["PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0"] {
        db.writer()
            .execute_sql(pragma)
            .await
            .expect("configure wal");
    }
    let (_, new_ver) = schema_versions();
    commit_meta_schema_version(db.writer(), &new_ver).await;
    let wal_path = data.join("solen.db-wal");
    assert!(
        std::fs::metadata(&wal_path).expect("wal sidecar").len() > 0,
        "uncheckpointed WAL must hold the schema_version=5 commit"
    );
    let before = snapshot(tmp.path());
    let cfg_arg = cfg.display().to_string();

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
        .expect("doctor json on WAL schema 5");
    assert!(
        !json_run.status.success(),
        "schema_version=5 in WAL must fail doctor, stdout: {}",
        stdout_text(&json_run)
    );
    let report: Value = serde_json::from_slice(&json_run.stdout).expect("doctor json body");
    let storage_check = report
        .get("checks")
        .and_then(Value::as_array)
        .expect("checks")
        .iter()
        .find(|item| item.get("name") == Some(&Value::from("storage")))
        .expect("storage check");
    assert_eq!(storage_check.get("status"), Some(&Value::from("fail")));
    assert_eq!(
        storage_check.get("code"),
        Some(&Value::from("storage_schema_too_new"))
    );
    let detail = storage_check
        .get("detail")
        .and_then(Value::as_str)
        .expect("detail");
    assert!(
        detail.contains(&format!("schema_version={new_ver}")),
        "detail must report WAL version: {detail}"
    );
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "doctor json run changed WAL database, sidecars, files, or mtimes"
    );

    let text_run = solen(tmp.path())
        .args(["doctor", "--offline", "--config", &cfg_arg])
        .output()
        .expect("doctor text on WAL schema 5");
    assert!(!text_run.status.success());
    let rendered = stdout_text(&text_run);
    assert!(rendered.contains("storage_schema_too_new"), "{rendered}");
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "doctor text run changed WAL database, sidecars, files, or mtimes"
    );
    db.close().await.expect("close raw sqlite writer");
}

const WAL_HEADER_BYTES: usize = 32;
const WAL_FRAME_HEADER_BYTES: usize = 24;

fn wal_page_size(wal: &[u8]) -> usize {
    let raw: [u8; 4] = wal
        .get(8..12)
        .expect("WAL page size")
        .try_into()
        .expect("page size bytes");
    usize::try_from(u32::from_be_bytes(raw)).expect("page size fits usize")
}

fn wal_frame_count(wal: &[u8], frame_size: usize) -> usize {
    let body_len = wal
        .len()
        .checked_sub(WAL_HEADER_BYTES)
        .expect("WAL header present");
    assert_eq!(
        body_len.checked_rem(frame_size),
        Some(0),
        "whole WAL frames"
    );
    body_len.checked_div(frame_size).expect("frame divisor")
}

fn wal_current_salt_frames(wal: &[u8], frame_size: usize) -> usize {
    let header_salt = (
        wal.get(16..20).expect("salt-1"),
        wal.get(20..24).expect("salt-2"),
    );
    wal.get(WAL_HEADER_BYTES..)
        .expect("frame body")
        .chunks_exact(frame_size)
        .take_while(|frame| {
            let salt1 = frame.get(8..12).expect("frame salt-1");
            let salt2 = frame.get(12..16).expect("frame salt-2");
            (salt1, salt2) == header_salt
        })
        .count()
}

fn storage_check(report: &Value) -> &Value {
    report
        .get("checks")
        .and_then(Value::as_array)
        .expect("checks")
        .iter()
        .find(|item| item.get("name") == Some(&Value::from("storage")))
        .expect("storage check")
}

fn doctor_json_output(tmp: &Path, cfg_arg: &str) -> Output {
    solen(tmp)
        .args([
            "doctor",
            "--offline",
            "--config",
            cfg_arg,
            "--format",
            "json",
        ])
        .output()
        .expect("doctor json output")
}

fn assert_doctor_storage_healthy(tmp: &Path, cfg_arg: &str, label: &str) {
    let before = snapshot(tmp);
    let out = doctor_json_output(tmp, cfg_arg);
    assert!(
        out.status.success(),
        "{label}: doctor failed: {} {}",
        stdout_text(&out),
        stderr_text(&out)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("doctor json body");
    let storage = storage_check(&report);
    assert_eq!(storage.get("status"), Some(&Value::from("pass")), "{label}");
    assert_eq!(
        storage.get("code"),
        Some(&Value::from("storage_healthy")),
        "{label}"
    );
    assert_eq!(
        snapshot(tmp),
        before,
        "{label}: doctor altered data_dir files, bytes, or mtimes"
    );
}

fn assert_doctor_storage_failure(tmp: &Path, cfg_arg: &str, expected_code: &str, label: &str) {
    let before = snapshot(tmp);
    let out = doctor_json_output(tmp, cfg_arg);
    assert!(
        !out.status.success(),
        "{label}: doctor unexpectedly succeeded: {}",
        stdout_text(&out)
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "{label}: doctor failure must exit 1"
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("doctor json body");
    let storage = storage_check(&report);
    assert_eq!(storage.get("status"), Some(&Value::from("fail")), "{label}");
    assert_eq!(
        storage.get("code"),
        Some(&Value::from(expected_code)),
        "{label}"
    );
    assert_eq!(
        snapshot(tmp),
        before,
        "{label}: doctor altered data_dir files, bytes, or mtimes"
    );
}

fn schema_versions() -> (String, String) {
    let cur = solen_storage::CURRENT_SCHEMA_VERSION;
    (cur.to_string(), cur.saturating_add(1).to_string())
}

async fn commit_meta_schema_version<C>(writer: &C, version: &str)
where
    C: aster_forge_db::ExecuteSql + ?Sized,
{
    writer
        .execute_sql(&format!(
            "UPDATE meta SET value = '{version}' WHERE key = 'schema_version'"
        ))
        .await
        .expect("commit schema_version");
}

async fn open_wal_fixture_with_commits(
    tmp: &tempfile::TempDir,
    commits: &[&str],
) -> (PathBuf, PathBuf, PathBuf, aster_forge_db::DbWriter) {
    use aster_forge_db::DatabaseConfig;
    use aster_forge_utils::url::CredentialedUrl;

    let (cfg, data) = init_fixture(tmp);
    remove_sidecars(&data);
    let database_path = data.join("solen.db");
    let db_config = DatabaseConfig {
        url: CredentialedUrl::from(format!("sqlite://{}?mode=rwc", database_path.display())),
        pool_size: 1,
        retry_count: 1,
    };
    let db = db_config
        .opener()
        .open()
        .await
        .expect("open raw sqlite writer");
    for pragma in [
        "PRAGMA journal_mode=WAL",
        "PRAGMA wal_autocheckpoint=0",
        "PRAGMA wal_checkpoint(TRUNCATE)",
    ] {
        db.writer().execute_sql(pragma).await.expect("prepare WAL");
    }
    for version in commits {
        commit_meta_schema_version(db.writer(), version).await;
    }
    (cfg, data, database_path, db)
}

#[tokio::test]
async fn doctor_offline_reads_restart_reused_wal_and_rejects_tampered_current_frame() {
    use std::io::{Seek as _, Write as _};

    let tmp = tempfile::tempdir().expect("tempdir");
    let (cur, new) = schema_versions();
    let (cfg, data, _database_path, db) =
        open_wal_fixture_with_commits(&tmp, &[&new, &cur, "3", &cur, "3", &cur]).await;
    let wal_path = data.join("solen.db-wal");
    let writer = db.writer();
    let initial_wal = std::fs::read(&wal_path).expect("read initial WAL");
    let frame_size = wal_page_size(&initial_wal)
        .checked_add(WAL_FRAME_HEADER_BYTES)
        .expect("frame size fits usize");
    assert_eq!(wal_frame_count(&initial_wal, frame_size), 6);
    assert_eq!(wal_current_salt_frames(&initial_wal, frame_size), 6);
    writer
        .execute_sql("PRAGMA wal_checkpoint(RESTART)")
        .await
        .expect("restart checkpoint");
    let six_frame_wal_len = WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(6).expect("six frames fit"))
        .expect("WAL length fits");
    let cfg_arg = cfg.display().to_string();

    // Commit too-new after RESTART reuses frame 0 of the six-frame physical WAL file.
    commit_meta_schema_version(writer, &new).await;
    let wal = std::fs::read(&wal_path).expect("read reused wal too-new");
    assert_eq!(wal.len(), six_frame_wal_len, "RESTART reuses WAL file");
    assert_eq!(wal_current_salt_frames(&wal, frame_size), 1);
    assert_doctor_storage_failure(
        tmp.path(),
        &cfg_arg,
        "storage_schema_too_new",
        "reused WAL too-new",
    );

    // Commit current writes frame 1; frames 2..5 keep the stale previous-generation salt.
    commit_meta_schema_version(writer, &cur).await;
    let wal = std::fs::read(&wal_path).expect("read reused wal current");
    assert_eq!(wal.len(), six_frame_wal_len);
    assert_eq!(wal_current_salt_frames(&wal, frame_size), 2);
    assert_doctor_storage_healthy(tmp.path(), &cfg_arg, "reused WAL current");

    // Corrupt the committed current-generation frame payload: doctor must fail closed instead of
    // falling back to the older main-database checkpoint.
    let tamper_offset = WAL_HEADER_BYTES
        .checked_add(WAL_FRAME_HEADER_BYTES)
        .and_then(|offset| offset.checked_add(8))
        .expect("current frame payload offset");
    let mut wal_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&wal_path)
        .expect("open WAL for tamper");
    wal_file
        .seek(std::io::SeekFrom::Start(
            u64::try_from(tamper_offset).expect("offset fits u64"),
        ))
        .expect("seek WAL");
    wal_file.write_all(&[0xA5]).expect("tamper current frame");
    wal_file.sync_all().expect("sync tampered WAL");
    drop(wal_file);
    assert_doctor_storage_failure(
        tmp.path(),
        &cfg_arg,
        "storage_corrupted",
        "tampered current-generation frame",
    );
    drop(db.close().await);
}

fn tampered_wal_bytes(wal: &[u8], offset: usize, label: &str) -> Vec<u8> {
    let mut tampered = wal.to_vec();
    let byte = tampered
        .get_mut(offset)
        .unwrap_or_else(|| panic!("{label}: WAL salt offset {offset} out of range"));
    *byte ^= 0x01;
    tampered
}

fn assert_no_shm_copy_rejects_wal_salt2(
    database_path: &Path,
    wal_bytes: &[u8],
    salt2_offset: &impl Fn(usize) -> usize,
) {
    let copy_tmp = tempfile::tempdir().expect("copy tempdir");
    let (copy_cfg, copy_data) = init_fixture(&copy_tmp);
    remove_sidecars(&copy_data);
    let copy_wal_path = copy_data.join("solen.db-wal");
    std::fs::copy(database_path, copy_data.join("solen.db")).expect("copy checkpointed database");
    assert!(
        !copy_data.join("solen.db-shm").exists(),
        "copy fixture must not carry -shm"
    );
    let copy_cfg_arg = copy_cfg.display().to_string();
    for index in 0..3 {
        let label = format!("no-shm copy frame {index} salt-2");
        let tampered = tampered_wal_bytes(wal_bytes, salt2_offset(index), &label);
        std::fs::write(&copy_wal_path, &tampered).expect("write tampered copy WAL");
        assert_doctor_storage_failure(copy_tmp.path(), &copy_cfg_arg, "storage_corrupted", &label);
    }
    std::fs::write(&copy_wal_path, wal_bytes).expect("write restored copy WAL");
    assert_doctor_storage_failure(
        copy_tmp.path(),
        &copy_cfg_arg,
        "storage_schema_too_new",
        "restored no-shm copy WAL",
    );
}

#[tokio::test]
async fn doctor_offline_rejects_reused_wal_salt2_corruption_live_and_without_shm() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cur, new) = schema_versions();
    let (cfg, data, database_path, db) =
        open_wal_fixture_with_commits(&tmp, &[&new, &cur, "3", &cur, "3", &cur]).await;
    let wal_path = data.join("solen.db-wal");
    let writer = db.writer();
    writer
        .execute_sql("PRAGMA wal_checkpoint(RESTART)")
        .await
        .expect("restart checkpoint");
    for version in [&new, &cur, &new] {
        commit_meta_schema_version(writer, version).await;
    }
    let wal_bytes = std::fs::read(&wal_path).expect("read reused WAL");
    let frame_size = wal_page_size(&wal_bytes)
        .checked_add(WAL_FRAME_HEADER_BYTES)
        .expect("frame size fits usize");
    assert_eq!(frame_size, 4_120, "expected 4096-byte page WAL frames");
    assert_eq!(wal_frame_count(&wal_bytes, frame_size), 6);
    assert_eq!(wal_current_salt_frames(&wal_bytes, frame_size), 3);
    let six_frame_len = WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(6).expect("six frames fit"))
        .expect("six-frame WAL length fits");
    assert_eq!(
        wal_bytes.len(),
        six_frame_len,
        "RESTART must reuse six physical WAL frames"
    );
    assert!(
        data.join("solen.db-shm").is_file(),
        "live connection must keep the -shm WAL-index"
    );
    let cfg_arg = cfg.display().to_string();
    let salt2_offset = |index: usize| salt_offset(frame_size, index, 12);

    // Live connection retaining -shm: corrupt salt-2 on each current-generation frame.
    for index in 0..3 {
        let label = format!("live reused WAL frame {index} salt-2");
        let offset = salt2_offset(index);
        assert_eq!(
            offset,
            44_usize
                .checked_add(index.checked_mul(4_120).expect("frame stride fits"))
                .expect("salt-2 offset fits"),
            "frame {index} salt-2 offset"
        );
        let tampered = tampered_wal_bytes(&wal_bytes, offset, &label);
        std::fs::write(&wal_path, &tampered).expect("tamper live reused WAL");
        assert_doctor_storage_failure(tmp.path(), &cfg_arg, "storage_corrupted", &label);
        std::fs::write(&wal_path, &wal_bytes).expect("restore live reused WAL");
    }
    assert_doctor_storage_failure(
        tmp.path(),
        &cfg_arg,
        "storage_schema_too_new",
        "restored live reused WAL",
    );

    // Independent copy without -shm: the same salt-2 faults must fail closed.
    assert_no_shm_copy_rejects_wal_salt2(&database_path, &wal_bytes, &salt2_offset);
    drop(db.close().await);
}

fn salt_offset(frame_size: usize, index: usize, field: usize) -> usize {
    WAL_HEADER_BYTES
        .checked_add(frame_size.checked_mul(index).expect("frame offset fits"))
        .and_then(|offset| offset.checked_add(field))
        .expect("salt offset fits")
}

fn assert_doctor_rejects_double_salt_corruption(
    tmp: &Path,
    cfg_arg: &str,
    data: &Path,
    clean_wal: &[u8],
    frame_size: usize,
    last_index: usize,
) {
    let wal_path = data.join("solen.db-wal");
    let salt1 = salt_offset(frame_size, last_index, 8);
    let salt2 = salt_offset(frame_size, last_index, 12);
    let mut flipped = tampered_wal_bytes(clean_wal, salt1, "salt-1");
    flipped = tampered_wal_bytes(&flipped, salt2, "salt-2");
    let next_index = last_index.checked_add(1).expect("next frame index fits");
    let next_start = salt_offset(frame_size, next_index, 8);
    let next_end = next_start.checked_add(8).expect("next salt range fits");
    let stale_salt = clean_wal
        .get(next_start..next_end)
        .expect("next frame stale salt")
        .to_vec();
    let target_end = salt1.checked_add(8).expect("target salt range fits");
    let mut stale_pair = clean_wal.to_vec();
    stale_pair
        .get_mut(salt1..target_end)
        .expect("target salt range")
        .copy_from_slice(&stale_salt);
    for (suffix, bytes) in [
        ("both salts flipped", flipped),
        ("next frame stale salt pair", stale_pair),
    ] {
        std::fs::write(&wal_path, &bytes).expect("write tampered WAL");
        let label = format!("last current frame {last_index} {suffix}");
        assert_doctor_storage_failure(tmp, cfg_arg, "storage_corrupted", &label);
        std::fs::write(&wal_path, clean_wal).expect("restore clean WAL");
        assert_doctor_storage_failure(
            tmp,
            cfg_arg,
            "storage_schema_too_new",
            &format!("{label} restored"),
        );
    }
}

#[tokio::test]
async fn doctor_offline_rejects_double_salt_corruption_of_last_committed_frame() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cur, new) = schema_versions();
    let (_cfg, data, database_path, db) =
        open_wal_fixture_with_commits(&tmp, &[&new, &cur, "3", &cur, "3", &cur]).await;
    let wal_path = data.join("solen.db-wal");
    let writer = db.writer();
    writer
        .execute_sql("PRAGMA wal_checkpoint(RESTART)")
        .await
        .expect("restart checkpoint");
    commit_meta_schema_version(writer, &new).await;
    let wal_after_one = std::fs::read(&wal_path).expect("read WAL after first commit");
    let db_after_one = std::fs::read(&database_path).expect("read db after first commit");
    let frame_size = wal_page_size(&wal_after_one)
        .checked_add(WAL_FRAME_HEADER_BYTES)
        .expect("frame size fits usize");
    for version in [&cur, &new] {
        commit_meta_schema_version(writer, version).await;
    }
    let wal_after_three = std::fs::read(&wal_path).expect("read WAL after third commit");
    let db_after_three = std::fs::read(&database_path).expect("read db after third commit");

    let copy_tmp = tempfile::tempdir().expect("copy tempdir");
    let (copy_cfg, copy_data) = init_fixture(&copy_tmp);
    remove_sidecars(&copy_data);
    let copy_cfg_arg = copy_cfg.display().to_string();
    let copy_wal_path = copy_data.join("solen.db-wal");
    let cases = [
        (
            "one-commit",
            db_after_one.as_slice(),
            wal_after_one.as_slice(),
            0_usize,
            1_usize,
        ),
        (
            "three-commit",
            db_after_three.as_slice(),
            wal_after_three.as_slice(),
            2_usize,
            3_usize,
        ),
    ];
    for (name, db_bytes, wal_bytes, last_index, current_frames) in cases {
        std::fs::write(copy_data.join("solen.db"), db_bytes).expect("write copy db");
        std::fs::write(&copy_wal_path, wal_bytes).expect("write copy WAL");
        assert!(!copy_data.join("solen.db-shm").exists());
        assert_eq!(wal_frame_count(wal_bytes, frame_size), 6, "{name}");
        assert_eq!(
            wal_current_salt_frames(wal_bytes, frame_size),
            current_frames,
            "{name}"
        );
        assert_doctor_storage_failure(
            copy_tmp.path(),
            &copy_cfg_arg,
            "storage_schema_too_new",
            &format!("{name} clean no-shm"),
        );
        assert_doctor_rejects_double_salt_corruption(
            copy_tmp.path(),
            &copy_cfg_arg,
            &copy_data,
            wal_bytes,
            frame_size,
            last_index,
        );
        if name == "three-commit" {
            let two_frame_len = WAL_HEADER_BYTES
                .checked_add(frame_size.checked_mul(2).expect("two frames fit"))
                .expect("two-frame WAL length fits");
            let two_frame_wal = wal_bytes.get(..two_frame_len).expect("two-frame prefix");
            std::fs::write(&copy_wal_path, two_frame_wal).expect("write two-frame WAL");
            assert_doctor_storage_healthy(
                copy_tmp.path(),
                &copy_cfg_arg,
                "complete two-frame v4 without shm",
            );
            std::fs::write(&copy_wal_path, wal_bytes).expect("restore full WAL");
            assert_doctor_storage_failure(
                copy_tmp.path(),
                &copy_cfg_arg,
                "storage_schema_too_new",
                "restored full WAL",
            );
        }
    }
    drop(db.close().await);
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

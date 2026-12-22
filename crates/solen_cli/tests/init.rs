//! End-to-end `solen init` contract tests with isolated synthetic roots.
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use serde_json::Value;
use solen_core::config::{EnvOverrides, PortPolicy, StorageConfig};
use solen_core::policy::PrincipalRole;
use solen_core::ports::{AccessRuleRepo, SecretStore};
use solen_storage::{
    MasterKeySource, SecretCipher, SolenStorage, StorageOpenOptions, load_config_file,
};

const EXTERNAL_KEY: &str = "synthetic-master-key-10001-abcdef0123456789";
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

fn run_with_stdin(mut cmd: Command, stdin: &[u8]) -> Output {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn solen");
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(stdin).expect("write stdin");
        drop(pipe);
    }
    child.wait_with_output().expect("wait solen")
}

fn stdout_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn options_with_env(key: Option<&str>) -> StorageOpenOptions {
    let mut vars = BTreeMap::new();
    if let Some(key) = key {
        vars.insert("SOLEN_MASTER_KEY".to_owned(), key.to_owned());
    }
    StorageOpenOptions {
        master_key: MasterKeySource::EnvOrKeyFile,
        env_lookup: Some(SecretCipher::map_env_lookup(vars)),
        ..StorageOpenOptions::default()
    }
}

async fn open_local_storage(data_dir: &Path) -> SolenStorage {
    SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: data_dir.to_path_buf(),
        },
        Arc::new(SystemClock),
        options_with_env(None),
    )
    .await
    .expect("open storage")
}

fn init_args(cfg: &Path, data: &Path, port: &str, owner: &str) -> Vec<String> {
    vec![
        "init".to_owned(),
        "--config".to_owned(),
        cfg.display().to_string(),
        "--data-dir".to_owned(),
        data.display().to_string(),
        "--bind-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--port".to_owned(),
        port.to_owned(),
        "--owner".to_owned(),
        owner.to_owned(),
        "--non-interactive".to_owned(),
    ]
}

fn assert_no_temp_files(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries {
            let entry = entry.expect("dir entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".tmp-"),
                "temporary file leaked after init: {name}"
            );
        }
    }
}

fn tree_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry"))
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .expect("relative")
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                out.push((format!("{rel}/"), Vec::new()));
                walk(root, &path, out);
            } else {
                out.push((rel, std::fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    if root.is_dir() {
        walk(root, root, &mut out);
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
struct MetaEntry(String, bool, u64, Option<std::time::SystemTime>, Vec<u8>);

fn tree_snapshot_meta(root: &Path) -> Vec<MetaEntry> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<MetaEntry>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry"))
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let meta = std::fs::metadata(&path).expect("metadata");
            let rel = path
                .strip_prefix(root)
                .expect("relative")
                .to_string_lossy()
                .replace('\\', "/");
            let contents = if meta.is_dir() {
                Vec::new()
            } else {
                std::fs::read(&path).expect("read file")
            };
            out.push(MetaEntry(
                rel,
                meta.is_dir(),
                meta.len(),
                meta.modified().ok(),
                contents,
            ));
            if meta.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    if root.is_dir() {
        walk(root, root, &mut out);
    }
    out
}

fn init_fixture_with_token(tmp: &Path) -> (PathBuf, PathBuf) {
    let cfg = tmp.join("config.toml");
    let data = tmp.join("data");
    let mut cmd = solen(tmp);
    cmd.args(init_args(&cfg, &data, "19456", "10001"));
    cmd.arg("--control-token-stdin");
    let first = run_with_stdin(cmd, b"synthetic-control-token-10001\n");
    assert!(
        first.status.success(),
        "initial init failed: {}",
        stderr_text(&first)
    );
    (cfg, data)
}

fn assert_reserved_refusal(mut cmd: Command, root: &Path, label: &str) -> Output {
    let before = tree_snapshot_meta(root);
    let out = cmd.output().expect("run reserved-path init");
    assert!(!out.status.success(), "{label}: unexpectedly succeeded");
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("reserved storage"),
        "{label}: unexpected stderr: {stderr}"
    );
    assert_eq!(
        tree_snapshot_meta(root),
        before,
        "{label}: refused init mutated the filesystem"
    );
    out
}

async fn assert_original_config_usable(cfg: &Path, data: &Path, tmp: &Path, token: &str) {
    let mut repeat = solen(tmp);
    repeat.args(init_args(cfg, data, "19456", "10001"));
    repeat.args(["--control-token-ref", "control_token"]);
    let out = repeat.output().expect("repeat init with original config");
    assert!(
        out.status.success(),
        "original config unusable: {}",
        stderr_text(&out)
    );
    assert!(stdout_text(&out).contains("owner_rule=preserved"));
    let storage = open_local_storage(data).await;
    let stored = storage
        .resolve("control_token")
        .await
        .expect("resolve token")
        .expect("token present");
    assert_eq!(stored.expose(), token);
    storage.checkpoint_and_close().await.expect("close storage");
}

#[tokio::test]
async fn init_force_refuses_master_key_target_without_mutation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture_with_token(tmp.path());
    let token = "synthetic-control-token-10001";
    let key_path = data.join("master.key");
    let key_before = std::fs::read(&key_path).expect("read master.key");
    let before = tree_snapshot_meta(tmp.path());

    let mut forced = solen(tmp.path());
    forced.args(init_args(&key_path, &data, "19456", "10001"));
    forced.args(["--force", "--control-token-ref", "control_token"]);
    assert_reserved_refusal(forced, tmp.path(), "master.key target");

    assert_eq!(
        std::fs::read(&key_path).expect("reread master.key"),
        key_before
    );
    assert_eq!(tree_snapshot_meta(tmp.path()), before);
    assert_original_config_usable(&cfg, &data, tmp.path(), token).await;
}

#[tokio::test]
async fn init_force_refuses_solen_db_target_without_mutation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, data) = init_fixture_with_token(tmp.path());
    let token = "synthetic-control-token-10001";
    let db_path = data.join("solen.db");
    let db_before = std::fs::read(&db_path).expect("read solen.db");
    let before = tree_snapshot_meta(tmp.path());

    let mut forced = solen(tmp.path());
    forced.args(init_args(&db_path, &data, "19456", "10001"));
    forced.args(["--force", "--control-token-ref", "control_token"]);
    assert_reserved_refusal(forced, tmp.path(), "solen.db target");

    assert_eq!(std::fs::read(&db_path).expect("reread solen.db"), db_before);
    assert_eq!(tree_snapshot_meta(tmp.path()), before);
    assert_original_config_usable(&cfg, &data, tmp.path(), token).await;
}

#[tokio::test]
async fn init_refuses_reserved_companion_targets_existing_or_missing_with_or_without_force() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_cfg, data) = init_fixture_with_token(tmp.path());
    let targets = [
        "solen.db-wal",
        "solen.db-shm",
        "solen.lock",
        "master.key",
        "solen.db",
        "solen.db-journal",
    ];
    for name in targets {
        let target = data.join(name);
        let saved = std::fs::read(&target).ok();
        for preexist in [false, true] {
            if preexist {
                std::fs::write(&target, b"synthetic-reserved-sentinel-10001")
                    .expect("write sentinel");
            } else if target.exists() {
                std::fs::remove_file(&target).expect("remove reserved file");
            }
            let label = format!("{name} preexist={preexist}");
            for force in [false, true] {
                let mut cmd = solen(tmp.path());
                cmd.args(init_args(&target, &data, "19456", "10001"));
                cmd.args(["--control-token-ref", "control_token"]);
                if force {
                    cmd.arg("--force");
                }
                assert_reserved_refusal(cmd, tmp.path(), &format!("{label} force={force}"));
            }
        }
        match saved {
            Some(bytes) => std::fs::write(&target, bytes).expect("restore reserved file"),
            None => {
                if target.exists() {
                    std::fs::remove_file(&target).expect("cleanup reserved file");
                }
            }
        }
    }
}

#[tokio::test]
async fn init_refuses_reserved_targets_via_env_relative_case_and_parent_aliases() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_cfg, data) = init_fixture_with_token(tmp.path());
    let before = tree_snapshot_meta(tmp.path());

    let mut env_cmd = solen(tmp.path());
    env_cmd.env("SOLEN_CONFIG", data.join("master.key"));
    env_cmd.args([
        "init",
        "--non-interactive",
        "--owner",
        "10001",
        "--port",
        "19456",
        "--data-dir",
        data.display().to_string().as_str(),
        "--force",
        "--control-token-ref",
        "control_token",
    ]);
    assert_reserved_refusal(env_cmd, tmp.path(), "SOLEN_CONFIG master.key");

    let relative_cfg = Path::new("data").join("..").join("data").join("master.key");
    let relative_data = Path::new("data").join("..").join("data");
    let mut rel_cmd = solen(tmp.path());
    rel_cmd.args(init_args(&relative_cfg, &relative_data, "19456", "10001"));
    rel_cmd.args(["--force", "--control-token-ref", "control_token"]);
    assert_reserved_refusal(rel_cmd, tmp.path(), "relative .. alias");

    let child_cfg = data.join("master.key").join("config.toml");
    let mut child_cmd = solen(tmp.path());
    child_cmd.args(init_args(&child_cfg, &data, "19456", "10001"));
    child_cmd.args(["--force", "--control-token-ref", "control_token"]);
    assert_reserved_refusal(child_cmd, tmp.path(), "reserved parent");

    let mut dir_cmd = solen(tmp.path());
    dir_cmd.args(init_args(&data, &data, "19456", "10001"));
    dir_cmd.args(["--force", "--control-token-ref", "control_token"]);
    assert_reserved_refusal(dir_cmd, tmp.path(), "data_dir target");

    #[cfg(windows)]
    for name in ["MASTER.KEY", "SOLEN.DB"] {
        let target = data.join(name);
        let mut cmd = solen(tmp.path());
        cmd.args(init_args(&target, &data, "19456", "10001"));
        cmd.args(["--force", "--control-token-ref", "control_token"]);
        assert_reserved_refusal(cmd, tmp.path(), name);
    }
    assert_eq!(tree_snapshot_meta(tmp.path()), before);
}

#[cfg(unix)]
#[tokio::test]
async fn init_refuses_symlinked_reserved_target_without_mutation() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_cfg, data) = init_fixture_with_token(tmp.path());
    let link = tmp.path().join("data-link");
    symlink(&data, &link).expect("symlink data dir");
    let mut cmd = solen(tmp.path());
    cmd.args(init_args(&link.join("master.key"), &data, "19456", "10001"));
    cmd.args(["--force", "--control-token-ref", "control_token"]);
    assert_reserved_refusal(cmd, tmp.path(), "symlink alias");
}

#[tokio::test]
async fn init_writes_non_default_config_storage_provider_and_owner_rule() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("nested/conf/custom.toml");
    let data = tmp.path().join("var/data");
    let mut cmd = solen(tmp.path());
    cmd.args(init_args(&cfg, &data, "19456", "owner-10001"))
        .args([
            "--provider-id",
            "mock",
            "--provider-kind",
            "openai_compatible",
            "--provider-base-url",
            "http://127.0.0.1:9/v1",
            "--provider-model",
            "custom-model-10001",
            "--provider-api-key-ref",
            "${MOCK_PROVIDER_KEY}",
            "--format",
            "json",
        ]);
    let out = cmd.output().expect("run init");
    assert!(out.status.success(), "init failed: {}", stderr_text(&out));
    let receipt: Value = serde_json::from_slice(&out.stdout).expect("receipt json");
    assert_eq!(receipt.get("owner_rule"), Some(&Value::from("created")));
    assert_eq!(receipt.get("port"), Some(&Value::from(19456_u16)));
    assert_eq!(receipt.get("master_key"), Some(&Value::from("local-file")));
    assert!(!stdout_text(&out).contains(EXTERNAL_KEY));

    let toml_text = std::fs::read_to_string(&cfg).expect("config read");
    assert!(toml_text.contains("custom-model-10001"));
    assert!(toml_text.contains("mock"));
    assert!(toml_text.contains("${MOCK_PROVIDER_KEY}"));
    assert!(!toml_text.contains("sk-"));
    assert!(!toml_text.contains(EXTERNAL_KEY));

    let loaded = load_config_file(
        Some(&cfg),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("generated config loads");
    assert_eq!(loaded.server.port, 19456);
    assert_eq!(loaded.server.bind_host, "127.0.0.1");
    assert!(loaded.server.metrics_require_auth);
    assert_eq!(loaded.storage.data_dir, data);
    assert_eq!(loaded.providers.len(), 1);
    let provider = loaded.providers.first().expect("provider");
    assert_eq!(provider.id, "mock");
    assert_eq!(provider.default_model, "custom-model-10001");
    let default_chain = loaded.models.get("default").expect("default alias");
    assert_eq!(default_chain.len(), 1);
    assert_eq!(default_chain.first().expect("first").provider_id, "mock");

    let check = solen(tmp.path())
        .args(["config", "check", "--config", &cfg.display().to_string()])
        .output()
        .expect("config check");
    assert!(
        check.status.success(),
        "config check failed: {}",
        stderr_text(&check)
    );
    let check_text = stdout_text(&check);
    assert!(check_text.contains("bind=127.0.0.1:19456"), "{check_text}");
    assert!(check_text.contains("solen.db"), "{check_text}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(&cfg), 0o600);
        assert_eq!(mode(cfg.parent().expect("config parent")), 0o700);
        assert_eq!(mode(&data), 0o700);
        assert_eq!(mode(&data.join("master.key")), 0o600);
        assert_eq!(mode(&data.join("solen.db")), 0o600);
    }

    let storage = open_local_storage(&data).await;
    let rules = storage.list_rules().await.expect("list rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.first().expect("first").scope_key, "*");
    assert_eq!(rules.first().expect("first").principal_id, "owner-10001");
    assert_eq!(rules.first().expect("first").role, PrincipalRole::Owner);
    assert!(!rules.first().expect("first").direct_allowlisted);
    assert!(rules.first().expect("first").allowed_tools.is_empty());
    storage.checkpoint_and_close().await.expect("close storage");
    assert_no_temp_files(tmp.path().join("nested/conf").as_path());
}

#[tokio::test]
async fn init_repeat_and_force_preserve_master_key_and_stored_secrets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let first = solen(tmp.path())
        .args(init_args(&cfg, &data, "19456", "owner-10001"))
        .output()
        .expect("init first");
    assert!(
        first.status.success(),
        "first init failed: {}",
        stderr_text(&first)
    );
    let key_before = std::fs::read(data.join("master.key")).expect("read master.key");
    assert!(!key_before.is_empty());
    let config_before = std::fs::read(&cfg).expect("read config");

    let secret_set = solen(tmp.path())
        .args([
            "secrets",
            "set",
            "--config",
            &cfg.display().to_string(),
            "--name",
            "demo",
            "--value",
            "synthetic-secret-value-10001",
        ])
        .output()
        .expect("secrets set");
    assert!(
        secret_set.status.success(),
        "secrets set failed: {}",
        stderr_text(&secret_set)
    );

    let repeat = solen(tmp.path())
        .args(init_args(&cfg, &data, "19456", "owner-10001"))
        .output()
        .expect("init repeat");
    assert!(
        repeat.status.success(),
        "repeat init failed: {}",
        stderr_text(&repeat)
    );
    assert!(stdout_text(&repeat).contains("owner_rule=preserved"));
    assert_eq!(
        std::fs::read(data.join("master.key")).expect("read master.key"),
        key_before
    );
    assert_eq!(std::fs::read(&cfg).expect("read config"), config_before);

    let mut forced = solen(tmp.path());
    forced.args(init_args(&cfg, &data, "19111", "owner-10001"));
    forced.arg("--force");
    let forced_out = forced.output().expect("init --force");
    assert!(
        forced_out.status.success(),
        "forced init failed: {}",
        stderr_text(&forced_out)
    );
    assert!(
        std::fs::read_to_string(&cfg)
            .expect("read config")
            .contains("19111")
    );
    assert_eq!(
        std::fs::read(data.join("master.key")).expect("read master.key"),
        key_before
    );

    let storage = open_local_storage(&data).await;
    let rules = storage.list_rules().await.expect("list rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.first().expect("first").role, PrincipalRole::Owner);
    let resolved = storage
        .resolve("demo")
        .await
        .expect("resolve secret")
        .expect("secret present");
    assert_eq!(resolved.expose(), "synthetic-secret-value-10001");
    storage.checkpoint_and_close().await.expect("close storage");

    let refused = solen(tmp.path())
        .args(init_args(&cfg, &data, "19222", "owner-10001"))
        .output()
        .expect("init refused");
    assert!(!refused.status.success());
    assert!(
        stderr_text(&refused).contains("already exists"),
        "unexpected stderr: {}",
        stderr_text(&refused)
    );
    assert!(
        std::fs::read_to_string(&cfg)
            .expect("read config")
            .contains("19111")
    );
    assert_eq!(
        std::fs::read(data.join("master.key")).expect("read master.key"),
        key_before
    );
    assert_no_temp_files(tmp.path());
}

#[tokio::test]
async fn init_with_external_master_key_skips_local_key_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let out = solen(tmp.path())
        .env("SOLEN_MASTER_KEY", EXTERNAL_KEY)
        .args(init_args(&cfg, &data, "19500", "owner-20001"))
        .output()
        .expect("init external key");
    assert!(
        out.status.success(),
        "external key init failed: {}",
        stderr_text(&out)
    );
    assert!(!data.join("master.key").exists());
    assert!(data.join("solen.db").is_file());
    assert!(!stdout_text(&out).contains(EXTERNAL_KEY));

    let listed = solen(tmp.path())
        .env("SOLEN_MASTER_KEY", EXTERNAL_KEY)
        .args([
            "rbac",
            "list",
            "--offline",
            "--config",
            &cfg.display().to_string(),
            "--format",
            "json",
        ])
        .output()
        .expect("offline rbac list");
    assert!(
        listed.status.success(),
        "offline rbac list failed: {}",
        stderr_text(&listed)
    );
    let text = stdout_text(&listed);
    assert!(!text.contains("owner-20001"), "{text}");
    assert!(!text.contains(EXTERNAL_KEY));
    let parsed: Value = serde_json::from_slice(&listed.stdout).expect("list json");
    let items = parsed
        .get("items")
        .and_then(Value::as_array)
        .expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(
        items.first().expect("first").get("role"),
        Some(&Value::from("owner"))
    );
    let masked_scope = items
        .first()
        .expect("first")
        .get("scope_key")
        .and_then(Value::as_str)
        .expect("scope");
    assert!(masked_scope.starts_with("<redacted"), "{masked_scope}");

    let storage = SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: data.clone(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(MasterKey::new(EXTERNAL_KEY).expect("key")),
            env_lookup: Some(SecretCipher::map_env_lookup(BTreeMap::new())),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open storage with external key");
    let rules = storage.list_rules().await.expect("list rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.first().expect("first").principal_id, "owner-20001");
    storage.checkpoint_and_close().await.expect("close storage");
}

#[test]
#[expect(clippy::too_many_lines, reason = "table-driven invalid input matrix")]
fn init_invalid_inputs_and_failures_never_leave_partial_configs() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let invalid_cases: Vec<(&str, Vec<String>)> = vec![
        (
            "bad-host",
            vec![
                "--bind-host".to_owned(),
                "not-an-ip".to_owned(),
                "--owner".to_owned(),
                "owner-10001".to_owned(),
            ],
        ),
        (
            "zero-port",
            vec![
                "--port".to_owned(),
                "0".to_owned(),
                "--owner".to_owned(),
                "owner-10001".to_owned(),
            ],
        ),
        (
            "bad-owner",
            vec!["--owner".to_owned(), "bad owner".to_owned()],
        ),
        ("wildcard-owner", vec!["--owner".to_owned(), "*".to_owned()]),
        (
            "missing-provider-url",
            vec![
                "--owner".to_owned(),
                "owner-10001".to_owned(),
                "--provider-id".to_owned(),
                "mock".to_owned(),
                "--provider-model".to_owned(),
                "m".to_owned(),
            ],
        ),
        (
            "provider-flags-without-id",
            vec![
                "--owner".to_owned(),
                "owner-10001".to_owned(),
                "--provider-base-url".to_owned(),
                "http://127.0.0.1:9/v1".to_owned(),
            ],
        ),
        (
            "invalid-provider-url",
            vec![
                "--owner".to_owned(),
                "owner-10001".to_owned(),
                "--provider-id".to_owned(),
                "mock".to_owned(),
                "--provider-base-url".to_owned(),
                "ftp://example.invalid".to_owned(),
                "--provider-model".to_owned(),
                "m".to_owned(),
            ],
        ),
    ];
    for (label, extra) in invalid_cases {
        let root = tmp.path().join(label);
        let cfg = root.join("config.toml");
        let data = root.join("data");
        let mut cmd = solen(tmp.path());
        cmd.args([
            "init",
            "--config",
            &cfg.display().to_string(),
            "--data-dir",
            &data.display().to_string(),
            "--non-interactive",
        ]);
        cmd.args(&extra);
        let out = cmd.output().expect("run invalid init");
        assert!(!out.status.success(), "{label} unexpectedly succeeded");
        assert!(
            !stderr_text(&out).is_empty(),
            "{label} missing error output"
        );
        assert!(!cfg.exists(), "{label} left config behind");
        assert!(!data.exists(), "{label} left data dir behind");
    }

    // Storage initialization failure must roll back the freshly written config.
    let blocker = tmp.path().join("blocker-file");
    std::fs::write(&blocker, b"not a directory").expect("write blocker");
    let cfg = tmp.path().join("rollback/config.toml");
    let out = solen(tmp.path())
        .args([
            "init",
            "--config",
            &cfg.display().to_string(),
            "--data-dir",
            &blocker.display().to_string(),
            "--owner",
            "owner-10001",
            "--non-interactive",
        ])
        .output()
        .expect("run rollback init");
    assert!(!out.status.success());
    assert!(!cfg.exists(), "config was not rolled back");
    assert_no_temp_files(tmp.path().join("rollback").as_path());
}

#[tokio::test]
async fn init_interactive_and_control_token_stdin_flows() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("interactive.toml");
    let data = tmp.path().join("interactive-data");
    let script = format!("{data}\n\n19555\nowner-30001\n\n\n", data = data.display());
    let out = run_with_stdin(
        {
            let mut cmd = solen(tmp.path());
            cmd.args(["init", "--config", &cfg.display().to_string()]);
            cmd
        },
        script.as_bytes(),
    );
    assert!(
        out.status.success(),
        "interactive init failed: {}",
        stderr_text(&out)
    );
    let loaded = load_config_file(
        Some(&cfg),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("interactive config loads");
    assert_eq!(loaded.server.port, 19555);
    assert_eq!(loaded.server.bind_host, "127.0.0.1");
    assert_eq!(loaded.storage.data_dir, data);
    let storage = open_local_storage(&data).await;
    let rules = storage.list_rules().await.expect("list rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.first().expect("first").principal_id, "owner-30001");
    storage.checkpoint_and_close().await.expect("close storage");

    let token = "synthetic-control-token-30002";
    let cfg2 = tmp.path().join("control-token.toml");
    let data2 = tmp.path().join("control-token-data");
    let out2 = run_with_stdin(
        {
            let mut cmd = solen(tmp.path());
            cmd.args([
                "init",
                "--config",
                &cfg2.display().to_string(),
                "--data-dir",
                &data2.display().to_string(),
                "--owner",
                "owner-30002",
                "--control-token-stdin",
                "--non-interactive",
            ]);
            cmd
        },
        format!("{token}\n").as_bytes(),
    );
    assert!(
        out2.status.success(),
        "token stdin init failed: {}",
        stderr_text(&out2)
    );
    let toml_text = std::fs::read_to_string(&cfg2).expect("read token config");
    assert!(toml_text.contains("control_token_ref = \"control_token\""));
    assert!(!toml_text.contains(token));
    assert!(!stdout_text(&out2).contains(token));
    let storage2 = open_local_storage(&data2).await;
    let stored = storage2
        .resolve("control_token")
        .await
        .expect("resolve token")
        .expect("token present");
    assert_eq!(stored.expose(), token);
    storage2
        .checkpoint_and_close()
        .await
        .expect("close storage");
}

#[tokio::test]
async fn init_refuses_missing_local_master_key_on_existing_database_without_mutation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let first = run_with_stdin(
        {
            let mut cmd = solen(tmp.path());
            cmd.args(init_args(&cfg, &data, "19456", "owner-10001"));
            cmd.arg("--control-token-stdin");
            cmd
        },
        b"synthetic-control-token-10001\n",
    );
    assert!(
        first.status.success(),
        "initial init failed: {}",
        stderr_text(&first)
    );
    let key_before = std::fs::read(data.join("master.key")).expect("read master.key");
    let held = tmp.path().join("held.key");
    std::fs::rename(data.join("master.key"), &held).expect("move master.key aside");
    let config_before = std::fs::read(&cfg).expect("read config");
    let data_before = tree_snapshot(&data);

    let mut forced = solen(tmp.path());
    forced.args(init_args(&cfg, &data, "19111", "owner-10002"));
    forced.args(["--control-token-ref", "control_token", "--force"]);
    let refused = forced.output().expect("run forced init without local key");
    assert!(
        !refused.status.success(),
        "init must fail closed when local master.key is missing"
    );
    let stderr = stderr_text(&refused);
    assert!(
        stderr.contains("master.key") && stderr.contains("SOLEN_MASTER_KEY"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !data.join("master.key").exists(),
        "refused init created a new master.key"
    );
    assert_eq!(
        std::fs::read(&cfg).expect("read config"),
        config_before,
        "refused init changed config"
    );
    assert_eq!(
        tree_snapshot(&data),
        data_before,
        "refused init changed the data directory"
    );
    assert_no_temp_files(tmp.path());

    let mut repeat = solen(tmp.path());
    repeat.args(init_args(&cfg, &data, "19456", "owner-10001"));
    repeat.args(["--control-token-ref", "control_token"]);
    let repeated = repeat.output().expect("run repeat init without local key");
    assert!(
        !repeated.status.success(),
        "repeat init must fail closed when local master.key is missing"
    );
    let repeat_stderr = stderr_text(&repeated);
    assert!(
        repeat_stderr.contains("master.key") || repeat_stderr.contains("SOLEN_MASTER_KEY"),
        "unexpected stderr: {repeat_stderr}"
    );
    assert!(!data.join("master.key").exists());
    assert_eq!(
        std::fs::read(&cfg).expect("read config"),
        config_before,
        "repeat init changed config"
    );
    assert_eq!(
        tree_snapshot(&data),
        data_before,
        "repeat init changed the data directory"
    );

    std::fs::rename(&held, data.join("master.key")).expect("restore master.key");
    assert_eq!(
        std::fs::read(data.join("master.key")).expect("read restored key"),
        key_before
    );
    let storage = open_local_storage(&data).await;
    let stored = storage
        .resolve("control_token")
        .await
        .expect("resolve control token")
        .expect("control token preserved");
    assert_eq!(stored.expose(), "synthetic-control-token-10001");
    storage.checkpoint_and_close().await.expect("close storage");
}

#[test]
fn init_refuses_existing_database_when_external_master_key_withdrawn() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let first = run_with_stdin(
        {
            let mut cmd = solen(tmp.path());
            cmd.env("SOLEN_MASTER_KEY", EXTERNAL_KEY);
            cmd.args(init_args(&cfg, &data, "19500", "owner-20001"));
            cmd.arg("--control-token-stdin");
            cmd
        },
        b"synthetic-control-token-20001\n",
    );
    assert!(
        first.status.success(),
        "external key init failed: {}",
        stderr_text(&first)
    );
    assert!(!data.join("master.key").exists());
    let config_before = std::fs::read(&cfg).expect("read config");
    let data_before = tree_snapshot(&data);

    let mut retry = solen(tmp.path());
    retry.args(init_args(&cfg, &data, "19501", "owner-20002"));
    retry.args(["--control-token-stdin", "--force"]);
    let refused = run_with_stdin(retry, b"synthetic-control-token-20002\n");
    assert!(
        !refused.status.success(),
        "init must fail closed after SOLEN_MASTER_KEY is withdrawn"
    );
    let stderr = stderr_text(&refused);
    assert!(
        stderr.contains("SOLEN_MASTER_KEY") && stderr.contains("master.key"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !data.join("master.key").exists(),
        "refused init created a local master.key for an external-key database"
    );
    assert_eq!(
        std::fs::read(&cfg).expect("read config"),
        config_before,
        "refused init changed config"
    );
    assert_eq!(
        tree_snapshot(&data),
        data_before,
        "refused init changed the external-key database directory"
    );
    assert_no_temp_files(tmp.path());
}

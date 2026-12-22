//! R2-1 boundary regressions: trailing separators, `..` with trailing separators, and Windows
//! drive-letter case aliases for reserved storage config targets.
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::SystemTime;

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

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn snapshot(root: &Path) -> Vec<(String, u64, Option<SystemTime>, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, u64, Option<SystemTime>, Vec<u8>)>) {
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
            let bytes = if meta.is_dir() {
                Vec::new()
            } else {
                std::fs::read(&path).expect("read file")
            };
            out.push((rel, meta.len(), meta.modified().ok(), bytes));
            if meta.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

fn fixture(tmp: &Path) -> (PathBuf, PathBuf) {
    let cfg = tmp.join("config.toml");
    let data = tmp.join("data");
    let mut cmd = solen(tmp);
    cmd.args([
        "init",
        "--config",
        cfg.display().to_string().as_str(),
        "--data-dir",
        data.display().to_string().as_str(),
        "--bind-host",
        "127.0.0.1",
        "--port",
        "19457",
        "--owner",
        "10001",
        "--non-interactive",
        "--control-token-stdin",
    ]);
    let out = run_with_stdin(cmd, b"synthetic-control-token-10001\n");
    assert!(
        out.status.success(),
        "fixture init failed: {}",
        stderr_text(&out)
    );
    (cfg, data)
}

fn init_cmd(cwd: &Path, cfg: &str, data: &str) -> Command {
    let mut cmd = solen(cwd);
    cmd.args([
        "init",
        "--config",
        cfg,
        "--data-dir",
        data,
        "--bind-host",
        "127.0.0.1",
        "--port",
        "19457",
        "--owner",
        "10001",
        "--non-interactive",
        "--force",
        "--control-token-ref",
        "control_token",
    ]);
    cmd
}

fn assert_reserved_refusal(mut cmd: Command, root: &Path, label: &str) {
    let before = snapshot(root);
    let out = cmd.output().expect("run alias init");
    assert!(!out.status.success(), "{label}: unexpectedly succeeded");
    let stderr = stderr_text(&out);
    assert!(
        stderr.contains("reserved storage"),
        "{label}: unexpected stderr: {stderr}"
    );
    assert_eq!(snapshot(root), before, "{label}: refusal mutated the tree");
}

fn toggle_drive_case(path: &Path) -> Option<PathBuf> {
    let text = path.to_string_lossy();
    let mut chars = text.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if !first.is_ascii_alphabetic() || second != ':' {
        return None;
    }
    let toggled = if first.is_ascii_uppercase() {
        first.to_ascii_lowercase()
    } else {
        first.to_ascii_uppercase()
    };
    let mut out = String::new();
    out.push(toggled);
    out.push_str(text.get(first.len_utf8()..).expect("path rest"));
    Some(PathBuf::from(out))
}

#[test]
fn init_refuses_trailing_separator_and_drive_case_reserved_aliases() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_cfg, data) = fixture(tmp.path());
    let sep = std::path::MAIN_SEPARATOR;
    let data_text = data.display().to_string();
    let master_key = data.join("master.key");
    let master_key_text = master_key.display().to_string();
    let data_trailing = format!("{data_text}{sep}");

    // Trailing separator on --data-dir must still match the reserved master.key.
    assert_reserved_refusal(
        init_cmd(tmp.path(), &master_key_text, &data_trailing),
        tmp.path(),
        "data-dir trailing separator",
    );

    // A config target with a trailing separator that resolves to data_dir itself is refused.
    assert_reserved_refusal(
        init_cmd(tmp.path(), &data_trailing, &data_text),
        tmp.path(),
        "config target equal to data_dir with trailing separator",
    );

    // Relative alias combining `..` and trailing separators.
    let rel_data = format!("data{sep}..{sep}data{sep}");
    let rel_cfg = format!("data{sep}..{sep}data{sep}master.key");
    assert_reserved_refusal(
        init_cmd(tmp.path(), &rel_cfg, &rel_data),
        tmp.path(),
        "relative .. with trailing separators",
    );

    if let Some(aliased) = toggle_drive_case(&data) {
        let aliased_cfg = aliased.join("master.key").display().to_string();
        assert_reserved_refusal(
            init_cmd(tmp.path(), &aliased_cfg, &data_text),
            tmp.path(),
            "Windows drive-letter case alias config",
        );
        assert_reserved_refusal(
            init_cmd(tmp.path(), &master_key_text, &aliased.display().to_string()),
            tmp.path(),
            "Windows drive-letter case alias data-dir",
        );
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum ConfigSource {
    Flag,
    Env,
}

#[cfg(windows)]
impl ConfigSource {
    const fn label(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Env => "env",
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum ForceMode {
    Plain,
    Force,
}

#[cfg(windows)]
impl ForceMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Force => "force",
        }
    }
}

#[cfg(windows)]
fn apply_config_source(cmd: &mut Command, source: ConfigSource, config_arg: &str) {
    match source {
        ConfigSource::Flag => {
            cmd.args(["--config", config_arg]);
        }
        ConfigSource::Env => {
            cmd.env("SOLEN_CONFIG", config_arg);
        }
    }
}

#[cfg(windows)]
fn run_empty_refusal(
    config_arg: &str,
    data_dir: &str,
    source: ConfigSource,
    force: ForceMode,
    label: &str,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cmd = solen(tmp.path());
    cmd.args([
        "init",
        "--non-interactive",
        "--owner",
        "10001",
        "--data-dir",
        data_dir,
        "--control-token-stdin",
    ]);
    apply_config_source(&mut cmd, source, config_arg);
    if matches!(force, ForceMode::Force) {
        cmd.arg("--force");
    }
    let out = run_with_stdin(cmd, b"synthetic-control-token-10001\n");
    let stderr = stderr_text(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{label}: expected exit 1, stderr: {stderr}"
    );
    assert!(
        stderr.contains("reserved storage"),
        "{label}: expected pre-check reserved storage refusal, stderr: {stderr}"
    );
    assert!(
        std::fs::read_dir(tmp.path())
            .expect("read empty dir")
            .next()
            .is_none(),
        "{label}: refusal left entries in an empty directory"
    );
    assert!(
        !tmp.path().join("data").exists(),
        "{label}: refusal created the data directory"
    );
}

#[cfg(windows)]
fn run_existing_refusal(
    config_arg: &str,
    data_dir: &str,
    source: ConfigSource,
    force: ForceMode,
    label: &str,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (cfg, _data) = fixture(tmp.path());
    // Recreate the normal config layout so the alias matches an already-initialized tree.
    let before = snapshot_nanos(tmp.path());
    let mut cmd = solen(tmp.path());
    cmd.args([
        "init",
        "--data-dir",
        data_dir,
        "--bind-host",
        "127.0.0.1",
        "--port",
        "19457",
        "--owner",
        "10001",
        "--non-interactive",
        "--control-token-ref",
        "control_token",
    ]);
    apply_config_source(&mut cmd, source, config_arg);
    if matches!(force, ForceMode::Force) {
        cmd.arg("--force");
    }
    let out = cmd.output().expect("run existing alias init");
    let stderr = stderr_text(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{label}: expected exit 1, stderr: {stderr}"
    );
    assert!(
        stderr.contains("reserved storage"),
        "{label}: expected pre-check reserved storage refusal, stderr: {stderr}"
    );
    assert_eq!(
        snapshot_nanos(tmp.path()),
        before,
        "{label}: refusal mutated the initialized tree"
    );
    assert_original_config_usable(&cfg, tmp.path());
}

#[cfg(windows)]
fn assert_original_config_usable(cfg: &Path, root: &Path) {
    let cfg_text = cfg.display().to_string();
    let data_text = root.join("data").display().to_string();
    let mut check = solen(root);
    check.args(["config", "check", "--config", cfg_text.as_str()]);
    let checked = check.output().expect("run config check");
    assert!(
        checked.status.success(),
        "original config check failed: {}",
        stderr_text(&checked)
    );
    let mut repeat = solen(root);
    repeat.args([
        "init",
        "--config",
        cfg_text.as_str(),
        "--data-dir",
        data_text.as_str(),
        "--bind-host",
        "127.0.0.1",
        "--port",
        "19457",
        "--owner",
        "10001",
        "--non-interactive",
        "--control-token-ref",
        "control_token",
    ]);
    let repeated = repeat.output().expect("rerun init with original config");
    assert!(
        repeated.status.success(),
        "original config became unusable: {}",
        stderr_text(&repeated)
    );
    assert!(
        String::from_utf8_lossy(&repeated.stdout).contains("owner_rule=preserved"),
        "unexpected repeat init output: {}",
        String::from_utf8_lossy(&repeated.stdout)
    );
    let mut list = solen(root);
    list.args(["secrets", "list", "--config", cfg_text.as_str()]);
    let listed = list.output().expect("list secrets");
    assert!(
        listed.status.success(),
        "original storage became unusable: {}",
        stderr_text(&listed)
    );
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("control_token"),
        "stored control token missing: {}",
        String::from_utf8_lossy(&listed.stdout)
    );
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
struct NanoEntry {
    rel: String,
    is_dir: bool,
    len: u64,
    modified_nanos: Option<u128>,
    bytes: Vec<u8>,
}

#[cfg(windows)]
fn snapshot_nanos(root: &Path) -> Vec<NanoEntry> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<NanoEntry>) {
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
            let bytes = if meta.is_dir() {
                Vec::new()
            } else {
                std::fs::read(&path).expect("read file")
            };
            let modified_nanos = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos());
            out.push(NanoEntry {
                rel,
                is_dir: meta.is_dir(),
                len: meta.len(),
                modified_nanos,
                bytes,
            });
            if meta.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

#[cfg(windows)]
#[test]
fn init_refuses_trailing_dot_and_space_reserved_aliases_in_empty_dir() {
    let sep = std::path::MAIN_SEPARATOR;
    let aliases = [
        format!("data{sep}master.key."),
        format!("data{sep}master.key "),
        format!("data{sep}solen.lock."),
        format!("data{sep}solen.lock "),
    ];
    let mut cases = 0_usize;
    for alias in &aliases {
        for source in [ConfigSource::Flag, ConfigSource::Env] {
            for force in [ForceMode::Plain, ForceMode::Force] {
                let label = format!("{alias} ({}, {})", source.label(), force.label());
                run_empty_refusal(alias, "data", source, force, &label);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 16, "R3-4 regression matrix must cover 16 cases");
}

#[cfg(windows)]
#[test]
fn init_refuses_extended_trailing_and_data_dir_aliases_in_empty_dir() {
    let sep = std::path::MAIN_SEPARATOR;
    let cases = [
        (format!("data{sep}solen.db."), "data".to_owned()),
        (format!("data{sep}solen.db "), "data".to_owned()),
        (format!("data{sep}solen.db-wal."), "data".to_owned()),
        (format!("data{sep}solen.db-shm "), "data".to_owned()),
        (format!("data{sep}solen.db-journal."), "data".to_owned()),
        (format!("data.{sep}master.key."), "data".to_owned()),
        (format!("data {sep}master.key "), "data".to_owned()),
        (format!("data{sep}solen.lock.. "), "data".to_owned()),
        ("master.key.".to_owned(), "data".to_owned()),
        ("master.key ".to_owned(), "data".to_owned()),
        ("solen.lock.".to_owned(), "data".to_owned()),
        ("solen.lock ".to_owned(), "data".to_owned()),
        (format!("data{sep}master.key"), "data.".to_owned()),
        (format!("data{sep}master.key"), "data ".to_owned()),
        (format!("data.{sep}master.key."), "data ".to_owned()),
        ("data.".to_owned(), "data".to_owned()),
        ("data ".to_owned(), "data".to_owned()),
    ];
    for (config_arg, data_dir) in &cases {
        for force in [ForceMode::Plain, ForceMode::Force] {
            let label = format!(
                "config={config_arg} data_dir={data_dir} ({})",
                force.label()
            );
            run_empty_refusal(config_arg, data_dir, ConfigSource::Flag, force, &label);
        }
    }
}

#[cfg(windows)]
#[test]
fn init_refuses_trailing_aliases_with_existing_data_and_preserves_state() {
    let sep = std::path::MAIN_SEPARATOR;
    let aliases = [
        format!("data{sep}master.key."),
        format!("data{sep}master.key "),
        format!("data{sep}solen.lock."),
        format!("data{sep}solen.lock "),
    ];
    let mut cases = 0_usize;
    for alias in &aliases {
        for source in [ConfigSource::Flag, ConfigSource::Env] {
            for force in [ForceMode::Plain, ForceMode::Force] {
                let label = format!("existing {alias} ({}, {})", source.label(), force.label());
                run_existing_refusal(alias, "data", source, force, &label);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 16, "existing-data alias matrix must cover 16 cases");
}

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

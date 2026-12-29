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
fn idle_eviction_validation_agrees_across_offline_commands() {
    let tmp = tempfile::tempdir().expect("root");
    let cfg = tmp.path().join("config.toml");
    let init = solen(tmp.path())
        .args([
            "init",
            "--config",
            "config.toml",
            "--data-dir",
            "data",
            "--owner",
            "owner-10001",
            "--non-interactive",
        ])
        .output()
        .expect("init");
    assert!(init.status.success(), "{init:?}");
    let base = std::fs::read_to_string(&cfg).expect("config");
    for seconds in [-1, -100, 0, 900] {
        let setting = format!("actor_idle_evict_secs = {seconds}");
        let body = if base.contains("[engine]") {
            let lines: Vec<_> = base
                .lines()
                .filter(|line| !line.trim_start().starts_with("actor_idle_evict_secs"))
                .collect();
            lines
                .join("\n")
                .replace("[engine]", &format!("[engine]\n{setting}"))
        } else {
            format!("{base}\n[engine]\n{setting}\n")
        };
        std::fs::write(&cfg, body).expect("write");
        for args in [["config", "check"], ["doctor", "--offline"]] {
            let out = solen(tmp.path())
                .args(args)
                .arg("--config")
                .arg(&cfg)
                .output()
                .expect("check");
            assert_eq!(out.status.success(), seconds >= 0, "{out:?}");
            if seconds < 0 {
                let diagnostic = if args[0] == "doctor" {
                    stdout_text(&out)
                } else {
                    stderr_text(&out)
                };
                assert!(diagnostic.contains("actor_idle_evict_secs"), "{out:?}");
            }
        }
    }
}

fn init_provider(
    mut cmd: Command,
    config: &Path,
    data: &Path,
    id: &str,
    base: &str,
    model: &str,
) -> Output {
    cmd.args([
        "init",
        "--non-interactive",
        "--owner",
        "cli-owner",
        "--provider-id",
        id,
        "--provider-base-url",
        base,
        "--provider-model",
        model,
        "--provider-api-key-ref",
        "${TEST_PROVIDER_KEY}",
        "--config",
    ])
    .arg(config)
    .arg("--data-dir")
    .arg(data)
    .output()
    .expect("init")
}

#[test]
fn provider_errors_stop_init_config_check_and_offline_doctor_before_io() {
    use solen_core::config::{EnvOverrides, PortPolicy};
    use solen_storage::load_config_from_str;
    use std::net::TcpListener;

    let upstream = TcpListener::bind("127.0.0.1:0").expect("listen");
    upstream.set_nonblocking(true).expect("nonblocking");
    let url = format!("http://{}", upstream.local_addr().expect("address"));
    let marker = "synthetic-provider-value-10001";
    let valid = r#"{ provider_id = "mock" }"#;
    let blank = r#"{ provider_id = "mock", model = "  " }"#;
    let mixed = format!("{blank}, {valid}");
    for (id, base, chain, expected) in [
        (" mock ", url.as_str(), valid, "surrounding whitespace"),
        ("mock", "http://127.0.0.1:bad", valid, "base_url"),
        (
            "mock",
            &url,
            mixed.as_str(),
            "candidate model must not be blank",
        ),
        ("mock", &url, blank, "candidate model must not be blank"),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let config = tmp.path().join("config.toml");
        let data = tmp.path().join("data");
        let command = || {
            let mut cmd = solen(tmp.path());
            cmd.env("TEST_PROVIDER_KEY", marker);
            cmd
        };
        let reject = |out: Output, detail: &str| {
            assert!(!out.status.success());
            let output = format!("{}{}", stdout_text(&out), stderr_text(&out));
            assert!(!output.contains(marker));
            assert!(output.contains(detail), "{output}");
            assert!(!data.exists());
            assert_eq!(
                upstream.accept().expect_err("no upstream IO").kind(),
                std::io::ErrorKind::WouldBlock
            );
        };
        // Init flags expose only one default model. Exercise arbitrary chains at the
        // same TOML validation boundary used by init before it publishes a file.
        let model = if chain == valid { "default" } else { "  " };
        let init = init_provider(command(), &config, &data, id, base, model);
        reject(
            init,
            if chain == valid {
                expected
            } else {
                "default_model must not be empty"
            },
        );
        assert!(!config.exists());
        write_config(&config, 19438, &data);
        let text = format!(
            r#"{}
[[providers]]
id = "{id}"
kind = "openai_compatible"
base_url = "{base}"
default_model = "default"
api_key_ref = "${{TEST_PROVIDER_KEY}}"
[models]
default = [{chain}]
"#,
            std::fs::read_to_string(&config).expect("read")
        );
        let error = load_config_from_str(
            Some(&text),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        )
        .expect_err("init validation");
        assert!(error.to_string().contains(expected), "{error}");
        std::fs::write(&config, text).expect("config");
        for args in [["config", "check"], ["doctor", "--offline"]] {
            reject(
                command()
                    .args(args)
                    .arg("--config")
                    .arg(&config)
                    .output()
                    .expect("run"),
                expected,
            );
        }
    }
}

#[test]
fn offline_provider_checks_do_not_echo_toml_or_unparseable_hosts() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config.toml");
    let data = tmp.path().join("data");
    let marker = "synthetic-query-10001";
    let url = format!("https://example.com/?tenant={marker}");
    let invalid = format!("https://xn--.example/?tenant={marker}");
    let init = init_provider(solen(tmp.path()), &cfg, &data, "mock", &invalid, "test");
    assert!(!init.status.success() && !cfg.exists() && !data.exists());
    assert!(!format!("{}{}", stdout_text(&init), stderr_text(&init)).contains(marker));
    for (field, reason) in [
        (format!("base_url='{url}"), "TOML"),
        (format!("base_url='{url}'\nbase_url='{url}'"), "TOML"),
        (format!("base_uri='{url}'"), "TOML"),
        (format!("base_url=['{url}']"), "TOML"),
        (format!("base_url='{invalid}'"), "base_url"),
        (format!("base_url='{url}#'"), "fragment"),
        (format!("base_url='{url}#section'"), "fragment"),
    ] {
        let text = format!(
            "[[providers]]\nid='mock'\nkind='openai_compatible'\ndefault_model='test'\n{field}\n"
        );
        std::fs::write(&cfg, text).expect("config");
        for args in [["config", "check"], ["doctor", "--offline"]] {
            let out = solen(tmp.path())
                .args(args)
                .arg("--config")
                .arg(&cfg)
                .output()
                .expect("run");
            let rendered = format!("{}{}", stdout_text(&out), stderr_text(&out));
            assert!(!out.status.success() && !rendered.contains(marker));
            assert!(rendered.contains(reason), "{rendered}");
        }
    }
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

//! `solen doctor`: offline read-only diagnostics plus optional online probes delegated to the
//! running daemon over the protected UDS socket.
//!
//! `--offline` guarantees zero network IO, zero subprocesses, and zero filesystem writes (no
//! directory creation, no lock acquisition, no migration; the database is only opened read-only
//! immutable). Missing or unreadable optional artifacts are reported as warnings; validation
//! failures and insecure permissions fail the command.

use std::io::Write;
use std::path::Path;

use clap::Args;
use solen_core::config::{EnvOverrides, McpTransportConfig, PortPolicy, SolenConfig};
use solen_core::ports::StorageInspectionStatus;
use solen_storage::{
    ConfigLoadError, ENV_MASTER_KEY, MASTER_KEY_FILENAME, MasterKeySource, SecretCipher,
    SolenStorage, StorageOpenOptions, load_config_file,
};

use crate::CliError;
use crate::config_path::resolve_config_path;
use crate::online::OnlineStatus;
use crate::status::OutputFormat;

/// Arguments for `solen doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Optional path to `config.toml` (or `SOLEN_CONFIG`).
    #[arg(long, env = "SOLEN_CONFIG")]
    pub(crate) config: Option<std::path::PathBuf>,
    /// Run read-only checks on local configuration, permissions and storage without network access, subprocesses or disk writes.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Output encoding.
    #[arg(long, value_enum, default_value = "text")]
    pub(crate) format: OutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DoctorMode {
    Offline,
    Online,
}

impl DoctorMode {
    const fn json_label(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Online => "online",
        }
    }

    const fn text_label(self) -> &'static str {
        self.json_label()
    }
}

fn map_online_status(status: OnlineStatus) -> CheckStatus {
    match status {
        OnlineStatus::Pass => CheckStatus::Pass,
        OnlineStatus::Warn => CheckStatus::Warn,
        OnlineStatus::Fail => CheckStatus::Fail,
        OnlineStatus::Skipped => CheckStatus::Skipped,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

impl CheckStatus {
    const fn json_label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }

    const fn text_label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Skipped => "SKIP",
        }
    }
}

#[derive(Debug)]
struct Check {
    name: String,
    status: CheckStatus,
    code: String,
    detail: String,
}

impl Check {
    fn new(
        name: impl Into<String>,
        status: CheckStatus,
        code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status,
            code: code.into(),
            detail: detail.into(),
        }
    }
}

/// Runs offline (and unless `--offline`, online) diagnostics with explicit streams.
///
/// # Errors
/// Returns [`CliError::DoctorFailed`] when any check fails.
pub(crate) async fn run_doctor(
    args: DoctorArgs,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: &StorageOpenOptions,
) -> Result<(), CliError> {
    let mode = if args.offline {
        DoctorMode::Offline
    } else {
        DoctorMode::Online
    };
    let config_path = resolve_config_path(args.config);
    let mut checks = Vec::new();
    let loaded =
        match load_config_file(config_path.as_deref(), env, PortPolicy::RequireExplicitPort) {
            Ok(config) => config,
            Err(error) => {
                checks.push(Check::new(
                    "config",
                    CheckStatus::Fail,
                    "config_invalid",
                    describe_config_error(&error),
                ));
                if mode == DoctorMode::Online {
                    checks.push(Check::new(
                        "online",
                        CheckStatus::Skipped,
                        "online_config_invalid",
                        "online checks skipped because configuration could not be loaded",
                    ));
                }
                return finish_report(out, args.format, config_path.as_deref(), &checks, mode);
            }
        };
    checks.push(Check::new(
        "config",
        CheckStatus::Pass,
        "config_ok",
        format!(
            "config={} bind={} data_dir={} log_level={}",
            config_source_label(config_path.as_deref()),
            loaded.server.socket_addr()?,
            loaded.storage.data_dir.display(),
            loaded.logging.level.as_str()
        ),
    ));
    check_security_defaults(&loaded, env, storage_options, &mut checks);
    check_permissions(
        &loaded,
        config_path.as_deref(),
        storage_options,
        env,
        &mut checks,
    );
    check_storage_readonly(&loaded, &mut checks).await;
    check_mcp_stdio(&loaded, &mut checks);
    if mode == DoctorMode::Online {
        #[cfg(unix)]
        let online = crate::online::collect_online_checks(&loaded).await;
        #[cfg(not(unix))]
        let online = crate::online::unsupported_online_checks();
        for check in online {
            checks.push(Check::new(
                check.name,
                map_online_status(check.status),
                check.code,
                check.detail,
            ));
        }
    }
    finish_report(out, args.format, config_path.as_deref(), &checks, mode)
}

fn config_source_label(path: Option<&Path>) -> String {
    path.map_or_else(
        || "(built-in defaults)".to_owned(),
        |p| p.display().to_string(),
    )
}

fn describe_config_error(error: &ConfigLoadError) -> String {
    match error {
        ConfigLoadError::ReadFile { source, .. } => {
            format!("cannot read config file ({})", source.kind())
        }
        ConfigLoadError::ParseToml(parse) => parse.span().map_or_else(
            || "invalid TOML syntax or unknown field".to_owned(),
            |span| {
                format!(
                    "invalid TOML syntax or unknown field at byte offset {}",
                    span.start
                )
            },
        ),
        ConfigLoadError::Validate(err) => format!("configuration validation failed: {err}"),
    }
}

fn lookup_env(
    name: &str,
    storage_options: &StorageOpenOptions,
    env: &EnvOverrides,
) -> Option<String> {
    if name == "SOLEN_CONTROL_TOKEN"
        && let Some(token) = &env.control_token
    {
        return Some(token.clone());
    }
    match &storage_options.env_lookup {
        Some(lookup) => lookup(name),
        None => std::env::var(name).ok(),
    }
}

fn check_security_defaults(
    config: &SolenConfig,
    env: &EnvOverrides,
    storage_options: &StorageOpenOptions,
    checks: &mut Vec<Check>,
) {
    match config.server.socket_addr() {
        Ok(addr) if !addr.ip().is_loopback() => checks.push(Check::new(
            "security_bind",
            CheckStatus::Warn,
            "non_loopback_bind",
            format!(
                "bind_host {} is not loopback; expose the control API only behind a TLS reverse proxy with a strong token",
                addr.ip()
            ),
        )),
        Ok(_) => checks.push(Check::new(
            "security_bind",
            CheckStatus::Pass,
            "loopback_bind",
            "bind_host is loopback",
        )),
        Err(error) => checks.push(Check::new(
            "security_bind",
            CheckStatus::Fail,
            "invalid_bind_host",
            error.to_string(),
        )),
    }
    if config.server.metrics_require_auth {
        checks.push(Check::new(
            "metrics_auth",
            CheckStatus::Pass,
            "metrics_require_auth",
            "metrics endpoint requires the control bearer token",
        ));
    } else {
        checks.push(Check::new(
            "metrics_auth",
            CheckStatus::Warn,
            "metrics_public",
            "metrics_require_auth is false; /metrics is public",
        ));
    }
    let reference = config
        .server
        .control_token_ref
        .as_deref()
        .unwrap_or("${SOLEN_CONTROL_TOKEN}");
    match SecretCipher::parse_env_reference(reference) {
        Ok(Some(var)) => match lookup_env(var, storage_options, env) {
            Some(value) if solen_core::config::valid_control_token(&value) => {
                checks.push(Check::new(
                    "control_auth",
                    CheckStatus::Pass,
                    "control_auth_env",
                    format!("control token resolved from environment variable {var}"),
                ));
            }
            Some(_) => checks.push(Check::new(
                "control_auth",
                CheckStatus::Warn,
                "control_auth_invalid",
                format!(
                    "environment variable {var} is set but is not a valid 16..=1024 visible ASCII token"
                ),
            )),
            None => checks.push(Check::new(
                "control_auth",
                CheckStatus::Warn,
                "control_auth_unconfigured",
                format!(
                    "environment variable {var} is not set; protected /api/v1/* endpoints will fail closed with HTTP 503"
                ),
            )),
        },
        Ok(None) => match SecretCipher::validate_secret_name(reference) {
            Ok(_) => checks.push(Check::new(
                "control_auth",
                CheckStatus::Pass,
                "control_auth_secret_ref",
                "control_token_ref names an encrypted database secret (not verified offline)",
            )),
            Err(_) => checks.push(Check::new(
                "control_auth",
                CheckStatus::Fail,
                "control_token_ref_invalid",
                "control_token_ref is not a valid secret name or ${ENV_VAR} reference",
            )),
        },
        Err(_) => checks.push(Check::new(
            "control_auth",
            CheckStatus::Fail,
            "control_token_ref_invalid",
            "control_token_ref has malformed ${ENV_VAR} syntax",
        )),
    }
    let key_path = config.storage.data_dir.join(MASTER_KEY_FILENAME);
    if key_path.is_file() {
        checks.push(Check::new(
            "master_key",
            CheckStatus::Pass,
            "master_key_file",
            "local master.key present",
        ));
    } else if external_master_key_configured(storage_options, env) {
        checks.push(Check::new(
            "master_key",
            CheckStatus::Pass,
            "master_key_external",
            "SOLEN_MASTER_KEY is configured; no local master.key required",
        ));
    } else {
        checks.push(Check::new(
            "master_key",
            CheckStatus::Warn,
            "master_key_missing",
            "no local master.key and no SOLEN_MASTER_KEY; run `solen init` or provide an external key",
        ));
    }
}

fn external_master_key_configured(
    storage_options: &StorageOpenOptions,
    env: &EnvOverrides,
) -> bool {
    match &storage_options.master_key {
        MasterKeySource::Explicit(_) => true,
        MasterKeySource::EnvOrKeyFile => lookup_env(ENV_MASTER_KEY, storage_options, env)
            .is_some_and(|value| !value.trim().is_empty()),
    }
}

#[cfg(unix)]
fn check_permissions(
    config: &SolenConfig,
    config_path: Option<&Path>,
    _storage_options: &StorageOpenOptions,
    _env: &EnvOverrides,
    checks: &mut Vec<Check>,
) {
    use std::os::unix::fs::PermissionsExt as _;

    let mut examined: usize = 0;
    let mut violations: Vec<String> = Vec::new();
    let data_dir = &config.storage.data_dir;
    match std::fs::metadata(data_dir) {
        Ok(meta) => {
            examined = examined.saturating_add(1);
            if meta.is_dir() {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    violations.push(format!(
                        "data_dir mode {mode:04o} allows group/other access (expected 0700)"
                    ));
                }
            } else {
                violations.push("data_dir is not a directory".to_owned());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            violations.push(format!("data_dir metadata failed: {error}"));
        }
    }
    if let Some(path) = config_path {
        inspect_private_file(path, "config", &mut examined, &mut violations);
    }
    let key_path = data_dir.join(MASTER_KEY_FILENAME);
    inspect_private_file(
        &key_path,
        MASTER_KEY_FILENAME,
        &mut examined,
        &mut violations,
    );
    let db_path = config.storage.database_path();
    inspect_private_file(&db_path, "solen.db", &mut examined, &mut violations);
    let lock_path = data_dir.join("solen.lock");
    inspect_private_file(&lock_path, "solen.lock", &mut examined, &mut violations);
    match std::fs::read_dir(data_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        violations.push(format!("data_dir entry read failed: {error}"));
                        continue;
                    }
                };
                let path = entry.path();
                let is_key = path.extension().is_some_and(|ext| ext == "key");
                if is_key
                    && path
                        .file_name()
                        .is_some_and(|name| name != MASTER_KEY_FILENAME)
                {
                    inspect_private_file(&path, "*.key", &mut examined, &mut violations);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            violations.push(format!("data_dir read failed: {error}"));
        }
    }
    if violations.is_empty() {
        checks.push(Check::new(
            "permissions",
            CheckStatus::Pass,
            "permissions_ok",
            format!("{examined} protected path(s) are owner-only"),
        ));
    } else {
        checks.push(Check::new(
            "permissions",
            CheckStatus::Fail,
            "insecure_permissions",
            violations.join("; "),
        ));
    }
}

#[cfg(unix)]
fn inspect_private_file(
    path: &Path,
    label: &str,
    examined: &mut usize,
    violations: &mut Vec<String>,
) {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            violations.push(format!("{label} metadata failed: {error}"));
            return;
        }
    };
    *examined = examined.saturating_add(1);
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o177 != 0 {
        violations.push(format!(
            "{label} mode {mode:04o} is not owner-only (expected 0600)"
        ));
    }
}

#[cfg(not(unix))]
fn check_permissions(
    _config: &SolenConfig,
    _config_path: Option<&Path>,
    _storage_options: &StorageOpenOptions,
    _env: &EnvOverrides,
    checks: &mut Vec<Check>,
) {
    checks.push(Check::new(
        "permissions",
        CheckStatus::Skipped,
        "permissions_unix_only",
        "POSIX 0600/0700 mode checks are only available on Unix",
    ));
}

async fn check_storage_readonly(config: &SolenConfig, checks: &mut Vec<Check>) {
    let inspection = SolenStorage::inspect_readonly(&config.storage.data_dir).await;
    let version = inspection
        .schema_version
        .map_or_else(|| "unknown".to_owned(), |v| v.to_string());
    match inspection.status {
        StorageInspectionStatus::Healthy => checks.push(Check::new(
            "storage",
            CheckStatus::Pass,
            "storage_healthy",
            format!(
                "database schema_version={version} healthy (expected={})",
                inspection.expected_schema_version
            ),
        )),
        StorageInspectionStatus::Uninitialized => checks.push(Check::new(
            "storage",
            CheckStatus::Warn,
            "storage_uninitialized",
            "database not initialized; run `solen init` first",
        )),
        StorageInspectionStatus::NeedsMigration => checks.push(Check::new(
            "storage",
            CheckStatus::Fail,
            "storage_needs_migration",
            format!(
                "database schema_version={version} requires migration to {}",
                inspection.expected_schema_version
            ),
        )),
        StorageInspectionStatus::SchemaVersionTooNew => checks.push(Check::new(
            "storage",
            CheckStatus::Fail,
            "storage_schema_too_new",
            format!(
                "database schema_version={version} is newer than supported {}",
                inspection.expected_schema_version
            ),
        )),
        StorageInspectionStatus::Corrupted => checks.push(Check::new(
            "storage",
            CheckStatus::Fail,
            "storage_corrupted",
            inspection
                .detail
                .unwrap_or_else(|| "database appears corrupted".to_owned()),
        )),
    }
}

fn check_mcp_stdio(config: &SolenConfig, checks: &mut Vec<Check>) {
    let mut configured = 0_usize;
    for server in &config.tools.mcp_servers {
        if let McpTransportConfig::Stdio { command, .. } = &server.transport {
            configured = configured.saturating_add(1);
            let name = format!("mcp_stdio[{}]", server.id);
            if !server.enabled {
                checks.push(Check::new(
                    name,
                    CheckStatus::Skipped,
                    "mcp_stdio_disabled",
                    "server is disabled",
                ));
                continue;
            }
            match executable_state(command) {
                ExecutableState::Found => checks.push(Check::new(
                    name,
                    CheckStatus::Pass,
                    "mcp_stdio_ok",
                    format!("stdio executable found: {command}"),
                )),
                ExecutableState::NotExecutable => checks.push(Check::new(
                    name,
                    CheckStatus::Fail,
                    "mcp_stdio_not_executable",
                    format!("stdio executable exists but is not executable: {command}"),
                )),
                ExecutableState::Missing => checks.push(Check::new(
                    name,
                    CheckStatus::Fail,
                    "mcp_stdio_missing",
                    format!("stdio executable not found: {command}"),
                )),
            }
        }
    }
    if configured == 0 {
        checks.push(Check::new(
            "mcp_stdio",
            CheckStatus::Pass,
            "mcp_stdio_none",
            "no stdio MCP servers configured",
        ));
    }
}

enum ExecutableState {
    Found,
    NotExecutable,
    Missing,
}

fn executable_state(command: &str) -> ExecutableState {
    if command.is_empty() {
        return ExecutableState::Missing;
    }
    let path = Path::new(command);
    let has_separator = command.contains('/') || command.contains('\\');
    if has_separator || path.is_absolute() {
        return inspect_executable_path(path);
    }
    let Some(raw_path) = std::env::var_os("PATH") else {
        return ExecutableState::Missing;
    };
    let mut non_executable_seen = false;
    for dir in std::env::split_paths(&raw_path) {
        let candidate = dir.join(command);
        match inspect_executable_path(&candidate) {
            ExecutableState::Found => return ExecutableState::Found,
            ExecutableState::NotExecutable => non_executable_seen = true,
            ExecutableState::Missing => {}
        }
        #[cfg(windows)]
        for extension in ["exe", "cmd", "bat", "com"] {
            let with_extension = dir.join(format!("{command}.{extension}"));
            if with_extension.is_file() {
                return ExecutableState::Found;
            }
        }
    }
    if non_executable_seen {
        ExecutableState::NotExecutable
    } else {
        ExecutableState::Missing
    }
}

fn inspect_executable_path(path: &Path) -> ExecutableState {
    if !path.is_file() {
        return ExecutableState::Missing;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.permissions().mode() & 0o111 == 0
        {
            return ExecutableState::NotExecutable;
        }
    }
    ExecutableState::Found
}

fn finish_report(
    out: &mut impl Write,
    format: OutputFormat,
    config_path: Option<&Path>,
    checks: &[Check],
    mode: DoctorMode,
) -> Result<(), CliError> {
    let mut passed: usize = 0;
    let mut warned: usize = 0;
    let mut failed: usize = 0;
    let mut skipped: usize = 0;
    for check in checks {
        match check.status {
            CheckStatus::Pass => passed = passed.saturating_add(1),
            CheckStatus::Warn => warned = warned.saturating_add(1),
            CheckStatus::Fail => failed = failed.saturating_add(1),
            CheckStatus::Skipped => skipped = skipped.saturating_add(1),
        }
    }
    match format {
        OutputFormat::Json => {
            let items: Vec<serde_json::Value> = checks
                .iter()
                .map(|check| {
                    serde_json::json!({
                        "name": check.name,
                        "status": check.status.json_label(),
                        "code": check.code.as_str(),
                        "detail": check.detail,
                    })
                })
                .collect();
            let report = serde_json::json!({
                "mode": mode.json_label(),
                "config": config_source_label(config_path),
                "checks": items,
                "summary": {"pass": passed, "warn": warned, "fail": failed, "skipped": skipped},
            });
            serde_json::to_writer(&mut *out, &report).map_err(std::io::Error::other)?;
            writeln!(out)?;
        }
        OutputFormat::Text => {
            writeln!(
                out,
                "doctor ({}) config={}",
                mode.text_label(),
                config_source_label(config_path)
            )?;
            for check in checks {
                writeln!(
                    out,
                    "[{}] {}: {} ({})",
                    check.status.text_label(),
                    check.name,
                    check.detail,
                    check.code
                )?;
            }
            writeln!(
                out,
                "summary: {passed} pass, {warned} warn, {failed} fail, {skipped} skipped"
            )?;
        }
    }
    if failed > 0 {
        return Err(CliError::DoctorFailed(failed));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aster_forge_crypto::MasterKey;
    use aster_forge_db::ExecuteSql as _;
    use aster_forge_utils::time::SystemClock;
    use solen_core::config::SolenConfig;
    use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};

    use super::{CheckStatus, ExecutableState, check_storage_readonly, executable_state};

    fn test_options() -> StorageOpenOptions {
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(
                MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("key"),
            ),
            ..StorageOpenOptions::default()
        }
    }

    async fn open(config: &SolenConfig) -> SolenStorage {
        SolenStorage::open_with_options(&config.storage, Arc::new(SystemClock), test_options())
            .await
            .expect("open storage")
    }

    async fn storage_check(config: &SolenConfig) -> (CheckStatus, String) {
        let mut checks = Vec::new();
        check_storage_readonly(config, &mut checks).await;
        let check = checks.first().expect("single storage check");
        assert_eq!(checks.len(), 1);
        (check.status, check.code.clone())
    }

    #[tokio::test]
    async fn doctor_storage_check_maps_all_five_inspection_states_readonly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = SolenConfig::default();
        config.storage.data_dir = dir.path().join("data");
        assert_eq!(
            storage_check(&config).await,
            (CheckStatus::Warn, "storage_uninitialized".to_owned())
        );
        assert!(
            !config.storage.data_dir.exists(),
            "doctor must never create the data directory"
        );

        let storage = open(&config).await;
        storage.checkpoint_and_close().await.expect("close v4");
        let db = config.storage.database_path();
        let healthy_bytes = std::fs::read(&db).expect("read healthy db");
        assert_eq!(
            storage_check(&config).await,
            (CheckStatus::Pass, "storage_healthy".to_owned())
        );
        assert_eq!(
            std::fs::read(&db).expect("reread healthy db"),
            healthy_bytes,
            "read-only inspection must not modify the database file"
        );

        let storage = open(&config).await;
        storage
            .writer()
            .execute_sql("UPDATE meta SET value = '3' WHERE key = 'schema_version'")
            .await
            .expect("downgrade meta");
        storage.checkpoint_and_close().await.expect("close v3");
        assert_eq!(
            storage_check(&config).await,
            (CheckStatus::Fail, "storage_needs_migration".to_owned())
        );

        let storage = open(&config).await;
        storage
            .writer()
            .execute_sql("UPDATE meta SET value = '5' WHERE key = 'schema_version'")
            .await
            .expect("bump meta");
        storage.checkpoint_and_close().await.expect("close v5");
        assert_eq!(
            storage_check(&config).await,
            (CheckStatus::Fail, "storage_schema_too_new".to_owned())
        );

        std::fs::write(&db, b"this is not a valid sqlite database").expect("corrupt db");
        assert_eq!(
            storage_check(&config).await,
            (CheckStatus::Fail, "storage_corrupted".to_owned())
        );
    }

    #[test]
    fn executable_state_reports_missing_and_found_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-tool");
        assert!(matches!(
            executable_state(missing.to_str().expect("utf8")),
            ExecutableState::Missing
        ));
        assert!(matches!(executable_state(""), ExecutableState::Missing));
        let present = dir.path().join("present-tool");
        std::fs::write(&present, b"stub").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&present, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        assert!(matches!(
            executable_state(present.to_str().expect("utf8")),
            ExecutableState::Found
        ));
    }
}

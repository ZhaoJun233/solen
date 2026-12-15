//! Layer 1 storage boundary for Solen (`solen.db`, TOML/env configuration loading, secrets
//! envelope, hot backups, and selective read-only legacy migration guards).
//!
//! Phase 0.5 establishes single-binding path resolution, TOML/env loading (moved out of Layer 0
//! `solen_core`), and selective read-only migration preflight; Phase 1 wires `SeaORM` 2 +
//! `aster_forge_db` `SQLite` WAL migrations (`10 + 1` tables) and `aster-fs` locks.

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

use std::path::{Path, PathBuf};

use solen_core::config::{ConfigError, EnvOverrides, PortPolicy, SolenConfig, StorageConfig};
use solen_core::migration::{LegacyMigrationSpec, MigrationSpecError};
use solen_core::ports::{ReadinessProbe, StoragePort};
use thiserror::Error;

/// Resolved filesystem layout under `<data_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageLayout {
    data_dir: PathBuf,
    database_path: PathBuf,
    database_display: String,
}

impl StorageLayout {
    /// Builds a [`StorageLayout`] from validated [`StorageConfig`].
    #[must_use]
    pub fn from_config(config: &StorageConfig) -> Self {
        let database_path = config.database_path();
        let database_display = database_path.display().to_string();
        Self {
            data_dir: config.data_dir.clone(),
            database_path,
            database_display,
        }
    }

    /// Returns the runtime data root directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the active `SQLite` file path (`<data_dir>/solen.db`).
    #[must_use]
    pub fn database_path(&self) -> &Path {
        &self.database_path
    }
}

impl StoragePort for StorageLayout {
    fn database_location(&self) -> &str {
        &self.database_display
    }
}

impl ReadinessProbe for StorageLayout {
    fn component_name(&self) -> &'static str {
        "storage"
    }

    fn is_ready(&self) -> bool {
        !self.data_dir.as_os_str().is_empty()
    }
}

/// Errors produced when reading, parsing, or validating [`SolenConfig`] in Layer 1.
#[derive(Debug, Error)]
pub enum ConfigLoadError {
    /// Failed to read configuration file from disk.
    #[error("failed to read config file '{path}': {source}")]
    ReadFile {
        /// File path that could not be read.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML syntax or unknown field (Fail-Closed).
    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(#[from] toml::de::Error),
    /// Pure domain validation or `SOLEN_*` override error.
    #[error(transparent)]
    Validate(#[from] ConfigError),
}

/// Errors produced when validating a legacy migration plan on disk.
#[derive(Debug, Error)]
pub enum MigrationPreflightError {
    /// Static contract validation failed.
    #[error(transparent)]
    InvalidSpec(#[from] MigrationSpecError),
    /// Legacy source database file does not exist or is not a regular file.
    #[error("legacy source database '{path}' does not exist or is not a file")]
    MissingSourceDb {
        /// Missing source path.
        path: PathBuf,
    },
    /// Optional legacy `.env` file was specified but does not exist.
    #[error("legacy source env file '{path}' does not exist or is not a file")]
    MissingSourceEnv {
        /// Missing env file path.
        path: PathBuf,
    },
}

/// Captures supported `SOLEN_*` overrides from the current process environment (Layer 1 IO).
#[must_use]
pub fn env_overrides_from_process() -> EnvOverrides {
    EnvOverrides {
        bind_host: std::env::var("SOLEN_BIND_HOST").ok(),
        port: std::env::var("SOLEN_PORT").ok(),
        data_dir: std::env::var("SOLEN_DATA_DIR").ok(),
        log_level: std::env::var("SOLEN_LOG_LEVEL").ok(),
    }
}

/// Parses optional raw TOML content (or defaults when `None`), applies `SOLEN_*` overrides,
/// and validates all invariants.
///
/// # Errors
/// Returns [`ConfigLoadError`] on TOML parse, override, or validation failure.
pub fn load_config_from_str(
    raw_toml: Option<&str>,
    env: &EnvOverrides,
    port_policy: PortPolicy,
) -> Result<SolenConfig, ConfigLoadError> {
    let parsed = match raw_toml {
        Some(raw) => toml::from_str::<SolenConfig>(raw)?,
        None => SolenConfig::default(),
    };
    Ok(parsed.finalize(env, port_policy)?)
}

/// Loads [`SolenConfig`] from an optional TOML file on disk, applies `SOLEN_*` overrides, and
/// validates all invariants.
///
/// # Errors
/// Returns [`ConfigLoadError`] on file read, TOML parse, env override, or validation failure.
pub fn load_config_file(
    path: Option<&Path>,
    env: &EnvOverrides,
    port_policy: PortPolicy,
) -> Result<SolenConfig, ConfigLoadError> {
    let raw = match path {
        Some(file_path) => {
            let content =
                std::fs::read_to_string(file_path).map_err(|source| ConfigLoadError::ReadFile {
                    path: file_path.to_path_buf(),
                    source,
                })?;
            Some(content)
        }
        None => None,
    };
    load_config_from_str(raw.as_deref(), env, port_policy)
}

/// Resolves a possibly non-existent filesystem path by canonicalizing its deepest existing ancestor.
fn resolve_path_without_creating(path: &Path) -> Result<PathBuf, std::io::Error> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = absolute.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !current.exists() {
        if let Some(name) = current.file_name() {
            tail.push(name.to_os_string());
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
    }
    let mut resolved = if current.exists() {
        std::fs::canonicalize(current)?
    } else {
        current.to_path_buf()
    };
    for segment in tail.into_iter().rev() {
        resolved.push(segment);
    }
    Ok(resolved)
}

/// Read-only preflight check for `solen migrate-from-botagent`.
///
/// # Errors
/// Returns [`MigrationPreflightError`] when paths fail validation, collide with the source
/// database or its parent directory, or when source files are missing.
pub fn preflight_legacy_migration(
    spec: &LegacyMigrationSpec,
) -> Result<(), MigrationPreflightError> {
    spec.validate()?;
    if !spec.source_db.is_file() {
        return Err(MigrationPreflightError::MissingSourceDb {
            path: spec.source_db.clone(),
        });
    }
    if let Some(env_path) = &spec.source_env
        && !env_path.is_file()
    {
        return Err(MigrationPreflightError::MissingSourceEnv {
            path: env_path.clone(),
        });
    }
    if let (Ok(canonical_source), Ok(resolved_out)) = (
        std::fs::canonicalize(&spec.source_db),
        resolve_path_without_creating(&spec.output_dir),
    ) {
        let target_db = resolved_out.join(solen_core::DATABASE_FILENAME);
        let same_parent = canonical_source
            .parent()
            .is_some_and(|parent| parent == resolved_out.as_path());
        if resolved_out == canonical_source || target_db == canonical_source || same_parent {
            return Err(MigrationPreflightError::InvalidSpec(
                MigrationSpecError::OutputConflictsWithSource,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigLoadError, MigrationPreflightError, StorageLayout, load_config_from_str,
        preflight_legacy_migration,
    };
    use solen_core::config::{EnvOverrides, PortPolicy, StorageConfig};
    use solen_core::migration::{LegacyMigrationSpec, MigrationMode};
    use solen_core::ports::{ReadinessProbe, StoragePort};
    use std::path::PathBuf;

    #[test]
    fn layout_resolves_solen_db() {
        let layout = StorageLayout::from_config(&StorageConfig {
            data_dir: PathBuf::from("runtime-test"),
        });
        assert_eq!(layout.data_dir(), PathBuf::from("runtime-test").as_path());
        assert!(layout.database_location().ends_with("solen.db"));
        assert!(layout.is_ready());
    }

    #[test]
    fn toml_loader_accepts_example_and_rejects_unknown_fields_fail_closed() {
        let valid_toml = r#"
[server]
bind_host = "127.0.0.1"
port = 18245

[storage]
data_dir = "./data"

[logging]
level = "info"

[[logging.outputs]]
kind = "console"
format = "text"
"#;
        let cfg = load_config_from_str(
            Some(valid_toml),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        );
        assert!(cfg.is_ok(), "example config should parse: {cfg:?}");

        let unknown = load_config_from_str(
            Some("[server]\nunknown_flag = true\n"),
            &EnvOverrides::default(),
            PortPolicy::RequireExplicitPort,
        );
        assert!(matches!(unknown, Err(ConfigLoadError::ParseToml(_))));
    }

    #[test]
    fn preflight_rejects_missing_legacy_db() {
        let spec = LegacyMigrationSpec {
            source_db: PathBuf::from("nonexistent-botagent-10001.db"),
            source_env: None,
            output_dir: PathBuf::from("out-solen-10001"),
            mode: MigrationMode::DryRun,
        };
        assert!(matches!(
            preflight_legacy_migration(&spec),
            Err(MigrationPreflightError::MissingSourceDb { .. })
        ));

        // Reject writing output into the same parent directory as the legacy source DB.
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let same_dir = LegacyMigrationSpec {
            source_db: manifest,
            source_env: None,
            output_dir: PathBuf::from("."),
            mode: MigrationMode::DryRun,
        };
        assert!(matches!(
            preflight_legacy_migration(&same_dir),
            Err(MigrationPreflightError::InvalidSpec(
                solen_core::migration::MigrationSpecError::OutputConflictsWithSource
            ))
        ));
    }
}

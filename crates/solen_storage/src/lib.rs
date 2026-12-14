//! Layer 1 storage boundary for Solen (`solen.db`, secrets envelope, and hot backups).
//!
//! Phase 0 establishes single-binding path resolution and read-only legacy migration validation;
//! Phase 1 wires `SeaORM` 2 + `aster_forge_db` `SQLite` WAL migrations and `aster-fs` locks.

#![cfg_attr(
    not(test),
    deny(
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

/// Loads [`SolenConfig`] from an optional TOML file on disk, applies `SOLEN_*` overrides, and
/// validates all invariants.
///
/// # Errors
/// Returns [`ConfigError`] on file read, TOML parse, env override, or validation failure.
pub fn load_config_file(
    path: Option<&Path>,
    env: &EnvOverrides,
    port_policy: PortPolicy,
) -> Result<SolenConfig, ConfigError> {
    let raw = match path {
        Some(file_path) => {
            let content =
                std::fs::read_to_string(file_path).map_err(|source| ConfigError::ReadFile {
                    path: file_path.to_path_buf(),
                    source,
                })?;
            Some(content)
        }
        None => None,
    };
    SolenConfig::load_from_str(raw.as_deref(), env, port_policy)
}

/// Read-only preflight check for `solen migrate-from-botagent`.
///
/// # Errors
/// Returns [`MigrationPreflightError`] when paths fail validation or source files are missing.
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MigrationPreflightError, StorageLayout, preflight_legacy_migration};
    use solen_core::config::StorageConfig;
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
    }
}

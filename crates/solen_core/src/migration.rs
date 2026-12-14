//! Frozen Phase 0 CLI contract for read-only migration from legacy `BotAgent` (`botagent.db` v20).

use std::path::PathBuf;

use thiserror::Error;

/// Execution mode for `solen migrate-from-botagent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationMode {
    /// Inspect legacy schema/counts and emit a dry-run report without creating target files.
    DryRun,
    /// Read legacy inputs in strict read-only mode and write fresh `solen.db` + `config.toml`.
    Apply,
}

/// Validated input specification for offline read-only legacy migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyMigrationSpec {
    /// Path to legacy `botagent.db` (opened strictly read-only, never mutated).
    pub source_db: PathBuf,
    /// Optional path to legacy `.env` file (`BOTAGENT_*`).
    pub source_env: Option<PathBuf>,
    /// Fresh output directory where `solen.db` and `config.toml` will be created.
    pub output_dir: PathBuf,
    /// Dry-run vs apply execution mode.
    pub mode: MigrationMode,
}

/// Validation errors for [`LegacyMigrationSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MigrationSpecError {
    /// Source DB path was empty.
    #[error("source_db path must not be empty")]
    EmptySourceDb,
    /// Output directory path was empty.
    #[error("output_dir path must not be empty")]
    EmptyOutputDir,
    /// Output directory would target the same path or directory as the source DB.
    #[error("output_dir must not overwrite or coincide with source_db")]
    OutputConflictsWithSource,
}

impl LegacyMigrationSpec {
    /// Validates static path invariants so legacy data cannot be overwritten in place.
    ///
    /// # Errors
    /// Returns [`MigrationSpecError`] when paths are empty or collide.
    pub fn validate(&self) -> Result<(), MigrationSpecError> {
        if self.source_db.as_os_str().is_empty() {
            return Err(MigrationSpecError::EmptySourceDb);
        }
        if self.output_dir.as_os_str().is_empty() {
            return Err(MigrationSpecError::EmptyOutputDir);
        }
        if self.output_dir == self.source_db {
            return Err(MigrationSpecError::OutputConflictsWithSource);
        }
        let target_db = self.output_dir.join(crate::DATABASE_FILENAME);
        if target_db == self.source_db {
            return Err(MigrationSpecError::OutputConflictsWithSource);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{LegacyMigrationSpec, MigrationMode, MigrationSpecError};
    use std::path::PathBuf;

    #[test]
    fn rejects_empty_or_overlapping_paths() {
        let same = LegacyMigrationSpec {
            source_db: PathBuf::from("/tmp/legacy/botagent.db"),
            source_env: None,
            output_dir: PathBuf::from("/tmp/legacy/botagent.db"),
            mode: MigrationMode::DryRun,
        };
        assert_eq!(
            same.validate(),
            Err(MigrationSpecError::OutputConflictsWithSource)
        );

        let valid = LegacyMigrationSpec {
            source_db: PathBuf::from("/tmp/legacy/botagent.db"),
            source_env: Some(PathBuf::from("/tmp/legacy/.env")),
            output_dir: PathBuf::from("/tmp/solen-out"),
            mode: MigrationMode::DryRun,
        };
        assert!(valid.validate().is_ok());
    }
}

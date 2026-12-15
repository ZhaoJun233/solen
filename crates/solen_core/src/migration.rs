//! Frozen CLI contract for selective read-only migration from legacy `BotAgent` (`botagent.db` v20).
//!
//! Per RFC 0002, migration imports only core Bot data into Solen's lean `10 + 1` table schema
//! and explicitly skips retired workbench, CAS configuration, and entertainment plugin tables.

use std::path::PathBuf;

use thiserror::Error;

/// Core Solen physical tables populated by selective migration (10 tables).
pub const CORE_TARGET_TABLES: &[&str] = &[
    "meta",
    "settings",
    "secrets",
    "model_providers",
    "conversations",
    "messages",
    "conversation_summaries",
    "memory_facts",
    "access_rules",
    "inbound_dedup",
];

/// Optional Cargo-feature target tables supported by Solen (`reminder` enabled by default).
pub const OPTIONAL_TARGET_TABLES: &[&str] = &["scheduled_jobs"];

/// Legacy `botagent.db` v20 tables intentionally skipped during selective pure-bot migration.
pub const SKIPPED_LEGACY_TABLES: &[&str] = &[
    // Retired Agent Workbench & orchestration (10)
    "agent_sessions",
    "agent_rollout_entries",
    "agent_input_queue",
    "agent_model_attempts",
    "agent_tool_suspensions",
    "agent_env_snapshots",
    "agent_subagents",
    "agent_tasks",
    "agent_wake_endpoints",
    "agent_wake_batches",
    // Retired 3-layer multi-device CAS configuration state machine (6)
    "configuration_state",
    "configuration_generations",
    "configuration_field_modes",
    "configuration_operations",
    "configuration_devices",
    "configuration_revoked_names",
    // Retired entertainment / platform-specific plugin tables & heavy archives (8)
    "stickers",
    "heard_songs",
    "mood",
    "mood_pokes",
    "token_usage",
    "tenant_quotas",
    "security_audit_log",
    "trace_archive",
];

/// Execution mode for `solen migrate-from-botagent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationMode {
    /// Inspect legacy schema/counts and emit a dry-run report without creating target files.
    DryRun,
    /// Read legacy inputs in strict read-only mode and write fresh `solen.db` + `config.toml`.
    Apply,
}

/// Validated input specification for offline selective read-only legacy migration.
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
        if let Some(source_parent) = self.source_db.parent()
            && !source_parent.as_os_str().is_empty()
            && self.output_dir == source_parent
        {
            return Err(MigrationSpecError::OutputConflictsWithSource);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CORE_TARGET_TABLES, LegacyMigrationSpec, MigrationMode, MigrationSpecError,
        OPTIONAL_TARGET_TABLES, SKIPPED_LEGACY_TABLES,
    };
    use std::path::PathBuf;

    #[test]
    fn selective_migration_table_manifests_are_disjoint() {
        assert_eq!(CORE_TARGET_TABLES.len(), 10);
        assert_eq!(OPTIONAL_TARGET_TABLES, &["scheduled_jobs"]);
        assert_eq!(SKIPPED_LEGACY_TABLES.len(), 24);
        for skipped in SKIPPED_LEGACY_TABLES {
            assert!(!CORE_TARGET_TABLES.contains(skipped));
            assert!(!OPTIONAL_TARGET_TABLES.contains(skipped));
        }
    }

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

        let same_parent = LegacyMigrationSpec {
            source_db: PathBuf::from("/tmp/legacy/botagent.db"),
            source_env: None,
            output_dir: PathBuf::from("/tmp/legacy"),
            mode: MigrationMode::DryRun,
        };
        assert_eq!(
            same_parent.validate(),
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

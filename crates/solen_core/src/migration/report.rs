//! The audit format has no slots for source values, filesystem paths or arbitrary diagnostics.

use super::MigrationMode;
use serde::Serialize;
use std::collections::BTreeMap;

/// Outcome for a physical target table.
#[derive(Default, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TableStatus {
    /// At least one row selected.
    Migrated,
    /// No surviving rows.
    Empty,
    /// Optional table omitted by this binary.
    FeatureDisabled,
    /// No corresponding legacy source.
    #[default]
    SourceAbsent,
}

/// Logical counts in preflight, checked write counts on apply.
#[derive(Default, Debug, Serialize)]
pub struct TableMigrationStats {
    /// Table outcome.
    pub status: TableStatus,
    /// Unfiltered primary input count.
    pub raw_source_rows: u64,
    /// Qualified rows before collision handling.
    pub candidate_rows: u64,
    /// Surviving target rows.
    pub migrated_rows: u64,
    /// Filtered, invalid, orphaned or unsupported rows.
    pub skipped_rows: u64,
    /// Semantically identical duplicates.
    pub deduplicated_rows: u64,
    /// Divergent rows eliminated by deterministic precedence.
    pub conflict_resolved_rows: u64,
}

/// Manifest entry for a known physical table.
#[derive(Debug, Serialize)]
pub struct SourceTableDisposition {
    /// Core, auxiliary or retired.
    pub bucket: &'static str,
    /// Present or absent in this version.
    pub status: &'static str,
    /// Original count, including all excluded rows.
    pub row_count: u64,
    /// Stable disposition code.
    pub reason: &'static str,
}

/// Metadata key inventory (no values).
#[derive(Default, Debug, Serialize)]
pub struct MetaKeys {
    /// Imported or converted.
    pub migrated_keys: Vec<String>,
    /// Obsolete.
    pub retired_keys: Vec<String>,
    /// Unrecognized.
    pub unknown_keys: Vec<String>,
    /// Optional feature unavailable.
    pub feature_disabled_keys: Vec<String>,
}

/// Environment inventory (no values).
#[derive(Default, Debug, Serialize)]
pub struct EnvMapping {
    /// Recognized keys.
    pub mapped_keys: Vec<String>,
    /// Obsolete keys.
    pub retired_keys: Vec<String>,
    /// Unrecognized keys.
    pub unknown_keys: Vec<String>,
}

/// A stable operator notice, never a driver or parser error.
#[derive(Debug, Serialize)]
pub struct MigrationWarning {
    /// Machine-readable diagnostic.
    pub code: &'static str,
    /// Module or canonical conversation key.
    pub scope: String,
    /// Number of affected records.
    pub detail: u64,
}

/// Deterministically ordered offline migration receipt.
#[derive(Default, Debug, Serialize)]
pub struct MigrationReport {
    /// Operation selected by the operator.
    pub mode: MigrationMode,
    /// Logical preflight versus applied and verified.
    pub dry_run_scope: &'static str,
    /// Legacy user version.
    pub source_schema_version: u32,
    /// Digest before copying.
    pub source_sha256_before: String,
    /// Digest of the isolated copy.
    pub snapshot_sha256: String,
    /// Final source digest.
    pub source_sha256_after: String,
    /// True only after final digest and sidecar checks.
    pub source_unchanged: bool,
    /// Per-target reconciliation.
    pub target_tables: BTreeMap<String, TableMigrationStats>,
    /// Complete known source inventory including absent tables.
    pub source_tables: BTreeMap<String, SourceTableDisposition>,
    /// Unrecognized tables, counted but never imported.
    pub unknown_tables: BTreeMap<String, u64>,
    /// Embedded source inventory.
    pub meta_keys: MetaKeys,
    /// Environment mapping inventory.
    pub env_mapping: EnvMapping,
    /// Whitelisted credential names only.
    pub migrated_secret_names: Vec<String>,
    /// Exclusions by name and static reason.
    pub skipped_secret_names: BTreeMap<String, &'static str>,
    /// Structured warning summaries.
    pub warnings: Vec<MigrationWarning>,
    /// Filtered and manual-review counts by diagnostic code.
    pub counters: BTreeMap<&'static str, u64>,
}

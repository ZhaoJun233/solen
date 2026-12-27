//! Offline conversion: all policy decisions are shared between preflight and apply.
mod access;
mod channels;
mod credentials;
mod env_map;
mod history;
#[cfg(feature = "reminders")]
mod jobs;
mod mcp;
mod memory;
mod profiles;
mod publish;
mod schema;
mod snapshot;

use crate::StorageOpenOptions;
use aster_forge_db::clock::{Clock, WaitBound};
use aster_forge_utils::time::TimeSource;
use sea_orm::{DatabaseConnection, QueryResult, Value};
use serde_json::Value as Json;
use solen_core::config::{PortPolicy, SolenConfig};
use solen_core::migration::{
    ArchivedPolicy, LegacyMigrationSpec, LegacyScope, MigrationMode, MigrationReport,
    MigrationWarning, TableMigrationStats, TableStatus, UnreadableSecretPolicy,
    normalize_legacy_scope,
};
use solen_core::ports::SecretValue;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Only structural diagnostics cross the offline import boundary.
#[derive(Debug, thiserror::Error)]
pub enum LegacyMigrationError {
    /// Not a separate offline source and destination.
    #[error("invalid migration path or output overlaps legacy source")]
    InvalidPath,
    /// No existing destination is ever replaced.
    #[error("OutputDirAlreadyExists: choose a new directory")]
    OutputDirAlreadyExists,
    /// Source has uncheckpointed frames.
    #[error("SourceHasActiveWal: stop the old service and checkpoint, or supply an offline backup")]
    SourceHasActiveWal,
    /// Potential hot journal.
    #[error("SourceHasActiveJournal: supply an offline backup")]
    SourceHasActiveJournal,
    /// A live WAL connection cannot be ruled out.
    #[error("SourceHasActiveShm: stop the old service first")]
    SourceHasActiveShm,
    /// Source hash or sidecar set changed.
    #[error("SourceModifiedDuringMigration")]
    SourceModifiedDuringMigration,
    /// Invalid database or malformed row.
    #[error("CorruptSourceDatabase")]
    CorruptSourceDatabase,
    /// Only versions 14 through 20 are supported.
    #[error("unsupported legacy schema version (expected 14..=20)")]
    UnsupportedVersion,
    /// Required input column is absent.
    #[error("MissingRequiredColumn: {table}.{column}")]
    MissingRequiredColumn {
        /// Known table name.
        table: String,
        /// Known column name.
        column: &'static str,
    },
    /// Well-known metadata could not be decoded.
    #[error("CorruptMetaPayload: {key}")]
    CorruptMetaPayload {
        /// Known module, never its payload.
        key: &'static str,
    },
    /// Requires explicit opt-out or manual rotation.
    #[error("UnsupportedSecretEnvelope: {name}")]
    UnsupportedSecretEnvelope {
        /// Recognized credential name only.
        name: String,
    },
    /// Invalid dotenv syntax or unrepresentable settings.
    #[error("invalid migration configuration")]
    InvalidConfig,
    /// Filesystem operation failed.
    #[error("offline migration file operation failed")]
    File,
    /// Snapshot removal failed even after connection teardown and bounded retries.
    #[error("SnapshotCleanupFailed: inspect the private temporary directory")]
    SnapshotCleanupFailed,
    /// Target initialization, encryption, write or verification failed.
    #[error("target database verification failed")]
    Target,
    /// No-replace publication failed.
    #[error("CommitFailed")]
    CommitFailed,
}
use LegacyMigrationError as Error;
type Result<T> = std::result::Result<T, Error>;
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::File
    }
}
impl From<sea_orm::DbErr> for Error {
    fn from(_: sea_orm::DbErr) -> Self {
        Self::CorruptSourceDatabase
    }
}

pub(crate) fn check_destination(
    path: Option<&std::path::Path>,
    env: &solen_core::config::EnvOverrides,
    config: &SolenConfig,
) -> std::result::Result<(), crate::ConfigLoadError> {
    let Some(path) = path.filter(|_| env.data_dir.is_none()) else {
        return Ok(());
    };
    let receipt = path.with_file_name("migration-report.json");
    if !receipt
        .try_exists()
        .map_err(|source| crate::ConfigLoadError::ReadFile {
            path: receipt,
            source,
        })?
    {
        return Ok(());
    }
    let db = config.storage.database_path();
    match std::fs::metadata(&db) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => Ok(()),
        result => Err(crate::ConfigLoadError::ReadFile {
            path: path.to_owned(),
            source: std::io::Error::new(
                result
                    .err()
                    .map_or(std::io::ErrorKind::InvalidData, |e| e.kind()),
                "migrated database missing, empty or inaccessible. Check storage.data_dir before startup",
            ),
        }),
    }
}

struct Plan {
    messages: history::Messages,
    report: MigrationReport,
    now: i64,
    config: SolenConfig,
    rows: BTreeMap<&'static str, Vec<Vec<Value>>>,
    secrets: BTreeMap<String, SecretValue>,
}
impl Plan {
    fn stats(&mut self, table: &str) -> &mut TableMigrationStats {
        self.report.target_tables.entry(table.into()).or_default()
    }
    fn count(&mut self, code: &'static str) {
        let n = self.report.counters.entry(code).or_default();
        *n = n.saturating_add(1);
    }
    fn skip(&mut self, table: &str, code: &'static str) {
        self.count(code);
        let stats = self.stats(table);
        stats.skipped_rows = stats.skipped_rows.saturating_add(1);
    }
    fn warn(&mut self, code: &'static str, scope: &str, detail: u64) {
        self.report.warnings.push(MigrationWarning {
            code,
            scope: scope.to_owned(),
            detail,
        });
    }
    fn scope(&mut self, raw: &str) -> Option<LegacyScope> {
        let scope = normalize_legacy_scope(raw);
        match &scope {
            None if raw.eq_ignore_ascii_case("workspace:owner") => {
                self.count("skipped_workspace_owner");
            }
            None => self.count("skipped_invalid_scope"),
            Some(s) if s.threaded => self.warn("legacy_thread_projected", s.key.as_str(), 1),
            Some(_) => (),
        }
        scope
    }
    fn insert(&mut self, table: &'static str, row: Vec<Value>) {
        if self.report.mode == MigrationMode::Apply {
            self.rows.entry(table).or_default().push(row);
        }
        if table != "secrets" {
            let stats = self.stats(table);
            stats.migrated_rows = stats.migrated_rows.saturating_add(1);
        }
    }
    fn finish(&mut self) {
        for (table, stats) in &mut self.report.target_tables {
            if stats.status == TableStatus::FeatureDisabled {
                continue;
            }
            if table == "secrets" {
                stats.migrated_rows = self.secrets.len() as u64;
            }
            // Secondary sources can expand or supplement the filtered primary input.
            // E.g. one scoped own-message may insert an entirely new history row.
            match table.as_str() {
                "messages" | "meta" | "model_providers" | "access_rules" | "memory_facts" => {
                    stats.candidate_rows = stats.raw_source_rows.saturating_sub(stats.skipped_rows);
                }
                "settings" => {
                    stats.candidate_rows = stats.raw_source_rows.min(stats.migrated_rows);
                    stats.skipped_rows = stats.raw_source_rows.saturating_sub(stats.candidate_rows);
                }
                _ => {
                    stats.candidate_rows = stats
                        .migrated_rows
                        .saturating_add(stats.deduplicated_rows)
                        .saturating_add(stats.conflict_resolved_rows);
                    stats.skipped_rows = stats
                        .skipped_rows
                        .max(stats.raw_source_rows.saturating_sub(stats.candidate_rows));
                }
            }
            if stats.migrated_rows > 0 {
                stats.status = TableStatus::Migrated;
            }
        }
        for (code, n) in &self.report.counters {
            if *code == "inserted_scoped_own_messages" {
                continue;
            }
            self.report.warnings.push(MigrationWarning {
                code,
                scope: "migration".into(),
                detail: *n,
            });
        }
    }
}

/// Converts an offline snapshot, publishing only a verified, complete target on apply.
///
/// # Errors
/// Rejects live or changing sources, invalid schema/configuration, and unsafe destinations.
pub async fn migrate_from_botagent(
    spec: &LegacyMigrationSpec,
    archived: ArchivedPolicy,
    unreadable: UnreadableSecretPolicy,
    time: Arc<dyn TimeSource>,
    options: StorageOpenOptions,
) -> Result<MigrationReport> {
    let now = Clock::new(time.clone())
        .now_unlocked(WaitBound::NoLock)
        .map_err(|_err| Error::Target)?
        .timestamp();
    let mut plan = Plan {
        now,
        config: SolenConfig::default(),
        messages: history::Messages::new(spec.mode)?,
        rows: BTreeMap::new(),
        secrets: BTreeMap::new(),
        report: MigrationReport {
            mode: spec.mode,
            dry_run_scope: match spec.mode {
                MigrationMode::DryRun => "logical_read_only_preflight",
                MigrationMode::Apply => "applied_and_verified",
            },
            ..MigrationReport::default()
        },
    };
    let mut snapshot = snapshot::Snapshot::capture(spec)?;
    let converted = async {
        let db = snapshot.open().await?;
        let result = plan.convert(&db, spec, archived, unreadable).await;
        db.close().await?;
        result
    }
    .await;
    snapshot.cleanup().await?;
    converted?;
    plan.finish();
    let stage = if spec.mode == MigrationMode::Apply {
        Some(publish::stage(&mut plan, spec, time, options).await?)
    } else {
        None
    };
    snapshot.verify(&mut plan.report)?;
    if let Some(stage) = stage {
        publish::commit(stage, &spec.output_dir, &plan.report)?;
    }
    Ok(plan.report)
}

impl Plan {
    async fn convert(
        &mut self,
        db: &DatabaseConnection,
        spec: &LegacyMigrationSpec,
        archived: ArchivedPolicy,
        unreadable: UnreadableSecretPolicy,
    ) -> Result<()> {
        let source = schema::inspect(db, &mut self.report).await?;
        let meta = source.metadata(self).await?;
        let settings = source.settings().await?;
        let env = env_map::Environment::load(spec.source_env.as_deref(), self)?;
        env.configure(&settings, self)?;
        credentials::convert(&source, &env, &settings, unreadable, self).await?;
        channels::resolve(&settings, &env, self);
        mcp::convert(&env, &meta, self)?;
        history::convert(&source, &meta, archived, self).await?;
        memory::convert(&source, &meta, self).await?;
        access::convert(&source, &meta, &settings, &env, self).await?;
        for row in source
            .rows(
                "feishu_webhook_dedup",
                "event_key, seen_unix ORDER BY event_key",
            )
            .await?
        {
            self.insert(
                "inbound_dedup",
                vec![
                    "feishu".into(),
                    text(&row, "event_key")?.into(),
                    number(&row, "seen_unix")?.into(),
                ],
            );
        }
        #[cfg(feature = "reminders")]
        jobs::convert(&meta, self)?;
        self.config
            .validate_with_policy(PortPolicy::RequireExplicitPort)
            .map_err(|_err| Error::InvalidConfig)
    }
}
fn text(row: &QueryResult, col: &str) -> Result<String> {
    Ok(row.try_get("", col)?)
}
fn number(row: &QueryResult, col: &str) -> Result<i64> {
    Ok(row.try_get("", col)?)
}
fn field<'a>(json: &'a Json, key: &str) -> &'a Json {
    json.as_object()
        .and_then(|object| object.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)))
        .map_or(&Json::Null, |(_, v)| v)
}
fn string<'a>(json: &'a Json, key: &str) -> &'a str {
    field(json, key).as_str().unwrap_or_default()
}
fn json_error(key: &'static str) -> Error {
    Error::CorruptMetaPayload { key }
}

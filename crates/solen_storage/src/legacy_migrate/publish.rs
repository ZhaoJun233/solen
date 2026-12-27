use super::{
    Error, LegacyMigrationSpec, MigrationReport, Plan, Result, StorageOpenOptions, snapshot,
};
use crate::{SolenStorage, restrict_file_permissions_0600};
use aster_forge_db::DbError;
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use aster_forge_utils::time::TimeSource;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::config::{PortPolicy, SolenConfig, StorageConfig};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

const MESSAGE_INSERT: &str = "INSERT INTO messages(conversation_key,platform_msg_id,sender_id,sender_name,role,content,is_self,created_unix) VALUES(?,?,?,?,?,?,?,?)";

const INSERTS: &[(&str, &str)] = &[
    (
        "meta",
        "INSERT INTO meta(key,value,updated_unix) VALUES(?,?,?)",
    ),
    (
        "settings",
        "INSERT INTO settings(scope_key,key,value_json,updated_unix) VALUES(?,?,?,?)",
    ),
    (
        "secrets",
        "INSERT INTO secrets(name,envelope,updated_unix) VALUES(?,?,?)",
    ),
    (
        "model_providers",
        "INSERT INTO model_providers(id,kind,base_url,default_model,api_key_ref,priority,supports_vision,enabled,updated_unix) VALUES(?,?,?,?,?,?,0,?,?)",
    ),
    (
        "conversations",
        "INSERT INTO conversations(conversation_key,channel_kind,title_masked,last_active_unix,pacing_json) VALUES(?,?,?,?,?)",
    ),
    (
        "memory_facts",
        "INSERT INTO memory_facts(scope_key,subject_id,category,content,updated_unix) VALUES(?,?,?,?,?)",
    ),
    (
        "access_rules",
        "INSERT INTO access_rules(scope_key,principal_id,role,direct_allowlisted,allowed_tools_json,updated_unix) VALUES(?,?,?,0,'[]',?)",
    ),
    (
        "inbound_dedup",
        "INSERT INTO inbound_dedup(channel_kind,event_key,seen_unix) VALUES(?,?,?)",
    ),
    #[cfg(feature = "reminders")]
    (
        "scheduled_jobs",
        "INSERT INTO scheduled_jobs(id,conversation_key,created_by,schedule_kind,cron_expr,next_run_at,payload_text,enabled,last_run_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
    ),
];

async fn persist(plan: &mut Plan, storage: &SolenStorage) -> Result<()> {
    for (name, secret) in std::mem::take(&mut plan.secrets) {
        let sealed = storage
            .cipher
            .seal(&name, &secret)
            .map_err(|_err| Error::Target)?;
        plan.insert("secrets", vec![name.into(), sealed.into(), plan.now.into()]);
    }
    for &(table, sql) in INSERTS {
        if let Some(batch) = plan.rows.remove(table) {
            write_batch(storage, sql, &batch).await?;
        }
    }
    for batch in plan.messages.batches() {
        write_batch(storage, MESSAGE_INSERT, &batch?).await?;
    }
    verify(plan, storage).await
}

// Only the verified staging directory is published. Retries replay one private batch.
async fn write_batch(
    storage: &SolenStorage,
    sql: &'static str,
    batch: &[Vec<sea_orm::Value>],
) -> Result<()> {
    with_transaction_retrying(
        storage.writer(),
        &RetryConfig::deadlock(),
        |Attempt { txn, .. }| {
            Box::pin(async move {
                for params in batch {
                    txn.execute_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        sql,
                        params.clone(),
                    ))
                    .await
                    .map_err(crate::store::driver_db_err)?;
                }
                Ok::<(), DbError>(())
            })
        },
        DbError::is_retryable,
    )
    .await
    .map_err(|_err| Error::Target)
}
async fn verify(plan: &Plan, storage: &SolenStorage) -> Result<()> {
    storage
        .writer()
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "INSERT INTO memory_facts_fts(memory_facts_fts,rank) VALUES('integrity-check',1)",
        ))
        .await
        .map_err(|_err| Error::Target)?;
    for (table, stats) in &plan.report.target_tables {
        if stats.status == super::TableStatus::FeatureDisabled {
            continue;
        }
        let sql = if table == "meta" {
            "SELECT count(*) AS n FROM meta WHERE key IN ('startup_count','migrated_from_botagent_schema_version','migrated_at_unix')".into()
        } else {
            format!("SELECT count(*) AS n FROM {table}")
        };
        let row = storage
            .writer()
            .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
            .await
            .map_err(|_err| Error::Target)?
            .ok_or(Error::Target)?;
        if super::number(&row, "n")?.unsigned_abs() != stats.migrated_rows {
            return Err(Error::Target);
        }
    }
    Ok(())
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = snapshot::private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
pub(super) async fn stage(
    plan: &mut Plan,
    spec: &LegacyMigrationSpec,
    time: Arc<dyn TimeSource>,
    options: StorageOpenOptions,
) -> Result<TempDir> {
    let absolute = std::path::absolute(&spec.output_dir)?;
    let parent = absolute.parent().ok_or(Error::InvalidPath)?;
    fs::create_dir_all(parent)?;
    snapshot::validate_paths(spec)?;
    plan.config.storage.data_dir = absolute.join("data");
    let staging = snapshot::private_dir(parent, ".solen-migrate-")?;
    let config = StorageConfig {
        data_dir: staging.path().join("data"),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&config.data_dir)?;
    }
    let store = SolenStorage::open_with_options(&config, time, options)
        .await
        .map_err(|_err| Error::Target)?;
    let result = persist(plan, &store).await;
    store
        .checkpoint_and_close()
        .await
        .map_err(|_err| Error::Target)?;
    result?;
    restrict_file_permissions_0600(&config.database_path())?;
    let serialized = toml::to_string_pretty(&plan.config).map_err(|_err| Error::InvalidConfig)?;
    toml::from_str::<SolenConfig>(&serialized)
        .map_err(|_err| Error::InvalidConfig)?
        .validate_with_policy(PortPolicy::RequireExplicitPort)
        .map_err(|_err| Error::InvalidConfig)?;
    write(&staging.path().join("config.toml"), serialized.as_bytes())?;
    Ok(staging)
}

pub(super) fn commit(stage: TempDir, output: &Path, report: &MigrationReport) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(report).map_err(|_err| Error::Target)?;
    write(&stage.path().join("migration-report.json"), &bytes)?;
    snapshot::absent(output).map_err(|_err| Error::CommitFailed)?;
    // Unix rename can replace a racing empty directory. tempfile uses RENAME_NOREPLACE;
    // its hard-link fallback fails closed for directories on unsupported filesystems.
    #[cfg(unix)]
    tempfile::TempPath::try_from_path(stage.path())?
        .persist_noclobber(output)
        .map_err(|_err| Error::CommitFailed)?;
    #[cfg(not(unix))]
    fs::rename(stage.path(), output).map_err(|_err| Error::CommitFailed)?;
    drop(stage.keep());
    Ok(())
}

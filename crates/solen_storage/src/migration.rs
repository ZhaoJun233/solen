//! Immutable forward-only `SQLite` migrations for Solen's core and optional reminders tables (RFC 0002).

use aster_forge_db::ExecuteSql as _;
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, DbErr, Statement};
use sea_orm_migration::async_trait::async_trait;
use sea_orm_migration::prelude::*;

/// Highest `meta.schema_version` supported by this binary; newer databases fail closed on open.
pub const CURRENT_SCHEMA_VERSION: u32 = 5;
/// Key stored in the `meta` table holding the integer schema version.
pub const META_KEY_SCHEMA_VERSION: &str = "schema_version";

/// Forward-only Solen schema migrator executed under `aster_forge_db_migration::run_product_migrations`.
pub struct SolenMigrator;

// A core-only R1 database has [1,4], a full R1 database has [1,2,3,4].
// Preserve both histories: extensions only run after the common core on a
// core-only database. Never record a placeholder migration in a minimal build.
struct CoreMigrator;
struct OriginalFullMigrator;
impl MigratorTrait for CoreMigrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(InitCoreTablesMigration),
            Box::new(ConversationPacingJsonMigration),
            Box::new(TokenBudgetAttemptsMigration),
            Box::new(AssistantMessageIdsMigration),
        ]
    }
}
impl MigratorTrait for OriginalFullMigrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(InitCoreTablesMigration),
            Box::new(ScheduledJobsMigration),
            Box::new(ScheduledJobsV2Migration),
            Box::new(ConversationPacingJsonMigration),
            Box::new(TokenBudgetAttemptsMigration),
            Box::new(AssistantMessageIdsMigration),
        ]
    }
}
impl MigratorTrait for SolenMigrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        let mut entries = CoreMigrator::migrations();
        if cfg!(feature = "reminders") {
            entries.push(Box::new(ScheduledJobsMigration));
            entries.push(Box::new(ScheduledJobsV2Migration));
        }
        entries
    }
}
pub(crate) async fn migrate(
    db: &DatabaseConnection,
    clock: aster_forge_db::clock::Clock,
) -> Result<(), aster_forge_db_migration::ForgeMigrationsError> {
    use aster_forge_db_migration::{
        ForgeMigrations, ForgeMigrationsError, MigrationLockOptions, inspect_product_history,
        run_product_migrations,
    };
    let options = MigrationLockOptions::new("solen");
    match inspect_product_history::<CoreMigrator, _>(db, &options).await {
        Ok(_) => {
            run_product_migrations::<SolenMigrator>(db, ForgeMigrations::new(), &options, clock)
                .await?;
        }
        Err(ForgeMigrationsError::UnknownProductHistory(_)) => {
            // Forge revalidates the entire history under lock, including unknown versions.
            run_product_migrations::<OriginalFullMigrator>(
                db,
                ForgeMigrations::new(),
                &options,
                clock,
            )
            .await?;
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Checks `meta.schema_version` before any migration runs so newer databases fail closed cleanly.
///
/// # Errors
/// Returns `Ok(Some(version))` when `meta.schema_version` exists, `Ok(None)` on a fresh database,
/// or `Err(DbErr)` when reading metadata fails.
pub async fn read_schema_version(db: &DatabaseConnection) -> Result<Option<u32>, DbErr> {
    let table_exists = db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'meta'",
        ))
        .await?
        .map(|row| row.try_get_by_index::<i64>(0))
        .transpose()?
        .unwrap_or(0);
    if table_exists == 0 {
        return Ok(None);
    }

    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT value FROM meta WHERE key = ?",
            vec![META_KEY_SCHEMA_VERSION.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let raw: String = row.try_get_by_index(0)?;
    let parsed = raw.trim().parse::<u32>().map_err(|parse_err| {
        DbErr::Custom(format!(
            "invalid meta.schema_version value '{raw}': {parse_err}"
        ))
    })?;
    Ok(Some(parsed))
}

/// Writes `meta.schema_version` to [`CURRENT_SCHEMA_VERSION`] after migrations succeed.
///
/// # Errors
/// Returns `Err(DbErr)` if the upsert fails.
pub async fn record_schema_version(
    db: &DatabaseConnection,
    updated_unix: i64,
) -> Result<(), DbErr> {
    let version_str = CURRENT_SCHEMA_VERSION.to_string();
    db.execute_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO meta (key, value, updated_unix) VALUES (?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_unix = excluded.updated_unix",
        vec![
            META_KEY_SCHEMA_VERSION.into(),
            version_str.into(),
            updated_unix.into(),
        ],
    ))
    .await?;
    Ok(())
}

struct InitCoreTablesMigration;

impl MigrationName for InitCoreTablesMigration {
    fn name(&self) -> &'static str {
        "m20261215_000001_init_core_tables"
    }
}

const CORE_DDL_STATEMENTS: &[&str] = &[
    // 1. meta
    "CREATE TABLE IF NOT EXISTS meta (\
        key TEXT PRIMARY KEY NOT NULL,\
        value TEXT NOT NULL,\
        updated_unix INTEGER NOT NULL\
    )",
    // 2. settings
    "CREATE TABLE IF NOT EXISTS settings (\
        scope_key TEXT NOT NULL,\
        key TEXT NOT NULL,\
        value_json TEXT NOT NULL,\
        updated_unix INTEGER NOT NULL,\
        PRIMARY KEY (scope_key, key)\
    )",
    // 3. secrets (AEAD envelopes only, never plaintext)
    "CREATE TABLE IF NOT EXISTS secrets (\
        name TEXT PRIMARY KEY NOT NULL,\
        envelope TEXT NOT NULL,\
        updated_unix INTEGER NOT NULL\
    )",
    // 4. model_providers
    "CREATE TABLE IF NOT EXISTS model_providers (\
        id TEXT PRIMARY KEY NOT NULL,\
        kind TEXT NOT NULL,\
        base_url TEXT NOT NULL,\
        default_model TEXT NOT NULL,\
        api_key_ref TEXT,\
        priority INTEGER NOT NULL DEFAULT 10,\
        supports_vision INTEGER NOT NULL DEFAULT 0 CHECK (supports_vision IN (0, 1)),\
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),\
        updated_unix INTEGER NOT NULL\
    )",
    // 5. conversations (DB-level trust-domain invariant: official: <-> qq_official)
    "CREATE TABLE IF NOT EXISTS conversations (\
        conversation_key TEXT PRIMARY KEY NOT NULL,\
        channel_kind TEXT NOT NULL CHECK (channel_kind IN ('qq_private', 'qq_official', 'feishu', 'local')),\
        title_masked TEXT NOT NULL,\
        persona_id TEXT,\
        model_override TEXT,\
        muted INTEGER NOT NULL DEFAULT 0 CHECK (muted IN (0, 1)),\
        last_active_unix INTEGER NOT NULL,\
        CHECK (\
            (channel_kind = 'qq_official' AND lower(conversation_key) LIKE 'official:%') \
            OR (channel_kind != 'qq_official' AND lower(conversation_key) NOT LIKE 'official:%')\
        )\
    )",
    // 6. messages (with is_self and conditional unique index on (conversation_key, platform_msg_id))
    "CREATE TABLE IF NOT EXISTS messages (\
        id INTEGER PRIMARY KEY AUTOINCREMENT,\
        conversation_key TEXT NOT NULL REFERENCES conversations(conversation_key) ON DELETE CASCADE,\
        platform_msg_id TEXT,\
        sender_id TEXT NOT NULL,\
        sender_name TEXT NOT NULL,\
        role TEXT NOT NULL,\
        content TEXT NOT NULL,\
        is_self INTEGER NOT NULL DEFAULT 0 CHECK (is_self IN (0, 1)),\
        created_unix INTEGER NOT NULL\
    )",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_conv_platform_msg_id \
        ON messages (conversation_key, platform_msg_id) \
        WHERE platform_msg_id IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS idx_messages_conv_id \
        ON messages (conversation_key, id)",
    // 7. conversation_summaries
    "CREATE TABLE IF NOT EXISTS conversation_summaries (\
        conversation_key TEXT PRIMARY KEY NOT NULL REFERENCES conversations(conversation_key) ON DELETE CASCADE,\
        summary_text TEXT NOT NULL,\
        covered_until_msg_id INTEGER NOT NULL,\
        updated_unix INTEGER NOT NULL\
    )",
    // 8. memory_facts + external-content FTS5 virtual table + INSERT/UPDATE/DELETE triggers
    "CREATE TABLE IF NOT EXISTS memory_facts (\
        id INTEGER PRIMARY KEY AUTOINCREMENT,\
        scope_key TEXT NOT NULL,\
        subject_id TEXT,\
        category TEXT NOT NULL,\
        content TEXT NOT NULL,\
        updated_unix INTEGER NOT NULL\
    )",
    "CREATE INDEX IF NOT EXISTS idx_memory_facts_scope_updated \
        ON memory_facts (scope_key, updated_unix)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS memory_facts_fts USING fts5(\
        category,\
        content,\
        content='memory_facts',\
        content_rowid='id',\
        tokenize='trigram'\
    )",
    "CREATE TRIGGER IF NOT EXISTS memory_facts_ai AFTER INSERT ON memory_facts BEGIN \
        INSERT INTO memory_facts_fts(rowid, category, content) \
        VALUES (new.id, new.category, new.content); \
    END",
    "CREATE TRIGGER IF NOT EXISTS memory_facts_ad AFTER DELETE ON memory_facts BEGIN \
        INSERT INTO memory_facts_fts(memory_facts_fts, rowid, category, content) \
        VALUES ('delete', old.id, old.category, old.content); \
    END",
    "CREATE TRIGGER IF NOT EXISTS memory_facts_au AFTER UPDATE ON memory_facts BEGIN \
        INSERT INTO memory_facts_fts(memory_facts_fts, rowid, category, content) \
        VALUES ('delete', old.id, old.category, old.content); \
        INSERT INTO memory_facts_fts(rowid, category, content) \
        VALUES (new.id, new.category, new.content); \
    END",
    // 9. access_rules
    "CREATE TABLE IF NOT EXISTS access_rules (\
        scope_key TEXT NOT NULL,\
        principal_id TEXT NOT NULL,\
        role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'blocked')),\
        direct_allowlisted INTEGER NOT NULL DEFAULT 0 CHECK (direct_allowlisted IN (0, 1)),\
        allowed_tools_json TEXT NOT NULL DEFAULT '[]',\
        updated_unix INTEGER NOT NULL,\
        PRIMARY KEY (scope_key, principal_id)\
    )",
    // 10. inbound_dedup
    "CREATE TABLE IF NOT EXISTS inbound_dedup (\
        channel_kind TEXT NOT NULL CHECK (channel_kind IN ('qq_private', 'qq_official', 'feishu', 'local')),\
        event_key TEXT NOT NULL,\
        seen_unix INTEGER NOT NULL,\
        PRIMARY KEY (channel_kind, event_key)\
    )",
    "CREATE INDEX IF NOT EXISTS idx_inbound_dedup_seen_unix \
        ON inbound_dedup (seen_unix)",
];

#[async_trait]
impl MigrationTrait for InitCoreTablesMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        for sql in CORE_DDL_STATEMENTS {
            db.execute_sql(sql).await?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "Solen migrations are forward-only; restore from a VACUUM INTO backup to roll back"
                .to_owned(),
        ))
    }
}

struct ScheduledJobsMigration;

impl MigrationName for ScheduledJobsMigration {
    fn name(&self) -> &'static str {
        "m20261215_000002_scheduled_jobs"
    }
}

#[async_trait]
impl MigrationTrait for ScheduledJobsMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_sql(
            "CREATE TABLE IF NOT EXISTS scheduled_jobs (\
                id TEXT PRIMARY KEY NOT NULL,\
                conversation_key TEXT NOT NULL REFERENCES conversations(conversation_key) ON DELETE CASCADE,\
                creator_id TEXT NOT NULL,\
                prompt TEXT NOT NULL,\
                schedule_json TEXT NOT NULL,\
                next_fire_unix INTEGER NOT NULL\
            )",
        )
        .await?;
        db.execute_sql(
            "CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_next_fire \
                ON scheduled_jobs (next_fire_unix)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "Solen migrations are forward-only; restore from a VACUUM INTO backup to roll back"
                .to_owned(),
        ))
    }
}

struct ScheduledJobsV2Migration;

impl MigrationName for ScheduledJobsV2Migration {
    fn name(&self) -> &'static str {
        "m20261215_000003_scheduled_jobs_v2"
    }
}

#[async_trait]
impl MigrationTrait for ScheduledJobsV2Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        // Forward upgrade from Phase 1 placeholder table to full Phase 2 scheduled_jobs schema.
        db.execute_sql("DROP INDEX IF EXISTS idx_scheduled_jobs_next_fire")
            .await?;
        db.execute_sql("DROP TABLE IF EXISTS scheduled_jobs")
            .await?;
        db.execute_sql(
            "CREATE TABLE IF NOT EXISTS scheduled_jobs (\
                id TEXT PRIMARY KEY NOT NULL,\
                conversation_key TEXT NOT NULL CHECK (length(trim(conversation_key)) > 0),\
                created_by TEXT NOT NULL,\
                schedule_kind TEXT NOT NULL CHECK (schedule_kind IN ('once', 'cron')),\
                cron_expr TEXT,\
                next_run_at INTEGER NOT NULL,\
                payload_text TEXT NOT NULL,\
                enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),\
                last_run_at INTEGER,\
                created_at INTEGER NOT NULL,\
                updated_at INTEGER NOT NULL\
            )",
        )
        .await?;
        db.execute_sql(
            "CREATE INDEX IF NOT EXISTS idx_jobs_due \
                ON scheduled_jobs (enabled, next_run_at)",
        )
        .await?;
        db.execute_sql(
            "CREATE INDEX IF NOT EXISTS idx_jobs_conv_enabled \
                ON scheduled_jobs (conversation_key, enabled, next_run_at)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "Solen migrations are forward-only; restore from a VACUUM INTO backup to roll back"
                .to_owned(),
        ))
    }
}

struct ConversationPacingJsonMigration;

impl MigrationName for ConversationPacingJsonMigration {
    fn name(&self) -> &'static str {
        "m20261215_000004_conversation_pacing_json"
    }
}

#[async_trait]
impl MigrationTrait for ConversationPacingJsonMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_sql("ALTER TABLE conversations ADD COLUMN pacing_json TEXT")
            .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "Solen migrations are forward-only; restore from a VACUUM INTO backup to roll back"
                .to_owned(),
        ))
    }
}

struct TokenBudgetAttemptsMigration;

impl MigrationName for TokenBudgetAttemptsMigration {
    fn name(&self) -> &'static str {
        "m20261221_000005_token_budget_attempts"
    }
}

#[async_trait]
impl MigrationTrait for TokenBudgetAttemptsMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_sql(
            "CREATE TABLE IF NOT EXISTS token_budget_attempts (\
                attempt_id TEXT PRIMARY KEY NOT NULL,\
                window_utc_day TEXT NOT NULL,\
                status TEXT NOT NULL CHECK (status IN ('reserved', 'settled', 'released', 'unresolved')),\
                reserved_tokens INTEGER NOT NULL CHECK (reserved_tokens >= 0),\
                actual_tokens INTEGER CHECK (actual_tokens IS NULL OR actual_tokens >= 0),\
                provider_id TEXT NOT NULL,\
                model TEXT NOT NULL,\
                trace_id TEXT,\
                created_at INTEGER NOT NULL,\
                updated_at INTEGER NOT NULL\
            )",
        )
        .await?;
        db.execute_sql(
            "CREATE INDEX IF NOT EXISTS idx_token_budget_attempts_window_status \
                ON token_budget_attempts (window_utc_day, status)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "Solen migrations are forward-only; restore from a VACUUM INTO backup to roll back"
                .to_owned(),
        ))
    }
}

struct AssistantMessageIdsMigration;

impl MigrationName for AssistantMessageIdsMigration {
    fn name(&self) -> &'static str {
        "m20261230_000006_assistant_message_ids"
    }
}

#[async_trait]
impl MigrationTrait for AssistantMessageIdsMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        db.execute_sql(
            "CREATE TABLE IF NOT EXISTS assistant_message_ids (\
                conversation_key TEXT NOT NULL,\
                platform_msg_id TEXT NOT NULL,\
                message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,\
                PRIMARY KEY (conversation_key, platform_msg_id)\
            )",
        )
        .await?;
        db.execute_sql(
            "CREATE INDEX IF NOT EXISTS idx_assistant_message_ids_message_id \
                ON assistant_message_ids (message_id)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "Solen migrations are forward-only; restore from a VACUUM INTO backup to roll back"
                .to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    #[path = "v5_tests.rs"]
    mod v5_tests;
    use std::path::Path;
    use std::sync::Arc;

    use aster_forge_crypto::MasterKey;
    use aster_forge_utils::time::SystemClock;
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    use sea_orm_migration::prelude::MigratorTrait;
    use serde_json::json;
    use solen_core::config::StorageConfig;
    use solen_core::ports::{
        BudgetAttemptId, BudgetReserveOutcome, BudgetReserveRequest, ConfigRepo, TokenBudgetPort,
    };
    use tempfile::TempDir;

    use super::CURRENT_SCHEMA_VERSION;
    use crate::SolenMigrator;
    use crate::secrets::MasterKeySource;
    use crate::store::{SolenStorage, StorageError, StorageOpenOptions};

    const BUDGET_MIGRATION: &str = "m20261221_000005_token_budget_attempts";
    const ASSISTANT_IDS_MIGRATION: &str = "m20261230_000006_assistant_message_ids";

    fn test_master_key() -> MasterKey {
        MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("valid key")
    }

    async fn open_storage(data_dir: &Path) -> SolenStorage {
        SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: data_dir.to_path_buf(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await
        .expect("open storage")
    }

    async fn execute(storage: &SolenStorage, sql: &'static str) {
        storage
            .writer()
            .execute_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
            .await
            .expect("execute sql");
    }

    async fn scalar_i64(storage: &SolenStorage, sql: &'static str) -> i64 {
        let row = storage
            .writer()
            .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
            .await
            .expect("scalar query")
            .expect("scalar row");
        row.try_get_by_index(0).expect("scalar column")
    }

    async fn scalar_text(storage: &SolenStorage, sql: &'static str) -> String {
        let row = storage
            .writer()
            .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
            .await
            .expect("scalar query")
            .expect("scalar row");
        row.try_get_by_index(0).expect("scalar column")
    }

    async fn table_columns(storage: &SolenStorage, table: &str) -> Vec<String> {
        let rows = storage
            .writer()
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("PRAGMA table_info({table});"),
            ))
            .await
            .expect("table info");
        rows.iter()
            .map(|row| row.try_get_by_index::<String>(1).expect("column name"))
            .collect()
    }

    fn reserve_request(attempt_id: &str) -> BudgetReserveRequest {
        BudgetReserveRequest {
            attempt_id: BudgetAttemptId::new(attempt_id),
            window_utc_day: "2026-12-21".to_owned(),
            reserved_tokens: 10,
            daily_limit_tokens: 100,
            provider_id: "synthetic-provider".to_owned(),
            model: "synthetic-model".to_owned(),
            trace_id: None,
            now_unix: 1_000,
        }
    }

    #[tokio::test]
    async fn fresh_database_initializes_v4_budget_ledger() {
        assert_eq!(CURRENT_SCHEMA_VERSION, 5);
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("data");
        let storage = open_storage(&data_dir).await;
        assert_eq!(
            scalar_text(
                &storage,
                "SELECT value FROM meta WHERE key = 'schema_version'"
            )
            .await,
            "5"
        );
        assert_eq!(
            table_columns(&storage, "token_budget_attempts").await,
            vec![
                "attempt_id",
                "window_utc_day",
                "status",
                "reserved_tokens",
                "actual_tokens",
                "provider_id",
                "model",
                "trace_id",
                "created_at",
                "updated_at",
            ]
        );
        assert_eq!(
            scalar_i64(
                &storage,
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                 AND name = 'idx_token_budget_attempts_window_status' \
                 AND tbl_name = 'token_budget_attempts'"
            )
            .await,
            1
        );
        assert_eq!(
            scalar_i64(
                &storage,
                "SELECT COUNT(*) FROM seaql_migrations WHERE version = 'm20261221_000005_token_budget_attempts'"
            )
            .await,
            1
        );
        assert_eq!(
            scalar_i64(
                &storage,
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'scheduled_jobs'"
            )
            .await,
            i64::from(cfg!(feature = "reminders"))
        );
        storage.checkpoint_and_close().await.expect("close");
    }

    #[tokio::test]
    async fn v3_database_migrates_to_v4_preserving_data() {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("data");
        {
            let storage = open_storage(&data_dir).await;
            storage
                .set_setting("scope-a", "key-a", &json!({"ok": true}), 123)
                .await
                .expect("seed setting");
            execute(&storage, "DROP TABLE assistant_message_ids").await;
            execute(&storage, "DROP TABLE token_budget_attempts").await;
            execute(
                &storage,
                "DELETE FROM seaql_migrations WHERE version IN \
                 ('m20261221_000005_token_budget_attempts', 'm20261230_000006_assistant_message_ids')",
            )
            .await;
            execute(
                &storage,
                "UPDATE meta SET value = '3' WHERE key = 'schema_version'",
            )
            .await;
            storage.checkpoint_and_close().await.expect("close v3");
        }

        let migrated = open_storage(&data_dir).await;
        assert_eq!(
            scalar_text(
                &migrated,
                "SELECT value FROM meta WHERE key = 'schema_version'"
            )
            .await,
            CURRENT_SCHEMA_VERSION.to_string()
        );
        assert_eq!(
            table_columns(&migrated, "token_budget_attempts")
                .await
                .len(),
            10
        );
        assert_eq!(
            scalar_i64(
                &migrated,
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
                 AND name = 'idx_token_budget_attempts_window_status'"
            )
            .await,
            1
        );
        assert_eq!(
            scalar_i64(
                &migrated,
                "SELECT COUNT(*) FROM seaql_migrations WHERE version = 'm20261221_000005_token_budget_attempts'"
            )
            .await,
            1
        );
        assert_eq!(
            migrated
                .get_setting("scope-a", "key-a")
                .await
                .expect("read setting"),
            Some(json!({"ok": true}))
        );
        let outcome = migrated
            .reserve_attempt(&reserve_request("after-v3-upgrade"))
            .await
            .expect("reserve after upgrade");
        assert!(matches!(outcome, BudgetReserveOutcome::Reserved { .. }));
        migrated.checkpoint_and_close().await.expect("close v4");
    }

    #[tokio::test]
    async fn newer_schema_version_fails_closed_on_open() {
        let too_new = CURRENT_SCHEMA_VERSION.saturating_add(1);
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("data");
        {
            let storage = open_storage(&data_dir).await;
            storage
                .writer()
                .execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "UPDATE meta SET value = ? WHERE key = 'schema_version'",
                    vec![too_new.to_string().into()],
                ))
                .await
                .expect("bump meta");
            storage.checkpoint_and_close().await.expect("close");
        }
        let reopened = SolenStorage::open_with_options(
            &StorageConfig {
                data_dir: data_dir.clone(),
            },
            Arc::new(SystemClock),
            StorageOpenOptions {
                master_key: MasterKeySource::Explicit(test_master_key()),
                ..StorageOpenOptions::default()
            },
        )
        .await;
        assert!(
            matches!(
                reopened,
                Err(StorageError::SchemaVersionTooNew {
                    found,
                    supported,
                }) if found == too_new && supported == CURRENT_SCHEMA_VERSION
            ),
            "unexpected open result: {reopened:?}"
        );
    }

    #[tokio::test]
    async fn budget_migration_coexists_with_both_reminder_histories() {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join("data");
        {
            let storage = open_storage(&data_dir).await;
            if cfg!(feature = "reminders") {
                execute(&storage, "DROP TABLE scheduled_jobs").await;
                execute(
                    &storage,
                    "DELETE FROM seaql_migrations WHERE version IN \
                     ('m20261215_000002_scheduled_jobs', 'm20261215_000003_scheduled_jobs_v2')",
                )
                .await;
            } else {
                execute(
                    &storage,
                    "CREATE TABLE scheduled_jobs (id TEXT PRIMARY KEY)",
                )
                .await;
                execute(
                    &storage,
                    "INSERT INTO scheduled_jobs (id) VALUES ('preserve')",
                )
                .await;
                execute(
                    &storage,
                    "INSERT INTO seaql_migrations (version, applied_at) VALUES \
                     ('m20261215_000002_scheduled_jobs', 1), \
                     ('m20261215_000003_scheduled_jobs_v2', 1)",
                )
                .await;
            }
            storage.checkpoint_and_close().await.expect("close");
        }

        for iteration in 0..2_i64 {
            let storage = open_storage(&data_dir).await;
            assert_eq!(
                scalar_text(
                    &storage,
                    "SELECT value FROM meta WHERE key = 'schema_version'"
                )
                .await,
                CURRENT_SCHEMA_VERSION.to_string()
            );
            assert_eq!(
                scalar_i64(
                    &storage,
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' \
                     AND name = 'token_budget_attempts'"
                )
                .await,
                1
            );
            if cfg!(feature = "reminders") {
                assert_eq!(
                    scalar_i64(
                        &storage,
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' \
                         AND name = 'scheduled_jobs'"
                    )
                    .await,
                    1
                );
                assert_eq!(
                    scalar_i64(
                        &storage,
                        "SELECT COUNT(*) FROM seaql_migrations WHERE version IN \
                         ('m20261215_000002_scheduled_jobs', 'm20261215_000003_scheduled_jobs_v2')"
                    )
                    .await,
                    2
                );
            } else {
                assert_eq!(
                    scalar_i64(
                        &storage,
                        "SELECT COUNT(*) FROM scheduled_jobs WHERE id = 'preserve'"
                    )
                    .await,
                    1
                );
            }
            let attempt_id = format!("history-attempt-{iteration}");
            let outcome = storage
                .reserve_attempt(&reserve_request(&attempt_id))
                .await
                .expect("reserve after history reopen");
            assert!(matches!(outcome, BudgetReserveOutcome::Reserved { .. }));
            storage.checkpoint_and_close().await.expect("close");
        }
    }

    #[test]
    fn migrator_history_keeps_budget_migration_for_both_features() {
        let migrations = <SolenMigrator as MigratorTrait>::migrations();
        let names = migrations
            .iter()
            .map(|migration| migration.name())
            .collect::<Vec<_>>();
        let expected = if cfg!(feature = "reminders") {
            vec![
                "m20261215_000001_init_core_tables",
                "m20261215_000004_conversation_pacing_json",
                BUDGET_MIGRATION,
                ASSISTANT_IDS_MIGRATION,
                "m20261215_000002_scheduled_jobs",
                "m20261215_000003_scheduled_jobs_v2",
            ]
        } else {
            vec![
                "m20261215_000001_init_core_tables",
                "m20261215_000004_conversation_pacing_json",
                BUDGET_MIGRATION,
                ASSISTANT_IDS_MIGRATION,
            ]
        };
        assert_eq!(names, expected);
    }
}

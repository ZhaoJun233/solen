//! Immutable forward-only `SQLite` migrations for Solen's `10 + 1` pure-bot schema (RFC 0002).

use aster_forge_db::ExecuteSql as _;
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, DbErr, Statement};
use sea_orm_migration::async_trait::async_trait;
use sea_orm_migration::prelude::*;

/// Highest `meta.schema_version` supported by this binary; newer databases fail closed on open.
pub const CURRENT_SCHEMA_VERSION: u32 = 3;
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

//! Black-box tests against disposable synthetic databases only.
#[path = "cases/boundaries.rs"]
mod boundaries;
#[path = "cases/feishu.rs"]
mod feishu;
#[path = "cases/paging.rs"]
mod paging;
#[path = "cases/qq_official.rs"]
mod qq_official;
#[path = "cases/regressions.rs"]
mod regressions;
use aster_forge_utils::time::SystemClock;
use sea_orm::sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use sha2::{Digest, Sha256};
use solen_core::channel::ConversationKey;
use solen_core::config::{EnvOverrides, PortPolicy, StorageConfig};
use solen_core::migration::{
    ArchivedPolicy, LegacyMigrationSpec, MigrationMode, MigrationReport, SKIPPED_LEGACY_TABLES,
    TableStatus, UnreadableSecretPolicy,
};
use solen_core::ports::{ConversationRepo, MemoryRepo, SecretStore};
use solen_storage::{
    LegacyMigrationError as Error, SolenStorage, StorageOpenOptions, load_config_file,
    migrate_from_botagent,
};
use std::{fs, sync::Arc};
use tempfile::TempDir;

const ENV: &str = r#"# synthetic environment
BOTAGENT_HEALTH_PORT=0
BOTAGENT_VERBOSE=1
BOTAGENT_API_KEY=test-hidden
BOTAGENT_PANEL_TOKEN='test-hidden' # rotate
BOTAGENT_QQ_ONEBOT_TOKEN=test-hidden
BOTAGENT_QQ_ONEBOT_URL=wss://example.com/ws
BOTAGENT_QQ_UIN=" 10001 "
BOTAGENT_PERSONA='not used'
BOTAGENT_WHITELIST_GROUPS=10002
BOTAGENT_WHITELIST_PRIVATES=*
BOTAGENT_CONCURRENCY=1000
BOTAGENT_GROUP_INTERJECTION_PROBABILITY=21
BOTAGENT_MODEL_TIMEOUT_SECONDS=999
BOTAGENT_MCP_ENABLED=1
BOTAGENT_MCP_SERVERS='[{"id":"stdio","command":"test-hidden"},{"id":"fixture","url":"https://example.com/env"},{"id":"env","url":"https://example.com","authToken":"test-hidden"}]'
TTS_KEY=test-hidden
UNKNOWN_KEY=test-hidden
"#;

async fn fixture(sql: &'static str) -> (TempDir, LegacyMigrationSpec) {
    let root = TempDir::new().expect("temporary root");
    let legacy = root.path().join("legacy");
    fs::create_dir(&legacy).expect("legacy");
    let source_db = legacy.join("fixture.db");
    let mut db = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&source_db)
            .create_if_missing(true),
    )
    .await
    .expect("create");
    sea_orm::sqlx::raw_sql(sql)
        .execute(&mut db)
        .await
        .expect("fixture");
    if sql.contains("CREATE TABLE model_providers") {
        for name in SKIPPED_LEGACY_TABLES {
            let ddl = format!("CREATE TABLE {name}(id INTEGER); INSERT INTO {name} VALUES(1);");
            sea_orm::sqlx::raw_sql(sea_orm::sqlx::AssertSqlSafe(ddl))
                .execute(&mut db)
                .await
                .expect("retired");
        }
    }
    db.close().await.expect("offline");
    let output_dir = root.path().join("fresh").join("output");
    (
        root,
        LegacyMigrationSpec {
            source_db,
            output_dir,
            source_env: None,
            mode: MigrationMode::DryRun,
        },
    )
}
async fn run(spec: &LegacyMigrationSpec) -> Result<MigrationReport, Error> {
    migrate_from_botagent(
        spec,
        ArchivedPolicy::default(),
        UnreadableSecretPolicy::default(),
        Arc::new(SystemClock),
        StorageOpenOptions::default(),
    )
    .await
}
async fn open(spec: &LegacyMigrationSpec) -> SolenStorage {
    SolenStorage::open(
        &StorageConfig {
            data_dir: spec.output_dir.join("data"),
        },
        Arc::new(SystemClock),
    )
    .await
    .expect("open migrated database")
}
async fn scalar(store: &SolenStorage, sql: &str) -> i64 {
    store
        .reader()
        .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
        .await
        .expect("query")
        .expect("row")
        .try_get_by_index(0)
        .expect("integer")
}
fn key(raw: &str) -> ConversationKey {
    ConversationKey::parse(raw).expect("valid test scope")
}

#[tokio::test]
async fn full_manifest_preflight_and_atomic_apply() {
    let (root, mut spec) = fixture(include_str!("fixtures/legacy.sql")).await;
    let env = root.path().join("fixture.env");
    fs::write(&env, ENV).expect("env");
    spec.source_env = Some(env);
    let digest = || hex::encode(Sha256::digest(fs::read(&spec.source_db).expect("source")));
    let before = digest();
    let dry = run(&spec).await.expect("preflight");
    assert!(!root.path().join("fresh").exists());
    assert_eq!(dry.dry_run_scope, "logical_read_only_preflight");
    spec.mode = MigrationMode::Apply;
    let applied = run(&spec).await.expect("apply");
    assert_eq!(
        serde_json::to_value(&dry.target_tables).expect("dry"),
        serde_json::to_value(&applied.target_tables).expect("apply")
    );
    assert_eq!(before, digest());
    assert_eq!(
        fs::read_dir(root.path().join("legacy"))
            .expect("legacy")
            .count(),
        1
    );
    check_report(&dry, &applied, &before);
    check_artifacts(&spec, &applied);
    check_store(&spec).await;
    spec.output_dir = root.path().join("archived");
    let archived = migrate_from_botagent(
        &spec,
        ArchivedPolicy::IncludeArchived,
        UnreadableSecretPolicy::FailClosed,
        Arc::new(SystemClock),
        StorageOpenOptions::default(),
    )
    .await
    .expect("include archives");
    assert_eq!(
        archived
            .target_tables
            .get("messages")
            .expect("messages")
            .migrated_rows,
        8
    );
}
fn check_report(dry: &MigrationReport, applied: &MigrationReport, before: &str) {
    assert_eq!(applied.source_tables.len(), 40);
    assert!(
        applied
            .source_tables
            .values()
            .all(|s| s.status == "present")
    );
    assert_eq!(applied.unknown_tables.get("unknown\"table"), Some(&1));
    for name in SKIPPED_LEGACY_TABLES {
        let d = applied.source_tables.get(*name).expect("classified");
        assert_eq!((d.bucket, d.row_count), ("retired", 1));
    }
    assert_eq!(applied.meta_keys.unknown_keys, ["unknown_key"]);
    assert_eq!(applied.env_mapping.retired_keys, ["TTS_KEY"]);
    assert_eq!(applied.env_mapping.unknown_keys, ["UNKNOWN_KEY"]);
    assert_eq!(
        applied.migrated_secret_names,
        ["apiKey", "mcp_server_token:fixture"]
    );
    for receipt in [dry, applied] {
        assert!(receipt.source_unchanged);
        assert_eq!(receipt.source_sha256_before, before);
        assert_eq!(receipt.snapshot_sha256, before);
        assert_eq!(receipt.source_sha256_after, before);
    }
    let stats = applied.target_tables.get("messages").expect("messages");
    assert_eq!(stats.candidate_rows, 8);
    let facts = applied.target_tables.get("memory_facts").expect("facts");
    assert_eq!(
        (
            facts.raw_source_rows,
            facts.candidate_rows,
            facts.skipped_rows,
            facts.migrated_rows
        ),
        (8, 5, 3, 6)
    );
    assert_eq!(
        (
            stats.raw_source_rows,
            stats.skipped_rows,
            stats.deduplicated_rows,
            stats.conflict_resolved_rows,
            stats.migrated_rows
        ),
        (11, 3, 1, 1, 7)
    );
    assert_eq!(
        applied
            .target_tables
            .get("conversations")
            .expect("conversations")
            .conflict_resolved_rows,
        1
    );
    assert_eq!(
        applied.counters.get("skipped_ambiguous_own_messages"),
        Some(&2)
    );
    let jobs = applied.target_tables.get("scheduled_jobs").expect("jobs");
    if cfg!(feature = "reminders") {
        assert_eq!(
            (&jobs.status, jobs.migrated_rows),
            (&TableStatus::Migrated, 2)
        );
    } else {
        assert_eq!(jobs.status, TableStatus::FeatureDisabled);
    }
    for code in [
        "mcp_stdio_requires_manual_config",
        "mcp_env_literal_token_not_migrated",
        "official_profile_interjection_blocked",
        "conversation_key_merged",
        "message_platform_id_conflict",
        "legacy_env_prefix_remapped",
        "private_wildcard_whitelist_not_migrated",
    ] {
        assert!(
            applied.warnings.iter().any(|w| w.code == code),
            "missing {code}"
        );
    }
}

fn check_artifacts(spec: &LegacyMigrationSpec, report: &MigrationReport) {
    let path = spec.output_dir.join("config.toml");
    let raw = fs::read_to_string(&path).expect("toml");
    let receipt =
        fs::read_to_string(spec.output_dir.join("migration-report.json")).expect("receipt");
    assert_eq!(
        receipt,
        serde_json::to_string_pretty(report).expect("serialize")
    );
    for s in [&raw, &receipt] {
        assert!(!s.contains("test-hidden"));
        assert!(!s.contains("not used"));
    }
    assert!(
        raw.contains("${ONEBOT_ACCESS_TOKEN}")
            && raw.contains("${SOLEN_CONTROL_TOKEN}")
            && raw.contains("${BOTAGENT_API_KEY}")
    );
    assert!(!raw.contains("example.com/env"));
    let cfg = load_config_file(
        Some(&path),
        &EnvOverrides::default(),
        PortPolicy::RequireExplicitPort,
    )
    .expect("usable config");
    assert_eq!(cfg.engine.max_inflight_turns, 64);
    assert_eq!(cfg.server.port, 18245);
    assert_eq!(cfg.engine.system_prompt, "synthetic persona");
    assert_eq!(cfg.channels.onebot_v11.self_id.as_deref(), Some("10001"));
    assert_eq!(cfg.providers.len(), 2);
    assert_eq!(cfg.providers.first().expect("provider").id, "second");
    assert!(cfg.models.contains_key("fast"));
    assert_eq!(cfg.tools.mcp_servers.len(), 2);
    assert_eq!(
        cfg.tools
            .mcp_servers
            .last()
            .expect("fixture")
            .read_only_tools
            .len(),
        1
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [
            "data/solen.db",
            "data/master.key",
            "migration-report.json",
            "config.toml",
        ] {
            assert_eq!(
                fs::metadata(spec.output_dir.join(file))
                    .expect("file")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}
async fn check_store(spec: &LegacyMigrationSpec) {
    let store = open(spec).await;
    let dm = key("dm:10001");
    assert_eq!(
        store
            .resolve("apiKey")
            .await
            .expect("resolve")
            .expect("secret")
            .expose(),
        "test-hidden"
    );
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM secrets WHERE envelope LIKE '%test-hidden%'"
        )
        .await,
        0
    );
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM settings WHERE value_json LIKE '%test-hidden%'"
        )
        .await,
        0
    );
    assert_eq!(scalar(&store,"SELECT count(*) FROM conversations WHERE title_masked='canonical' AND last_active_unix=30").await,1);
    assert_eq!(scalar(&store,"SELECT count(*) FROM conversations WHERE json_extract(pacing_json,'$.interjection_enabled')=0 AND json_extract(pacing_json,'$.debounce_ms')=5000").await,1);
    assert_eq!(scalar(&store,"SELECT count(*) FROM access_rules WHERE role='owner' AND principal_id='10001' AND direct_allowlisted=0").await,1);
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM sqlite_master WHERE name='scheduled_jobs'"
        )
        .await,
        i64::from(cfg!(feature = "reminders"))
    );
    let messages = store.recent_messages(&dm, 30).await.expect("history");
    assert!(
        messages
            .iter()
            .any(|m| m.content == "canonical" && !m.is_self && m.sender_name == "member")
    );
    assert!(messages.iter().any(|m| m.content == "repeat" && m.is_self));
    assert!(
        messages
            .iter()
            .any(|m| m.content == "two\n[legacy_image_refs: 2]")
    );
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.platform_msg_id.is_none())
            .count(),
        2
    );
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM messages WHERE platform_msg_id='5' AND is_self=1"
        )
        .await,
        1
    );
    assert_eq!(scalar(&store, "SELECT count(*) FROM memory_facts").await, 6);
    assert_eq!(
        store
            .search_facts(&dm, "needle", 10)
            .await
            .expect("fts")
            .len(),
        1
    );
    assert!(
        store
            .search_facts(&key("group:10001"), "needle", 10)
            .await
            .expect("fts")
            .is_empty()
    );
    store.checkpoint_and_close().await.expect("close");
}

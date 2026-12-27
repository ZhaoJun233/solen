use super::*;
use std::path::{Path, PathBuf};
use std::process::Command;

fn load(
    path: &Path,
    data_dir: Option<String>,
) -> Result<solen_core::config::SolenConfig, solen_storage::ConfigLoadError> {
    load_config_file(
        Some(path),
        &EnvOverrides {
            data_dir,
            ..Default::default()
        },
        PortPolicy::RequireExplicitPort,
    )
}

fn run_in(dir: &Path, action: &str, path: &Path) {
    let status = Command::new(std::env::current_exe().expect("exe"))
        .current_dir(dir)
        .args([
            "--exact",
            "paging::relative_output_survives_other_working_directories",
        ])
        .env(action, path)
        .status()
        .expect("run");
    assert!(status.success());
}

// Run on the native temporary filesystem even when the repository is on a WSL mount.
#[tokio::test]
async fn relative_output_survives_other_working_directories() {
    if std::env::var_os("SOLEN_TEST_MIGRATION_PUBLISH").is_some() {
        let (_root, mut spec) = fixture(include_str!("../fixtures/legacy.sql")).await;
        spec.output_dir = PathBuf::from("published");
        spec.mode = MigrationMode::Apply;
        let report = run(&spec).await.expect("publish");
        assert_eq!(report.source_sha256_before, report.source_sha256_after);
        assert!(matches!(
            run(&spec).await,
            Err(Error::OutputDirAlreadyExists)
        ));
        return;
    }
    if let Some(path) = std::env::var_os("SOLEN_TEST_MIGRATION_CONFIG") {
        let config = load(Path::new(&path), None).expect("load");
        let store = SolenStorage::open(&config.storage, Arc::new(SystemClock))
            .await
            .expect("open");
        assert_eq!(scalar(&store,"SELECT CAST(value AS INTEGER) FROM meta WHERE key='migrated_from_botagent_schema_version'").await,20);
        assert_eq!(scalar(&store, "SELECT count(*) FROM messages").await, 7);
        #[cfg(feature = "reminders")]
        assert_eq!(
            scalar(&store, "SELECT count(*) FROM scheduled_jobs").await,
            2
        );
        store.checkpoint_and_close().await.expect("close");
        return;
    }
    let parent = TempDir::new().expect("relative destination");
    let output = parent.path().join("published");
    run_in(parent.path(), "SOLEN_TEST_MIGRATION_PUBLISH", &output);
    let path = output.join("config.toml");
    assert_eq!(
        load(&path, None).expect("config").storage.data_dir,
        output.join("data")
    );
    assert!(
        !fs::read_to_string(&path)
            .expect("config")
            .contains(".solen-migrate-")
    );
    for dir in [&output, parent.path()] {
        run_in(dir, "SOLEN_TEST_MIGRATION_CONFIG", &path);
    }
    assert!(!parent.path().join("data").exists());
    let moved = parent.path().join("moved");
    fs::rename(&output, &moved).expect("relocate");
    let path = moved.join("config.toml");
    assert!(load(&path, None).is_err());
    assert!(!output.exists());
    let dir = moved.join("data");
    let config = load(&path, Some(dir.to_str().expect("utf8").to_owned())).expect("override");
    assert_eq!(config.storage.data_dir, dir);
    fs::write(&path, toml::to_string(&config).expect("serialize")).expect("update");
    let db = load(&path, None)
        .expect("relocated")
        .storage
        .database_path();
    fs::remove_file(&db).expect("remove synthetic db");
    assert!(load(&path, None).is_err());
    assert!(!db.exists());
    let ordinary = parent.path().join("ordinary.toml");
    fs::write(&ordinary, "[storage]\ndata_dir='relative'").expect("ordinary");
    assert_eq!(
        load(&ordinary, None).expect("ordinary").storage.data_dir,
        PathBuf::from("relative")
    );
}

#[tokio::test]
async fn paging_preserves_alias_winners_tombstones_and_counts() {
    let (root, mut spec) = fixture(include_str!("../fixtures/legacy.sql")).await;
    let mut db =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&spec.source_db))
            .await
            .expect("open");
    sea_orm::sqlx::raw_sql("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<513)
        INSERT INTO messages SELECT 'dm:10001',i+10,'peer',printf('%0512d',i),i,NULL,NULL,i+100,0,NULL,1 FROM n;
        INSERT INTO messages VALUES ('private:10001',20,'peer','alias',1,NULL,NULL,101,0,NULL,0),
        ('private:10001',21,'peer','recalled',2,NULL,NULL,102,1,NULL,1);
        INSERT INTO own_messages_scoped VALUES ('dm:10001','102','blocked',2);").execute(&mut db).await.expect("history");
    db.close().await.expect("close");
    for policy in [
        ArchivedPolicy::ExcludeArchived,
        ArchivedPolicy::IncludeArchived,
    ] {
        spec.output_dir = root.path().join(format!("{policy:?}"));
        let migrate = |s| {
            migrate_from_botagent(
                s,
                policy,
                UnreadableSecretPolicy::default(),
                Arc::new(SystemClock),
                StorageOpenOptions::default(),
            )
        };
        spec.mode = MigrationMode::DryRun;
        let dry_spec = spec.clone();
        let dry = migrate(&dry_spec).await.expect("dry");
        assert!(!spec.output_dir.exists());
        spec.mode = MigrationMode::Apply;
        let applied = migrate(&spec).await.expect("apply");
        assert_eq!(dry.source_sha256_before, applied.source_sha256_after);
        assert_eq!(dry.counters, applied.counters);
        assert_eq!(
            serde_json::to_value(&dry.target_tables).expect("dry"),
            serde_json::to_value(&applied.target_tables).expect("apply")
        );
        let stats = applied.target_tables.get("messages").expect("messages");
        let include = policy == ArchivedPolicy::IncludeArchived;
        assert_eq!(stats.migrated_rows, if include { 520 } else { 7 });
        assert_eq!(stats.deduplicated_rows, 1);
        assert_eq!(stats.conflict_resolved_rows, if include { 2 } else { 1 });
        let store = open(&spec).await;
        assert_eq!(
            scalar(
                &store,
                "SELECT count(*) FROM messages WHERE platform_msg_id='102'"
            )
            .await,
            0
        );
        assert_eq!(
            scalar(
                &store,
                "SELECT count(*) FROM messages WHERE platform_msg_id='101' AND length(content)=512"
            )
            .await,
            i64::from(include)
        );
        store.checkpoint_and_close().await.expect("close");
    }
}

#[tokio::test]
async fn unrepresentable_destination_is_rejected_in_both_modes() {
    let (root, mut spec) = fixture(include_str!("../fixtures/legacy.sql")).await;
    spec.output_dir = root.path().join("fresh").join("bad#name");
    for mode in [MigrationMode::DryRun, MigrationMode::Apply] {
        spec.mode = mode;
        assert!(matches!(run(&spec).await, Err(Error::InvalidPath)));
        assert!(!root.path().join("fresh").exists());
    }
}

#[tokio::test]
async fn ambiguous_or_null_paging_keys_fail_before_publication() {
    for sql in [
        "PRAGMA user_version=14; CREATE TABLE messages(source_key,seq,role,text,time_unix,sender_name,sender_id,qq_message_id,recalled,images,archived); INSERT INTO messages(source_key,seq) VALUES ('k',1),('k',1);",
        "PRAGMA user_version=20; CREATE TABLE messages(source_key,seq,role,text,time_unix,sender_name,sender_id,qq_message_id,recalled,images,archived); INSERT INTO messages(source_key,seq) VALUES ('k',NULL);",
    ] {
        let (_root, mut spec) = fixture(sql).await;
        spec.mode = MigrationMode::Apply;
        assert!(matches!(
            run(&spec).await,
            Err(Error::CorruptSourceDatabase)
        ));
        assert!(!spec.output_dir.exists());
    }
}

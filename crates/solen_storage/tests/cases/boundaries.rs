use super::{
    Arc, ArchivedPolicy, ConversationRepo, Error, MemoryRepo, MigrationMode, StorageOpenOptions,
    SystemClock, TableStatus, UnreadableSecretPolicy, fixture, fs, key, migrate_from_botagent,
    open, run, scalar,
};
use solen_storage::SecretCipher;

#[tokio::test]
async fn supported_sparse_versions_and_missing_columns() {
    for sql in [
        "PRAGMA user_version=14;CREATE TABLE meta(key TEXT,value TEXT);",
        "PRAGMA user_version=18;CREATE TABLE members(uid TEXT,name TEXT);",
    ] {
        let (_root, mut spec) = fixture(sql).await;
        spec.mode = MigrationMode::Apply;
        let report = run(&spec).await.expect("sparse schema");
        assert_eq!(report.source_tables.len(), 40);
        assert_eq!(
            report
                .target_tables
                .get("messages")
                .expect("messages")
                .status,
            TableStatus::SourceAbsent
        );
        assert!(spec.output_dir.join("data/solen.db").is_file());
    }
    let (_root, spec) =
        fixture("PRAGMA user_version=18; CREATE TABLE messages(source_key TEXT);").await;
    assert!(matches!(
        run(&spec).await,
        Err(Error::MissingRequiredColumn { column: "seq", .. })
    ));
}

#[tokio::test]
async fn rejects_live_sources_and_corrupt_files_without_changing_sidecars() {
    let (root, mut spec) = fixture("PRAGMA user_version=20;").await;
    spec.mode = MigrationMode::Apply;
    for suffix in ["-wal", "-journal", "-shm"] {
        let path = root
            .path()
            .join("legacy")
            .join(format!("fixture.db{suffix}"));
        let bytes = if suffix == "-shm" { "" } else { "active" };
        fs::write(&path, bytes).expect("sidecar");
        let err = run(&spec).await.expect_err("must reject");
        assert!(matches!(
            (suffix, err),
            ("-wal", Error::SourceHasActiveWal)
                | ("-journal", Error::SourceHasActiveJournal)
                | ("-shm", Error::SourceHasActiveShm)
        ));
        assert_eq!(fs::read_to_string(&path).expect("preserved"), bytes);
        fs::remove_file(path).expect("remove test fixture");
    }
    fs::write(&spec.source_db, "not a database").expect("corrupt");
    assert!(matches!(
        run(&spec).await,
        Err(Error::CorruptSourceDatabase)
    ));
    assert!(!spec.output_dir.exists());
    for sql in ["PRAGMA user_version=13;", "PRAGMA user_version=21;"] {
        let (_root, spec) = fixture(sql).await;
        assert!(matches!(run(&spec).await, Err(Error::UnsupportedVersion)));
    }
}

#[tokio::test]
async fn destination_is_never_overwritten() {
    let (root, mut spec) = fixture("PRAGMA user_version=14;").await;
    spec.mode = MigrationMode::Apply;
    spec.output_dir = root.path().join("legacy/sub/output");
    assert!(matches!(run(&spec).await, Err(Error::InvalidPath)));
    assert!(!root.path().join("legacy/sub").exists());
    spec.output_dir = root.path().join("legacy/out");
    assert!(matches!(run(&spec).await, Err(Error::InvalidPath)));
    spec.output_dir = root.path().join("out");
    fs::create_dir(&spec.output_dir).expect("empty");
    assert!(matches!(
        run(&spec).await,
        Err(Error::OutputDirAlreadyExists)
    ));
    let sentinel = spec.output_dir.join("file");
    fs::write(&sentinel, "preserved").expect("sentinel");
    assert!(matches!(
        run(&spec).await,
        Err(Error::OutputDirAlreadyExists)
    ));
    spec.output_dir = sentinel;
    assert!(matches!(
        run(&spec).await,
        Err(Error::OutputDirAlreadyExists)
    ));
    assert_eq!(
        fs::read_to_string(&spec.output_dir).expect("read"),
        "preserved"
    );
    #[cfg(unix)]
    {
        spec.output_dir = root.path().join("link");
        std::os::unix::fs::symlink(root.path().join("missing"), &spec.output_dir).expect("link");
        assert!(matches!(
            run(&spec).await,
            Err(Error::OutputDirAlreadyExists)
        ));
        assert!(spec.output_dir.is_symlink());
    }
}

#[tokio::test]
async fn unknown_envelopes_require_explicit_skip() {
    let (_root, mut spec) = fixture(
        "PRAGMA user_version=20; CREATE TABLE secrets(name TEXT,value TEXT); \
        INSERT INTO secrets VALUES('apiKey','enc:v1:test-hidden'),('model:test',' ');",
    )
    .await;
    let dry = run(&spec).await.expect("warn");
    assert!(
        dry.warnings
            .iter()
            .any(|w| w.code == "secret_requires_manual_rotation")
    );
    assert!(
        !serde_json::to_string(&dry)
            .expect("json")
            .contains("test-hidden")
    );
    spec.mode = MigrationMode::Apply;
    let err = run(&spec).await.expect_err("fail closed");
    assert!(!err.to_string().contains("test-hidden"));
    assert!(matches!(err, Error::UnsupportedSecretEnvelope { .. }));
    assert!(!spec.output_dir.exists());
    let receipt = migrate_from_botagent(
        &spec,
        ArchivedPolicy::ExcludeArchived,
        UnreadableSecretPolicy::SkipAndWarn,
        Arc::new(SystemClock),
        StorageOpenOptions::default(),
    )
    .await
    .expect("explicit skip");
    assert!(receipt.migrated_secret_names.is_empty());
    assert_eq!(receipt.skipped_secret_names.len(), 2);
}

#[tokio::test]
async fn corrupt_metadata_and_failed_target_leave_no_staging() {
    for sql in [
        "PRAGMA user_version=20;CREATE TABLE meta(key TEXT,value TEXT);INSERT INTO meta VALUES('configuration_conversation_profiles','test-hidden');",
        "PRAGMA user_version=20;CREATE TABLE meta(key TEXT,value TEXT);INSERT INTO meta VALUES('configuration_mcp_servers','{\"version\":2,\"servers\":[]}');",
    ] {
        let (_root, mut spec) = fixture(sql).await;
        spec.mode = MigrationMode::Apply;
        let err = run(&spec).await.expect_err("malformed");
        assert!(matches!(err, Error::CorruptMetaPayload { .. }));
        assert!(!err.to_string().contains("test-hidden"));
        assert!(!spec.output_dir.exists());
    }
    let (root, mut spec) = fixture("PRAGMA user_version=14;").await;
    spec.mode = MigrationMode::Apply;
    let options = StorageOpenOptions {
        env_lookup: Some(SecretCipher::map_env_lookup(
            [("SOLEN_MASTER_KEY".into(), "short".into())].into(),
        )),
        ..Default::default()
    };
    assert!(matches!(
        migrate_from_botagent(
            &spec,
            ArchivedPolicy::default(),
            UnreadableSecretPolicy::default(),
            Arc::new(SystemClock),
            options
        )
        .await,
        Err(Error::Target)
    ));
    assert_eq!(
        fs::read_dir(root.path().join("fresh"))
            .expect("parent")
            .count(),
        0
    );
}

#[tokio::test]
async fn final_source_recheck_and_racing_destination_abort_publication() {
    for fault in ["changed", "sidecar", "destination"] {
        let (root, mut spec) = fixture("PRAGMA user_version=20;").await;
        spec.mode = MigrationMode::Apply;
        let source = spec.source_db.clone();
        let output = spec.output_dir.clone();
        // Master-key lookup runs after the isolated source DB has closed, before publication.
        let options = StorageOpenOptions {
            env_lookup: Some(Arc::new(move |_| {
                match fault {
                    "changed" => fs::write(&source, "changed by fixture").expect("inject change"),
                    "sidecar" => {
                        fs::write(source.with_extension("db-wal"), "").expect("new sidecar");
                    }
                    _ => fs::create_dir(&output).expect("racing destination"),
                }
                None
            })),
            ..Default::default()
        };
        let error = migrate_from_botagent(
            &spec,
            ArchivedPolicy::default(),
            UnreadableSecretPolicy::default(),
            Arc::new(SystemClock),
            options,
        )
        .await
        .expect_err("abort");
        if fault == "destination" {
            assert!(matches!(error, Error::CommitFailed));
            assert_eq!(fs::read_dir(&spec.output_dir).expect("retained").count(), 0);
        } else {
            assert!(matches!(error, Error::SourceModifiedDuringMigration));
            assert!(!spec.output_dir.exists());
        }
        assert!(
            fs::read_dir(root.path().join("fresh"))
                .expect("parent")
                .all(|entry| !entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".solen-migrate-"))
        );
    }
}

#[tokio::test]
async fn invalid_environment_never_writes_output() {
    let (root, mut spec) = fixture("PRAGMA user_version=20;").await;
    spec.mode = MigrationMode::Apply;
    let env = root.path().join("fixture.env");
    spec.source_env = Some(env.clone());
    for invalid in [
        b"BOTAGENT_PERSONA=$(test-hidden)".as_slice(),
        b"BAD=\xff",
        b"BOTAGENT_QQ_ONEBOT_URL=wss://example.com/ws?token=test-hidden",
        b"BOTAGENT_QQ_ONEBOT_URL=wss://test-hidden@example.com",
    ] {
        fs::write(&env, invalid).expect("fixture");
        let err = run(&spec).await.expect_err("reject");
        assert!(!err.to_string().contains("test-hidden"));
        assert!(!spec.output_dir.exists());
    }
}

#[tokio::test]
async fn concurrent_reads_and_writes_after_large_migration() {
    const LARGE: &str = concat!(
        include_str!("../fixtures/legacy.sql"),
        "WITH RECURSIVE rows(n) AS (SELECT 100 UNION ALL SELECT n+1 FROM rows WHERE n<10100) ",
        "INSERT INTO messages SELECT 'group:10001',n,'peer','synthetic',n,NULL,NULL,n,0,NULL,0 FROM rows;"
    );
    let (_root, mut spec) = fixture(LARGE).await;
    spec.mode = MigrationMode::Apply;
    run(&spec).await.expect("migrate");
    let store = Arc::new(open(&spec).await);
    assert_eq!(scalar(&store, "SELECT count(*) FROM messages").await, 10008);
    let mut tasks = tokio::task::JoinSet::new();
    for n in 1..=16 {
        let storage = store.clone();
        tasks.spawn(async move {
            storage
                .touch(
                    &key("group:10001"),
                    solen_core::channel::ChannelKind::QqPrivate,
                    "fixture".into(),
                    n,
                )
                .await
                .expect("write");
            assert_eq!(
                storage
                    .search_facts(&key("dm:10001"), "needle", 3)
                    .await
                    .expect("read")
                    .len(),
                1
            );
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("worker");
    }
    Arc::try_unwrap(store)
        .expect("all joined")
        .checkpoint_and_close()
        .await
        .expect("close");
}

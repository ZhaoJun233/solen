use super::{
    Arc, ArchivedPolicy, Error, MigrationMode, StorageOpenOptions, SystemClock,
    UnreadableSecretPolicy, fixture, fs, migrate_from_botagent, open, run, scalar,
};
use sea_orm::sqlx::Connection;

#[tokio::test]
async fn filtered_history_cannot_return_through_scoped_cache() {
    let (root, mut spec) = fixture(include_str!("../fixtures/legacy.sql")).await;
    let mut db = sea_orm::sqlx::SqliteConnection::connect_with(
        &sea_orm::sqlx::sqlite::SqliteConnectOptions::new().filename(&spec.source_db),
    )
    .await
    .expect("open synthetic source");
    sea_orm::sqlx::raw_sql(
        "INSERT INTO own_messages_scoped VALUES ('dm:10001','3','removed',6),
         ('private:10001','4','archive',6),('group:10001','3','unrelated',6);",
    )
    .execute(&mut db)
    .await
    .expect("cache");
    db.close().await.expect("close");
    spec.mode = MigrationMode::Apply;
    for (policy, blocked, archived) in [
        (ArchivedPolicy::ExcludeArchived, 2, 0),
        (ArchivedPolicy::IncludeArchived, 1, 1),
    ] {
        spec.output_dir = root.path().join(format!("out-{blocked}"));
        let report = migrate_from_botagent(
            &spec,
            policy,
            UnreadableSecretPolicy::FailClosed,
            Arc::new(SystemClock),
            StorageOpenOptions::default(),
        )
        .await
        .expect("convert");
        let store = open(&spec).await;
        assert_eq!(scalar(&store,"SELECT COUNT(*) FROM messages WHERE conversation_key='dm:10001' AND platform_msg_id IN ('3','4')").await, archived);
        assert_eq!(scalar(&store,"SELECT COUNT(*) FROM messages WHERE conversation_key='dm:10001' AND platform_msg_id='4' AND is_self=1").await, archived);
        assert_eq!(scalar(&store,"SELECT COUNT(*) FROM messages WHERE conversation_key='group:10001' AND platform_msg_id='3'").await, 1);
        assert_eq!(
            report.counters.get("blocked_scoped_own_messages"),
            Some(&blocked)
        );
        store.checkpoint_and_close().await.expect("close");
    }
}

#[tokio::test]
async fn all_memory_identity_representations_must_agree() {
    let (_root, mut spec) = fixture(r#"PRAGMA user_version=20;
    CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
    INSERT INTO meta VALUES('unified_memory_snapshot','{"Entries":[
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":{"PlatformId":"qq.official","NativeUserId":"10001"},"Source":{"Driver":{"PlatformId":"qq.private"},"Conversation":{"PlatformId":"qq.private","Kind":1,"NativeTargetId":"10001"}},"Fact":{"Category":5,"Value":"mixed"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":"10001","Source":{"Driver":{"PlatformId":"qq.official"},"ConversationKey":"dm:10001","Conversation":{"PlatformId":"qq.official","Kind":1,"NativeTargetId":"10001"}},"Fact":{"Category":5,"Value":"mixed"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":"10001","Source":{"Driver":{"PlatformId":"qq.official"},"Conversation":"dm:10001"},"Fact":{"Category":5,"Value":"mixed"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":{"NativeUserId":"10001","AccountScope":"b"},"Source":{"Driver":{"AccountScope":"a"},"ConversationKey":"dm:10001"},"Fact":{"Category":5,"Value":"mixed"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":"10001","Source":{"Driver":{"AccountScope":"b"},"Conversation":"v=1;platform=qq;account=a;kind=direct;target=10001;thread="},"Fact":{"Category":5,"Value":"mixed"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":"10001","Source":{"ConversationKey":"dm:10001","Conversation":"dm:10002"},"Fact":{"Category":5,"Value":"mixed"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":{"PlatformId":"qq.official","NativeUserId":"10001"},"Source":"official:private:10001","Fact":{"Category":5,"Value":"official"}},
      {"Confirmed":true,"AllowSourceLocal":true,"Subject":{"PlatformId":"qq.private","NativeUserId":"10001"},"Source":{"ConversationKey":"private:10001","Conversation":{"PlatformId":"qq.private","AccountScope":"a","Kind":1,"NativeTargetId":"10001"}},"Fact":{"Category":2,"Value":"valid"},"SharedTargets":[{"Driver":{"PlatformId":"qq.official"},"Conversation":"group:10001"},{"Conversation":"group:10002","Driver":{"AccountScope":"b"}},"group:10003"]}
    ],"Suppressions":[]}');"#).await;
    spec.mode = MigrationMode::Apply;
    let report = run(&spec).await.expect("filtered");
    let store = open(&spec).await;
    assert_eq!(scalar(&store, "SELECT COUNT(*) FROM memory_facts").await, 3);
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM memory_facts WHERE content='mixed' OR (content='official' AND scope_key NOT LIKE 'official:%')").await,0);
    assert_eq!(report.counters.get("invalid_memory_source"), Some(&6));
    store.checkpoint_and_close().await.expect("close");
}

#[cfg(feature = "reminders")]
#[tokio::test]
async fn job_origin_scope_and_delivery_cannot_cross_domains() {
    let (_root, mut spec) = fixture(r#"PRAGMA user_version=20;
    CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
    INSERT INTO meta VALUES('scheduler:jobs:v1','{"Jobs":[
      {"Enabled":true,"JobId":"one","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"official:group:10001","DeliveryTargetKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"two","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"dm:10001","OriginScopeKey":"OFFICIAL:dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"three","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"dm:10001","DeliveryTargetKey":"official:dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"four","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"workspace:owner","DeliveryTargetKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"valid","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"private:10001","DeliveryTargetKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"}
    ]}');"#).await;
    spec.mode = MigrationMode::Apply;
    let report = run(&spec).await.expect("filtered");
    let store = open(&spec).await;
    assert_eq!(
        scalar(&store, "SELECT COUNT(*) FROM scheduled_jobs").await,
        1
    );
    assert_eq!(
        scalar(
            &store,
            "SELECT COUNT(*) FROM scheduled_jobs WHERE id='valid' AND enabled=1"
        )
        .await,
        1
    );
    assert_eq!(report.counters.get("skipped_job_target"), Some(&4));
    store.checkpoint_and_close().await.expect("close");
}

#[cfg(feature = "reminders")]
#[tokio::test]
async fn timezone_is_preserved_for_repeat_runs_or_disabled() {
    let (_root, mut spec) = fixture(r#"PRAGMA user_version=20;
    CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
    INSERT INTO meta VALUES('scheduler:jobs:v1','{"Jobs":[
      {"Enabled":true,"JobId":"daily","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 9 * * *","TimezoneIana":"Asia/Shanghai","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"default","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 9 * * *","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"utc","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 9 * * *","TimezoneIana":"UTC","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"dst","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 9 * * *","TimezoneIana":"Europe/London","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"boundary","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 1 1 * *","TimezoneIana":"Asia/Shanghai","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"}
    ]}');"#).await;
    spec.mode = MigrationMode::Apply;
    let report = run(&spec).await.expect("convert");
    let store = open(&spec).await;
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=1 AND cron_expr='0 1 * * *' AND next_run_at % 86400 = 3600").await,2);
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=1 AND cron_expr='0 9 * * *' AND next_run_at % 86400 = 32400").await,1);
    assert_eq!(
        scalar(
            &store,
            "SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=0 AND id IN ('dst','boundary')"
        )
        .await,
        2
    );
    assert_eq!(
        report.counters.get("cron_timezone_review_disabled"),
        Some(&2)
    );
    store.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn opposite_feature_history_reopens_without_losing_jobs_or_core_rows() {
    let (_root, mut spec) = fixture(include_str!("../fixtures/legacy.sql")).await;
    spec.mode = MigrationMode::Apply;
    run(&spec).await.expect("initial import");
    let mut db = sea_orm::sqlx::SqliteConnection::connect_with(
        &sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
            .filename(spec.output_dir.join("data/solen.db")),
    )
    .await
    .expect("offline synthetic database");
    let opposite = if cfg!(feature = "reminders") {
        "DROP TABLE scheduled_jobs; DELETE FROM seaql_migrations WHERE version IN ('m20261215_000002_scheduled_jobs','m20261215_000003_scheduled_jobs_v2');"
    } else {
        "CREATE TABLE scheduled_jobs(id TEXT PRIMARY KEY); INSERT INTO scheduled_jobs VALUES('preserve');
         INSERT INTO seaql_migrations(version,applied_at) VALUES('m20261215_000002_scheduled_jobs',1),('m20261215_000003_scheduled_jobs_v2',1);"
    };
    sea_orm::sqlx::raw_sql(opposite)
        .execute(&mut db)
        .await
        .expect("opposite history");
    db.close().await.expect("offline");
    for _ in 0..2 {
        let store = open(&spec).await;
        assert_eq!(scalar(&store, "SELECT COUNT(*) FROM messages").await, 7);
        if cfg!(feature = "reminders") {
            assert_eq!(
                scalar(
                    &store,
                    "SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=1 AND next_run_at>0"
                )
                .await,
                0
            );
        } else {
            assert_eq!(
                scalar(
                    &store,
                    "SELECT COUNT(*) FROM scheduled_jobs WHERE id='preserve'"
                )
                .await,
                1
            );
        }
        store.checkpoint_and_close().await.expect("close");
    }
}

#[tokio::test]
async fn corrupt_library_opens_leave_no_snapshot_after_exit() {
    const CHILD: &str = "SOLEN_TEST_SNAPSHOT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let (_root, mut spec) = fixture("PRAGMA user_version=20;").await;
        spec.mode = MigrationMode::Apply;
        for len in [14, 8192, 8192, 8192, 8192, 8192] {
            fs::write(&spec.source_db, vec![65; len]).expect("corrupt");
            assert!(matches!(
                run(&spec).await,
                Err(Error::CorruptSourceDatabase)
            ));
            assert!(!spec.output_dir.exists());
        }
        return;
    }
    let dir = tempfile::tempdir().expect("private temp");
    let result = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "regressions::corrupt_library_opens_leave_no_snapshot_after_exit",
        ])
        .env(CHILD, "1")
        .env("TEMP", dir.path())
        .env("TMP", dir.path())
        .env("TMPDIR", dir.path())
        .output()
        .expect("child");
    assert!(
        result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed")
    );
    assert_eq!(dir.path().read_dir().expect("temp").count(), 0);
}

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
        "INSERT INTO messages VALUES
         ('dm:10001',71,'peer','removed',1,NULL,NULL,71,1,NULL,0),
         ('private:10001',71,'peer','removed',1,NULL,NULL,71,0,NULL,0),
         ('dm:10001',72,'self','archive',2,NULL,NULL,72,0,NULL,1),
         ('private:10001',72,'self','archive',2,NULL,NULL,72,0,NULL,0),
         ('private:10001',73,'peer','removed',3,NULL,NULL,73,1,NULL,0),
         ('dm:10001',73,'self','collision',4,NULL,NULL,73,0,NULL,0),
         ('official:dm:10001',71,'peer','control',1,NULL,NULL,71,0,NULL,0);
         INSERT INTO own_messages_scoped VALUES ('dm:10001','3','removed',6),
         ('private:10001',' +071 ','removed',1),('dm:10001','072','archive',2),
         ('private:10001','4','archive',6),('group:10001','3','unrelated',6);",
    )
    .execute(&mut db)
    .await
    .expect("cache");
    db.close().await.expect("close");
    spec.mode = MigrationMode::Apply;
    for (policy, blocked, archived) in [
        (ArchivedPolicy::ExcludeArchived, 4, 0),
        (ArchivedPolicy::IncludeArchived, 2, 1),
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
        assert_eq!(scalar(&store,"SELECT COUNT(*) FROM messages WHERE conversation_key='dm:10001' AND platform_msg_id IN ('71','72','73','072',' +071 ')").await,archived);
        assert_eq!(scalar(&store,"SELECT COUNT(*) FROM messages WHERE conversation_key='dm:10001' AND platform_msg_id='72' AND is_self=1").await,archived);
        assert_eq!(scalar(&store,"SELECT COUNT(*) FROM messages WHERE conversation_key='official:dm:10001' AND platform_msg_id='71' AND is_self=0").await,1);
        assert_eq!(
            report.counters.get("blocked_alias_messages"),
            Some(&(if archived == 0 { 3 } else { 2 }))
        );
        assert_eq!(
            report.counters.get("blocked_scoped_own_messages"),
            Some(&blocked)
        );
        store.checkpoint_and_close().await.expect("close");
    }
}

#[tokio::test]
async fn platform_wildcards_never_become_global_rules() {
    for db in [true, false] {
        let sql = if db {
            r#"PRAGMA user_version=20;
            CREATE TABLE settings(json TEXT,updated_unix INTEGER);
            INSERT INTO settings VALUES('{"MessageWhitelist":"*,all,ALL,10001","WhitelistPrivates":"*,all,ALL,10002","OfficialWhitelistGroups":"*,all,ALL,group_a","OfficialWhitelistPrivates":"*,all,ALL,user_a","FeishuWhitelist":"*,all,ALL,chat_a","FeishuWhitelistPrivates":"*,all,ALL,peer_a"}',1);"#
        } else {
            "PRAGMA user_version=20;"
        };
        let (root, mut spec) = fixture(sql).await;
        let env = root.path().join("rules.env");
        std::fs::write(&env, if db { "BOTAGENT_WHITELIST_GROUPS=10003\nBOTAGENT_OFFICIAL_WHITELIST_PRIVATES=user_b\n" } else {
            "BOTAGENT_WHITELIST=*,all,ALL,10001\nBOTAGENT_WHITELIST_PRIVATES=*,all,ALL,10002\nBOTAGENT_OFFICIAL_WHITELIST_GROUPS=*,all,ALL,group_a\nBOTAGENT_OFFICIAL_WHITELIST_PRIVATES=*,all,ALL,user_a\nBOTAGENT_FEISHU_WHITELIST_GROUPS=*,all,ALL,chat_a\nBOTAGENT_FEISHU_WHITELIST_PRIVATES=*,all,ALL,peer_a\n"
        }).expect("environment");
        spec.source_env = Some(env);
        spec.mode = MigrationMode::Apply;
        let report = run(&spec).await.expect("apply");
        for code in [
            "private_wildcard_whitelist_not_migrated",
            "official_wildcard_whitelist_not_migrated",
            "feishu_wildcard_whitelist_not_migrated",
        ] {
            assert_eq!(report.counters.get(code), Some(&6), "{code}");
            assert!(
                report
                    .warnings
                    .iter()
                    .any(|w| w.code == code && w.detail == 6)
            );
        }
        let store = open(&spec).await;
        assert_eq!(scalar(&store, "SELECT count(*) FROM access_rules").await, 6);
        assert_eq!(scalar(&store,"SELECT count(*) FROM access_rules WHERE scope_key IN ('group:10001','dm:10002','official:group:group_a','official:dm:user_a','feishu:group:chat_a','feishu:dm:peer_a') AND principal_id='*' AND role='member'").await,6);
        store.checkpoint_and_close().await.expect("close");
    }
}

#[tokio::test]
async fn official_grants_require_unique_app_and_kind_and_drop_privileges() {
    let (_root,mut spec) = fixture(r#"PRAGMA user_version=20;
        CREATE TABLE settings(json TEXT,updated_unix INTEGER);
        INSERT INTO settings VALUES('{"OfficialAppId":"10001","OfficialWhitelistGroups":"11,12,13,14,15,16,17","OfficialWhitelistPrivates":"17"}',1);
        CREATE TABLE official_aliases(alias INTEGER,app_id TEXT,kind TEXT,openid TEXT);
        INSERT INTO official_aliases VALUES(11,'10001','group','group_a'),(12,'10002','group','wrong_app'),(13,'10001','group','one'),(13,'10001','group','two'),(14,'10001','group','*'),(15,'10001','group','10001'),(17,'10001','dm','user_a');
        CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
        INSERT INTO meta VALUES('configuration_access_roles','{"version":1,"entries":[
            {"key":{"platformId":"qq.official","scopeConversationKey":"OffiCIAL:group:11","nativeUserId":"member_a"},"role":4},
            {"key":{"scopeConversationKey":"official:private:17","nativeUserId":"17"},"role":3},
            {"key":{"scopeConversationKey":"official:group:11","nativeUserId":"17"},"role":4},
            {"key":{"scopeConversationKey":"official:group:11","accountScope":"10002","nativeUserId":"other"},"role":4}
        ]}');"#).await;
    spec.mode = MigrationMode::Apply;
    let report = run(&spec).await.expect("apply");
    assert_eq!(
        report.counters.get("official_alias_unmapped_skipped"),
        Some(&8)
    );
    assert_eq!(
        report.counters.get("official_role_demoted_to_member"),
        Some(&2)
    );
    let store = open(&spec).await;
    assert_eq!(scalar(&store, "SELECT count(*) FROM access_rules").await, 4);
    assert_eq!(scalar(&store,"SELECT count(*) FROM access_rules WHERE role='member' AND ((scope_key='official:group:group_a' AND principal_id IN ('*','member_a')) OR (scope_key='official:dm:user_a' AND principal_id IN ('*','user_a')))").await,4);
    store.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn official_aliases_without_a_verified_source_are_skipped() {
    let (root, mut spec) = fixture("PRAGMA user_version=20;").await;
    let env = root.path().join("aliases.env");
    std::fs::write(&env,"BOTAGENT_OFFICIAL_APP_ID=10001\nBOTAGENT_OFFICIAL_WHITELIST_GROUPS=10001\nBOTAGENT_OFFICIAL_WHITELIST_PRIVATES=10002\n").expect("env");
    spec.source_env = Some(env);
    spec.mode = MigrationMode::Apply;
    let report = run(&spec).await.expect("apply");
    assert_eq!(
        report.counters.get("official_alias_unmapped_skipped"),
        Some(&2)
    );
    let store = open(&spec).await;
    assert_eq!(scalar(&store, "SELECT count(*) FROM access_rules").await, 0);
    store.checkpoint_and_close().await.expect("close");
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
    assert_eq!(scalar(&store, "SELECT COUNT(*) FROM memory_facts").await, 2);
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM memory_facts WHERE content IN ('mixed','official') OR scope_key LIKE 'official:%'").await,0);
    assert_eq!(
        report.counters.get("official_memory_fact_skipped"),
        Some(&1)
    );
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
      {"Enabled":true,"JobId":"monday","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"30 1 * * 1","TimezoneIana":"Asia/Shanghai","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"sunday","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 0 * * 7","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
      {"Enabled":true,"JobId":"mixed","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"0 2,9 * * 1","ScopeKey":"dm:10001","PayloadJson":"{\"text\":\"sample\"}"},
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
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=1 AND id='monday' AND cron_expr='30 17 * * 0' AND strftime('%w %H:%M',next_run_at,'unixepoch')='0 17:30'").await,1);
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=1 AND id='sunday' AND cron_expr='0 16 * * 6'").await,1);
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM scheduled_jobs WHERE enabled=0 AND id='mixed' AND cron_expr='0 2,9 * * 1'").await,1);
    assert_eq!(
        report.counters.get("cron_timezone_review_disabled"),
        Some(&3)
    );
    assert_eq!(
        report.counters.get("cron_timezone_converted_notice"),
        Some(&4)
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "cron_timezone_review_disabled" && w.detail == 3)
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

#[tokio::test]
async fn ambiguous_memory_entries_and_suppressions_reject_publication() {
    for (bucket, fields) in [
        (
            "Entries",
            r#""Source":"dm:10001","source":"official:dm:10001","Subject":"10001""#,
        ),
        (
            "Entries",
            r#""Source":"official:dm:10001","Source":"dm:10001","Subject":"10001""#,
        ),
        (
            "Entries",
            r#""Source":"dm:10001","Subject":{"PlatformId":"qq.private","NativeUserId":"10001"},"subject":{"PlatformId":"qq.official","NativeUserId":"10001"}"#,
        ),
        (
            "Entries",
            r#""Source":{"ConversationKey":"dm:10001","Driver":{"PlatformId":"qq.official","PlatformId":"qq.private"}},"Subject":"10001""#,
        ),
        (
            "Suppressions",
            r#""Subject":"10001","Source":"official:dm:10001","Source":"dm:10001""#,
        ),
    ] {
        let other = if bucket == "Entries" {
            "Suppressions"
        } else {
            "Entries"
        };
        let json = format!(
            r#"{{"SchemaVersion":1,"Revision":1,"State":{{"Revision":1,"{other}":[],"{bucket}":[{{{fields},"Confirmed":true,"AllowSourceLocal":true,"Fact":{{"Category":5,"Value":"sample"}}}}]}}}}"#
        );
        let (_root, mut spec) =
            fixture("PRAGMA user_version=20; CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);")
                .await;
        let mut db = sea_orm::sqlx::SqliteConnection::connect_with(
            &sea_orm::sqlx::sqlite::SqliteConnectOptions::new().filename(&spec.source_db),
        )
        .await
        .expect("fixture");
        sea_orm::sqlx::query("INSERT INTO meta VALUES (?,?)")
            .bind("unified_memory_snapshot")
            .bind(json)
            .execute(&mut db)
            .await
            .expect("insert");
        db.close().await.expect("close");
        spec.mode = MigrationMode::Apply;
        assert!(matches!(
            run(&spec).await,
            Err(Error::CorruptMetaPayload {
                key: "unified_memory_snapshot"
            })
        ));
        assert!(!spec.output_dir.exists());
    }
}

#[cfg(feature = "reminders")]
#[tokio::test]
async fn duplicate_job_identity_is_not_last_key_wins() {
    for key in ["ScopeKey", "scopeKey", r"\u0053copeKey"] {
        let json = format!(
            r#"{{"Jobs":[{{"Enabled":true,"JobId":"one","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"official:dm:10001","{key}":"dm:10001","PayloadJson":"{{\"text\":\"sample\"}}"}}]}}"#
        );
        let (_root, mut spec) =
            fixture("PRAGMA user_version=20; CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);")
                .await;
        let mut db = sea_orm::sqlx::SqliteConnection::connect_with(
            &sea_orm::sqlx::sqlite::SqliteConnectOptions::new().filename(&spec.source_db),
        )
        .await
        .expect("fixture");
        sea_orm::sqlx::query("INSERT INTO meta VALUES (?,?)")
            .bind("scheduler:jobs:v1")
            .bind(json)
            .execute(&mut db)
            .await
            .expect("insert");
        db.close().await.expect("close");
        spec.mode = MigrationMode::Apply;
        assert!(matches!(
            run(&spec).await,
            Err(Error::CorruptMetaPayload {
                key: "scheduler:jobs:v1"
            })
        ));
        assert!(!spec.output_dir.exists());
    }
}

#[tokio::test]
async fn pacing_requires_matching_driver_conversation_and_known_account_instance() {
    let (_root,mut spec)=fixture(r#"PRAGMA user_version=20; CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
    CREATE TABLE conversations(id TEXT,source_key TEXT,name TEXT,last_time_unix INTEGER,updated_unix INTEGER);
    INSERT INTO conversations VALUES ('a','private:10001','a',1,1),('b','official:private:10001','b',1,1),('c','v=1;platform=qq;kind=direct;target=10002;account=a;instance=x','c',1,1),('d','group:10001','d',1,1);
    INSERT INTO meta VALUES('configuration_conversation_profiles','{"version":1,"entries":[
    {"key":{"driver":{"platformId":"qq.official","accountScope":"a","instanceId":"x"},"conversationKey":"dm:10001"},"pacing":{"groupContinuationWaitSeconds":2,"proactiveEnabled":1}},
    {"key":{"driver":{"platformId":"qq.private","accountScope":"a","instanceId":"x"},"conversationKey":"official:private:10001"},"pacing":{"groupContinuationWaitSeconds":3,"proactiveEnabled":1}},
    {"key":{"driver":{"platformId":"qq.private","accountScope":"b"},"conversationKey":"dm:10002"},"pacing":{"groupContinuationWaitSeconds":3}},
    {"key":{"driver":{"platformId":"qq.private","instanceId":"y"},"conversationKey":"dm:10002"},"pacing":{"groupContinuationWaitSeconds":3}},
    {"key":{"driver":{"platformId":"qq.private","instanceId":"x"},"conversationKey":"group:10001"},"pacing":{"groupContinuationWaitSeconds":2}}
    ]}');"#).await;
    spec.mode = MigrationMode::Apply;
    let report = run(&spec).await.expect("profiles");
    let store = open(&spec).await;
    assert_eq!(
        scalar(
            &store,
            "SELECT COUNT(*) FROM conversations WHERE pacing_json IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(scalar(&store,"SELECT COUNT(*) FROM conversations WHERE conversation_key='group:10001' AND pacing_json LIKE '%2000%'").await,1);
    assert_eq!(
        report.counters.get("invalid_conversation_profile_identity"),
        Some(&2)
    );
    assert_eq!(
        report.counters.get("orphan_conversation_profile_skipped"),
        Some(&2)
    );
    store.checkpoint_and_close().await.expect("close");
}

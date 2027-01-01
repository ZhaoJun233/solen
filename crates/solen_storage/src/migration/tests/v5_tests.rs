use std::path::Path;
use std::sync::Arc;

use aster_forge_utils::time::SystemClock;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::channel::{ChannelKind, ConversationKey};
use solen_core::config::StorageConfig;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    AccessRule, AccessRuleRepo, ConversationRepo, MuteState, StoredMessage, SuppressedCommitGuard,
    TurnWrite,
};
use tempfile::TempDir;

use super::{
    ASSISTANT_IDS_MIGRATION, CURRENT_SCHEMA_VERSION, execute, open_storage, scalar_i64,
    scalar_text, table_columns, test_master_key,
};
use crate::secrets::MasterKeySource;
use crate::store::{SolenStorage, StorageError, StorageOpenOptions};

async fn seed_v4_history(data_dir: &Path, applied: &[&str]) {
    let storage = open_storage(data_dir).await;
    execute(&storage, "DROP TABLE assistant_message_ids").await;
    if !applied.contains(&"m20261215_000002_scheduled_jobs") && cfg!(feature = "reminders") {
        execute(&storage, "DROP TABLE scheduled_jobs").await;
    }
    if applied.contains(&"m20261215_000002_scheduled_jobs") && !cfg!(feature = "reminders") {
        execute(
            &storage,
            "CREATE TABLE IF NOT EXISTS scheduled_jobs (id TEXT PRIMARY KEY)",
        )
        .await;
        execute(
            &storage,
            "INSERT INTO scheduled_jobs (id) VALUES ('keep-job')",
        )
        .await;
    }
    execute(&storage, "DELETE FROM seaql_migrations").await;
    for (idx, version) in applied.iter().enumerate() {
        let ts = i64::try_from(idx.saturating_add(1)).expect("ts");
        storage
            .writer()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO seaql_migrations (version, applied_at) VALUES (?, ?)",
                vec![(*version).into(), ts.into()],
            ))
            .await
            .expect("seed history");
    }
    execute(
        &storage,
        "UPDATE meta SET value = '4' WHERE key = 'schema_version'",
    )
    .await;
    storage.checkpoint_and_close().await.expect("close v4");
}

async fn assert_v5_upgrade_and_v6_refusal(data_dir: &Path, label: &str) {
    for _reopen in 0..2 {
        let upgraded = open_storage(data_dir).await;
        assert_eq!(
            scalar_text(
                &upgraded,
                "SELECT value FROM meta WHERE key = 'schema_version'"
            )
            .await,
            "5",
            "{label}"
        );
        assert_eq!(
            table_columns(&upgraded, "assistant_message_ids").await,
            vec!["conversation_key", "platform_msg_id", "message_id"],
            "{label}"
        );
        assert_eq!(
            scalar_i64(
                &upgraded,
                "SELECT COUNT(*) FROM seaql_migrations \
                 WHERE version = 'm20261230_000006_assistant_message_ids'"
            )
            .await,
            1,
            "{label}"
        );
        assert_eq!(
            ASSISTANT_IDS_MIGRATION,
            "m20261230_000006_assistant_message_ids"
        );
        upgraded.checkpoint_and_close().await.expect("close v5");
    }

    let storage = open_storage(data_dir).await;
    execute(
        &storage,
        "UPDATE meta SET value = '6' WHERE key = 'schema_version'",
    )
    .await;
    storage.checkpoint_and_close().await.expect("close v6");

    let reopened = SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: data_dir.to_path_buf(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        },
    )
    .await;
    assert!(matches!(
        reopened,
        Err(StorageError::SchemaVersionTooNew {
            found: 6,
            supported,
        }) if supported == CURRENT_SCHEMA_VERSION
    ));
}

#[tokio::test]
async fn v5_upgrades_all_three_v4_histories_reopens_and_rejects_v6() {
    let histories: [(&str, &[&str]); 3] = [
        (
            "core_only_1_4_5",
            &[
                "m20261215_000001_init_core_tables",
                "m20261215_000004_conversation_pacing_json",
                "m20261221_000005_token_budget_attempts",
            ],
        ),
        (
            "original_full_1_2_3_4_5",
            &[
                "m20261215_000001_init_core_tables",
                "m20261215_000002_scheduled_jobs",
                "m20261215_000003_scheduled_jobs_v2",
                "m20261215_000004_conversation_pacing_json",
                "m20261221_000005_token_budget_attempts",
            ],
        ),
        (
            "core_then_reminders_1_4_5_2_3",
            &[
                "m20261215_000001_init_core_tables",
                "m20261215_000004_conversation_pacing_json",
                "m20261221_000005_token_budget_attempts",
                "m20261215_000002_scheduled_jobs",
                "m20261215_000003_scheduled_jobs_v2",
            ],
        ),
    ];
    for (label, applied) in histories {
        let root = TempDir::new().expect("tempdir");
        let data_dir = root.path().join(label);
        seed_v4_history(&data_dir, applied).await;
        assert_v5_upgrade_and_v6_refusal(&data_dir, label).await;
    }
}

fn make_stored_msg(
    conv: &ConversationKey,
    pid: Option<&str>,
    role: &str,
    sender_id: &str,
    text: &str,
    created_unix: i64,
) -> StoredMessage {
    StoredMessage {
        id: 0,
        conversation_key: conv.clone(),
        platform_msg_id: pid.map(str::to_owned),
        sender_id: sender_id.to_owned(),
        sender_name: sender_id.to_owned(),
        role: role.to_owned(),
        content: text.to_owned(),
        is_self: role == "assistant",
        created_unix,
    }
}

async fn commit_secondary_turn(
    storage: &SolenStorage,
    key: &ConversationKey,
    now: i64,
    messages: Vec<StoredMessage>,
    extra_ids: Vec<String>,
) {
    storage
        .commit_turn(TurnWrite {
            key,
            channel: ChannelKind::QqPrivate,
            title: "g1".to_owned(),
            now,
            messages,
            extra_self_platform_msg_ids: extra_ids,
            suppressed_guard: None,
        })
        .await
        .expect("commit secondary turn");
}

async fn assert_secondary_aliases(
    storage: &SolenStorage,
    key: &ConversationKey,
    other_key: &ConversationKey,
) {
    for id in ["a-1", "a-2"] {
        assert!(
            storage
                .is_self_platform_message(key, id)
                .await
                .expect("alias")
        );
    }
    assert!(
        storage
            .has_platform_message(key, "a-2")
            .await
            .expect("replay")
    );
    assert!(
        !storage
            .is_self_platform_message(key, "u-first")
            .await
            .expect("u-first")
    );
    assert!(
        !storage
            .is_self_platform_message(other_key, "a-2")
            .await
            .expect("other")
    );
}

async fn commit_noid_and_conflict_aliases(storage: &SolenStorage, key: &ConversationKey) {
    // Primary None + secondary ID, plus conflicting secondary ID reuse skipped cleanly.
    commit_secondary_turn(
        storage,
        key,
        1_001,
        vec![make_stored_msg(
            key,
            None,
            "assistant",
            "solen",
            "noid",
            1_001,
        )],
        vec!["a-noid-2".into()],
    )
    .await;
    assert!(
        storage
            .is_self_platform_message(key, "a-noid-2")
            .await
            .expect("noid")
    );
    commit_secondary_turn(
        storage,
        key,
        1_002,
        vec![make_stored_msg(
            key,
            Some("a-3"),
            "assistant",
            "solen",
            "r3",
            1_002,
        )],
        vec!["a-2".into()],
    )
    .await;
    assert_eq!(
        storage
            .recent_messages(key, 10)
            .await
            .expect("recent")
            .len(),
        4
    );
}

#[tokio::test]
async fn assistant_secondary_ids_persist_protect_conflicts_cover_replay_and_cascade() {
    let root = TempDir::new().expect("tempdir");
    let data_dir = root.path().join("secondary-ids");
    let key = ConversationKey::parse("group:10001").expect("key");
    let other_key = ConversationKey::parse("group:10002").expect("other key");
    {
        let storage = open_storage(&data_dir).await;
        // User primary ID written first ("u-first") must never be elevated by assistant secondary ID.
        commit_secondary_turn(
            &storage,
            &key,
            1_000,
            vec![
                make_stored_msg(&key, Some("u-first"), "user", "u1", "hello", 1_000),
                make_stored_msg(&key, Some("a-1"), "assistant", "solen", "b1\n\nb2", 1_000),
            ],
            vec![
                "a-1".into(),
                "a-2".into(),
                "a-2".into(),
                "u-first".into(),
                "   ".into(),
            ],
        )
        .await;
        assert_secondary_aliases(&storage, &key, &other_key).await;
        commit_noid_and_conflict_aliases(&storage, &key).await;
        storage.checkpoint_and_close().await.expect("close");
    }

    let reopened = open_storage(&data_dir).await;
    assert!(
        reopened
            .is_self_platform_message(&key, "a-2")
            .await
            .expect("persisted")
    );
    assert!(
        reopened
            .has_platform_message(&key, "a-2")
            .await
            .expect("persisted replay")
    );
    execute(
        &reopened,
        "DELETE FROM messages WHERE platform_msg_id = 'a-1'",
    )
    .await;
    assert!(
        !reopened
            .is_self_platform_message(&key, "a-2")
            .await
            .expect("cascaded")
    );
    assert!(
        !reopened
            .has_platform_message(&key, "a-2")
            .await
            .expect("cascaded replay")
    );
    reopened.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn secondary_then_user_primary() {
    let root = TempDir::new().unwrap();
    let storage = open_storage(root.path()).await;
    let key = ConversationKey::parse("group:10001").unwrap();
    commit_secondary_turn(
        &storage,
        &key,
        1,
        vec![make_stored_msg(
            &key,
            Some("primary"),
            "assistant",
            "solen",
            "reply",
            1,
        )],
        vec!["alias".into()],
    )
    .await;
    assert!(
        storage
            .is_self_platform_message(&key, "alias")
            .await
            .unwrap()
    );
    storage
        .append_message(&make_stored_msg(
            &key,
            Some("alias"),
            "user",
            "user-a",
            "text",
            2,
        ))
        .await
        .unwrap();
    assert!(
        !storage
            .is_self_platform_message(&key, "alias")
            .await
            .unwrap()
    );
    assert!(storage.has_platform_message(&key, "alias").await.unwrap());
    storage.checkpoint_and_close().await.unwrap();
}

#[tokio::test]
async fn guarded_retry_rechecks_revocation_and_mute_after_rollback() {
    for mute in [false, true] {
        let root = TempDir::new().unwrap();
        let storage = open_storage(root.path()).await;
        let key = ConversationKey::parse("group:10001").unwrap();
        seed_member_rule(&storage, &key, "user-a", PrincipalRole::Member).await;
        commit_secondary_turn(
            &storage,
            &key,
            1,
            vec![make_stored_msg(
                &key,
                Some("base"),
                "user",
                "user-a",
                "base",
                1,
            )],
            vec![],
        )
        .await;
        let rev = storage.conversation_revision(&key).await.unwrap();
        let rolled_back = Arc::new(tokio::sync::Notify::new());
        {
            let write = storage.commit_turn(TurnWrite {
                key: &key,
                channel: ChannelKind::QqPrivate,
                title: "group".into(),
                now: 2,
                messages: vec![make_stored_msg(
                    &key,
                    Some("silent"),
                    "user",
                    "user-a",
                    "text",
                    2,
                )],
                extra_self_platform_msg_ids: vec![],
                suppressed_guard: Some(SuppressedCommitGuard {
                    principals: vec!["user-a".into()],
                }),
            });
            let mut pending = std::pin::pin!(
                crate::store::RETRY_GUARDED_WRITE
                    .scope((std::cell::Cell::new(true), rolled_back.clone()), write)
            );
            tokio::select! {
                () = rolled_back.notified() => (),
                result = &mut pending => panic!("no retry: {result:?}"),
            }
            // Keep the retry future unpolled while changing policy on the real writer.
            assert_storage_snapshot(&storage, &key, 1, rev, 1).await;
            if mute {
                storage.set_muted(&key, MuteState::Muted).await.unwrap();
            } else {
                seed_member_rule(&storage, &key, "user-a", PrincipalRole::Blocked).await;
            }
            let after = storage.conversation_revision(&key).await.unwrap();
            pending.await.unwrap();
            assert_storage_snapshot(&storage, &key, 1, after, 1).await;
        }
        storage.checkpoint_and_close().await.unwrap();
    }
}

async fn seed_member_rule(
    storage: &SolenStorage,
    key: &ConversationKey,
    user: &str,
    role: PrincipalRole,
) {
    storage
        .upsert_rule(&AccessRule {
            scope_key: key.as_str().to_owned(),
            principal_id: user.to_owned(),
            role,
            direct_allowlisted: false,
            allowed_tools: Vec::new(),
            updated_unix: 1,
        })
        .await
        .expect("seed rule");
}

async fn assert_storage_snapshot(
    storage: &SolenStorage,
    key: &ConversationKey,
    expected_rows: usize,
    expected_rev: Option<u64>,
    expected_active: i64,
) {
    assert_eq!(
        storage.recent_messages(key, 10).await.expect("msgs").len(),
        expected_rows
    );
    assert_eq!(
        storage.conversation_revision(key).await.expect("rev"),
        expected_rev
    );
    assert_eq!(
        storage
            .get(key)
            .await
            .expect("get")
            .expect("conv")
            .last_active_unix,
        expected_active
    );
}

#[tokio::test]
async fn suppressed_commit_guard_enforces_unmuted_and_all_principals_in_sqlite_txn() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root.path().join("suppressed-guard")).await;
    let key = ConversationKey::parse("group:10055").expect("key");
    for user in ["user-a", "user-b"] {
        seed_member_rule(&storage, &key, user, PrincipalRole::Member).await;
    }
    let commit_guarded = |pid: &str, text: &str, ts: i64, principals: Vec<String>| TurnWrite {
        key: &key,
        channel: ChannelKind::QqPrivate,
        title: "g55".to_owned(),
        now: ts,
        messages: vec![make_stored_msg(&key, Some(pid), "user", "user-a", text, ts)],
        extra_self_platform_msg_ids: Vec::new(),
        suppressed_guard: Some(SuppressedCommitGuard { principals }),
    };

    // Positive: A + B both authorized and unmuted -> writes A's text row.
    storage
        .commit_turn(commit_guarded(
            "m1",
            "ambient",
            2_000,
            vec!["user-a".into(), "user-b".into()],
        ))
        .await
        .expect("positive suppressed commit");
    let rev_after_ok = storage.conversation_revision(&key).await.expect("rev");
    let active_after_ok = storage
        .get(&key)
        .await
        .expect("get")
        .expect("conv")
        .last_active_unix;
    assert_storage_snapshot(&storage, &key, 1, rev_after_ok, active_after_ok).await;

    // Mixed batch negative: B is blocked while A is still allowed -> entire batch skipped.
    seed_member_rule(&storage, &key, "user-b", PrincipalRole::Blocked).await;
    storage
        .commit_turn(commit_guarded(
            "m2",
            "blocked",
            3_000,
            vec!["user-a".into(), "user-b".into()],
        ))
        .await
        .expect("blocked B skipped");
    assert_storage_snapshot(&storage, &key, 1, rev_after_ok, active_after_ok).await;

    // Muted conversation skips without extra revision or activity bump.
    storage
        .set_muted(&key, MuteState::Muted)
        .await
        .expect("mute");
    let rev_after_mute = storage.conversation_revision(&key).await.expect("rev");
    storage
        .commit_turn(commit_guarded("m3", "muted", 4_000, vec!["user-a".into()]))
        .await
        .expect("muted skipped");
    assert_storage_snapshot(&storage, &key, 1, rev_after_mute, active_after_ok).await;
    storage.checkpoint_and_close().await.expect("close");
}

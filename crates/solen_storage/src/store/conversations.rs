use std::collections::BTreeSet;

use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{
    Attempt, with_transaction_effects_retrying, with_transaction_retrying,
};
use aster_forge_db::{DatabaseErrorKind, DbError};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::channel::ConversationKey;
use solen_core::error::SolenError;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{
    BoxFuture, ConversationListQuery, ConversationPage, ConversationPatch, ConversationRecord,
    ConversationRepo, StoredMessage, SuppressedCommitGuard,
};
use solen_core::redaction::redact_text_shape;

use super::access::resolve_access_on_conn;
use super::admin::{self, decode_conversation};
use super::revisions::{
    PolicyCommitChange, PolicyCommitEffects, PolicyMutationError, PolicyRevisionState,
    PolicyRevisionTarget,
};
use super::{SolenStorage, driver_db_err, map_db_err, map_sea_err, opt_str_value};

#[cfg(test)]
#[tokio::test]
async fn failed_assistant_insert_rolls_back_activity_and_input() {
    use solen_core::channel::ChannelKind;
    use solen_core::ports::TurnWrite;
    let root = tempfile::tempdir().unwrap();
    let storage = SolenStorage::open_with_options(
        &solen_core::config::StorageConfig {
            data_dir: root.path().to_path_buf(),
        },
        std::sync::Arc::new(aster_forge_utils::time::SystemClock),
        crate::StorageOpenOptions::default(),
    )
    .await
    .unwrap();
    let fail_reply = "CREATE TRIGGER fail_reply BEFORE INSERT ON messages \
                      WHEN NEW.role = 'assistant' BEGIN SELECT RAISE(ABORT, 'fixture'); END";
    storage
        .handles
        .writer()
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            fail_reply.to_owned(),
        ))
        .await
        .unwrap();
    let key = ConversationKey::parse("local:cli").unwrap();
    let row = |role: &str| StoredMessage {
        id: 0,
        conversation_key: key.clone(),
        platform_msg_id: None,
        sender_id: "fixture".into(),
        sender_name: "fixture".into(),
        role: role.into(),
        content: "fixture".into(),
        is_self: role == "assistant",
        created_unix: 1,
    };
    let turn = || TurnWrite {
        key: &key,
        channel: ChannelKind::Local,
        title: "fixture".into(),
        now: 1,
        messages: vec![row("user"), row("assistant")],
        extra_self_platform_msg_ids: Vec::new(),
        suppressed_guard: None,
    };
    assert!(storage.commit_turn(turn()).await.is_err());
    assert!(storage.get(&key).await.unwrap().is_none());
    assert!(storage.recent_messages(&key, 2).await.unwrap().is_empty());
    storage
        .handles
        .writer()
        .execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "DROP TRIGGER fail_reply".to_owned(),
        ))
        .await
        .unwrap();
    storage.commit_turn(turn()).await.unwrap();
    assert_eq!(storage.recent_messages(&key, 2).await.unwrap().len(), 2);
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static RETRY_GUARDED_WRITE: (std::cell::Cell<bool>, std::sync::Arc<tokio::sync::Notify>);
}

impl ConversationRepo for SolenStorage {
    fn list_conversations<'a>(
        &'a self,
        query: &'a ConversationListQuery,
    ) -> BoxFuture<'a, Result<ConversationPage, SolenError>> {
        Box::pin(admin::page(self, query))
    }
    fn patch_conversation<'a>(
        &'a self,
        key: &'a ConversationKey,
        patch: &'a ConversationPatch,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        Box::pin(admin::patch(self, key, patch))
    }
    fn get<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT conversation_key, channel_kind, title_masked, persona_id, \
                     model_override, pacing_json, muted, last_active_unix \
                     FROM conversations WHERE conversation_key = ?",
                    vec![key.as_str().into()],
                ))
                .await
                .map_err(map_sea_err)?;
            self.reconcile_conversation_read(key.as_str());
            row.as_ref().map(decode_conversation).transpose()
        })
    }

    fn upsert<'a>(
        &'a self,
        record: &'a ConversationRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if !record
                .conversation_key
                .matches_channel_trust_domain(record.channel_kind)
            {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "conversation_key_trust_domain_mismatch",
                });
            }
            let record = record.clone();
            let target_key = record.conversation_key.as_str().to_owned();
            let effects_storage = self.clone();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(
                        effects_storage.clone(),
                        PolicyRevisionTarget::Conversation(target_key.clone()),
                    )
                },
                move |Attempt { txn, effects, .. }| {
                    let record = record.clone();
                    Box::pin(async move {
                        let muted_int: i64 = i64::from(record.muted);
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO conversations \
                             (conversation_key, channel_kind, title_masked, persona_id, model_override, pacing_json, muted, last_active_unix) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(conversation_key) DO UPDATE SET \
                                channel_kind = excluded.channel_kind, \
                                title_masked = excluded.title_masked, \
                                persona_id = excluded.persona_id, \
                                model_override = excluded.model_override, \
                                pacing_json = excluded.pacing_json, \
                                muted = excluded.muted, \
                                last_active_unix = excluded.last_active_unix",
                            vec![
                                record.conversation_key.as_str().into(),
                                record.channel_kind.as_str().into(),
                                record.title_masked.into(),
                                opt_str_value(record.persona_id),
                                opt_str_value(record.model_override),
                                opt_str_value(record.pacing_json),
                                muted_int.into(),
                                record.last_active_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn set_muted<'a>(
        &'a self,
        key: &'a ConversationKey,
        state: solen_core::ports::MuteState,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let target_key = key.as_str().to_owned();
            let effects_storage = self.clone();
            let muted_int = i64::from(state == solen_core::ports::MuteState::Muted);
            let query_key = key.as_str().to_owned();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(
                        effects_storage.clone(),
                        PolicyRevisionTarget::Conversation(target_key.clone()),
                    )
                },
                move |Attempt { txn, effects, .. }| {
                    let query_key = query_key.clone();
                    Box::pin(async move {
                        let rows = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "UPDATE conversations SET muted = ? WHERE conversation_key = ?",
                                vec![muted_int.into(), query_key.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        if rows.rows_affected() == 0 {
                            return Err(PolicyMutationError::Solen(SolenError::Permanent {
                                component: "storage",
                                detail: "conversation not found".to_owned(),
                            }));
                        }
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn commit_turn<'a>(
        &'a self,
        turn: solen_core::ports::TurnWrite<'a>,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let solen_core::ports::TurnWrite {
                key,
                channel,
                title,
                now,
                messages,
                extra_self_platform_msg_ids,
                suppressed_guard,
            } = turn;
            if !key.matches_channel_trust_domain(channel)
                || messages.iter().any(|row| &row.conversation_key != key)
            {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "conversation_key_trust_domain_mismatch",
                });
            }
            let conv_key = key.clone();
            let target_key = key.as_str().to_owned();
            let query_key = key.as_str().to_owned();
            let effects_storage = self.clone();
            let query_title = title.clone();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(
                        effects_storage.clone(),
                        PolicyRevisionTarget::Conversation(target_key.clone()),
                    )
                },
                move |Attempt { txn, effects, .. }| {
                    let conv_key = conv_key.clone();
                    let query_key = query_key.clone();
                    let query_title = query_title.clone();
                    let messages = messages.clone();
                    let extra_ids = extra_self_platform_msg_ids.clone();
                    let guard = suppressed_guard.clone();
                    Box::pin(async move {
                        if let Some(ref commit_guard) = guard
                            && !verify_suppressed_commit_guard(txn, &conv_key, commit_guard).await?
                        {
                            effects.complete_attempt(PolicyCommitChange::Unchanged);
                            return Ok::<(), PolicyMutationError>(());
                        }
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO conversations (conversation_key, channel_kind, title_masked, muted, last_active_unix) VALUES (?, ?, ?, 0, ?) \
                             ON CONFLICT(conversation_key) DO UPDATE SET last_active_unix = excluded.last_active_unix",
                            vec![
                                query_key.clone().into(),
                                channel.as_str().into(),
                                query_title.into(),
                                now.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        let mut assistant_row: Option<(i64, Option<String>)> = None;
                        for message in messages {
                            let is_self = message.is_self;
                            let primary_platform_id = message.platform_msg_id.clone();
                            let row_id = insert_message(txn, message).await?;
                            if is_self {
                                assistant_row = Some((row_id, primary_platform_id));
                            }
                        }
                        if !extra_ids.is_empty()
                            && let Some((assistant_msg_id, primary_platform_id)) = assistant_row
                        {
                            insert_extra_assistant_ids(
                                txn,
                                &query_key,
                                assistant_msg_id,
                                primary_platform_id.as_deref(),
                                &extra_ids,
                            )
                            .await?;
                        }
                        #[cfg(test)]
                        if guard.is_some() && RETRY_GUARDED_WRITE.try_with(|(first, _)| first.replace(false)).unwrap_or(false) {
                            return Err(PolicyMutationError::Solen(SolenError::Transient {component:"storage",detail:"retry guarded write".into()}));
                        }
                        effects.complete_attempt(PolicyCommitChange::Changed);
                        Ok::<(), PolicyMutationError>(())
                    })
                },
                |error: &PolicyMutationError| {
                    #[cfg(test)]
                    RETRY_GUARDED_WRITE.try_with(|(_, rolled_back)| rolled_back.notify_one()).unwrap_or_default();
                    error.is_retryable()
                },
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }

    fn has_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            self.handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT 1 FROM messages WHERE conversation_key = ? AND platform_msg_id = ? \
                     UNION ALL \
                     SELECT 1 FROM assistant_message_ids WHERE conversation_key = ? AND platform_msg_id = ? \
                     LIMIT 1",
                    vec![
                        key.as_str().into(),
                        platform_id.into(),
                        key.as_str().into(),
                        platform_id.into(),
                    ],
                ))
                .await
                .map(|row| row.is_some())
                .map_err(map_sea_err)
        })
    }

    fn is_self_platform_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            // A primary and its competing alias must be read from one SQLite snapshot.
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT COALESCE((SELECT is_self FROM messages WHERE conversation_key = ?1 AND platform_msg_id = ?2), \
                     EXISTS(SELECT 1 FROM assistant_message_ids a JOIN messages m \
                       ON m.id = a.message_id AND m.conversation_key = a.conversation_key \
                     WHERE a.conversation_key = ?1 AND a.platform_msg_id = ?2 AND m.is_self = 1))",
                    vec![key.as_str().into(), platform_id.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            Ok(row
                .map(|r| r.try_get_by_index::<i64>(0))
                .transpose()
                .map_err(map_sea_err)?
                == Some(1))
        })
    }

    fn append_message<'a>(
        &'a self,
        message: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<i64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let message = message.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let message = message.clone();
                    Box::pin(async move { insert_message(txn, message).await })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn recent_messages<'a>(
        &'a self,
        key: &'a ConversationKey,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if limit == 0 {
                return Ok(Vec::new());
            }
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT id, conversation_key, platform_msg_id, sender_id, sender_name, \
                     role, content, is_self, created_unix \
                     FROM messages WHERE conversation_key = ? \
                     ORDER BY id DESC LIMIT ?",
                    vec![key.as_str().into(), limit_i64.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut result = Vec::with_capacity(rows.len());
            for row in rows.into_iter().rev() {
                result.push(decode_message_row(&row)?);
            }
            Ok(result)
        })
    }

    fn messages_after<'a>(
        &'a self,
        key: &'a ConversationKey,
        after_id: i64,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if limit == 0 {
                return Ok(Vec::new());
            }
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT id, conversation_key, platform_msg_id, sender_id, sender_name, \
                     role, content, is_self, created_unix \
                     FROM messages WHERE conversation_key = ? AND id > ? \
                     ORDER BY id ASC LIMIT ?",
                    vec![key.as_str().into(), after_id.into(), limit_i64.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut result = Vec::with_capacity(rows.len());
            for row in rows {
                result.push(decode_message_row(&row)?);
            }
            Ok(result)
        })
    }
    fn conversation_revision(
        &self,
        key: &ConversationKey,
    ) -> BoxFuture<'_, Result<Option<u64>, SolenError>> {
        let open = self.ensure_open();
        let revision = self
            .conversation_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key.as_str())
            .map_or(0, |state| state.epoch);
        Box::pin(async move {
            open?;
            Ok(Some(revision))
        })
    }
    fn sync_conversation_revision(&self, key: &ConversationKey) -> Option<u64> {
        self.ensure_open().ok()?;
        let mut revisions = self
            .conversation_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(
            revisions
                .get_mut(key.as_str())
                .map_or(0, PolicyRevisionState::sync_token),
        )
    }
}

fn decode_message_row(row: &sea_orm::QueryResult) -> Result<StoredMessage, SolenError> {
    let id: i64 = row.try_get_by_index(0).map_err(map_sea_err)?;
    let raw_key: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let platform_msg_id: Option<String> = row.try_get_by_index(2).map_err(map_sea_err)?;
    let sender_id: String = row.try_get_by_index(3).map_err(map_sea_err)?;
    let sender_name: String = row.try_get_by_index(4).map_err(map_sea_err)?;
    let role: String = row.try_get_by_index(5).map_err(map_sea_err)?;
    let content: String = row.try_get_by_index(6).map_err(map_sea_err)?;
    let is_self_int: i64 = row.try_get_by_index(7).map_err(map_sea_err)?;
    let created_unix: i64 = row.try_get_by_index(8).map_err(map_sea_err)?;
    let conversation_key = ConversationKey::parse(raw_key).map_err(|err| SolenError::Internal {
        component: "storage",
        detail: format!("corrupt message conversation_key: {err}"),
    })?;
    Ok(StoredMessage {
        id,
        conversation_key,
        platform_msg_id,
        sender_id,
        sender_name,
        role,
        content,
        is_self: is_self_int != 0,
        created_unix,
    })
}

async fn insert_message(
    txn: &sea_orm::DatabaseTransaction,
    message: StoredMessage,
) -> Result<i64, DbError> {
    let is_self_int: i64 = i64::from(message.is_self);
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO messages \
             (conversation_key, platform_msg_id, sender_id, sender_name, role, content, is_self, created_unix) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            vec![
                message.conversation_key.as_str().into(),
                opt_str_value(message.platform_msg_id),
                message.sender_id.into(),
                message.sender_name.into(),
                message.role.into(),
                message.content.into(),
                is_self_int.into(),
                message.created_unix.into(),
            ],
        ))
        .await
        .map_err(driver_db_err)?;
    let Some(row) = row else {
        return Err(DbError::Inferred {
            kind: DatabaseErrorKind::IntegrityConstraint,
            what: "insert message returned no id",
        });
    };
    let id: i64 = row.try_get_by_index(0).map_err(driver_db_err)?;
    Ok::<i64, DbError>(id)
}

async fn verify_suppressed_commit_guard(
    txn: &sea_orm::DatabaseTransaction,
    key: &ConversationKey,
    guard: &SuppressedCommitGuard,
) -> Result<bool, PolicyMutationError> {
    if key.is_official() || guard.principals.is_empty() {
        return Ok(false);
    }
    if let Some(conv_row) = txn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT muted FROM conversations WHERE conversation_key = ?",
            vec![key.as_str().into()],
        ))
        .await
        .map_err(driver_db_err)?
    {
        let muted: i64 = conv_row.try_get_by_index(0).map_err(driver_db_err)?;
        if muted != 0 {
            return Ok(false);
        }
    }
    for principal in &guard.principals {
        let Some(rule) = resolve_access_on_conn(txn, key, principal).await? else {
            return Ok(false);
        };
        if rule.role == PrincipalRole::Blocked {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn insert_extra_assistant_ids(
    txn: &sea_orm::DatabaseTransaction,
    conversation_key: &str,
    assistant_msg_id: i64,
    primary_platform_id: Option<&str>,
    extra_ids: &[String],
) -> Result<(), DbError> {
    let mut deduped = BTreeSet::new();
    for raw in extra_ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() || primary_platform_id == Some(trimmed) {
            continue;
        }
        if !deduped.insert(trimmed.to_owned()) {
            continue;
        }
        let conflict = txn
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT 1 FROM messages WHERE conversation_key = ? AND platform_msg_id = ? \
                 UNION ALL \
                 SELECT 1 FROM assistant_message_ids WHERE conversation_key = ? AND platform_msg_id = ? \
                 LIMIT 1",
                vec![
                    conversation_key.into(),
                    trimmed.into(),
                    conversation_key.into(),
                    trimmed.into(),
                ],
            ))
            .await
            .map_err(driver_db_err)?;
        if conflict.is_some() {
            aster_forge_logging::warn!(
                scope = %redact_text_shape(conversation_key),
                "skipped conflicting secondary assistant platform_msg_id"
            );
            continue;
        }
        txn.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO assistant_message_ids (conversation_key, platform_msg_id, message_id) \
             VALUES (?, ?, ?)",
            vec![
                conversation_key.into(),
                trimmed.into(),
                assistant_msg_id.into(),
            ],
        ))
        .await
        .map_err(driver_db_err)?;
    }
    Ok(())
}

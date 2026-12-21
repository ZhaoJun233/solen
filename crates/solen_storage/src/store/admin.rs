use crate::secrets::SecretCipher;

use super::revisions::{
    PolicyCommitChange, PolicyCommitEffects, PolicyMutationError, PolicyRevisionTarget,
};
use super::secrets::SECRET_DELETE_SQL;
use super::{SolenStorage, driver_db_err, map_sea_err, map_secret_err, parse_channel_kind};
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_effects_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, QueryResult, Statement, Value};
use solen_core::channel::ConversationKey;
use solen_core::error::SolenError;
use solen_core::ports::{
    ConversationCursor, ConversationDomain, ConversationListQuery, ConversationPage,
    ConversationPatch, ConversationRecord, FieldPatch, MemoryFact,
};

pub(super) fn page_limit(limit: usize) -> Result<i64, SolenError> {
    i64::try_from(limit)
        .ok()
        .filter(|v| (1..=100).contains(v))
        .ok_or_else(|| SolenError::Permanent {
            component: "storage",
            detail: "Invalid page size".into(),
        })
}
fn corrupt_row() -> SolenError {
    SolenError::Internal {
        component: "storage",
        detail: "Invalid scoped record".into(),
    }
}

pub(super) fn decode_conversation(row: &QueryResult) -> Result<ConversationRecord, SolenError> {
    let raw_key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
    let raw_channel: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let conversation_key = ConversationKey::parse(raw_key).map_err(|_err| corrupt_row())?;
    let channel_kind = parse_channel_kind(&raw_channel)?;
    if !conversation_key.matches_channel_trust_domain(channel_kind) {
        return Err(corrupt_row());
    }
    Ok(ConversationRecord {
        conversation_key,
        channel_kind,
        title_masked: row.try_get_by_index(2).map_err(map_sea_err)?,
        persona_id: row.try_get_by_index(3).map_err(map_sea_err)?,
        model_override: row.try_get_by_index(4).map_err(map_sea_err)?,
        pacing_json: row.try_get_by_index(5).map_err(map_sea_err)?,
        muted: row.try_get_by_index::<i64>(6).map_err(map_sea_err)? != 0,
        last_active_unix: row.try_get_by_index(7).map_err(map_sea_err)?,
    })
}
pub(super) fn decode_facts(rows: &[QueryResult]) -> Result<Vec<MemoryFact>, SolenError> {
    rows.iter()
        .map(|row| {
            let raw: String = row.try_get_by_index(1).map_err(map_sea_err)?;
            Ok(MemoryFact {
                id: row.try_get_by_index(0).map_err(map_sea_err)?,
                scope_key: ConversationKey::parse(raw).map_err(|_err| corrupt_row())?,
                subject_id: row.try_get_by_index(2).map_err(map_sea_err)?,
                category: row.try_get_by_index(3).map_err(map_sea_err)?,
                content: row.try_get_by_index(4).map_err(map_sea_err)?,
                updated_unix: row.try_get_by_index(5).map_err(map_sea_err)?,
            })
        })
        .collect()
}
pub(super) async fn page(
    storage: &SolenStorage,
    query: &ConversationListQuery,
) -> Result<ConversationPage, SolenError> {
    storage.ensure_open()?;
    let limit = page_limit(query.limit)?;
    let mut sql = String::from(
        "SELECT conversation_key, channel_kind, title_masked, persona_id, model_override, pacing_json, muted, last_active_unix FROM conversations WHERE 1=1",
    );
    let mut args: Vec<Value> = Vec::new();
    if let Some(cursor) = &query.cursor {
        sql.push_str(
            " AND (last_active_unix < ? OR (last_active_unix = ? AND conversation_key > ?))",
        );
        args.push(cursor.cursor_last_active_unix.into());
        args.push(cursor.cursor_last_active_unix.into());
        args.push(cursor.cursor_conversation_key.as_str().into());
    }
    if let Some(channel) = query.channel {
        sql.push_str(" AND channel_kind = ?");
        args.push(channel.as_str().into());
    }
    if let Some(muted) = query.muted {
        sql.push_str(" AND muted = ?");
        args.push(i64::from(muted).into());
    }
    if let Some(domain) = query.domain {
        sql.push_str(match domain {
            ConversationDomain::Private => " AND channel_kind <> 'qq_official'",
            ConversationDomain::Official => " AND channel_kind = 'qq_official'",
        });
    }
    sql.push_str(" ORDER BY last_active_unix DESC, conversation_key ASC LIMIT ?");
    args.push(limit.saturating_add(1).into());
    let rows = storage
        .reader()
        .query_all_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            sql,
            args,
        ))
        .await
        .map_err(map_sea_err)?;
    let items = rows
        .iter()
        .take(query.limit)
        .map(decode_conversation)
        .collect::<Result<Vec<_>, _>>()?;
    let next_cursor = items
        .last()
        .filter(|_| rows.len() > query.limit)
        .map(|last| ConversationCursor {
            cursor_last_active_unix: last.last_active_unix,
            cursor_conversation_key: last.conversation_key.clone(),
        });
    Ok(ConversationPage { items, next_cursor })
}

pub(super) async fn patch(
    storage: &SolenStorage,
    key: &ConversationKey,
    patch: &ConversationPatch,
) -> Result<Option<ConversationRecord>, SolenError> {
    storage.ensure_open()?;
    patch.validate(key)?;
    let mut columns = Vec::new();
    let mut args: Vec<Value> = Vec::new();
    if patch.muted != FieldPatch::Unchanged {
        columns.push("muted = ?");
        args.push(i64::from(patch.muted == FieldPatch::Set(true)).into());
    }
    for (column, field) in [
        ("persona_id = ?", &patch.persona_id),
        ("model_override = ?", &patch.model_override),
    ] {
        let value = match field {
            FieldPatch::Unchanged => continue,
            FieldPatch::Clear => None,
            FieldPatch::Set(v) => Some(v.clone()),
        };
        columns.push(column);
        args.push(Value::String(value));
    }
    if patch.pacing != FieldPatch::Unchanged {
        let value = if let FieldPatch::Set(pacing) = &patch.pacing {
            Some(serde_json::to_string(pacing).map_err(|_err| corrupt_row())?)
        } else {
            None
        };
        columns.push("pacing_json = ?");
        args.push(Value::String(value));
    }
    args.push(key.as_str().into());
    // Only static assignments enter the statement. RETURNING avoids a racing read after commit.
    let sql = format!(
        "UPDATE conversations SET {} WHERE conversation_key = ? RETURNING conversation_key, channel_kind, title_masked, persona_id, model_override, pacing_json, muted, last_active_unix",
        columns.join(", ")
    );
    let target_key = key.as_str().to_owned();
    let effects_storage = storage.clone();
    with_transaction_effects_retrying(
        storage.writer(),
        &RetryConfig::deadlock(),
        move || {
            PolicyCommitEffects::new(
                effects_storage.clone(),
                PolicyRevisionTarget::Conversation(target_key.clone()),
            )
        },
        move |Attempt { txn, effects, .. }| {
            let sql = sql.clone();
            let args = args.clone();
            Box::pin(async move {
                let record = txn
                    .query_one_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        sql,
                        args,
                    ))
                    .await
                    .map_err(driver_db_err)?
                    .as_ref()
                    .map(decode_conversation)
                    .transpose()
                    .map_err(PolicyMutationError::Solen)?;
                effects.complete_attempt(if record.is_some() {
                    PolicyCommitChange::Changed
                } else {
                    PolicyCommitChange::Unchanged
                });
                Ok::<Option<ConversationRecord>, PolicyMutationError>(record)
            })
        },
        |error: &PolicyMutationError| error.is_retryable(),
    )
    .await
    .map_err(PolicyMutationError::into_solen)
}
impl SolenStorage {
    /// Atomically distinguish a missing credential from a successful deletion.
    ///
    /// # Errors
    /// Returns a validation or storage failure.
    pub async fn delete_secret_checked(&self, name: &str) -> Result<bool, SolenError> {
        self.ensure_open()?;
        let name = SecretCipher::validate_secret_name(name)
            .map_err(map_secret_err)?
            .to_owned();
        let removed = self
            .commit_secret_mutation(SECRET_DELETE_SQL, vec![name.into()], 0)
            .await?;
        Ok(removed > 0)
    }
}

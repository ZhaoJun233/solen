use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use aster_forge_db::{DatabaseErrorKind, DbError};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::channel::ConversationKey;
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, ConversationSummary, MemoryFact, MemoryRepo};

use super::admin::{decode_facts, page_limit};
use super::{SolenStorage, driver_db_err, map_db_err, map_sea_err, opt_str_value};

impl MemoryRepo for SolenStorage {
    fn list_facts<'a>(
        &'a self,
        scope_key: &'a ConversationKey,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if scope_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_memory_read_forbidden",
                });
            }
            let rows=self.reader().query_all_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
                "SELECT id, scope_key, subject_id, category, content, updated_unix FROM memory_facts WHERE scope_key = ? ORDER BY updated_unix DESC, id DESC LIMIT ?",
                [scope_key.as_str().into(),page_limit(limit)?.into()])).await.map_err(map_sea_err)?;
            decode_facts(&rows)
        })
    }
    fn get_summary<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Option<ConversationSummary>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT conversation_key, summary_text, covered_until_msg_id, updated_unix \
                     FROM conversation_summaries WHERE conversation_key = ?",
                    vec![key.as_str().into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let raw_key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
            let summary_text: String = row.try_get_by_index(1).map_err(map_sea_err)?;
            let covered_until_msg_id: i64 = row.try_get_by_index(2).map_err(map_sea_err)?;
            let updated_unix: i64 = row.try_get_by_index(3).map_err(map_sea_err)?;
            let conversation_key =
                ConversationKey::parse(raw_key).map_err(|err| SolenError::Internal {
                    component: "storage",
                    detail: format!("corrupt summary key: {err}"),
                })?;
            Ok(Some(ConversationSummary {
                conversation_key,
                summary_text,
                covered_until_msg_id,
                updated_unix,
            }))
        })
    }

    fn upsert_summary<'a>(
        &'a self,
        summary: &'a ConversationSummary,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let summary = summary.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let summary = summary.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO conversation_summaries \
                             (conversation_key, summary_text, covered_until_msg_id, updated_unix) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT(conversation_key) DO UPDATE SET \
                                summary_text = excluded.summary_text, \
                                covered_until_msg_id = excluded.covered_until_msg_id, \
                                updated_unix = excluded.updated_unix \
                             WHERE excluded.covered_until_msg_id > conversation_summaries.covered_until_msg_id",
                            vec![
                                summary.conversation_key.as_str().into(),
                                summary.summary_text.into(),
                                summary.covered_until_msg_id.into(),
                                summary.updated_unix.into(),
                            ],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn delete_summary<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let key_str = key.as_str().to_owned();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let key_str = key_str.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "DELETE FROM conversation_summaries WHERE conversation_key = ?",
                            vec![key_str.into()],
                        ))
                        .await
                        .map_err(driver_db_err)?;
                        Ok::<(), DbError>(())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn write_fact<'a>(&'a self, fact: &'a MemoryFact) -> BoxFuture<'a, Result<i64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if fact.scope_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_memory_write_forbidden",
                });
            }
            let fact = fact.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let fact = fact.clone();
                    Box::pin(async move {
                        let row = txn
                            .query_one_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "INSERT INTO memory_facts \
                                 (scope_key, subject_id, category, content, updated_unix) \
                                 VALUES (?, ?, ?, ?, ?) \
                                 RETURNING id",
                                vec![
                                    fact.scope_key.as_str().into(),
                                    opt_str_value(fact.subject_id),
                                    fact.category.into(),
                                    fact.content.into(),
                                    fact.updated_unix.into(),
                                ],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let Some(row) = row else {
                            return Err(DbError::Inferred {
                                kind: DatabaseErrorKind::IntegrityConstraint,
                                what: "insert memory_fact returned no id",
                            });
                        };
                        let id: i64 = row.try_get_by_index(0).map_err(driver_db_err)?;
                        Ok::<i64, DbError>(id)
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn search_facts<'a>(
        &'a self,
        scope_key: &'a ConversationKey,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if scope_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_memory_read_forbidden",
                });
            }
            let limit_i64 = page_limit(limit)?;
            if query.len() > 256 {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "Search query exceeds 256 bytes".into(),
                });
            }
            let sanitized = sanitize_search_query(query);
            if sanitized.is_empty() {
                return Ok(Vec::new());
            }
            // Trigram FTS5 indexes sequences >= 3 chars; shorter terms fall back to escaped LIKE
            // while preserving the exact same `mf.scope_key = ?` isolation boundary.
            let rows = if sanitized.chars().count() >= 3 {
                let fts_query = build_fts5_phrase_query(&sanitized);
                self.handles
                    .reader()
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT mf.id, mf.scope_key, mf.subject_id, mf.category, mf.content, mf.updated_unix \
                         FROM memory_facts_fts fts \
                         JOIN memory_facts mf ON mf.id = fts.rowid \
                         WHERE memory_facts_fts MATCH ? AND mf.scope_key = ? \
                         ORDER BY bm25(memory_facts_fts), mf.updated_unix DESC \
                         LIMIT ?",
                        vec![fts_query.into(), scope_key.as_str().into(), limit_i64.into()],
                    ))
                    .await
                    .map_err(map_sea_err)?
            } else {
                let pattern = format!("%{}%", escape_like_pattern(&sanitized));
                self.handles
                    .reader()
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Sqlite,
                        "SELECT id, scope_key, subject_id, category, content, updated_unix \
                         FROM memory_facts \
                         WHERE scope_key = ? \
                           AND (content LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\') \
                         ORDER BY updated_unix DESC \
                         LIMIT ?",
                        vec![
                            scope_key.as_str().into(),
                            pattern.clone().into(),
                            pattern.into(),
                            limit_i64.into(),
                        ],
                    ))
                    .await
                    .map_err(map_sea_err)?
            };
            decode_facts(&rows)
        })
    }
}

/// Removes NUL bytes (which truncate C strings inside `SQLite` FTS5) and replaces other ASCII/Unicode
/// control characters with spaces so user search terms never trigger FTS5 syntax errors.
fn sanitize_search_query(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\0' {
            continue;
        }
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    cleaned.trim().to_owned()
}

fn build_fts5_phrase_query(raw: &str) -> String {
    let escaped = raw.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

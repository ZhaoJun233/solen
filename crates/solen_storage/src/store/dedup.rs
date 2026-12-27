use aster_forge_db::DbError;
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::channel::ChannelKind;
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, DedupRepo, DedupStatus, RevocationStore};

use super::{REVOCATION_SCOPE, SolenStorage, driver_db_err, map_db_err, map_sea_err};

impl DedupRepo for SolenStorage {
    fn record_if_all_new<'a>(
        &'a self,
        channel: ChannelKind,
        keys: &'a [String],
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let keys = keys
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            if keys.is_empty() {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "empty dedup key set".to_owned(),
                });
            }
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let keys = keys.clone();
                    Box::pin(async move {
                        for key in &keys {
                            if txn.query_one_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "SELECT 1 FROM inbound_dedup WHERE channel_kind = ? AND event_key = ?",
                                vec![channel.as_str().into(), key.clone().into()],
                            )).await.map_err(driver_db_err)?.is_some() {
                                return Ok::<_, DbError>(DedupStatus::Duplicate);
                            }
                        }
                        for key in keys {
                            txn.execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "INSERT INTO inbound_dedup (channel_kind,event_key,seen_unix) VALUES (?,?,?)",
                                vec![channel.as_str().into(), key.into(), seen_unix.into()],
                            )).await.map_err(driver_db_err)?;
                        }
                        Ok(DedupStatus::Fresh)
                    })
                },
                DbError::is_retryable,
            ).await.map_err(|err| map_db_err(&err))
        })
    }
    fn release_keys_if_seen<'a>(
        &'a self,
        channel: ChannelKind,
        keys: &'a [String],
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let keys = keys.to_vec();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let keys = keys.clone();
                    Box::pin(async move {
                        for key in keys {
                            txn.execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "DELETE FROM inbound_dedup WHERE channel_kind = ? AND event_key = ? AND seen_unix = ?",
                                vec![channel.as_str().into(), key.into(), seen_unix.into()],
                            )).await.map_err(driver_db_err)?;
                        }
                        Ok::<_, DbError>(())
                    })
                },
                DbError::is_retryable,
            ).await.map_err(|err| map_db_err(&err))
        })
    }

    fn record_if_new<'a>(
        &'a self,
        channel: ChannelKind,
        event_key: &'a str,
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<DedupStatus, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let event_key = event_key.to_owned();
            let inserted = with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let event_key = event_key.clone();
                    Box::pin(async move {
                        if channel == ChannelKind::Local
                            && let Some(legacy) = solen_core::ports::legacy_local_ipc_event_id(&event_key)
                            && txn.query_one_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "SELECT 1 FROM inbound_dedup WHERE channel_kind = ? AND event_key = ?",
                                vec![channel.as_str().into(), legacy.into()],
                            )).await.map_err(driver_db_err)?.is_some()
                        {
                            // Never refresh ambiguous legacy keys. Normal pruning ends compatibility.
                            return Ok(0);
                        }
                        let res = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "INSERT OR IGNORE INTO inbound_dedup (channel_kind, event_key, seen_unix) \
                                 VALUES (?, ?, ?)",
                                vec![channel.as_str().into(), event_key.into(), seen_unix.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<u64, DbError>(res.rows_affected())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))?;
            Ok(if inserted > 0 {
                DedupStatus::Fresh
            } else {
                DedupStatus::Duplicate
            })
        })
    }

    fn release_if_seen<'a>(
        &'a self,
        channel: ChannelKind,
        event_key: &'a str,
        seen_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            self.handles.writer().execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "DELETE FROM inbound_dedup WHERE channel_kind = ? AND event_key = ? AND seen_unix = ?",
                vec![channel.as_str().into(), event_key.into(), seen_unix.into()],
            )).await.map_err(map_sea_err)?;
            Ok(())
        })
    }

    fn prune_before(&self, cutoff_unix: i64) -> BoxFuture<'_, Result<u64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    Box::pin(async move {
                        let res = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "DELETE FROM inbound_dedup WHERE seen_unix < ?",
                                vec![cutoff_unix.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<u64, DbError>(res.rows_affected())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }
}

impl RevocationStore for SolenStorage {
    fn load_revocations(&self) -> BoxFuture<'_, Result<Vec<(String, i64)>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT key, value_json FROM settings WHERE scope_key = ? ORDER BY key",
                    vec![REVOCATION_SCOPE.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
                let raw: String = row.try_get_by_index(1).map_err(map_sea_err)?;
                let value =
                    serde_json::from_str::<i64>(&raw).map_err(|_err| SolenError::Internal {
                        component: "storage",
                        detail: "corrupt revocation watermark".to_owned(),
                    })?;
                out.push((key, value));
            }
            Ok(out)
        })
    }

    fn advance_revocation<'a>(
        &'a self,
        conversation_key: &'a str,
        event_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let conversation_key = conversation_key.to_owned();
            let value_json = format!("{event_unix}");
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let conversation_key = conversation_key.clone();
                    let value_json = value_json.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO settings (scope_key, key, value_json, updated_unix) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT(scope_key, key) DO UPDATE SET \
                                value_json = CASE \
                                  WHEN CAST(settings.value_json AS INTEGER) >= CAST(excluded.value_json AS INTEGER) \
                                  THEN settings.value_json ELSE excluded.value_json END, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                REVOCATION_SCOPE.into(),
                                conversation_key.into(),
                                value_json.into(),
                                event_unix.into(),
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
}

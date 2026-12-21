use aster_forge_db::DbError;
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use serde_json::Value as JsonValue;
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, ConfigRepo};

use super::{SolenStorage, driver_db_err, map_db_err, map_sea_err};

impl ConfigRepo for SolenStorage {
    fn get_setting<'a>(
        &'a self,
        scope_key: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<JsonValue>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT value_json FROM settings WHERE scope_key = ? AND key = ?",
                    vec![scope_key.into(), key.into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let raw: String = row.try_get_by_index(0).map_err(map_sea_err)?;
            let parsed =
                serde_json::from_str::<JsonValue>(&raw).map_err(|err| SolenError::Internal {
                    component: "storage",
                    detail: format!("corrupt setting JSON: {err}"),
                })?;
            Ok(Some(parsed))
        })
    }

    fn set_setting<'a>(
        &'a self,
        scope_key: &'a str,
        key: &'a str,
        value: &'a JsonValue,
        updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let serialized = serde_json::to_string(value).map_err(|err| SolenError::Permanent {
                component: "storage",
                detail: format!("failed to serialize setting JSON: {err}"),
            })?;
            let scope_key = scope_key.to_owned();
            let key = key.to_owned();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let scope_key = scope_key.clone();
                    let key = key.clone();
                    let serialized = serialized.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO settings (scope_key, key, value_json, updated_unix) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT(scope_key, key) DO UPDATE SET \
                                value_json = excluded.value_json, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                scope_key.into(),
                                key.into(),
                                serialized.into(),
                                updated_unix.into(),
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

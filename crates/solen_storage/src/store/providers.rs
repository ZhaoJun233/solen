use aster_forge_db::DbError;
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::config::ProviderProtocol;
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, ModelProviderRecord, ModelProviderRepo};

use super::{SolenStorage, driver_db_err, map_db_err, map_sea_err, opt_str_value};

impl ModelProviderRepo for SolenStorage {
    fn upsert_provider<'a>(
        &'a self,
        provider: &'a ModelProviderRecord,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let provider = provider.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let provider = provider.clone();
                    Box::pin(async move {
                        let priority_i64 = i64::from(provider.priority);
                        let vision_i64 = i64::from(provider.supports_vision);
                        let enabled_i64 = i64::from(provider.enabled);
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO model_providers \
                             (id, kind, base_url, default_model, api_key_ref, priority, supports_vision, enabled, updated_unix) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(id) DO UPDATE SET \
                                kind = excluded.kind, \
                                base_url = excluded.base_url, \
                                default_model = excluded.default_model, \
                                api_key_ref = excluded.api_key_ref, \
                                priority = excluded.priority, \
                                supports_vision = excluded.supports_vision, \
                                enabled = excluded.enabled, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                provider.id.into(),
                                provider.kind.as_str().into(),
                                provider.base_url.into(),
                                provider.default_model.into(),
                                opt_str_value(provider.api_key_ref),
                                priority_i64.into(),
                                vision_i64.into(),
                                enabled_i64.into(),
                                provider.updated_unix.into(),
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

    fn list_enabled_providers(
        &self,
    ) -> BoxFuture<'_, Result<Vec<ModelProviderRecord>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT id, kind, base_url, default_model, api_key_ref, priority, supports_vision, enabled, updated_unix \
                     FROM model_providers WHERE enabled = 1 ORDER BY priority ASC, id ASC",
                ))
                .await
                .map_err(map_sea_err)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let id: String = row.try_get_by_index(0).map_err(map_sea_err)?;
                let kind_raw: String = row.try_get_by_index(1).map_err(map_sea_err)?;
                let kind =
                    ProviderProtocol::parse_str(&kind_raw).ok_or_else(|| SolenError::Internal {
                        component: "storage",
                        detail: format!("unknown provider protocol '{kind_raw}'"),
                    })?;
                let base_url: String = row.try_get_by_index(2).map_err(map_sea_err)?;
                let default_model: String = row.try_get_by_index(3).map_err(map_sea_err)?;
                let api_key_ref: Option<String> = row.try_get_by_index(4).map_err(map_sea_err)?;
                let priority_raw: i64 = row.try_get_by_index(5).map_err(map_sea_err)?;
                let priority = u16::try_from(priority_raw).unwrap_or(u16::MAX);
                let supports_vision: i64 = row.try_get_by_index(6).map_err(map_sea_err)?;
                let enabled: i64 = row.try_get_by_index(7).map_err(map_sea_err)?;
                let updated_unix: i64 = row.try_get_by_index(8).map_err(map_sea_err)?;
                out.push(ModelProviderRecord {
                    id,
                    kind,
                    base_url,
                    default_model,
                    api_key_ref,
                    priority,
                    supports_vision: supports_vision != 0,
                    enabled: enabled != 0,
                    updated_unix,
                });
            }
            Ok(out)
        })
    }
}

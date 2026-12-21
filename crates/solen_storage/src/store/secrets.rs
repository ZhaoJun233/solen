use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aster_forge_db::DbError;
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_effects_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value as SeaValue};
use solen_core::error::SolenError;
use solen_core::ports::{BoxFuture, SecretStore, SecretValue};

use crate::secrets::SecretCipher;

use super::revisions::{
    CredentialCommitPending, SECRET_REVISION_KEY, SECRET_REVISION_SCOPE, SecretCommitEffects,
    SecretWriteFuture, SecretWriteTask, advance_secret_revision,
};
use super::{
    CREDENTIAL_REVISION_UNSTABLE, SolenStorage, driver_db_err, map_db_err, map_sea_err,
    map_secret_err,
};

/// SQL for the two credential mutations; shared with `admin::delete_secret_checked`.
const SECRET_PUT_SQL: &str = "INSERT INTO secrets (name, envelope, updated_unix) VALUES (?, ?, ?) \
     ON CONFLICT(name) DO UPDATE SET \
        envelope = excluded.envelope, \
        updated_unix = excluded.updated_unix";
pub(super) const SECRET_DELETE_SQL: &str = "DELETE FROM secrets WHERE name = ?";

impl SolenStorage {
    pub(super) async fn commit_secret_mutation(
        &self,
        sql: &'static str,
        args: Vec<SeaValue>,
        updated_unix: i64,
    ) -> Result<u64, SolenError> {
        self.ensure_open()?;
        let committing = Arc::new(AtomicBool::new(false));
        let database = self.handles.writer().clone();
        let effects_storage = self.clone();
        let operation_committing = Arc::clone(&committing);
        let inner: SecretWriteFuture = Box::pin(async move {
            let outcome = with_transaction_effects_retrying(
                &database,
                &RetryConfig::deadlock(),
                move || SecretCommitEffects {
                    revision: None,
                    pending: CredentialCommitPending::new(effects_storage.clone()),
                },
                move |Attempt { txn, effects, .. }| {
                    let args = args.clone();
                    let committing = Arc::clone(&operation_committing);
                    Box::pin(async move {
                        committing.store(false, Ordering::Release);
                        let result = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                sql,
                                args,
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let revision = advance_secret_revision(txn, updated_unix).await?;
                        effects.revision = Some(revision);
                        // Register the in-flight commit before returning Ok so the boundary's
                        // commit() call is always covered by the unstable marker.
                        effects.pending.arm(revision);
                        committing.store(true, Ordering::Release);
                        Ok(result.rows_affected())
                    })
                },
                |error: &DbError| error.is_retryable(),
            )
            .await;
            outcome.map_err(|error| map_db_err(&error))
        });
        SecretWriteTask::new(inner, committing).await
    }
}

impl SecretStore for SolenStorage {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let parsed = SecretCipher::parse_env_reference(secret_ref).map_err(map_secret_err)?;
            if let Some(env_var) = parsed {
                return Ok(self.cipher.lookup_env(env_var));
            }
            let name = SecretCipher::validate_secret_name(secret_ref).map_err(map_secret_err)?;
            // One statement reads the envelope and commit revision from the same read snapshot.
            let row = self
                .handles
                .reader()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT (SELECT envelope FROM secrets WHERE name = ?), \
                            (SELECT value_json FROM settings WHERE scope_key = ? AND key = ?)",
                    vec![
                        name.into(),
                        SECRET_REVISION_SCOPE.into(),
                        SECRET_REVISION_KEY.into(),
                    ],
                ))
                .await
                .map_err(map_sea_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            if let Some(raw) = row
                .try_get_by_index::<Option<String>>(1)
                .map_err(map_sea_err)?
            {
                self.apply_secret_revision(&raw)?;
            }
            let envelope: Option<String> = row.try_get_by_index(0).map_err(map_sea_err)?;
            let Some(envelope) = envelope else {
                return Ok(None);
            };
            let secret = self.cipher.open(name, &envelope).map_err(map_secret_err)?;
            Ok(Some(secret))
        })
    }

    fn put<'a>(
        &'a self,
        name: &'a str,
        value: &'a SecretValue,
        updated_unix: i64,
    ) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let valid_name = SecretCipher::validate_secret_name(name)
                .map_err(map_secret_err)?
                .to_owned();
            let envelope = self
                .cipher
                .seal(&valid_name, value)
                .map_err(map_secret_err)?;
            self.commit_secret_mutation(
                SECRET_PUT_SQL,
                vec![valid_name.into(), envelope.into(), updated_unix.into()],
                updated_unix,
            )
            .await?;
            Ok(())
        })
    }

    fn delete<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            self.delete_secret_checked(name).await.map(|_| ())
        })
    }

    fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT name FROM secrets ORDER BY name ASC",
                ))
                .await
                .map_err(map_sea_err)?;
            let mut names = Vec::with_capacity(rows.len());
            for row in rows {
                names.push(row.try_get_by_index::<String>(0).map_err(map_sea_err)?);
            }
            Ok(names)
        })
    }

    fn credential_revision(&self) -> Option<u64> {
        let state = self.credential_state();
        if state.is_unstable() {
            return Some(CREDENTIAL_REVISION_UNSTABLE);
        }
        Some(state.revision)
    }
}

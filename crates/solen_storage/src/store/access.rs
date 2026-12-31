use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_effects_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::channel::ConversationKey;
use solen_core::error::SolenError;
use solen_core::policy::PrincipalRole;
use solen_core::ports::{AccessRule, AccessRuleRepo, BoxFuture};

use super::revisions::{
    PolicyCommitChange, PolicyCommitEffects, PolicyMutationError, PolicyRevisionTarget,
};
use super::{SolenStorage, driver_db_err, map_sea_err};

impl AccessRuleRepo for SolenStorage {
    fn delete_rule<'a>(
        &'a self,
        scope_key: &'a str,
        principal_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let effects_storage = self.clone();
            let query_scope = scope_key.to_owned();
            let query_principal = principal_id.to_owned();
            with_transaction_effects_retrying(
                self.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(effects_storage.clone(), PolicyRevisionTarget::Access)
                },
                move |Attempt { txn, effects, .. }| {
                    let query_scope = query_scope.clone();
                    let query_principal = query_principal.clone();
                    Box::pin(async move {
                        let result = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "DELETE FROM access_rules WHERE scope_key = ? AND principal_id = ?",
                                [query_scope.into(), query_principal.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        let removed = result.rows_affected() > 0;
                        effects.complete_attempt(if removed {
                            PolicyCommitChange::Changed
                        } else {
                            PolicyCommitChange::Unchanged
                        });
                        Ok::<bool, PolicyMutationError>(removed)
                    })
                },
                |error: &PolicyMutationError| error.is_retryable(),
            )
            .await
            .map_err(PolicyMutationError::into_solen)
        })
    }
    fn resolve_access<'a>(
        &'a self,
        key: &'a ConversationKey,
        principal_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<AccessRule>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let result = resolve_access_on_conn(self.handles.reader(), key, principal_id)
                .await
                .map_err(PolicyMutationError::into_solen)?;
            self.reconcile_access_read();
            Ok(result)
        })
    }

    fn upsert_rule<'a>(&'a self, rule: &'a AccessRule) -> BoxFuture<'a, Result<(), SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let tools_json = serde_json::to_string(&rule.allowed_tools).map_err(|err| {
                SolenError::Permanent {
                    component: "storage",
                    detail: format!("failed to serialize allowed_tools: {err}"),
                }
            })?;
            let rule = rule.clone();
            let effects_storage = self.clone();
            with_transaction_effects_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                move || {
                    PolicyCommitEffects::new(effects_storage.clone(), PolicyRevisionTarget::Access)
                },
                move |Attempt { txn, effects, .. }| {
                    let rule = rule.clone();
                    let tools_json = tools_json.clone();
                    Box::pin(async move {
                        let role_str = role_to_str(rule.role);
                        let direct_int: i64 = i64::from(rule.direct_allowlisted);
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO access_rules \
                             (scope_key, principal_id, role, direct_allowlisted, allowed_tools_json, updated_unix) \
                             VALUES (?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(scope_key, principal_id) DO UPDATE SET \
                                role = excluded.role, \
                                direct_allowlisted = excluded.direct_allowlisted, \
                                allowed_tools_json = excluded.allowed_tools_json, \
                                updated_unix = excluded.updated_unix",
                            vec![
                                rule.scope_key.into(),
                                rule.principal_id.into(),
                                role_str.into(),
                                direct_int.into(),
                                tools_json.into(),
                                rule.updated_unix.into(),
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

    fn list_rules(&self) -> BoxFuture<'_, Result<Vec<AccessRule>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT scope_key, principal_id, role, direct_allowlisted, allowed_tools_json, updated_unix \
                     FROM access_rules ORDER BY scope_key ASC, principal_id ASC",
                ))
                .await
                .map_err(map_sea_err)?;
            self.reconcile_access_read();
            let mut rules = Vec::with_capacity(rows.len());
            for row in rows {
                rules.push(decode_access_rule(&row)?);
            }
            Ok(rules)
        })
    }

    fn access_revision(&self) -> BoxFuture<'_, Result<u64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rules = self.list_rules().await?;
            let fingerprint = solen_core::ports::access_rules_fingerprint(&rules);
            let epoch = self
                .access_revision_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .epoch;
            Ok(fingerprint ^ epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15))
        })
    }

    fn sync_access_revision(&self) -> Option<u64> {
        self.ensure_open().ok()?;
        let mut state = self
            .access_revision_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(state.sync_token())
    }
}

/// Resolves the highest-precedence access rule on any `SeaORM` connection or write transaction.
///
/// Deterministic precedence: `(scope, principal) > (scope, *) > (*, principal) > (*, *)`.
pub(super) async fn resolve_access_on_conn<C: ConnectionTrait>(
    conn: &C,
    key: &ConversationKey,
    principal_id: &str,
) -> Result<Option<AccessRule>, PolicyMutationError> {
    let row = conn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT scope_key, principal_id, role, direct_allowlisted, allowed_tools_json, updated_unix \
             FROM access_rules \
             WHERE (scope_key = ? OR scope_key = '*') \
               AND (principal_id = ? OR principal_id = '*') \
             ORDER BY \
               CASE WHEN scope_key = ? THEN 0 ELSE 1 END, \
               CASE WHEN principal_id = ? THEN 0 ELSE 1 END \
             LIMIT 1",
            vec![
                key.as_str().into(),
                principal_id.into(),
                key.as_str().into(),
                principal_id.into(),
            ],
        ))
        .await
        .map_err(driver_db_err)?;
    row.map(|r| decode_access_rule(&r).map_err(PolicyMutationError::Solen))
        .transpose()
}

const fn role_to_str(role: PrincipalRole) -> &'static str {
    match role {
        PrincipalRole::Owner => "owner",
        PrincipalRole::Admin => "admin",
        PrincipalRole::Member => "member",
        PrincipalRole::Blocked => "blocked",
    }
}

fn parse_role(raw: &str) -> Result<PrincipalRole, SolenError> {
    match raw {
        "owner" => Ok(PrincipalRole::Owner),
        "admin" => Ok(PrincipalRole::Admin),
        "member" => Ok(PrincipalRole::Member),
        "blocked" => Ok(PrincipalRole::Blocked),
        other => Err(SolenError::Internal {
            component: "storage",
            detail: format!("unknown principal role '{other}'"),
        }),
    }
}

fn decode_access_rule(row: &sea_orm::QueryResult) -> Result<AccessRule, SolenError> {
    let scope_key: String = row.try_get_by_index(0).map_err(map_sea_err)?;
    let principal_id: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let role_raw: String = row.try_get_by_index(2).map_err(map_sea_err)?;
    let direct_int: i64 = row.try_get_by_index(3).map_err(map_sea_err)?;
    let tools_raw: String = row.try_get_by_index(4).map_err(map_sea_err)?;
    let updated_unix: i64 = row.try_get_by_index(5).map_err(map_sea_err)?;
    let allowed_tools: Vec<String> =
        serde_json::from_str(&tools_raw).map_err(|err| SolenError::Internal {
            component: "storage",
            detail: format!("corrupt access_rules.allowed_tools_json: {err}"),
        })?;
    Ok(AccessRule {
        scope_key,
        principal_id,
        role: parse_role(&role_raw)?,
        direct_allowlisted: direct_int != 0,
        allowed_tools,
        updated_unix,
    })
}

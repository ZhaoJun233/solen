use aster_forge_db::DbError;
use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::channel::ConversationKey;
use solen_core::cron::CronExpr;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, NewScheduledJob, ReminderStorePort, ScheduleKind, ScheduledJob,
};

use super::{SolenStorage, driver_db_err, map_db_err, map_sea_err, opt_str_value};

#[cfg(feature = "reminders")]
impl ReminderStorePort for SolenStorage {
    fn create_job<'a>(
        &'a self,
        job: &'a NewScheduledJob,
    ) -> BoxFuture<'a, Result<ScheduledJob, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if job.conversation_key.is_official() {
                return Err(SolenError::PolicyDenied {
                    component: "storage",
                    reason: "official_reminder_forbidden",
                });
            }
            if job.schedule_kind == ScheduleKind::Cron {
                let expr = job
                    .cron_expr
                    .as_deref()
                    .ok_or_else(|| SolenError::Permanent {
                        component: "storage",
                        detail: "cron scheduled job missing cron_expr".to_owned(),
                    })?;
                let _parsed = CronExpr::parse(expr).map_err(|err| SolenError::Permanent {
                    component: "storage",
                    detail: format!("invalid cron_expr: {err}"),
                })?;
            }
            let record = ScheduledJob {
                id: job.id.clone(),
                conversation_key: job.conversation_key.clone(),
                created_by: job.created_by.clone(),
                schedule_kind: job.schedule_kind,
                cron_expr: job.cron_expr.clone(),
                next_run_at: job.next_run_at,
                payload_text: job.payload_text.clone(),
                enabled: true,
                last_run_at: None,
                created_at: job.now_unix,
                updated_at: job.now_unix,
            };
            let to_insert = record.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let row = to_insert.clone();
                    Box::pin(async move {
                        txn.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "INSERT INTO scheduled_jobs \
                             (id, conversation_key, created_by, schedule_kind, cron_expr, \
                              next_run_at, payload_text, enabled, last_run_at, created_at, updated_at) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, 1, NULL, ?, ?)",
                            vec![
                                row.id.into(),
                                row.conversation_key.as_str().into(),
                                row.created_by.into(),
                                row.schedule_kind.as_str().into(),
                                opt_str_value(row.cron_expr),
                                row.next_run_at.into(),
                                row.payload_text.into(),
                                row.created_at.into(),
                                row.updated_at.into(),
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
            .map_err(|err| map_db_err(&err))?;
            Ok(record)
        })
    }

    fn list_jobs_for_conversation<'a>(
        &'a self,
        conversation_key: &'a ConversationKey,
    ) -> BoxFuture<'a, Result<Vec<ScheduledJob>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let rows = self
                .handles
                .reader()
                .query_all_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT id, conversation_key, created_by, schedule_kind, cron_expr, \
                     next_run_at, payload_text, enabled, last_run_at, created_at, updated_at \
                     FROM scheduled_jobs \
                     WHERE conversation_key = ? AND enabled = 1 \
                     ORDER BY next_run_at ASC, id ASC",
                    vec![conversation_key.as_str().into()],
                ))
                .await
                .map_err(map_sea_err)?;
            let mut jobs = Vec::with_capacity(rows.len());
            for row in rows {
                jobs.push(decode_scheduled_job(&row)?);
            }
            Ok(jobs)
        })
    }

    fn cancel_job_for_conversation<'a>(
        &'a self,
        conversation_key: &'a ConversationKey,
        job_id: &'a str,
        now_unix: i64,
    ) -> BoxFuture<'a, Result<bool, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let conv = conversation_key.as_str().to_owned();
            let id = job_id.to_owned();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let conv = conv.clone();
                    let id = id.clone();
                    Box::pin(async move {
                        let res = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "UPDATE scheduled_jobs \
                                 SET enabled = 0, updated_at = ? \
                                 WHERE id = ? AND conversation_key = ? AND enabled = 1",
                                vec![now_unix.into(), id.into(), conv.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<bool, DbError>(res.rows_affected() > 0)
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn claim_due_jobs(
        &self,
        now_unix: i64,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<ScheduledJob>, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if limit == 0 {
                return Ok(Vec::new());
            }
            let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
            let (claimed, disabled) = with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    Box::pin(async move {
                        // Single-writer BEGIN IMMEDIATE transaction guarantees atomic claim + advance,
                        // eliminating duplicate firing across concurrent ticks or process restarts.
                        let rows = txn
                            .query_all_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "SELECT id, conversation_key, created_by, schedule_kind, cron_expr, \
                                 next_run_at, payload_text, enabled, last_run_at, created_at, updated_at \
                                 FROM scheduled_jobs \
                                 WHERE enabled = 1 AND next_run_at <= ? \
                                 ORDER BY next_run_at ASC, id ASC LIMIT ?",
                                vec![now_unix.into(), limit_i64.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;

                        let mut claimed = Vec::with_capacity(rows.len());
                        let mut disabled = 0usize;
                        for row in rows {
                            let mut job = decode_scheduled_job_db(&row)?;
                            if job.conversation_key.is_official() {
                                txn.execute_raw(Statement::from_sql_and_values(
                                    DatabaseBackend::Sqlite,
                                    "UPDATE scheduled_jobs SET enabled = 0, updated_at = ? WHERE id = ? AND enabled = 1",
                                    [now_unix.into(), job.id.into()],
                                )).await.map_err(driver_db_err)?;
                                disabled = disabled.saturating_add(1);
                                continue;
                            }
                            let next = match job.schedule_kind {
                                ScheduleKind::Once => None,
                                ScheduleKind::Cron => job.cron_expr.as_deref()
                                    .and_then(|raw| CronExpr::parse(raw).ok())
                                    .and_then(|expr| expr.next_after(now_unix)),
                            };
                            job.enabled = next.is_some();
                            job.next_run_at = next.unwrap_or(job.next_run_at);
                            job.last_run_at = Some(now_unix);
                            job.updated_at = now_unix;
                            txn.execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "UPDATE scheduled_jobs SET enabled = ?, next_run_at = ?, last_run_at = ?, updated_at = ? WHERE id = ? AND enabled = 1",
                                [job.enabled.into(), job.next_run_at.into(), now_unix.into(), now_unix.into(), job.id.clone().into()],
                            )).await.map_err(driver_db_err)?;
                            claimed.push(job);
                        }
                        Ok::<_, DbError>((claimed, disabled))
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))?;
            if disabled > 0 {
                aster_forge_logging::warn!(
                    disabled_legacy_official_jobs = disabled,
                    "disabled legacy official reminders"
                );
            }
            Ok(claimed)
        })
    }
}

#[cfg(feature = "reminders")]
fn decode_scheduled_job(row: &sea_orm::QueryResult) -> Result<ScheduledJob, SolenError> {
    let id: String = row.try_get_by_index(0).map_err(map_sea_err)?;
    let raw_key: String = row.try_get_by_index(1).map_err(map_sea_err)?;
    let created_by: String = row.try_get_by_index(2).map_err(map_sea_err)?;
    let kind_raw: String = row.try_get_by_index(3).map_err(map_sea_err)?;
    let cron_expr: Option<String> = row.try_get_by_index(4).map_err(map_sea_err)?;
    let next_run_at: i64 = row.try_get_by_index(5).map_err(map_sea_err)?;
    let payload_text: String = row.try_get_by_index(6).map_err(map_sea_err)?;
    let enabled_int: i64 = row.try_get_by_index(7).map_err(map_sea_err)?;
    let last_run_at: Option<i64> = row.try_get_by_index(8).map_err(map_sea_err)?;
    let created_at: i64 = row.try_get_by_index(9).map_err(map_sea_err)?;
    let updated_at: i64 = row.try_get_by_index(10).map_err(map_sea_err)?;
    let conversation_key = ConversationKey::parse(raw_key).map_err(|err| SolenError::Internal {
        component: "storage",
        detail: format!("corrupt reminder conversation_key: {err}"),
    })?;
    let schedule_kind = ScheduleKind::parse_str(&kind_raw).ok_or_else(|| SolenError::Internal {
        component: "storage",
        detail: format!("unknown schedule_kind '{kind_raw}'"),
    })?;
    Ok(ScheduledJob {
        id,
        conversation_key,
        created_by,
        schedule_kind,
        cron_expr,
        next_run_at,
        payload_text,
        enabled: enabled_int != 0,
        last_run_at,
        created_at,
        updated_at,
    })
}

#[cfg(feature = "reminders")]
fn decode_scheduled_job_db(row: &sea_orm::QueryResult) -> Result<ScheduledJob, DbError> {
    decode_scheduled_job(row).map_err(|err| {
        driver_db_err(sea_orm::DbErr::Custom(format!(
            "failed to decode scheduled_jobs row: {err}"
        )))
    })
}

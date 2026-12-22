//! Transactional `SQLite` hard-limit token budget ledger (`token_budget_attempts`, schema v4).

use aster_forge_db::retry::RetryConfig;
use aster_forge_db::transaction::{Attempt, with_transaction_retrying};
use aster_forge_db::{DatabaseErrorKind, DbError};
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, QueryResult, Statement};

use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, BudgetAttemptStatus, BudgetPruneRequest, BudgetReleaseOutcome, BudgetReleaseRequest,
    BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome, BudgetSettleRequest,
    BudgetWindowQuery, BudgetWindowSnapshot, TokenBudgetPort,
};

use super::{SolenStorage, driver_db_err, map_db_err, opt_str_value};

const SELECT_ATTEMPT_SQL: &str = "SELECT window_utc_day, status, reserved_tokens, actual_tokens \
     FROM token_budget_attempts WHERE attempt_id = ?";
const WINDOW_AGGREGATE_SQL: &str = "SELECT \
     COALESCE(SUM(CASE WHEN status = 'settled' THEN COALESCE(actual_tokens, reserved_tokens) ELSE 0 END), 0), \
     COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_tokens ELSE 0 END), 0), \
     COALESCE(SUM(CASE WHEN status = 'unresolved' THEN reserved_tokens ELSE 0 END), 0), \
     COALESCE(SUM(CASE WHEN status = 'reserved' THEN 1 ELSE 0 END), 0), \
     COALESCE(SUM(CASE WHEN status = 'settled' THEN 1 ELSE 0 END), 0), \
     COALESCE(SUM(CASE WHEN status = 'released' THEN 1 ELSE 0 END), 0), \
     COALESCE(SUM(CASE WHEN status = 'unresolved' THEN 1 ELSE 0 END), 0) \
     FROM token_budget_attempts WHERE window_utc_day = ?";

impl TokenBudgetPort for SolenStorage {
    fn reserve_attempt<'a>(
        &'a self,
        request: &'a BudgetReserveRequest,
    ) -> BoxFuture<'a, Result<BudgetReserveOutcome, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            validate_reserve_request(request)?;
            let owned = request.clone();
            let outcome = with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let request = owned.clone();
                    Box::pin(async move { reserve_in_transaction(txn, &request).await })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))?;
            Ok(outcome)
        })
    }

    fn settle_attempt<'a>(
        &'a self,
        request: &'a BudgetSettleRequest,
    ) -> BoxFuture<'a, Result<BudgetSettleOutcome, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if request.attempt_id.as_str().trim().is_empty() {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "budget attempt_id must not be empty".to_owned(),
                });
            }
            let owned = request.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let request = owned.clone();
                    Box::pin(async move { settle_in_transaction(txn, &request).await })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn release_attempt<'a>(
        &'a self,
        request: &'a BudgetReleaseRequest,
    ) -> BoxFuture<'a, Result<BudgetReleaseOutcome, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if request.attempt_id.as_str().trim().is_empty() {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "budget attempt_id must not be empty".to_owned(),
                });
            }
            let owned = request.clone();
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    let request = owned.clone();
                    Box::pin(async move { release_in_transaction(txn, &request).await })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }

    fn window_snapshot<'a>(
        &'a self,
        query: &'a BudgetWindowQuery,
    ) -> BoxFuture<'a, Result<BudgetWindowSnapshot, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            let aggregate = window_aggregate(self.handles.reader(), &query.window_utc_day)
                .await
                .map_err(|err| map_db_err(&err))?;
            Ok(build_snapshot(
                &query.window_utc_day,
                query.daily_limit_tokens,
                &aggregate,
            ))
        })
    }

    fn prune_expired<'a>(
        &'a self,
        request: &'a BudgetPruneRequest,
    ) -> BoxFuture<'a, Result<u64, SolenError>> {
        Box::pin(async move {
            self.ensure_open()?;
            if request.retention_days == 0 {
                return Err(SolenError::Permanent {
                    component: "storage",
                    detail: "budget retention_days must be at least 1".to_owned(),
                });
            }
            let retention_seconds = i64::from(request.retention_days).saturating_mul(86_400);
            let cutoff = request.now_unix.saturating_sub(retention_seconds);
            with_transaction_retrying(
                self.handles.writer(),
                &RetryConfig::deadlock(),
                |Attempt { txn, .. }| {
                    Box::pin(async move {
                        // Never prune reserved/unresolved rows: their quota stays counted until
                        // an explicit terminal settlement marks them.
                        let result = txn
                            .execute_raw(Statement::from_sql_and_values(
                                DatabaseBackend::Sqlite,
                                "DELETE FROM token_budget_attempts \
                                 WHERE status IN ('settled', 'released') AND created_at < ?",
                                vec![cutoff.into()],
                            ))
                            .await
                            .map_err(driver_db_err)?;
                        Ok::<u64, DbError>(result.rows_affected())
                    })
                },
                DbError::is_retryable,
            )
            .await
            .map_err(|err| map_db_err(&err))
        })
    }
}

#[derive(Default)]
struct WindowAggregate {
    settled_tokens: u64,
    reserved_tokens: u64,
    unresolved_tokens: u64,
    reserved_attempts: u64,
    settled_attempts: u64,
    released_attempts: u64,
    unsettled_attempts: u64,
}

impl WindowAggregate {
    const fn outstanding_tokens(&self) -> u64 {
        self.reserved_tokens.saturating_add(self.unresolved_tokens)
    }

    const fn used_tokens(&self) -> u64 {
        self.settled_tokens
            .saturating_add(self.outstanding_tokens())
    }
}

fn build_snapshot(
    window_utc_day: &str,
    daily_limit_tokens: u64,
    aggregate: &WindowAggregate,
) -> BudgetWindowSnapshot {
    let used_tokens = aggregate.used_tokens();
    BudgetWindowSnapshot {
        window_utc_day: window_utc_day.to_owned(),
        daily_limit_tokens,
        settled_tokens: aggregate.settled_tokens,
        outstanding_tokens: aggregate.outstanding_tokens(),
        reserved_tokens: aggregate.reserved_tokens,
        unresolved_tokens: aggregate.unresolved_tokens,
        used_tokens,
        remaining_tokens: daily_limit_tokens.saturating_sub(used_tokens),
        reserved_attempts: aggregate.reserved_attempts,
        settled_attempts: aggregate.settled_attempts,
        released_attempts: aggregate.released_attempts,
        unsettled_attempts: aggregate.unsettled_attempts,
    }
}

fn sqlite_i64(value: u64, what: &'static str) -> Result<i64, DbError> {
    i64::try_from(value).map_err(|_err| DbError::Inferred {
        kind: DatabaseErrorKind::IntegrityConstraint,
        what,
    })
}

fn non_negative_u64(value: i64, what: &'static str) -> Result<u64, DbError> {
    u64::try_from(value).map_err(|_err| DbError::Inferred {
        kind: DatabaseErrorKind::IntegrityConstraint,
        what,
    })
}

fn parse_attempt_status(raw: &str) -> Result<BudgetAttemptStatus, DbError> {
    BudgetAttemptStatus::parse_str(raw).ok_or(DbError::Inferred {
        kind: DatabaseErrorKind::IntegrityConstraint,
        what: "unknown token_budget_attempts.status",
    })
}

fn invalid_request(detail: &'static str) -> SolenError {
    SolenError::Permanent {
        component: "storage",
        detail: detail.to_owned(),
    }
}

fn parse_fixed_digits(part: &str, expected_len: usize) -> Option<u32> {
    if part.len() != expected_len || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse::<u32>().ok()
}

fn is_valid_window_day(day: &str) -> bool {
    let mut parts = day.split('-');
    let (Some(year_raw), Some(month_raw), Some(day_raw), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Some(year), Some(month), Some(day_of_month)) = (
        parse_fixed_digits(year_raw, 4),
        parse_fixed_digits(month_raw, 2),
        parse_fixed_digits(day_raw, 2),
    ) else {
        return false;
    };
    (1..=9999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day_of_month)
}

fn validate_reserve_request(request: &BudgetReserveRequest) -> Result<(), SolenError> {
    if request.attempt_id.as_str().trim().is_empty() {
        return Err(invalid_request("budget attempt_id must not be empty"));
    }
    if !is_valid_window_day(&request.window_utc_day) {
        return Err(invalid_request(
            "budget window_utc_day must be a YYYY-MM-DD UTC date",
        ));
    }
    if request.provider_id.trim().is_empty() || request.model.trim().is_empty() {
        return Err(invalid_request(
            "budget provider_id and model must not be empty",
        ));
    }
    Ok(())
}

async fn window_aggregate<C: ConnectionTrait>(
    connection: &C,
    window_utc_day: &str,
) -> Result<WindowAggregate, DbError> {
    let Some(row) = connection
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            WINDOW_AGGREGATE_SQL,
            vec![window_utc_day.into()],
        ))
        .await
        .map_err(driver_db_err)?
    else {
        return Ok(WindowAggregate::default());
    };
    decode_window_aggregate(&row)
}

fn decode_window_aggregate(row: &QueryResult) -> Result<WindowAggregate, DbError> {
    let aggregate = WindowAggregate {
        settled_tokens: non_negative_u64(
            row.try_get_by_index(0).map_err(driver_db_err)?,
            "negative settled token sum",
        )?,
        reserved_tokens: non_negative_u64(
            row.try_get_by_index(1).map_err(driver_db_err)?,
            "negative reserved token sum",
        )?,
        unresolved_tokens: non_negative_u64(
            row.try_get_by_index(2).map_err(driver_db_err)?,
            "negative unresolved token sum",
        )?,
        reserved_attempts: non_negative_u64(
            row.try_get_by_index(3).map_err(driver_db_err)?,
            "negative reserved attempt count",
        )?,
        settled_attempts: non_negative_u64(
            row.try_get_by_index(4).map_err(driver_db_err)?,
            "negative settled attempt count",
        )?,
        released_attempts: non_negative_u64(
            row.try_get_by_index(5).map_err(driver_db_err)?,
            "negative released attempt count",
        )?,
        unsettled_attempts: non_negative_u64(
            row.try_get_by_index(6).map_err(driver_db_err)?,
            "negative unsettled attempt count",
        )?,
    };
    Ok(aggregate)
}

async fn find_attempt(
    txn: &DatabaseTransaction,
    attempt_id: &str,
) -> Result<Option<(String, BudgetAttemptStatus, u64, Option<u64>)>, DbError> {
    let Some(row) = txn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            SELECT_ATTEMPT_SQL,
            vec![attempt_id.into()],
        ))
        .await
        .map_err(driver_db_err)?
    else {
        return Ok(None);
    };
    let window_utc_day: String = row.try_get_by_index(0).map_err(driver_db_err)?;
    let status_raw: String = row.try_get_by_index(1).map_err(driver_db_err)?;
    let reserved_tokens = non_negative_u64(
        row.try_get_by_index(2).map_err(driver_db_err)?,
        "negative reserved_tokens value",
    )?;
    let actual_raw: Option<i64> = row.try_get_by_index(3).map_err(driver_db_err)?;
    let actual_tokens = actual_raw
        .map(|value| non_negative_u64(value, "negative actual_tokens value"))
        .transpose()?;
    Ok(Some((
        window_utc_day,
        parse_attempt_status(&status_raw)?,
        reserved_tokens,
        actual_tokens,
    )))
}

async fn reserve_in_transaction(
    txn: &DatabaseTransaction,
    request: &BudgetReserveRequest,
) -> Result<BudgetReserveOutcome, DbError> {
    if let Some((_, status, reserved_tokens, _)) =
        find_attempt(txn, request.attempt_id.as_str()).await?
    {
        return Ok(BudgetReserveOutcome::AlreadyRecorded {
            attempt_id: request.attempt_id.clone(),
            status,
            reserved_tokens,
        });
    }
    let aggregate = window_aggregate(txn, &request.window_utc_day).await?;
    if aggregate
        .used_tokens()
        .saturating_add(request.reserved_tokens)
        > request.daily_limit_tokens
    {
        return Ok(BudgetReserveOutcome::Exhausted {
            attempt_id: request.attempt_id.clone(),
            requested_tokens: request.reserved_tokens,
            window: build_snapshot(
                &request.window_utc_day,
                request.daily_limit_tokens,
                &aggregate,
            ),
        });
    }
    let reserved = sqlite_i64(
        request.reserved_tokens,
        "reserved_tokens exceeds sqlite integer range",
    )?;
    let inserted = txn
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO token_budget_attempts \
             (attempt_id, window_utc_day, status, reserved_tokens, actual_tokens, provider_id, model, trace_id, created_at, updated_at) \
             VALUES (?, ?, 'reserved', ?, NULL, ?, ?, ?, ?, ?)",
            vec![
                request.attempt_id.as_str().into(),
                request.window_utc_day.clone().into(),
                reserved.into(),
                request.provider_id.clone().into(),
                request.model.clone().into(),
                opt_str_value(request.trace_id.clone()),
                request.now_unix.into(),
                request.now_unix.into(),
            ],
        ))
        .await
        .map_err(driver_db_err)?;
    if inserted.rows_affected() != 1 {
        return Err(DbError::Inferred {
            kind: DatabaseErrorKind::IntegrityConstraint,
            what: "token budget reservation inserted unexpected row count",
        });
    }
    remember_daily_limit(
        txn,
        &request.window_utc_day,
        request.daily_limit_tokens,
        request.now_unix,
    )
    .await?;
    let after = window_aggregate(txn, &request.window_utc_day).await?;
    Ok(BudgetReserveOutcome::Reserved {
        attempt_id: request.attempt_id.clone(),
        reserved_tokens: request.reserved_tokens,
        window: build_snapshot(&request.window_utc_day, request.daily_limit_tokens, &after),
    })
}

async fn remember_daily_limit(
    txn: &DatabaseTransaction,
    window_utc_day: &str,
    daily_limit_tokens: u64,
    now_unix: i64,
) -> Result<(), DbError> {
    let key = format!("token_budget_daily_limit:{window_utc_day}");
    let value = daily_limit_tokens.to_string();
    txn.execute_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO meta (key, value, updated_unix) VALUES (?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET \
            value = excluded.value, updated_unix = excluded.updated_unix",
        vec![key.into(), value.into(), now_unix.into()],
    ))
    .await
    .map_err(driver_db_err)?;
    Ok(())
}

async fn stored_daily_limit(
    txn: &DatabaseTransaction,
    window_utc_day: &str,
) -> Result<u64, DbError> {
    let key = format!("token_budget_daily_limit:{window_utc_day}");
    let Some(row) = txn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT value FROM meta WHERE key = ?",
            vec![key.into()],
        ))
        .await
        .map_err(driver_db_err)?
    else {
        return Ok(0);
    };
    let raw: String = row.try_get_by_index(0).map_err(driver_db_err)?;
    raw.trim().parse::<u64>().map_err(|_err| DbError::Inferred {
        kind: DatabaseErrorKind::IntegrityConstraint,
        what: "corrupt token budget daily limit metadata",
    })
}

async fn settle_in_transaction(
    txn: &DatabaseTransaction,
    request: &BudgetSettleRequest,
) -> Result<BudgetSettleOutcome, DbError> {
    let Some((window_utc_day, status, reserved_tokens, actual_tokens)) =
        find_attempt(txn, request.attempt_id.as_str()).await?
    else {
        return Ok(BudgetSettleOutcome::NotFound {
            attempt_id: request.attempt_id.clone(),
        });
    };
    if status != BudgetAttemptStatus::Reserved {
        return Ok(BudgetSettleOutcome::AlreadyRecorded {
            attempt_id: request.attempt_id.clone(),
            status,
            actual_tokens,
        });
    }
    let daily_limit = stored_daily_limit(txn, &window_utc_day).await?;
    if let Some(actual) = request.actual_tokens {
        let actual_i64 = sqlite_i64(actual, "actual_tokens exceeds sqlite integer range")?;
        let updated = txn
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "UPDATE token_budget_attempts \
                 SET status = 'settled', actual_tokens = ?, updated_at = ? \
                 WHERE attempt_id = ? AND status = 'reserved'",
                vec![
                    actual_i64.into(),
                    request.now_unix.into(),
                    request.attempt_id.as_str().into(),
                ],
            ))
            .await
            .map_err(driver_db_err)?;
        if updated.rows_affected() != 1 {
            return Err(DbError::Inferred {
                kind: DatabaseErrorKind::IntegrityConstraint,
                what: "token budget settlement updated unexpected row count",
            });
        }
        // The window day is taken from the original reservation row, so a settlement that
        // arrives after UTC midnight still lands in the attempt's start-day window.
        let aggregate = window_aggregate(txn, &window_utc_day).await?;
        Ok(BudgetSettleOutcome::Settled {
            attempt_id: request.attempt_id.clone(),
            actual_tokens: actual,
            window: build_snapshot(&window_utc_day, daily_limit, &aggregate),
        })
    } else {
        let updated = txn
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "UPDATE token_budget_attempts \
                 SET status = 'unresolved', actual_tokens = NULL, updated_at = ? \
                 WHERE attempt_id = ? AND status = 'reserved'",
                vec![request.now_unix.into(), request.attempt_id.as_str().into()],
            ))
            .await
            .map_err(driver_db_err)?;
        if updated.rows_affected() != 1 {
            return Err(DbError::Inferred {
                kind: DatabaseErrorKind::IntegrityConstraint,
                what: "token budget unresolved update affected unexpected row count",
            });
        }
        let aggregate = window_aggregate(txn, &window_utc_day).await?;
        Ok(BudgetSettleOutcome::Unsettled {
            attempt_id: request.attempt_id.clone(),
            reserved_tokens,
            window: build_snapshot(&window_utc_day, daily_limit, &aggregate),
        })
    }
}

async fn release_in_transaction(
    txn: &DatabaseTransaction,
    request: &BudgetReleaseRequest,
) -> Result<BudgetReleaseOutcome, DbError> {
    let Some((_, status, _, _)) = find_attempt(txn, request.attempt_id.as_str()).await? else {
        return Ok(BudgetReleaseOutcome::NotFound {
            attempt_id: request.attempt_id.clone(),
        });
    };
    if status != BudgetAttemptStatus::Reserved {
        return Ok(BudgetReleaseOutcome::AlreadyRecorded {
            attempt_id: request.attempt_id.clone(),
            status,
        });
    }
    let updated = txn
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE token_budget_attempts \
             SET status = 'released', updated_at = ? \
             WHERE attempt_id = ? AND status = 'reserved'",
            vec![request.now_unix.into(), request.attempt_id.as_str().into()],
        ))
        .await
        .map_err(driver_db_err)?;
    if updated.rows_affected() != 1 {
        return Err(DbError::Inferred {
            kind: DatabaseErrorKind::IntegrityConstraint,
            what: "token budget release updated unexpected row count",
        });
    }
    Ok(BudgetReleaseOutcome::Released {
        attempt_id: request.attempt_id.clone(),
    })
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod budget_tests;

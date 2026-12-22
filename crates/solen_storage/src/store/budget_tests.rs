use std::sync::Arc;

use aster_forge_crypto::MasterKey;
use aster_forge_utils::time::SystemClock;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use solen_core::config::StorageConfig;
use solen_core::error::SolenError;
use solen_core::ports::{
    BudgetAttemptId, BudgetAttemptStatus, BudgetPruneRequest, BudgetReleaseOutcome,
    BudgetReleaseRequest, BudgetReserveOutcome, BudgetReserveRequest, BudgetSettleOutcome,
    BudgetSettleRequest, BudgetWindowQuery, BudgetWindowSnapshot, TokenBudgetPort,
};
use tempfile::TempDir;

use super::SolenStorage;
use crate::{MasterKeySource, StorageOpenOptions};

#[test]
fn snapshot_saturates_totals_without_losing_individual_buckets() {
    for (settled, reserved, unresolved) in
        [(0, 0, 0), (100, 0, 0), (100, u64::MAX, 1), (u64::MAX, 1, 0)]
    {
        let aggregate = super::WindowAggregate {
            settled_tokens: settled,
            reserved_tokens: reserved,
            unresolved_tokens: unresolved,
            ..Default::default()
        };
        let snapshot = super::build_snapshot(DAY, 500, &aggregate);
        assert_eq!(
            snapshot.outstanding_tokens,
            reserved.saturating_add(unresolved)
        );
        assert_eq!(
            snapshot.used_tokens,
            settled.saturating_add(snapshot.outstanding_tokens)
        );
        assert_eq!(
            snapshot.remaining_tokens,
            500_u64.saturating_sub(snapshot.used_tokens)
        );
    }
}

const DAY: &str = "2026-12-21";

fn test_master_key() -> MasterKey {
    MasterKey::new("solen-synthetic-master-key-10001-abcdef0123456789").expect("valid key")
}

async fn open_storage(root: &TempDir) -> SolenStorage {
    SolenStorage::open_with_options(
        &StorageConfig {
            data_dir: root.path().to_path_buf(),
        },
        Arc::new(SystemClock),
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(test_master_key()),
            ..StorageOpenOptions::default()
        },
    )
    .await
    .expect("open storage")
}

fn reserve_request(
    attempt_id: &str,
    window_utc_day: &str,
    reserved_tokens: u64,
    daily_limit_tokens: u64,
    now_unix: i64,
) -> BudgetReserveRequest {
    BudgetReserveRequest {
        attempt_id: BudgetAttemptId::new(attempt_id),
        window_utc_day: window_utc_day.to_owned(),
        reserved_tokens,
        daily_limit_tokens,
        provider_id: "synthetic-provider".to_owned(),
        model: "synthetic-model".to_owned(),
        trace_id: Some("trace-10001".to_owned()),
        now_unix,
    }
}

fn settle_request(
    attempt_id: &str,
    actual_tokens: Option<u64>,
    now_unix: i64,
) -> BudgetSettleRequest {
    BudgetSettleRequest {
        attempt_id: BudgetAttemptId::new(attempt_id),
        actual_tokens,
        now_unix,
    }
}

fn release_request(attempt_id: &str, now_unix: i64) -> BudgetReleaseRequest {
    BudgetReleaseRequest {
        attempt_id: BudgetAttemptId::new(attempt_id),
        now_unix,
    }
}

async fn snapshot(
    storage: &SolenStorage,
    window_utc_day: &str,
    daily_limit_tokens: u64,
) -> BudgetWindowSnapshot {
    storage
        .window_snapshot(&BudgetWindowQuery {
            window_utc_day: window_utc_day.to_owned(),
            daily_limit_tokens,
        })
        .await
        .expect("window snapshot")
}

async fn scalar_i64(storage: &SolenStorage, sql: &str) -> i64 {
    let row = storage
        .writer()
        .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
        .await
        .expect("scalar query")
        .expect("scalar row");
    row.try_get_by_index(0).expect("scalar column")
}

#[tokio::test]
async fn reserve_is_idempotent_and_exhausted_creates_no_row() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;

    let first = storage
        .reserve_attempt(&reserve_request("attempt-a", DAY, 100, 250, 1_000))
        .await
        .expect("reserve a");
    match first {
        BudgetReserveOutcome::Reserved {
            attempt_id,
            reserved_tokens,
            window,
        } => {
            assert_eq!(attempt_id.as_str(), "attempt-a");
            assert_eq!(reserved_tokens, 100);
            assert_eq!(window.used_tokens, 100);
            assert_eq!(window.outstanding_tokens, 100);
            assert_eq!(window.remaining_tokens, 150);
            assert_eq!(window.reserved_attempts, 1);
        }
        other @ (BudgetReserveOutcome::AlreadyRecorded { .. }
        | BudgetReserveOutcome::Exhausted { .. }) => panic!("expected Reserved, got {other:?}"),
    }

    let replay = storage
        .reserve_attempt(&reserve_request("attempt-a", DAY, 100, 250, 1_001))
        .await
        .expect("replay a");
    assert_eq!(
        replay,
        BudgetReserveOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-a"),
            status: BudgetAttemptStatus::Reserved,
            reserved_tokens: 100,
        }
    );

    let second = storage
        .reserve_attempt(&reserve_request("attempt-b", DAY, 150, 250, 1_002))
        .await
        .expect("reserve b");
    assert!(matches!(second, BudgetReserveOutcome::Reserved { .. }));

    let exhausted = storage
        .reserve_attempt(&reserve_request("attempt-c", DAY, 1, 250, 1_003))
        .await
        .expect("reserve c");
    match exhausted {
        BudgetReserveOutcome::Exhausted {
            attempt_id,
            requested_tokens,
            window,
        } => {
            assert_eq!(attempt_id.as_str(), "attempt-c");
            assert_eq!(requested_tokens, 1);
            assert_eq!(window.used_tokens, 250);
            assert_eq!(window.remaining_tokens, 0);
            assert_eq!(window.reserved_attempts, 2);
        }
        other @ (BudgetReserveOutcome::Reserved { .. }
        | BudgetReserveOutcome::AlreadyRecorded { .. }) => {
            panic!("expected Exhausted, got {other:?}")
        }
    }
    assert_eq!(
        scalar_i64(&storage, "SELECT COUNT(*) FROM token_budget_attempts").await,
        2
    );
    assert_eq!(
        scalar_i64(
            &storage,
            "SELECT COUNT(*) FROM token_budget_attempts WHERE attempt_id = 'attempt-c'"
        )
        .await,
        0
    );
    let window = snapshot(&storage, DAY, 250).await;
    assert_eq!(window.used_tokens, 250);
    assert_eq!(window.reserved_attempts, 2);
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn release_frees_quota_and_terminal_replays_do_not_double_charge() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;

    let reserved = storage
        .reserve_attempt(&reserve_request("attempt-a", DAY, 60, 100, 1_000))
        .await
        .expect("reserve a");
    assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));
    let blocked = storage
        .reserve_attempt(&reserve_request("attempt-b", DAY, 60, 100, 1_001))
        .await
        .expect("reserve b blocked");
    assert!(matches!(blocked, BudgetReserveOutcome::Exhausted { .. }));

    assert_eq!(
        storage
            .release_attempt(&release_request("attempt-a", 1_002))
            .await
            .expect("release a"),
        BudgetReleaseOutcome::Released {
            attempt_id: BudgetAttemptId::new("attempt-a"),
        }
    );
    let freed = snapshot(&storage, DAY, 100).await;
    assert_eq!(freed.used_tokens, 0);
    assert_eq!(freed.outstanding_tokens, 0);
    assert_eq!(freed.remaining_tokens, 100);
    assert_eq!(freed.released_attempts, 1);

    assert_eq!(
        storage
            .release_attempt(&release_request("attempt-a", 1_003))
            .await
            .expect("release replay"),
        BudgetReleaseOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-a"),
            status: BudgetAttemptStatus::Released,
        }
    );
    assert_eq!(
        storage
            .settle_attempt(&settle_request("attempt-a", Some(10), 1_004))
            .await
            .expect("settle released"),
        BudgetSettleOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-a"),
            status: BudgetAttemptStatus::Released,
            actual_tokens: None,
        }
    );

    let retried = storage
        .reserve_attempt(&reserve_request("attempt-b", DAY, 60, 100, 1_005))
        .await
        .expect("reserve b after release");
    assert!(matches!(retried, BudgetReserveOutcome::Reserved { .. }));
    let after_retry = snapshot(&storage, DAY, 100).await;
    assert_eq!(after_retry.outstanding_tokens, 60);
    assert_eq!(after_retry.released_attempts, 1);
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn settled_attempts_replay_without_double_charge() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;
    let reserved = storage
        .reserve_attempt(&reserve_request("attempt-b", DAY, 60, 100, 1_000))
        .await
        .expect("reserve b");
    assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));
    let released = storage
        .reserve_attempt(&reserve_request("attempt-a", DAY, 20, 100, 1_001))
        .await
        .expect("reserve a");
    assert!(matches!(released, BudgetReserveOutcome::Reserved { .. }));
    assert!(matches!(
        storage
            .release_attempt(&release_request("attempt-a", 1_002))
            .await
            .expect("release a"),
        BudgetReleaseOutcome::Released { .. }
    ));

    let settled = storage
        .settle_attempt(&settle_request("attempt-b", Some(25), 1_003))
        .await
        .expect("settle b");
    match settled {
        BudgetSettleOutcome::Settled {
            actual_tokens,
            window,
            ..
        } => {
            assert_eq!(actual_tokens, 25);
            assert_eq!(window.settled_tokens, 25);
            assert_eq!(window.outstanding_tokens, 0);
            assert_eq!(window.used_tokens, 25);
            assert_eq!(window.remaining_tokens, 75);
        }
        other @ (BudgetSettleOutcome::Unsettled { .. }
        | BudgetSettleOutcome::AlreadyRecorded { .. }
        | BudgetSettleOutcome::NotFound { .. }) => panic!("expected Settled, got {other:?}"),
    }
    assert_eq!(
        storage
            .settle_attempt(&settle_request("attempt-b", Some(99), 1_004))
            .await
            .expect("settle replay"),
        BudgetSettleOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-b"),
            status: BudgetAttemptStatus::Settled,
            actual_tokens: Some(25),
        }
    );
    assert_eq!(
        storage
            .release_attempt(&release_request("attempt-b", 1_005))
            .await
            .expect("release settled"),
        BudgetReleaseOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-b"),
            status: BudgetAttemptStatus::Settled,
        }
    );
    assert_eq!(
        storage
            .reserve_attempt(&reserve_request("attempt-b", DAY, 60, 100, 1_006))
            .await
            .expect("reserve replay after settle"),
        BudgetReserveOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-b"),
            status: BudgetAttemptStatus::Settled,
            reserved_tokens: 60,
        }
    );

    let final_window = snapshot(&storage, DAY, 100).await;
    assert_eq!(final_window.settled_tokens, 25);
    assert_eq!(final_window.settled_attempts, 1);
    assert_eq!(final_window.released_attempts, 1);
    assert_eq!(final_window.used_tokens, 25);
    assert_eq!(
        scalar_i64(
            &storage,
            "SELECT COUNT(*) FROM token_budget_attempts WHERE status = 'settled' AND actual_tokens = 25"
        )
        .await,
        1
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn missing_attempts_report_not_found() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;
    assert_eq!(
        storage
            .settle_attempt(&settle_request("missing", Some(1), 1_007))
            .await
            .expect("settle missing"),
        BudgetSettleOutcome::NotFound {
            attempt_id: BudgetAttemptId::new("missing"),
        }
    );
    assert_eq!(
        storage
            .release_attempt(&release_request("missing", 1_008))
            .await
            .expect("release missing"),
        BudgetReleaseOutcome::NotFound {
            attempt_id: BudgetAttemptId::new("missing"),
        }
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn settle_records_actual_tokens_cross_midnight_in_original_window() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;
    let next_day = "2026-12-22";

    let reserved = storage
        .reserve_attempt(&reserve_request("attempt-a", DAY, 120, 500, 1_766_000_000))
        .await
        .expect("reserve");
    assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));

    let settled = storage
        .settle_attempt(&settle_request("attempt-a", Some(77), 1_766_090_000))
        .await
        .expect("settle after midnight");
    match settled {
        BudgetSettleOutcome::Settled {
            actual_tokens,
            window,
            ..
        } => {
            assert_eq!(actual_tokens, 77);
            assert_eq!(window.window_utc_day, DAY);
            assert_eq!(window.daily_limit_tokens, 500);
            assert_eq!(window.settled_tokens, 77);
            assert_eq!(window.outstanding_tokens, 0);
            assert_eq!(window.used_tokens, 77);
            assert_eq!(window.remaining_tokens, 423);
            assert_eq!(window.settled_attempts, 1);
            assert_eq!(window.reserved_attempts, 0);
        }
        other @ (BudgetSettleOutcome::Unsettled { .. }
        | BudgetSettleOutcome::AlreadyRecorded { .. }
        | BudgetSettleOutcome::NotFound { .. }) => panic!("expected Settled, got {other:?}"),
    }

    let start_day = snapshot(&storage, DAY, 500).await;
    assert_eq!(start_day.settled_tokens, 77);
    assert_eq!(start_day.used_tokens, 77);
    let following_day = snapshot(&storage, next_day, 500).await;
    assert_eq!(following_day.used_tokens, 0);
    assert_eq!(following_day.settled_attempts, 0);
    assert_eq!(
        scalar_i64(
            &storage,
            "SELECT COUNT(*) FROM token_budget_attempts \
             WHERE attempt_id = 'attempt-a' AND window_utc_day = '2026-12-21' \
               AND created_at = 1766000000 AND updated_at = 1766090000"
        )
        .await,
        1
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn unresolved_attempt_keeps_reservation_and_never_refunds() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;

    let reserved = storage
        .reserve_attempt(&reserve_request("attempt-a", DAY, 200, 300, 1_000))
        .await
        .expect("reserve a");
    assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));

    let unsettled = storage
        .settle_attempt(&settle_request("attempt-a", None, 1_010))
        .await
        .expect("settle without usage");
    match unsettled {
        BudgetSettleOutcome::Unsettled {
            attempt_id,
            reserved_tokens,
            window,
        } => {
            assert_eq!(attempt_id.as_str(), "attempt-a");
            assert_eq!(reserved_tokens, 200);
            assert_eq!(window.outstanding_tokens, 200);
            assert_eq!(window.used_tokens, 200);
            assert_eq!(window.remaining_tokens, 100);
            assert_eq!(window.reserved_attempts, 0);
            assert_eq!(window.unsettled_attempts, 1);
        }
        other @ (BudgetSettleOutcome::Settled { .. }
        | BudgetSettleOutcome::AlreadyRecorded { .. }
        | BudgetSettleOutcome::NotFound { .. }) => panic!("expected Unsettled, got {other:?}"),
    }

    let blocked = storage
        .reserve_attempt(&reserve_request("attempt-b", DAY, 101, 300, 1_011))
        .await
        .expect("reserve b blocked");
    assert!(matches!(blocked, BudgetReserveOutcome::Exhausted { .. }));
    let reserved_b = storage
        .reserve_attempt(&reserve_request("attempt-b", DAY, 100, 300, 1_012))
        .await
        .expect("reserve b");
    assert!(matches!(reserved_b, BudgetReserveOutcome::Reserved { .. }));

    assert_eq!(
        storage
            .settle_attempt(&settle_request("attempt-a", Some(50), 1_013))
            .await
            .expect("late usage on unresolved"),
        BudgetSettleOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-a"),
            status: BudgetAttemptStatus::Unsettled,
            actual_tokens: None,
        }
    );
    assert_eq!(
        storage
            .release_attempt(&release_request("attempt-a", 1_014))
            .await
            .expect("release unresolved"),
        BudgetReleaseOutcome::AlreadyRecorded {
            attempt_id: BudgetAttemptId::new("attempt-a"),
            status: BudgetAttemptStatus::Unsettled,
        }
    );
    let full = snapshot(&storage, DAY, 300).await;
    assert_eq!(full.outstanding_tokens, 300);
    assert_eq!(full.settled_tokens, 0);
    assert_eq!(full.used_tokens, 300);
    assert_eq!(full.unsettled_attempts, 1);
    assert_eq!(full.reserved_attempts, 1);

    assert_eq!(
        storage
            .release_attempt(&release_request("attempt-b", 1_015))
            .await
            .expect("release b"),
        BudgetReleaseOutcome::Released {
            attempt_id: BudgetAttemptId::new("attempt-b"),
        }
    );
    let after_release = snapshot(&storage, DAY, 300).await;
    assert_eq!(after_release.outstanding_tokens, 200);
    assert_eq!(after_release.used_tokens, 200);
    assert_eq!(after_release.remaining_tokens, 100);
    assert_eq!(
        scalar_i64(
            &storage,
            "SELECT COUNT(*) FROM token_budget_attempts \
             WHERE attempt_id = 'attempt-a' AND status = 'unresolved' AND actual_tokens IS NULL AND reserved_tokens = 200"
        )
        .await,
        1
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn crash_leftover_reserved_rows_still_count_after_reopen() {
    let root = TempDir::new().expect("tempdir");
    {
        let storage = open_storage(&root).await;
        let reserved = storage
            .reserve_attempt(&reserve_request("attempt-a", DAY, 300, 1_000, 1_000))
            .await
            .expect("reserve before crash");
        assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));
        storage
            .checkpoint_and_close()
            .await
            .expect("simulate crash");
    }

    let reopened = open_storage(&root).await;
    let persisted = snapshot(&reopened, DAY, 1_000).await;
    assert_eq!(persisted.reserved_attempts, 1);
    assert_eq!(persisted.outstanding_tokens, 300);
    assert_eq!(persisted.used_tokens, 300);
    assert_eq!(persisted.remaining_tokens, 700);

    let blocked = reopened
        .reserve_attempt(&reserve_request("attempt-b", DAY, 701, 1_000, 1_010))
        .await
        .expect("reserve over remaining");
    assert!(matches!(blocked, BudgetReserveOutcome::Exhausted { .. }));
    let allowed = reopened
        .reserve_attempt(&reserve_request("attempt-b", DAY, 700, 1_000, 1_011))
        .await
        .expect("reserve exact remaining");
    assert!(matches!(allowed, BudgetReserveOutcome::Reserved { .. }));

    assert_eq!(
        reopened
            .release_attempt(&release_request("attempt-a", 1_012))
            .await
            .expect("release stale reservation"),
        BudgetReleaseOutcome::Released {
            attempt_id: BudgetAttemptId::new("attempt-a"),
        }
    );
    let released = snapshot(&reopened, DAY, 1_000).await;
    assert_eq!(released.used_tokens, 700);
    assert_eq!(released.released_attempts, 1);
    assert_eq!(released.reserved_attempts, 1);
    let reclaimed = reopened
        .reserve_attempt(&reserve_request("attempt-c", DAY, 300, 1_000, 1_013))
        .await
        .expect("reserve reclaimed quota");
    assert!(matches!(reclaimed, BudgetReserveOutcome::Reserved { .. }));
    assert_eq!(snapshot(&reopened, DAY, 1_000).await.used_tokens, 1_000);
    reopened.checkpoint_and_close().await.expect("close");
}

async fn seed_prune_fixture(
    storage: &SolenStorage,
    old_day: &str,
    recent_day: &str,
    old_now: i64,
    recent_now: i64,
) {
    for (attempt_id, tokens) in [
        ("old-settled", 100_u64),
        ("old-released", 100),
        ("old-unresolved", 100),
        ("old-reserved", 100),
    ] {
        let outcome = storage
            .reserve_attempt(&reserve_request(
                attempt_id, old_day, tokens, 1_000, old_now,
            ))
            .await
            .expect("reserve old");
        assert!(matches!(outcome, BudgetReserveOutcome::Reserved { .. }));
    }
    assert!(matches!(
        storage
            .settle_attempt(&settle_request("old-settled", Some(80), old_now))
            .await
            .expect("settle old"),
        BudgetSettleOutcome::Settled { .. }
    ));
    assert!(matches!(
        storage
            .release_attempt(&release_request("old-released", old_now))
            .await
            .expect("release old"),
        BudgetReleaseOutcome::Released { .. }
    ));
    assert!(matches!(
        storage
            .settle_attempt(&settle_request("old-unresolved", None, old_now))
            .await
            .expect("unsettle old"),
        BudgetSettleOutcome::Unsettled { .. }
    ));
    assert!(matches!(
        storage
            .reserve_attempt(&reserve_request(
                "recent-settled",
                recent_day,
                100,
                1_000,
                recent_now
            ))
            .await
            .expect("reserve recent"),
        BudgetReserveOutcome::Reserved { .. }
    ));
    assert!(matches!(
        storage
            .settle_attempt(&settle_request("recent-settled", Some(90), recent_now))
            .await
            .expect("settle recent"),
        BudgetSettleOutcome::Settled { .. }
    ));
}

#[tokio::test]
async fn prune_expired_only_removes_old_settled_and_released_rows() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;
    let old_day = "2026-10-01";
    let recent_day = "2026-12-21";
    let old_now = 1_000_000_i64;
    let recent_now = 1_800_000_000_i64;
    seed_prune_fixture(&storage, old_day, recent_day, old_now, recent_now).await;

    let deleted = storage
        .prune_expired(&BudgetPruneRequest {
            now_unix: recent_now,
            retention_days: 30,
        })
        .await
        .expect("prune");
    assert_eq!(deleted, 2);
    let repeated = storage
        .prune_expired(&BudgetPruneRequest {
            now_unix: recent_now,
            retention_days: 30,
        })
        .await
        .expect("prune again");
    assert_eq!(repeated, 0);

    assert_eq!(
        scalar_i64(&storage, "SELECT COUNT(*) FROM token_budget_attempts").await,
        3
    );
    assert_eq!(
        scalar_i64(
            &storage,
            "SELECT COUNT(*) FROM token_budget_attempts \
             WHERE status IN ('settled', 'released') AND attempt_id LIKE 'old-%'"
        )
        .await,
        0
    );
    assert_eq!(
        scalar_i64(
            &storage,
            "SELECT COUNT(*) FROM token_budget_attempts \
             WHERE attempt_id IN ('old-reserved', 'old-unresolved') \
               AND status IN ('reserved', 'unresolved')"
        )
        .await,
        2
    );
    let old_window = snapshot(&storage, old_day, 1_000).await;
    assert_eq!(old_window.reserved_attempts, 1);
    assert_eq!(old_window.unsettled_attempts, 1);
    assert_eq!(old_window.settled_attempts, 0);
    assert_eq!(old_window.released_attempts, 0);
    assert_eq!(old_window.outstanding_tokens, 200);
    assert_eq!(old_window.used_tokens, 200);
    let recent_window = snapshot(&storage, recent_day, 1_000).await;
    assert_eq!(recent_window.settled_tokens, 90);
    assert_eq!(recent_window.settled_attempts, 1);
    assert_eq!(recent_window.used_tokens, 90);
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_reservations_never_exceed_daily_limit() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;
    let mut handles = Vec::new();
    for index in 0_i64..8_i64 {
        let storage = storage.clone();
        let request = reserve_request(
            &format!("attempt-{index}"),
            DAY,
            100,
            300,
            1_000_i64.saturating_add(index),
        );
        handles.push(tokio::spawn(async move {
            storage.reserve_attempt(&request).await
        }));
    }
    let mut reserved = 0_usize;
    let mut exhausted = 0_usize;
    for handle in handles {
        match handle.await.expect("join reserve").expect("reserve") {
            BudgetReserveOutcome::Reserved { .. } => reserved += 1,
            BudgetReserveOutcome::Exhausted { .. } => exhausted += 1,
            other @ BudgetReserveOutcome::AlreadyRecorded { .. } => {
                panic!("unexpected outcome {other:?}")
            }
        }
    }
    assert_eq!(reserved, 3);
    assert_eq!(exhausted, 5);
    let window = snapshot(&storage, DAY, 300).await;
    assert_eq!(window.used_tokens, 300);
    assert_eq!(window.reserved_attempts, 3);
    assert_eq!(window.remaining_tokens, 0);
    assert_eq!(
        scalar_i64(&storage, "SELECT COUNT(*) FROM token_budget_attempts").await,
        3
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_duplicate_attempt_ids_reserve_once() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;
    let mut handles = Vec::new();
    for _ in 0..8_i64 {
        let storage = storage.clone();
        let request = reserve_request("attempt-dup", DAY, 250, 1_000, 2_000);
        handles.push(tokio::spawn(async move {
            storage.reserve_attempt(&request).await
        }));
    }
    let mut reserved = 0_usize;
    let mut already = 0_usize;
    for handle in handles {
        match handle.await.expect("join reserve").expect("reserve") {
            BudgetReserveOutcome::Reserved { .. } => reserved += 1,
            BudgetReserveOutcome::AlreadyRecorded {
                status,
                reserved_tokens,
                ..
            } => {
                assert_eq!(status, BudgetAttemptStatus::Reserved);
                assert_eq!(reserved_tokens, 250);
                already += 1;
            }
            other @ BudgetReserveOutcome::Exhausted { .. } => {
                panic!("unexpected outcome {other:?}")
            }
        }
    }
    assert_eq!(reserved, 1);
    assert_eq!(already, 7);
    let window = snapshot(&storage, DAY, 1_000).await;
    assert_eq!(window.used_tokens, 250);
    assert_eq!(window.reserved_attempts, 1);
    assert_eq!(
        scalar_i64(&storage, "SELECT COUNT(*) FROM token_budget_attempts").await,
        1
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn settle_after_reopen_keeps_original_daily_limit_in_window() {
    let root = TempDir::new().expect("tempdir");
    {
        let storage = open_storage(&root).await;
        let reserved = storage
            .reserve_attempt(&reserve_request("attempt-reopen", DAY, 150, 900, 1_000))
            .await
            .expect("reserve");
        assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));
        storage.checkpoint_and_close().await.expect("close");
    }
    let reopened = open_storage(&root).await;
    let settled = reopened
        .settle_attempt(&settle_request("attempt-reopen", Some(40), 1_010))
        .await
        .expect("settle after reopen");
    match settled {
        BudgetSettleOutcome::Settled {
            actual_tokens,
            window,
            ..
        } => {
            assert_eq!(actual_tokens, 40);
            assert_eq!(window.window_utc_day, DAY);
            assert_eq!(window.daily_limit_tokens, 900);
            assert_eq!(window.remaining_tokens, 860);
            assert_eq!(window.settled_tokens, 40);
        }
        other @ (BudgetSettleOutcome::Unsettled { .. }
        | BudgetSettleOutcome::AlreadyRecorded { .. }
        | BudgetSettleOutcome::NotFound { .. }) => panic!("expected Settled, got {other:?}"),
    }
    reopened.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn invalid_inputs_fail_closed() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;

    let empty_id = storage
        .reserve_attempt(&reserve_request("  ", DAY, 10, 100, 1_000))
        .await;
    assert!(matches!(empty_id, Err(SolenError::Permanent { .. })));

    for bad_day in ["2026-13-01", "2026-12-32", "2026-1-1", "not-a-day", ""] {
        let outcome = storage
            .reserve_attempt(&reserve_request("attempt-day", bad_day, 10, 100, 1_000))
            .await;
        assert!(
            matches!(outcome, Err(SolenError::Permanent { .. })),
            "bad day {bad_day} must fail"
        );
    }

    let mut missing_provider = reserve_request("attempt-provider", DAY, 10, 100, 1_000);
    missing_provider.provider_id = " ".to_owned();
    assert!(matches!(
        storage.reserve_attempt(&missing_provider).await,
        Err(SolenError::Permanent { .. })
    ));

    let mut missing_model = reserve_request("attempt-model", DAY, 10, 100, 1_000);
    missing_model.model.clear();
    assert!(matches!(
        storage.reserve_attempt(&missing_model).await,
        Err(SolenError::Permanent { .. })
    ));

    let zero_retention = storage
        .prune_expired(&BudgetPruneRequest {
            now_unix: 1_000,
            retention_days: 0,
        })
        .await;
    assert!(matches!(zero_retention, Err(SolenError::Permanent { .. })));

    let empty_settle = storage
        .settle_attempt(&settle_request("", Some(1), 1_000))
        .await;
    assert!(matches!(empty_settle, Err(SolenError::Permanent { .. })));
    let empty_release = storage.release_attempt(&release_request(" ", 1_000)).await;
    assert!(matches!(empty_release, Err(SolenError::Permanent { .. })));

    assert_eq!(
        scalar_i64(&storage, "SELECT COUNT(*) FROM token_budget_attempts").await,
        0
    );
    storage.checkpoint_and_close().await.expect("close");
}

#[tokio::test]
async fn mixed_reserved_and_unresolved_buckets_sum_exact_tokens_per_status() {
    let root = TempDir::new().expect("tempdir");
    let storage = open_storage(&root).await;

    for (attempt_id, tokens, now_unix) in [
        ("attempt-reserved", 1_000_u64, 1_000_i64),
        ("attempt-unresolved", 100, 1_001),
    ] {
        let reserved = storage
            .reserve_attempt(&reserve_request(attempt_id, DAY, tokens, 5_000, now_unix))
            .await
            .expect("reserve");
        assert!(matches!(reserved, BudgetReserveOutcome::Reserved { .. }));
    }
    assert!(matches!(
        storage
            .settle_attempt(&settle_request("attempt-unresolved", None, 1_002))
            .await
            .expect("settle without usage"),
        BudgetSettleOutcome::Unsettled { .. }
    ));

    let mixed = snapshot(&storage, DAY, 5_000).await;
    assert_eq!(mixed.reserved_tokens, 1_000);
    assert_eq!(mixed.unresolved_tokens, 100);
    assert_eq!(
        mixed.outstanding_tokens,
        mixed
            .reserved_tokens
            .saturating_add(mixed.unresolved_tokens)
    );
    assert_eq!(mixed.outstanding_tokens, 1_100);
    assert_eq!(mixed.used_tokens, 1_100);
    assert_eq!(mixed.reserved_attempts, 1);
    assert_eq!(mixed.unsettled_attempts, 1);
    storage.checkpoint_and_close().await.expect("close");
}

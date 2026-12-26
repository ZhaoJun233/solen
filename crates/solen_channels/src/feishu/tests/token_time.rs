use super::{
    BoundedImage, BoxFuture, FeishuChannel, Fixture, ImageFetchError, ImageFetchPort, SolenError,
    Status, SyntheticApi, Value, failed, issue, json, setup,
};
use solen_core::ports::{MonotonicClock, SecretValue};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::Duration;

#[derive(Default)]
pub(super) struct ManualClock(pub AtomicU64);

impl MonotonicClock for ManualClock {
    fn now_monotonic(&self) -> Duration {
        Duration::from_secs(self.0.load(SeqCst))
    }
}

pub(super) fn setup_timed() -> (FeishuChannel, Arc<Fixture>, Arc<ManualClock>) {
    let (mut channel, wall) = setup();
    let clock = Arc::new(ManualClock::default());
    channel.monotonic = clock.clone();
    channel.tokens.set_monotonic_clock(clock.clone());
    (channel, wall, clock)
}

#[test]
fn challenge_refill_ignores_wall_jumps_and_keeps_partial_credit() {
    let (channel, wall, clock) = setup_timed();
    for _ in 0..5 {
        channel.take_challenge().unwrap();
    }
    let denied = Err(Status::TooManyRequests);
    assert_eq!(channel.take_challenge(), denied);
    wall.now.fetch_add(3600, SeqCst);
    assert_eq!(channel.take_challenge(), denied);
    wall.now.store(1, SeqCst);
    for sec in 1..6 {
        clock.0.store(sec, SeqCst);
        assert_eq!(channel.take_challenge(), denied);
    }
    clock.0.store(6, SeqCst);
    channel.take_challenge().unwrap();
    assert_eq!(channel.take_challenge(), denied);
}

struct BotInfo;
impl ImageFetchPort for BotInfo {
    fn fetch_image<'a>(
        &'a self,
        _: &'a str,
        _: usize,
    ) -> BoxFuture<'a, Result<BoundedImage, ImageFetchError>> {
        panic!("bot discovery must not fetch images")
    }
}
impl SyntheticApi for BotInfo {
    fn respond<'a>(
        &'a self,
        path: &'a str,
        _: Option<&'a Value>,
        token: Option<&'a SecretValue>,
    ) -> BoxFuture<'a, Result<(http::StatusCode, Value), SolenError>> {
        assert_eq!(path, "/open-apis/bot/v3/info");
        assert!(token.is_some());
        Box::pin(async {
            Ok((
                http::StatusCode::OK,
                json!({"code":0,"bot":{"open_id":"ou_fixture"}}),
            ))
        })
    }
}

#[tokio::test]
async fn discovered_identity_expires_only_after_monotonic_ttl() {
    let (mut channel, wall, clock) = setup_timed();
    channel.use_synthetic_api(Arc::new(BotInfo));
    issue(&channel, 60).await.unwrap();
    channel.refresh_bot(None).await.unwrap();
    wall.now.fetch_add(3600, SeqCst);
    clock.0.store(1799, SeqCst);
    assert_eq!(channel.resolved_bot().as_deref(), Some("ou_fixture"));
    wall.now.store(1, SeqCst);
    clock.0.store(1800, SeqCst);
    assert_eq!(channel.resolved_bot(), None);
}

#[tokio::test]
async fn local_deadline_overflow_is_rejected() {
    let (mut channel, _, clock) = setup_timed();
    channel.use_synthetic_api(Arc::new(BotInfo));
    clock.0.store(u64::MAX - 1000, SeqCst);
    issue(&channel, 60).await.unwrap();
    assert!(channel.refresh_bot(None).await.is_err());
    assert_eq!(channel.resolved_bot(), None);
    clock.0.store(u64::MAX, SeqCst);
    assert!(issue(&channel, u64::MAX).await.is_err());
    assert_eq!(channel.take_challenge(), Err(Status::TooManyRequests));
}

#[tokio::test]
async fn wall_jumps_do_not_change_token_expiry_or_error_backoff() {
    let (channel, wall, clock) = setup_timed();
    let first = issue(&channel, 60).await.unwrap();
    for unix in [2_000_000_000, 1] {
        wall.now.store(unix, SeqCst);
        assert_eq!(
            issue(&channel, 60).await.unwrap().generation,
            first.generation
        );
    }
    clock.0.store(47, SeqCst);
    assert_eq!(
        issue(&channel, 60).await.unwrap().generation,
        first.generation
    );
    clock.0.store(48, SeqCst);
    assert!(
        channel
            .tokens
            .get(|_, _| async { Err(failed()) })
            .await
            .is_err()
    );
    clock.0.store(49, SeqCst);
    for unix in [2_000_000_000, 1] {
        wall.now.store(unix, SeqCst);
        assert!(issue(&channel, 60).await.is_err());
    }
    clock.0.store(50, SeqCst);
    assert!(issue(&channel, 60).await.unwrap().generation > first.generation);
}

#[tokio::test]
async fn refresh_must_finish_before_monotonic_hard_expiry() {
    let (channel, wall, clock) = setup_timed();
    let result = channel
        .tokens
        .get(|_, _| async {
            wall.now.store(1, SeqCst);
            clock.0.store(60, SeqCst);
            Ok((SecretValue::new("synthetic"), 60))
        })
        .await;
    assert!(result.is_err());
}

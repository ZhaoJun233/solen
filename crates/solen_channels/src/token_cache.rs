//! One cache per immutable (channel, app, token origin). Rotation supersedes even a live flight.
use crate::read_now_unix;
use aster_forge_utils::time::TimeSource;
use sha2::{Digest, Sha256};
use solen_core::{
    channel::ChannelKind,
    error::SolenError,
    ports::{SecretStore, SecretValue},
};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

#[derive(Clone, Debug)]
pub(crate) struct IssuedToken {
    pub value: SecretValue,
    pub generation: u64,
}
type Output = Result<IssuedToken, SolenError>;
/// Storage exposes this sentinel revision while a credential commit is in flight and its
/// outcome has not been applied to memory. It must never be cached, matched, or published.
const CREDENTIAL_REVISION_UNSTABLE: u64 = u64::MAX;
fn is_unstable_revision(revision: Option<u64>) -> bool {
    revision == Some(CREDENTIAL_REVISION_UNSTABLE)
}
/// Result published to waiters bound to the credential fingerprint and hard expiry of the flight.
#[derive(Clone)]
struct FlightResult {
    output: Output,
    fingerprint: Option<[u8; 32]>,
    hard_expires_at: Option<i64>,
    // Bind the published result to the credential state observed when it was published.
    credential_epoch: u64,
    credential_revision: Option<u64>,
}
type Flight = watch::Sender<Option<FlightResult>>;
#[derive(Default)]
enum State {
    #[default]
    Empty,
    Cached(IssuedToken, i64),
    InFlight(Flight),
    Backoff(i64, SolenError),
}
#[derive(Default)]
struct Inner {
    fingerprint: Option<[u8; 32]>,
    // Monotonic version of observed credential transitions (including deletion and same-value
    // restoration), so waiters never accept a token across an ABA identity change.
    credential_epoch: u64,
    // Last store commit revision observed together with the cached credential state.
    credential_revision: Option<u64>,
    generation: u64,
    invalidated_up_to: u64,
    state: State,
}

pub(crate) struct SingleflightTokenCache {
    scope: (ChannelKind, String, String),
    reference: String,
    secrets: Arc<dyn SecretStore>,
    clock: Arc<dyn TimeSource>,
    // Serialize credential observations only; never hold this across the upstream request.
    observation: tokio::sync::Mutex<()>,
    inner: Mutex<Inner>,
}
struct Leader<'a> {
    cache: &'a SingleflightTokenCache,
    tx: Flight,
    credential_epoch: u64,
    credential_revision: Option<u64>,
    fingerprint: Option<[u8; 32]>,
}
impl Drop for Leader<'_> {
    fn drop(&mut self) {
        let mut inner = self.cache.lock();
        if matches!(&inner.state,State::InFlight(tx) if tx.same_channel(&self.tx)) {
            inner.state = State::Empty;
        }
        // Closing the final sender wakes every subscriber, including not-yet-polled ones.
    }
}
fn denied() -> SolenError {
    SolenError::PolicyDenied {
        component: "channels",
        reason: "token_unavailable",
    }
}
fn usable(secret: &SecretValue) -> bool {
    !secret.expose().trim().is_empty() && !secret.expose().chars().any(char::is_control)
}
fn same_fingerprint(left: Option<[u8; 32]>, right: Option<[u8; 32]>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => bool::from(left.as_slice().ct_eq(right.as_slice())),
        (None, None) => true,
        _ => false,
    }
}
impl SingleflightTokenCache {
    pub fn new(
        scope: (ChannelKind, String, String),
        reference: String,
        secrets: Arc<dyn SecretStore>,
        clock: Arc<dyn TimeSource>,
    ) -> Self {
        Self {
            scope,
            reference,
            secrets,
            clock,
            observation: tokio::sync::Mutex::default(),
            inner: Mutex::default(),
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn invalidate_generation(&self, generation: u64) {
        let mut inner = self.lock();
        inner.invalidated_up_to = inner.invalidated_up_to.max(generation);
        if matches!(&inner.state, State::Cached(token,_) if token.generation==generation) {
            inner.state = State::Empty;
        }
    }
    fn store_revision(&self) -> Option<u64> {
        self.secrets.credential_revision()
    }
    async fn observe(&self) -> Result<SecretValue, SolenError> {
        for _attempt in 0..3 {
            let rev_before = self.store_revision();
            let value = self
                .secrets
                .resolve(&self.reference)
                .await
                .ok()
                .flatten()
                .filter(usable);
            let rev_after = self.store_revision();
            let mut inner = self.lock();
            // Re-read under the state lock so a revision that advanced after the bracketing read
            // cannot be recorded as observed with a stale snapshot.
            let rev_locked = self.store_revision();
            if is_unstable_revision(rev_before)
                || is_unstable_revision(rev_after)
                || is_unstable_revision(rev_locked)
                || rev_before != rev_after
                || rev_after != rev_locked
            {
                // A credential commit is in flight or raced with this read; drop any cached
                // identity state and re-read instead of trusting a possibly pre-commit snapshot.
                if inner.fingerprint.is_some() || inner.credential_revision.is_some() {
                    inner.credential_epoch = inner.credential_epoch.saturating_add(1);
                }
                inner.state = State::Empty;
                continue;
            }
            let Some(value) = value else {
                let changed = inner.fingerprint.is_some() || inner.credential_revision != rev_after;
                inner.fingerprint = None;
                inner.credential_revision = rev_after;
                if changed {
                    inner.credential_epoch = inner.credential_epoch.saturating_add(1);
                }
                inner.state = State::Empty;
                return Err(denied());
            };
            let fingerprint: [u8; 32] = Sha256::digest(value.expose().as_bytes()).into();
            let fingerprint_changed = !same_fingerprint(inner.fingerprint, Some(fingerprint));
            let revision_changed = inner.credential_revision != rev_after;
            if fingerprint_changed || revision_changed {
                inner.state = State::Empty;
                inner.fingerprint = Some(fingerprint);
                inner.credential_epoch = inner.credential_epoch.saturating_add(1);
            }
            inner.credential_revision = rev_after;
            return Ok(value);
        }
        let mut inner = self.lock();
        if inner.fingerprint.is_some() || inner.credential_revision.is_some() {
            inner.credential_epoch = inner.credential_epoch.saturating_add(1);
        }
        inner.fingerprint = None;
        inner.state = State::Empty;
        Err(denied())
    }
    pub async fn get<F: Future<Output = Result<(SecretValue, u64), SolenError>> + Send>(
        &self,
        refresh: impl FnOnce(String, SecretValue) -> F + Send,
    ) -> Output {
        loop {
            let serial = self.observation.lock().await;
            let secret = self.observe().await?;
            let election = {
                let mut inner = self.lock();
                let now = read_now_unix(self.clock.as_ref());
                let store_revision = self.store_revision();
                let revision_current = store_revision == inner.credential_revision
                    && !is_unstable_revision(store_revision);
                if !revision_current
                    && (is_unstable_revision(store_revision)
                        || matches!(&inner.state, State::Cached(..) | State::Backoff(..)))
                {
                    // The store advanced past the state this observation produced; do not serve
                    // it, re-observe under a fresh synchronous revision instead.
                    inner.state = State::Empty;
                    if inner.fingerprint.is_some() || inner.credential_revision.is_some() {
                        inner.credential_epoch = inner.credential_epoch.saturating_add(1);
                    }
                    None
                } else {
                    Some(match &inner.state {
                        State::Cached(token, soft) if now < *soft => return Ok(token.clone()),
                        State::Backoff(until, error) if now < *until => {
                            return Err(error.clone());
                        }
                        State::InFlight(tx) => Err(tx.subscribe()),
                        State::Empty | State::Cached(..) | State::Backoff(..) => {
                            let (tx, _) = watch::channel(None);
                            let credential_epoch = inner.credential_epoch;
                            let credential_revision = inner.credential_revision;
                            let fingerprint = inner.fingerprint;
                            inner.state = State::InFlight(tx.clone());
                            Ok(Leader {
                                cache: self,
                                tx,
                                credential_epoch,
                                credential_revision,
                                fingerprint,
                            })
                        }
                    })
                }
            };
            let Some(election) = election else {
                continue;
            };
            drop(serial);
            match election {
                Err(mut rx) => {
                    if rx.changed().await.is_err() {
                        continue;
                    }
                    let Some(published) = rx.borrow_and_update().clone() else {
                        continue;
                    };
                    if self.waiter_can_use(&published).await {
                        return published.output;
                    }
                }
                Ok(leader) => {
                    let started = read_now_unix(self.clock.as_ref());
                    let result = refresh(self.scope.1.clone(), secret).await;
                    let _serial = self.observation.lock().await;
                    self.observe().await?;
                    return self.finish(&leader, started, result);
                }
            }
        }
    }
    async fn resolve_usable(&self) -> Option<SecretValue> {
        self.secrets
            .resolve(&self.reference)
            .await
            .ok()
            .flatten()
            .filter(usable)
    }
    async fn resolve_fingerprint(&self) -> Option<[u8; 32]> {
        let value = self.resolve_usable().await?;
        Some(Sha256::digest(value.expose().as_bytes()).into())
    }
    fn waiter_state_valid(
        &self,
        generation: u64,
        hard_expires_at: i64,
        expected: [u8; 32],
        expected_epoch: u64,
        expected_revision: Option<u64>,
    ) -> bool {
        let inner = self.lock();
        let store_revision = self.store_revision();
        let fingerprint_matches = inner
            .fingerprint
            .is_some_and(|current| bool::from(current.as_slice().ct_eq(expected.as_slice())));
        read_now_unix(self.clock.as_ref()) < hard_expires_at
            && generation > inner.invalidated_up_to
            && generation == inner.generation
            && inner.credential_epoch == expected_epoch
            && inner.credential_revision == expected_revision
            && !is_unstable_revision(store_revision)
            && store_revision == expected_revision
            && fingerprint_matches
    }
    async fn waiter_can_use(&self, published: &FlightResult) -> bool {
        let Ok(token) = &published.output else {
            return false;
        };
        let Some(hard) = published.hard_expires_at else {
            return false;
        };
        let Some(expected) = published.fingerprint else {
            return false;
        };
        let epoch = published.credential_epoch;
        let revision = published.credential_revision;
        if !self.waiter_state_valid(token.generation, hard, expected, epoch, revision) {
            return false;
        }
        // A single async secret read may return a snapshot captured before a concurrent delete or
        // rotation. Require two consecutive observations to agree with the published credential
        // and keep the cache epoch and store commit revision unchanged across both awaits.
        let Some(first) = self.resolve_fingerprint().await else {
            return false;
        };
        if !bool::from(first.as_slice().ct_eq(expected.as_slice()))
            || !self.waiter_state_valid(token.generation, hard, expected, epoch, revision)
        {
            return false;
        }
        let Some(second) = self.resolve_fingerprint().await else {
            return false;
        };
        bool::from(second.as_slice().ct_eq(expected.as_slice()))
            && self.waiter_state_valid(token.generation, hard, expected, epoch, revision)
    }
    fn finish(
        &self,
        leader: &Leader<'_>,
        started: i64,
        result: Result<(SecretValue, u64), SolenError>,
    ) -> Output {
        let mut inner = self.lock();
        let store_revision = self.store_revision();
        if is_unstable_revision(store_revision) {
            inner.state = State::Empty;
            return Err(denied());
        }
        if !matches!(&inner.state,State::InFlight(tx) if tx.same_channel(&leader.tx)) {
            return Err(denied());
        }
        if inner.credential_epoch != leader.credential_epoch
            || inner.credential_revision != leader.credential_revision
            || store_revision != leader.credential_revision
            || !same_fingerprint(inner.fingerprint, leader.fingerprint)
        {
            inner.state = State::Empty;
            return Err(denied());
        }
        let now = read_now_unix(self.clock.as_ref());
        let fingerprint = inner.fingerprint;
        let credential_epoch = inner.credential_epoch;
        let credential_revision = inner.credential_revision;
        let mut hard_expires_at = None;
        let output = result.and_then(|(value, ttl)| {
            let ttl = i64::try_from(ttl.min(2_592_000)).map_err(|_error| denied())?;
            let hard = started.checked_add(ttl).ok_or_else(denied)?;
            if !usable(&value) || ttl == 0 || now >= hard {
                return Err(denied());
            }
            let generation = inner.generation.checked_add(1).ok_or_else(denied)?;
            inner.generation = generation;
            let token = IssuedToken { value, generation };
            let soft = hard.saturating_sub(ttl.checked_div(5).unwrap_or_default().clamp(5, 300));
            inner.state = if ttl > 15 && now < soft {
                State::Cached(token.clone(), soft)
            } else {
                State::Empty
            };
            hard_expires_at = Some(hard);
            Ok(token)
        });
        if let Err(error) = &output {
            inner.state = State::Backoff(now.saturating_add(2), error.clone());
        }
        // Publication permission: the revision must still be the committed one at the moment the
        // flight result becomes visible, so waiters never receive a token across a commit or while
        // a commit is in flight.
        let publish_revision = self.store_revision();
        if is_unstable_revision(publish_revision) || publish_revision != credential_revision {
            inner.state = State::Empty;
            return Err(denied());
        }
        leader.tx.send_replace(Some(FlightResult {
            output: output.clone(),
            fingerprint,
            hard_expires_at,
            credential_epoch,
            credential_revision,
        }));
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solen_core::ports::BoxFuture;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct TestClock(AtomicI64);
    impl TimeSource for TestClock {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(self.0.load(Ordering::SeqCst), 0).expect("clock")
        }
    }
    struct PausingSecrets {
        value: Mutex<Option<String>>,
        pause_next: AtomicBool,
        release: Notify,
        reads: AtomicUsize,
    }
    impl PausingSecrets {
        fn new(value: &str) -> Arc<Self> {
            Arc::new(Self {
                value: Mutex::new(Some(value.into())),
                pause_next: AtomicBool::new(false),
                release: Notify::new(),
                reads: AtomicUsize::new(0),
            })
        }
    }
    impl SecretStore for PausingSecrets {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            Box::pin(async move {
                self.reads.fetch_add(1, Ordering::SeqCst);
                let snapshot = self.value.lock().expect("secret").clone();
                if self.pause_next.swap(false, Ordering::AcqRel) {
                    self.release.notified().await;
                }
                Ok(snapshot.map(SecretValue::new))
            })
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            _: &'a SecretValue,
            _: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(vec![]) })
        }
    }
    fn cache(secrets: &Arc<PausingSecrets>, clock: &Arc<TestClock>) -> SingleflightTokenCache {
        SingleflightTokenCache::new(
            (
                ChannelKind::QqOfficial,
                "app".into(),
                "https://example.com".into(),
            ),
            "synthetic".into(),
            secrets.clone(),
            clock.clone(),
        )
    }
    #[derive(Clone, Copy)]
    enum Change {
        Expire,
        Invalidate,
        Delete,
        Rotate,
    }
    async fn waiter_rejects_stale_after_resolve(change: Change) {
        let clock = Arc::new(TestClock(AtomicI64::new(1_000)));
        let secrets = PausingSecrets::new("same");
        let cache = cache(&secrets, &clock);
        let go = Notify::new();
        let leader_refreshes = AtomicUsize::new(0);
        let mut leader = Box::pin(cache.get(|_, _| async {
            leader_refreshes.fetch_add(1, Ordering::SeqCst);
            go.notified().await;
            let ttl = if matches!(change, Change::Expire) {
                10
            } else {
                500
            };
            Ok((SecretValue::new("same"), ttl))
        }));
        assert!(futures_util::poll!(&mut leader).is_pending());
        let waiter_refreshes = AtomicUsize::new(0);
        let mut waiter = Box::pin(cache.get(|_, _| async {
            waiter_refreshes.fetch_add(1, Ordering::SeqCst);
            Ok((SecretValue::new("waiter-fresh"), 500))
        }));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        go.notify_one();
        let first = leader.await.expect("leader");
        assert_eq!(first.generation, 1);
        assert_eq!(leader_refreshes.load(Ordering::SeqCst), 1);
        secrets.pause_next.store(true, Ordering::Release);
        assert!(futures_util::poll!(&mut waiter).is_pending());
        assert!(!secrets.pause_next.load(Ordering::Acquire));
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 4);
        let other_generation = match change {
            Change::Expire => {
                clock.0.fetch_add(10, Ordering::SeqCst);
                None
            }
            Change::Invalidate => {
                cache.invalidate_generation(first.generation);
                None
            }
            Change::Delete => {
                *secrets.value.lock().expect("secret") = None;
                let other = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    cache.get(|_, _| async { Ok((SecretValue::new("unused"), 60)) }),
                )
                .await
                .expect("other bounded");
                assert!(other.is_err());
                None
            }
            Change::Rotate => {
                *secrets.value.lock().expect("secret") = Some("rotated".into());
                let other = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    cache.get(|_, _| async { Ok((SecretValue::new("rotated-token"), 500)) }),
                )
                .await
                .expect("other bounded")
                .expect("rotated token");
                assert_eq!(other.generation, 2);
                Some(other.generation)
            }
        };
        secrets.release.notify_one();
        let late = tokio::time::timeout(std::time::Duration::from_millis(500), waiter)
            .await
            .expect("waiter bounded");
        match change {
            Change::Delete => assert!(late.is_err(), "deleted credential delivered token"),
            Change::Rotate => {
                let token = late.expect("cached rotated generation");
                assert_eq!(Some(token.generation), other_generation);
                assert_eq!(waiter_refreshes.load(Ordering::SeqCst), 0);
            }
            Change::Expire | Change::Invalidate => {
                let token = late.expect("fresh election");
                assert_ne!(token.generation, first.generation);
                assert_eq!(waiter_refreshes.load(Ordering::SeqCst), 1);
            }
        }
    }
    #[tokio::test]
    async fn waiter_rechecks_expiry_invalidation_deletion_and_rotation_after_resolve() {
        for change in [
            Change::Expire,
            Change::Invalidate,
            Change::Delete,
            Change::Rotate,
        ] {
            waiter_rejects_stale_after_resolve(change).await;
        }
    }
}

#[cfg(test)]
mod r4_tokens {
    use super::*;
    use solen_core::ports::BoxFuture;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering::SeqCst};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::time::timeout;
    const LIMIT: Duration = Duration::from_millis(500);
    #[derive(Default)]
    struct StaleSource {
        value: Mutex<Option<String>>,
        reads: AtomicUsize,
        entered: Notify,
        release: Notify,
        now: AtomicI64,
    }
    impl TimeSource for StaleSource {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(self.now.load(SeqCst), 0).unwrap()
        }
    }
    impl SecretStore for StaleSource {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            Box::pin(async move {
                let snapshot = self.value.lock().unwrap().clone();
                // Snapshot before suspending: the fourth read can return a stale value.
                if self.reads.fetch_add(1, SeqCst) == 3 {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Ok(snapshot.map(SecretValue::new))
            })
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            value: &'a SecretValue,
            _: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                *self.value.lock().unwrap() = Some(value.expose().into());
                Ok(())
            })
        }
        fn delete<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                *self.value.lock().unwrap() = None;
                Ok(())
            })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(vec![]) })
        }
    }
    async fn issue(cache: &SingleflightTokenCache) -> Option<u64> {
        timeout(
            LIMIT,
            cache.get(|_, _| async { Ok((SecretValue::new("new"), 500)) }),
        )
        .await
        .unwrap()
        .ok()
        .map(|v| v.generation)
    }
    async fn scenario(mode: &str) {
        let src = Arc::new(StaleSource::default());
        src.put("k", &SecretValue::new("initial"), 0).await.unwrap();
        let cache = SingleflightTokenCache::new(
            (
                ChannelKind::Feishu,
                "app".into(),
                "https://example.com".into(),
            ),
            "k".into(),
            src.clone(),
            src.clone(),
        );
        let gate = Notify::new();
        let ttl = if matches!(mode, "expired" | "advance" | "early") {
            10
        } else {
            500
        };
        let mut lead = Box::pin(cache.get(|_, _| async {
            gate.notified().await;
            Ok((SecretValue::new("first"), ttl))
        }));
        assert!(futures_util::poll!(&mut lead).is_pending());
        let calls = AtomicUsize::new(0);
        let mut waiter = Box::pin(cache.get(|_, _| async {
            calls.fetch_add(1, SeqCst);
            Ok((SecretValue::new("fresh"), 500))
        }));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        gate.notify_one();
        assert_eq!(timeout(LIMIT, lead).await.unwrap().unwrap().generation, 1);
        assert!(futures_util::poll!(&mut waiter).is_pending());
        timeout(LIMIT, src.entered.notified()).await.unwrap();
        assert_eq!(src.reads.load(SeqCst), 4);
        let mut other = None;
        match mode {
            "expired" => src.now.store(10, SeqCst),
            "early" => src.now.store(9, SeqCst),
            "invalidated" => cache.invalidate_generation(1),
            "deleted" | "only_delete" | "aba" => {
                src.delete("k").await.unwrap();
                if mode != "only_delete" {
                    assert_eq!(issue(&cache).await, None);
                }
                if mode == "aba" {
                    src.put("k", &SecretValue::new("initial"), 1).await.unwrap();
                }
            }
            "rotated" | "only_rotate" => {
                src.put("k", &SecretValue::new("second"), 1).await.unwrap();
                if mode == "rotated" {
                    other = issue(&cache).await;
                    assert_eq!(other, Some(2));
                }
            }
            "advance" => {
                other = issue(&cache).await;
                assert_eq!(other, Some(2));
                cache.invalidate_generation(1);
            }
            "cancel" => {
                drop(waiter);
                assert_eq!(issue(&cache).await, Some(1));
                return;
            }
            _ => panic!("unknown mode"),
        }
        let mut recovery = Box::pin(cache.get(|_, _| std::future::pending()));
        if mode == "aba" {
            assert!(futures_util::poll!(&mut recovery).is_pending());
            assert!(matches!(cache.lock().state, State::InFlight(_)));
            drop(recovery);
            assert!(matches!(cache.lock().state, State::Empty));
        }
        src.release.notify_one();
        let got = timeout(LIMIT, waiter)
            .await
            .unwrap()
            .ok()
            .map(|v| v.generation);
        let after = issue(&cache).await;
        let count = calls.load(SeqCst);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
        if mode == "early" {
            assert_eq!(got, Some(1));
            assert_eq!(after, Some(2));
            return;
        }
        if matches!(mode, "deleted" | "only_delete") {
            assert_eq!((got, after), (None, None));
            return;
        }
        assert_ne!(got, Some(1));
        assert_eq!(got, Some(2));
        assert_eq!(after, got);
        assert_eq!(count, usize::from(other.is_none()));
    }
    #[tokio::test]
    async fn stale_snapshot_delete_rotation_and_aba_are_rejected() {
        for mode in ["only_delete", "only_rotate", "aba"] {
            scenario(mode).await;
        }
    }
    #[tokio::test]
    async fn observed_credential_changes_and_expiry_controls_still_hold() {
        for mode in [
            "deleted",
            "rotated",
            "expired",
            "invalidated",
            "advance",
            "cancel",
            "early",
        ] {
            scenario(mode).await;
        }
    }
}

#[cfg(test)]
mod credential_revision_tests {
    use super::*;
    use solen_core::ports::BoxFuture;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::time::timeout;
    const LIMIT: Duration = Duration::from_millis(500);

    #[derive(Default)]
    struct VersionedSource {
        value: Mutex<Option<String>>,
        version: AtomicU64,
        reads: AtomicUsize,
        pause_at: AtomicUsize,
        entered: Notify,
        release: Notify,
    }
    impl TimeSource for VersionedSource {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(0, 0).unwrap()
        }
    }
    impl SecretStore for VersionedSource {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            Box::pin(async move {
                let snapshot = self.value.lock().unwrap().clone();
                let read = self.reads.fetch_add(1, SeqCst).saturating_add(1);
                if read == self.pause_at.load(SeqCst) {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Ok(snapshot.map(SecretValue::new))
            })
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            value: &'a SecretValue,
            _: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                *self.value.lock().unwrap() = Some(value.expose().into());
                self.version.fetch_add(1, SeqCst);
                Ok(())
            })
        }
        fn delete<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async move {
                *self.value.lock().unwrap() = None;
                self.version.fetch_add(1, SeqCst);
                Ok(())
            })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn credential_revision(&self) -> Option<u64> {
            Some(self.version.load(SeqCst))
        }
    }
    fn cache(source: &Arc<VersionedSource>) -> SingleflightTokenCache {
        SingleflightTokenCache::new(
            (
                ChannelKind::Feishu,
                "app".into(),
                "https://example.com".into(),
            ),
            "k".into(),
            source.clone(),
            source.clone(),
        )
    }
    async fn fresh(cache: &SingleflightTokenCache) -> Option<u64> {
        timeout(
            LIMIT,
            cache.get(|_, _| async { Ok((SecretValue::new("fresh"), 500)) }),
        )
        .await
        .unwrap()
        .ok()
        .map(|issued| issued.generation)
    }
    #[tokio::test]
    async fn same_value_restore_rejects_old_refresh_result() {
        let source = Arc::new(VersionedSource::default());
        source
            .put("k", &SecretValue::new("original"), 0)
            .await
            .unwrap();
        let cache = cache(&source);
        let gate = Notify::new();
        let mut leader = Box::pin(cache.get(|_, _| async {
            gate.notified().await;
            Ok((SecretValue::new("stale"), 500))
        }));
        assert!(futures_util::poll!(&mut leader).is_pending());
        let mut waiter = Box::pin(fresh(&cache));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        source.delete("k").await.unwrap();
        source
            .put("k", &SecretValue::new("original"), 1)
            .await
            .unwrap();
        gate.notify_one();
        assert!(timeout(LIMIT, &mut leader).await.unwrap().is_err());
        let served = timeout(LIMIT, waiter).await.unwrap();
        assert!(served.is_some());
        assert_eq!(fresh(&cache).await, served);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }
    #[tokio::test]
    async fn credential_change_during_waiter_final_recheck_rejects_stale_publication() {
        let source = Arc::new(VersionedSource::default());
        source
            .put("k", &SecretValue::new("original"), 0)
            .await
            .unwrap();
        source.pause_at.store(5, SeqCst);
        let cache = cache(&source);
        let gate = Notify::new();
        let mut leader = Box::pin(cache.get(|_, _| async {
            gate.notified().await;
            Ok((SecretValue::new("first"), 500))
        }));
        assert!(futures_util::poll!(&mut leader).is_pending());
        let mut waiter = Box::pin(fresh(&cache));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        gate.notify_one();
        let first = timeout(LIMIT, leader).await.unwrap().unwrap().generation;
        assert_eq!(first, 1);
        assert!(futures_util::poll!(&mut waiter).is_pending());
        timeout(LIMIT, source.entered.notified()).await.unwrap();
        assert_eq!(source.reads.load(SeqCst), 5);
        source
            .put("k", &SecretValue::new("rotated"), 2)
            .await
            .unwrap();
        source.release.notify_one();
        let served = timeout(LIMIT, waiter).await.unwrap().unwrap();
        assert_ne!(served, first);
        assert_eq!(fresh(&cache).await, Some(served));
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }
    #[tokio::test]
    async fn same_value_put_commit_rejects_old_refresh_result() {
        let source = Arc::new(VersionedSource::default());
        source
            .put("k", &SecretValue::new("original"), 0)
            .await
            .unwrap();
        let cache = cache(&source);
        let gate = Notify::new();
        let mut leader = Box::pin(cache.get(|_, _| async {
            gate.notified().await;
            Ok((SecretValue::new("stale"), 500))
        }));
        assert!(futures_util::poll!(&mut leader).is_pending());
        source
            .put("k", &SecretValue::new("original"), 1)
            .await
            .unwrap();
        gate.notify_one();
        assert!(timeout(LIMIT, &mut leader).await.unwrap().is_err());
        let served = timeout(LIMIT, fresh(&cache)).await.unwrap();
        assert!(served.is_some());
        assert_eq!(fresh(&cache).await, served);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }
    #[tokio::test]
    async fn serialized_change_during_first_observation_still_single_flights() {
        let source = Arc::new(VersionedSource::default());
        source
            .put("k", &SecretValue::new("original"), 0)
            .await
            .unwrap();
        source.pause_at.store(1, SeqCst);
        let cache = cache(&source);
        let first_refreshes = AtomicUsize::new(0);
        let mut first = Box::pin(cache.get(|_, secret| {
            first_refreshes.fetch_add(1, SeqCst);
            async move {
                assert_eq!(secret.expose(), "current");
                Ok((SecretValue::new("shared"), 500))
            }
        }));
        assert!(futures_util::poll!(&mut first).is_pending());
        timeout(LIMIT, source.entered.notified()).await.unwrap();
        source
            .put("k", &SecretValue::new("current"), 1)
            .await
            .unwrap();
        let second_refreshes = AtomicUsize::new(0);
        let mut second = Box::pin(cache.get(|_, _| {
            second_refreshes.fetch_add(1, SeqCst);
            async { Ok((SecretValue::new("second"), 500)) }
        }));
        assert!(futures_util::poll!(&mut second).is_pending());
        source.release.notify_one();
        let (left, right) = timeout(LIMIT, async { tokio::join!(first, second) })
            .await
            .unwrap();
        assert!(left.is_ok() && right.is_ok());
        assert_eq!(first_refreshes.load(SeqCst), 1);
        assert_eq!(second_refreshes.load(SeqCst), 0);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }

    struct AdvancingRevision {
        value: Mutex<Option<String>>,
        version: AtomicU64,
        armed: AtomicBool,
        calls: AtomicUsize,
        advance_at: usize,
    }
    impl AdvancingRevision {
        fn new(value: &str, advance_at: usize) -> Arc<Self> {
            Arc::new(Self {
                value: Mutex::new(Some(value.into())),
                version: AtomicU64::new(1),
                armed: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
                advance_at,
            })
        }
        fn arm(&self) {
            self.calls.store(0, SeqCst);
            self.armed.store(true, SeqCst);
        }
    }
    impl TimeSource for AdvancingRevision {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(0, 0).unwrap()
        }
    }
    impl SecretStore for AdvancingRevision {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            Box::pin(async move { Ok(self.value.lock().unwrap().clone().map(SecretValue::new)) })
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            _: &'a SecretValue,
            _: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn credential_revision(&self) -> Option<u64> {
            if self.armed.load(SeqCst) {
                let call = self.calls.fetch_add(1, SeqCst).saturating_add(1);
                if call == self.advance_at {
                    self.version.store(2, SeqCst);
                }
            }
            Some(self.version.load(SeqCst))
        }
    }
    fn advancing_cache(source: &Arc<AdvancingRevision>) -> SingleflightTokenCache {
        SingleflightTokenCache::new(
            (
                ChannelKind::Feishu,
                "app".into(),
                "https://example.com".into(),
            ),
            "k".into(),
            source.clone(),
            source.clone(),
        )
    }
    #[tokio::test]
    async fn revision_change_after_bracketed_observation_blocks_stale_cached_publication() {
        let source = AdvancingRevision::new("same", 4);
        let cache = advancing_cache(&source);
        let first_refreshes = AtomicUsize::new(0);
        let first = timeout(
            LIMIT,
            cache.get(|_, _| {
                first_refreshes.fetch_add(1, SeqCst);
                async { Ok((SecretValue::new("first"), 500)) }
            }),
        )
        .await
        .expect("bounded")
        .expect("first token");
        assert_eq!(first.generation, 1);
        assert_eq!(first_refreshes.load(SeqCst), 1);

        source.arm();
        let refreshes = AtomicUsize::new(0);
        let next = timeout(
            LIMIT,
            cache.get(|_, _| {
                refreshes.fetch_add(1, SeqCst);
                async { Ok((SecretValue::new("second"), 500)) }
            }),
        )
        .await
        .expect("bounded")
        .expect("next token");
        assert_eq!(next.generation, 2);
        assert_eq!(next.value.expose(), "second");
        assert_eq!(refreshes.load(SeqCst), 1);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }
    #[tokio::test]
    async fn revision_change_before_state_recording_retries_observation() {
        let source = AdvancingRevision::new("same", 3);
        source.arm();
        let cache = advancing_cache(&source);
        let refreshes = AtomicUsize::new(0);
        let token = timeout(
            LIMIT,
            cache.get(|_, _| {
                refreshes.fetch_add(1, SeqCst);
                async { Ok((SecretValue::new("fresh"), 500)) }
            }),
        )
        .await
        .expect("bounded")
        .expect("token");
        assert_eq!(token.generation, 1);
        assert_eq!(token.value.expose(), "fresh");
        assert_eq!(refreshes.load(SeqCst), 1);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }

    struct UnstableRevision {
        value: Mutex<Option<String>>,
        version: AtomicU64,
        unstable: AtomicBool,
    }
    impl UnstableRevision {
        fn new(value: &str) -> Arc<Self> {
            Arc::new(Self {
                value: Mutex::new(Some(value.to_owned())),
                version: AtomicU64::new(1),
                unstable: AtomicBool::new(false),
            })
        }
    }
    impl TimeSource for UnstableRevision {
        fn now(&self) -> chrono::DateTime<chrono::Utc> {
            chrono::DateTime::from_timestamp(0, 0).unwrap()
        }
    }
    impl SecretStore for UnstableRevision {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<Option<SecretValue>, SolenError>> {
            Box::pin(async move { Ok(self.value.lock().unwrap().clone().map(SecretValue::new)) })
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            _: &'a SecretValue,
            _: i64,
        ) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn delete<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), SolenError>> {
            Box::pin(async { Ok(()) })
        }
        fn list_names(&self) -> BoxFuture<'_, Result<Vec<String>, SolenError>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn credential_revision(&self) -> Option<u64> {
            if self.unstable.load(SeqCst) {
                Some(u64::MAX)
            } else {
                Some(self.version.load(SeqCst))
            }
        }
    }

    #[tokio::test]
    async fn unstable_commit_marker_rejects_inflight_result_until_revision_stable() {
        let source = UnstableRevision::new("original");
        let cache = SingleflightTokenCache::new(
            (
                ChannelKind::Feishu,
                "app".into(),
                "https://example.com".into(),
            ),
            "k".into(),
            source.clone(),
            source.clone(),
        );
        let gate = Notify::new();
        let mut leader = Box::pin(cache.get(|_, _| async {
            gate.notified().await;
            Ok((SecretValue::new("stale"), 500))
        }));
        assert!(futures_util::poll!(&mut leader).is_pending());
        // Commit is durably visible (new value and revision) but its outcome is not applied yet.
        source.unstable.store(true, SeqCst);
        source.value.lock().unwrap().replace("rotated".into());
        source.version.store(2, SeqCst);
        gate.notify_one();
        let rejected = timeout(LIMIT, &mut leader).await.expect("bounded");
        assert!(rejected.is_err());
        assert!(matches!(cache.lock().state, State::Empty));

        // A caller starting while the commit is unstable is denied without running refresh.
        let fresh_refreshes = AtomicUsize::new(0);
        let blocked = timeout(
            LIMIT,
            cache.get(|_, _| {
                fresh_refreshes.fetch_add(1, SeqCst);
                async { Ok((SecretValue::new("fresh"), 500)) }
            }),
        )
        .await
        .expect("bounded");
        assert!(blocked.is_err());
        assert_eq!(fresh_refreshes.load(SeqCst), 0);

        // Once the outcome is applied to memory, a fresh observation sees the new revision.
        source.unstable.store(false, SeqCst);
        let token = timeout(
            LIMIT,
            cache.get(|_, secret| async move {
                assert_eq!(secret.expose(), "rotated");
                Ok((SecretValue::new("fresh"), 500))
            }),
        )
        .await
        .expect("bounded")
        .expect("fresh token after commit settles");
        assert_eq!(token.value.expose(), "fresh");
        assert_eq!(token.generation, 1);
        assert!(!matches!(cache.lock().state, State::InFlight(_)));
    }
}

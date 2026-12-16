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
/// Result published to waiters bound to the credential fingerprint and hard expiry of the flight.
#[derive(Clone)]
struct FlightResult {
    output: Output,
    fingerprint: Option<[u8; 32]>,
    hard_expires_at: Option<i64>,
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
    async fn observe(&self) -> Result<SecretValue, SolenError> {
        let value = self
            .secrets
            .resolve(&self.reference)
            .await
            .ok()
            .flatten()
            .filter(usable);
        let mut inner = self.lock();
        let Some(value) = value else {
            inner.fingerprint = None;
            inner.state = State::Empty;
            return Err(denied());
        };
        let fingerprint: [u8; 32] = Sha256::digest(value.expose().as_bytes()).into();
        if !inner
            .fingerprint
            .is_some_and(|old| bool::from(old.as_slice().ct_eq(fingerprint.as_slice())))
        {
            inner.state = State::Empty;
            inner.fingerprint = Some(fingerprint);
        }
        Ok(value)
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
                match &inner.state {
                    State::Cached(token, soft) if now < *soft => return Ok(token.clone()),
                    State::Backoff(until, error) if now < *until => return Err(error.clone()),
                    State::InFlight(tx) => Err(tx.subscribe()),
                    State::Empty | State::Cached(..) | State::Backoff(..) => {
                        let (tx, _) = watch::channel(None);
                        inner.state = State::InFlight(tx.clone());
                        Ok(Leader { cache: self, tx })
                    }
                }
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
    async fn credential_matches(&self, expected: Option<[u8; 32]>) -> bool {
        let Some(expected) = expected else {
            return false;
        };
        let value = self
            .secrets
            .resolve(&self.reference)
            .await
            .ok()
            .flatten()
            .filter(usable);
        let Some(value) = value else {
            return false;
        };
        let current: [u8; 32] = Sha256::digest(value.expose().as_bytes()).into();
        bool::from(current.as_slice().ct_eq(expected.as_slice()))
    }
    async fn waiter_can_use(&self, published: &FlightResult) -> bool {
        let Ok(token) = &published.output else {
            return false;
        };
        let Some(hard) = published.hard_expires_at else {
            return false;
        };
        if read_now_unix(self.clock.as_ref()) >= hard {
            return false;
        }
        let generation_valid = {
            let inner = self.lock();
            token.generation > inner.invalidated_up_to
        };
        generation_valid && self.credential_matches(published.fingerprint).await
    }
    fn finish(
        &self,
        leader: &Leader<'_>,
        started: i64,
        result: Result<(SecretValue, u64), SolenError>,
    ) -> Output {
        let mut inner = self.lock();
        if !matches!(&inner.state,State::InFlight(tx) if tx.same_channel(&leader.tx)) {
            return Err(denied());
        }
        let now = read_now_unix(self.clock.as_ref());
        let fingerprint = inner.fingerprint;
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
        leader.tx.send_replace(Some(FlightResult {
            output: output.clone(),
            fingerprint,
            hard_expires_at,
        }));
        output
    }
}

//! Closing the watch releases every waiter, even if admission is cancelled before commit.
use sha2::{Digest, Sha256};
use solen_core::ports::WebhookHttpStatus as Status;
use std::{collections::BTreeMap, sync::Mutex, time::Duration};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
type Key = (i64, String);
struct Entry {
    digest: [u8; 32],
    expires: i64,
    pending: Option<watch::Sender<()>>,
}
#[derive(Default)]
pub(super) struct NonceReplayCache(Mutex<BTreeMap<Key, Entry>>);
pub(super) struct Ticket<'a> {
    cache: &'a NonceReplayCache,
    key: Key,
    accepted: bool,
}
impl Ticket<'_> {
    pub fn accept(mut self) {
        self.accepted = true;
    }
}
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut map = self
            .cache
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.accepted {
            if let Some(entry) = map.get_mut(&self.key) {
                entry.pending = None;
            }
        } else {
            map.remove(&self.key);
        }
    }
}
impl NonceReplayCache {
    pub async fn enter(
        &self,
        key: Key,
        body: &[u8],
        now: i64,
        window: u64,
    ) -> Result<Option<Ticket<'_>>, Status> {
        let digest: [u8; 32] = Sha256::digest(body).into();
        let expires = key
            .0
            .checked_add(i64::try_from(window).map_err(|_error| Status::Unauthorized)?)
            .ok_or(Status::Unauthorized)?;
        let mut wait = {
            let mut map = self.0.lock().map_err(|_error| Status::ServiceUnavailable)?;
            map.retain(|_, e| e.pending.is_some() || e.expires >= now);
            if let Some(entry) = map.get(&key) {
                if !bool::from(digest.as_slice().ct_eq(entry.digest.as_slice())) {
                    return Err(Status::Unauthorized);
                }
                let Some(tx) = &entry.pending else {
                    return Ok(None);
                };
                tx.subscribe()
            } else {
                if map.len() >= 4096 {
                    return Err(Status::ServiceUnavailable);
                }
                map.insert(
                    key.clone(),
                    Entry {
                        digest,
                        expires,
                        pending: Some(watch::channel(()).0),
                    },
                );
                return Ok(Some(Ticket {
                    cache: self,
                    key,
                    accepted: false,
                }));
            }
        };
        let _closed = tokio::time::timeout(Duration::from_millis(200), wait.changed()).await;
        let map = self.0.lock().map_err(|_error| Status::ServiceUnavailable)?;
        if map.get(&key).is_some_and(|entry| {
            entry.pending.is_none() && bool::from(digest.as_slice().ct_eq(entry.digest.as_slice()))
        }) {
            Ok(None)
        } else {
            Err(Status::ServiceUnavailable)
        }
    }
}

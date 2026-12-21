use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use aster_forge_db::transaction::{TransactionEffects, TransactionOutcome};
use aster_forge_db::{DatabaseErrorKind, DbError};
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};
use solen_core::error::SolenError;

use super::{CREDENTIAL_REVISION_UNSTABLE, SolenStorage, StorageError, driver_db_err, map_db_err};

/// Credential commit revision with in-flight and unconfirmed commit tracking.
pub(super) struct CredentialRevisionState {
    pub(super) revision: u64,
    pub(super) pending: u64,
    // Target revisions of armed commits whose outcome was dropped or unknown until a durable read
    // confirms durable progress reached them.
    pub(super) unresolved: BTreeSet<u64>,
}

impl CredentialRevisionState {
    pub(super) const fn new(revision: u64) -> Self {
        Self {
            revision,
            pending: 0,
            unresolved: BTreeSet::new(),
        }
    }

    pub(super) fn is_unstable(&self) -> bool {
        self.pending != 0 || !self.unresolved.is_empty()
    }
}

/// Policy revision with pending and unreconciled commit tracking.
#[derive(Default)]
pub(super) struct PolicyRevisionState {
    pub(super) epoch: u64,
    pub(super) pending: u64,
    pub(super) unreconciled: u64,
    pub(super) unstable_sequence: u64,
}

impl PolicyRevisionState {
    // Unstable tokens change on every read so callers can never equate two observations taken
    // while a policy mutation is pending or unconfirmed.
    pub(super) fn sync_token(&mut self) -> u64 {
        if self.pending == 0 && self.unreconciled == 0 {
            return self.epoch;
        }
        self.unstable_sequence = self.unstable_sequence.wrapping_add(1);
        u64::MAX.wrapping_sub(self.unstable_sequence)
    }

    pub(super) fn reconcile_read(&mut self) {
        if self.pending == 0 {
            self.unreconciled = 0;
        }
    }
}

#[derive(Clone)]
pub(super) enum PolicyRevisionTarget {
    Access,
    Conversation(String),
}

#[derive(Clone, Copy)]
pub(super) enum PolicyCommitChange {
    Changed,
    Unchanged,
}

pub(super) struct PolicyCommitPending {
    storage: SolenStorage,
    target: PolicyRevisionTarget,
    armed: bool,
    settled: bool,
}

impl PolicyCommitPending {
    fn begin(storage: SolenStorage, target: PolicyRevisionTarget) -> Self {
        storage.begin_policy_commit(&target);
        Self {
            storage,
            target,
            armed: false,
            settled: false,
        }
    }

    fn arm(&mut self) {
        self.armed = true;
    }

    fn settle(&mut self, outcome: TransactionOutcome, change: PolicyCommitChange) {
        if self.settled {
            return;
        }
        self.settled = true;
        match outcome {
            TransactionOutcome::Committed => {
                self.storage.finish_policy_commit(&self.target, change);
            }
            TransactionOutcome::RolledBack => {
                self.storage.abort_policy_commit(&self.target);
            }
            TransactionOutcome::CommitOutcomeUnknown => {
                self.storage.abandon_policy_commit(&self.target);
            }
        }
    }
}

impl Drop for PolicyCommitPending {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if self.armed {
            // The transaction boundary may have committed; keep the policy token invalid until a
            // trusted persistent read confirms the committed state.
            self.storage.abandon_policy_commit(&self.target);
        } else {
            // Cancelled before the callback returned Ok: the transaction rolls back uncommitted.
            self.storage.abort_policy_commit(&self.target);
        }
    }
}

/// Transaction effects for conversation and access-rule mutations.
pub(super) struct PolicyCommitEffects {
    pending: PolicyCommitPending,
    change: PolicyCommitChange,
}

impl PolicyCommitEffects {
    pub(super) fn new(storage: SolenStorage, target: PolicyRevisionTarget) -> Self {
        Self {
            pending: PolicyCommitPending::begin(storage, target),
            change: PolicyCommitChange::Unchanged,
        }
    }

    /// Arm the commit ticket right before the callback returns `Ok` so the boundary commit and
    /// its in-memory revision update are covered by the unstable marker.
    pub(super) fn complete_attempt(&mut self, change: PolicyCommitChange) {
        self.change = change;
        self.pending.arm();
    }
}

impl TransactionEffects for PolicyCommitEffects {
    async fn finish(mut self, outcome: TransactionOutcome) {
        // Test-only: pause a durable policy commit before its in-memory revision settles.
        #[cfg(test)]
        let gate = match &outcome {
            TransactionOutcome::Committed => self.pending.storage.commit_gate.clone(),
            TransactionOutcome::RolledBack | TransactionOutcome::CommitOutcomeUnknown => None,
        };
        #[cfg(test)]
        if let Some(gate) = gate.as_ref() {
            gate.hold().await;
        }
        let change = self.change;
        self.pending.settle(outcome, change);
        #[cfg(test)]
        if let Some(gate) = gate.as_ref() {
            gate.complete();
        }
    }
}

pub(super) enum PolicyMutationError {
    Db(DbError),
    Solen(SolenError),
}

impl From<DbError> for PolicyMutationError {
    fn from(err: DbError) -> Self {
        Self::Db(err)
    }
}

impl PolicyMutationError {
    pub(super) fn is_retryable(&self) -> bool {
        match self {
            Self::Db(err) => err.is_retryable(),
            Self::Solen(err) => err.is_retryable(),
        }
    }

    pub(super) fn into_solen(self) -> SolenError {
        match self {
            Self::Db(err) => map_db_err(&err),
            Self::Solen(err) => err,
        }
    }
}

impl SolenStorage {
    pub(super) fn credential_state(&self) -> std::sync::MutexGuard<'_, CredentialRevisionState> {
        self.credential_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Reconciles the in-memory revision from a trusted single-snapshot durable read.
    pub(super) fn apply_secret_revision(&self, raw: &str) -> Result<(), SolenError> {
        let revision = parse_secret_revision(raw)?;
        let mut state = self.credential_state();
        state.revision = state.revision.max(revision);
        state.unresolved.retain(|target| *target > revision);
        Ok(())
    }

    fn begin_credential_commit(&self) {
        let mut state = self.credential_state();
        state.pending = state.pending.saturating_add(1);
    }

    fn complete_credential_commit(&self, revision: u64) {
        let mut state = self.credential_state();
        let applied = state.revision.max(revision);
        state.revision = applied;
        state.unresolved.retain(|value| *value > applied);
        state.pending = state.pending.saturating_sub(1);
    }

    fn leave_credential_unresolved(&self, revision: u64) {
        let mut state = self.credential_state();
        state.pending = state.pending.saturating_sub(1);
        state.unresolved.insert(revision);
    }

    fn abort_credential_commit(&self) {
        let mut state = self.credential_state();
        state.pending = state.pending.saturating_sub(1);
    }
}

impl SolenStorage {
    fn with_policy_state(
        &self,
        target: &PolicyRevisionTarget,
        update: impl FnOnce(&mut PolicyRevisionState),
    ) {
        match target {
            PolicyRevisionTarget::Access => {
                let mut state = self
                    .access_revision_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                update(&mut state);
            }
            PolicyRevisionTarget::Conversation(key) => {
                let mut revisions = self
                    .conversation_revisions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let state = revisions.entry(key.clone()).or_default();
                update(state);
            }
        }
    }

    fn begin_policy_commit(&self, target: &PolicyRevisionTarget) {
        self.with_policy_state(target, |state| {
            state.pending = state.pending.saturating_add(1);
        });
    }

    fn finish_policy_commit(&self, target: &PolicyRevisionTarget, change: PolicyCommitChange) {
        self.with_policy_state(target, |state| {
            if matches!(change, PolicyCommitChange::Changed) {
                state.epoch = state.epoch.saturating_add(1);
            }
            state.pending = state.pending.saturating_sub(1);
            state.unreconciled = 0;
        });
    }

    fn abort_policy_commit(&self, target: &PolicyRevisionTarget) {
        self.with_policy_state(target, |state| {
            state.pending = state.pending.saturating_sub(1);
        });
    }

    fn abandon_policy_commit(&self, target: &PolicyRevisionTarget) {
        self.with_policy_state(target, |state| {
            state.pending = state.pending.saturating_sub(1);
            state.unreconciled = state.unreconciled.saturating_add(1);
            state.epoch = state.epoch.saturating_add(1);
        });
    }

    pub(super) fn reconcile_conversation_read(&self, key: &str) {
        let mut revisions = self
            .conversation_revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = revisions.get_mut(key) {
            state.reconcile_read();
        }
    }

    pub(super) fn reconcile_access_read(&self) {
        let mut state = self
            .access_revision_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.reconcile_read();
    }
}

/// Settings-table scope holding the durable credential commit revision. The row advances inside
/// the same `SQLite` transaction as the secret write so snapshots observe value and revision together.
pub(super) const SECRET_REVISION_SCOPE: &str = "credential_revisions";
pub(super) const SECRET_REVISION_KEY: &str = "revision";

fn corrupt_secret_revision() -> SolenError {
    SolenError::Internal {
        component: "storage",
        detail: "corrupt credential revision".to_owned(),
    }
}

fn parse_secret_revision(raw: &str) -> Result<u64, SolenError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_err| corrupt_secret_revision())
}

fn storage_db_error(err: sea_orm::DbErr) -> StorageError {
    StorageError::Database(Box::new(driver_db_err(err)))
}

pub(super) async fn read_secret_revision(db: &DatabaseConnection) -> Result<u64, StorageError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT value_json FROM settings WHERE scope_key = ? AND key = ?",
            vec![SECRET_REVISION_SCOPE.into(), SECRET_REVISION_KEY.into()],
        ))
        .await
        .map_err(storage_db_error)?;
    let Some(row) = row else {
        return Ok(0);
    };
    let raw: String = row.try_get_by_index(0).map_err(storage_db_error)?;
    parse_secret_revision(&raw)
        .map_err(|err| storage_db_error(sea_orm::DbErr::Custom(err.to_string())))
}

/// Advances the durable credential commit revision inside `txn` and returns the new value.
pub(super) async fn advance_secret_revision(
    txn: &sea_orm::DatabaseTransaction,
    updated_unix: i64,
) -> Result<u64, DbError> {
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT value_json FROM settings WHERE scope_key = ? AND key = ?",
            vec![SECRET_REVISION_SCOPE.into(), SECRET_REVISION_KEY.into()],
        ))
        .await
        .map_err(driver_db_err)?;
    let next = match row {
        Some(row) => {
            let raw: String = row.try_get_by_index(0).map_err(driver_db_err)?;
            let current = raw
                .trim()
                .parse::<u64>()
                .map_err(|_err| DbError::Inferred {
                    kind: DatabaseErrorKind::IntegrityConstraint,
                    what: "corrupt credential revision",
                })?;
            current
                .checked_add(1)
                .filter(|next| *next != CREDENTIAL_REVISION_UNSTABLE)
                .ok_or_else(|| DbError::Inferred {
                    kind: DatabaseErrorKind::IntegrityConstraint,
                    what: "credential revision overflow",
                })?
        }
        None => 1,
    };
    let next_raw = next.to_string();
    txn.execute_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "INSERT INTO settings (scope_key, key, value_json, updated_unix) VALUES (?, ?, ?, ?) \
         ON CONFLICT(scope_key, key) DO UPDATE SET \
            value_json = excluded.value_json, \
            updated_unix = excluded.updated_unix",
        vec![
            SECRET_REVISION_SCOPE.into(),
            SECRET_REVISION_KEY.into(),
            next_raw.clone().into(),
            updated_unix.into(),
        ],
    ))
    .await
    .map_err(driver_db_err)?;
    Ok(next)
}

pub(super) type SecretWriteFuture = Pin<Box<dyn Future<Output = Result<u64, SolenError>> + Send>>;

/// RAII bracket around the credential commit window: armed right before the transaction
/// callback returns `Ok` (so the boundary's `commit()` is covered) and settled once the outcome
/// and any new revision have been applied to memory. Dropping an unarmed ticket clears nothing;
/// dropping an armed ticket whose outcome was never applied keeps the revision unstable until a
/// trusted durable read confirms the committed revision.
pub(super) struct CredentialCommitPending {
    storage: SolenStorage,
    revision: Option<u64>,
    outcome: Option<TransactionOutcome>,
    settled: bool,
}

impl CredentialCommitPending {
    pub(super) const fn new(storage: SolenStorage) -> Self {
        Self {
            storage,
            revision: None,
            outcome: None,
            settled: false,
        }
    }

    pub(super) fn arm(&mut self, revision: u64) {
        if self.revision.is_none() {
            self.storage.begin_credential_commit();
            self.revision = Some(revision);
        }
    }

    fn settle_committed(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if let Some(revision) = self.revision {
            self.storage.complete_credential_commit(revision);
        }
    }

    fn settle_unresolved(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if let Some(revision) = self.revision {
            self.storage.leave_credential_unresolved(revision);
        }
    }

    fn settle_rolled_back(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        if self.revision.is_some() {
            self.storage.abort_credential_commit();
        }
    }
}

impl Drop for CredentialCommitPending {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let Some(revision) = self.revision else {
            return;
        };
        match self.outcome {
            Some(TransactionOutcome::Committed) => {
                self.storage.complete_credential_commit(revision);
            }
            Some(TransactionOutcome::RolledBack) => {
                self.storage.abort_credential_commit();
            }
            Some(TransactionOutcome::CommitOutcomeUnknown) | None => {
                self.storage.leave_credential_unresolved(revision);
            }
        }
    }
}

/// Applies the revision from inside the transaction boundary so outcomes that did not commit
/// (rollback or unknown) never advance the in-memory revision.
pub(super) struct SecretCommitEffects {
    pub(super) revision: Option<u64>,
    pub(super) pending: CredentialCommitPending,
}

impl TransactionEffects for SecretCommitEffects {
    async fn finish(mut self, outcome: TransactionOutcome) {
        match outcome {
            TransactionOutcome::Committed => {
                if self.revision.is_none() {
                    self.pending.settle_rolled_back();
                    return;
                }
                // Test-only: pause a durable commit before its in-memory revision lands. Record
                // the committed outcome only after the pause so cancellation here stays
                // unresolved instead of settling a revision that was never applied.
                #[cfg(test)]
                let gate = self.pending.storage.commit_gate.clone();
                #[cfg(test)]
                if let Some(gate) = gate.as_ref() {
                    gate.hold().await;
                }
                self.pending.outcome = Some(TransactionOutcome::Committed);
                // Clear only after applying the committed revision so readers never observe a
                // stable revision that predates an acknowledged commit.
                self.pending.settle_committed();
                #[cfg(test)]
                if let Some(gate) = gate.as_ref() {
                    gate.complete();
                }
            }
            TransactionOutcome::RolledBack => self.pending.settle_rolled_back(),
            TransactionOutcome::CommitOutcomeUnknown => self.pending.settle_unresolved(),
        }
    }
}

/// Cancellation-safe handoff for a credential write.
///
/// While `committing` is false the transaction is still abortable (queued waits and failed
/// statements roll back when the caller future is dropped). Once the callback has returned `Ok`
/// and the commit await is entered, a detached task drives the remainder of the boundary, so a
/// caller that drops or stops polling after the commit was issued cannot leave the in-memory
/// revision behind the durable one.
pub(super) struct SecretWriteTask {
    inner: Option<SecretWriteFuture>,
    receiver: Option<tokio::sync::oneshot::Receiver<Result<u64, SolenError>>>,
    committing: Arc<AtomicBool>,
}

impl SecretWriteTask {
    pub(super) fn new(inner: SecretWriteFuture, committing: Arc<AtomicBool>) -> Self {
        Self {
            inner: Some(inner),
            receiver: None,
            committing,
        }
    }
}

impl Future for SecretWriteTask {
    type Output = Result<u64, SolenError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            if this.inner.is_some() {
                let polled = this.inner.as_mut().map(|inner| inner.as_mut().poll(cx));
                match polled {
                    Some(Poll::Ready(result)) => {
                        this.inner = None;
                        return Poll::Ready(result);
                    }
                    Some(Poll::Pending) if this.committing.load(Ordering::Acquire) => {
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            if let Some(inner) = this.inner.take() {
                                let (sender, receiver) = tokio::sync::oneshot::channel();
                                let task = async move {
                                    let result = inner.await;
                                    drop(sender.send(result));
                                };
                                drop(handle.spawn(task));
                                this.receiver = Some(receiver);
                            }
                            continue;
                        }
                        return Poll::Pending;
                    }
                    Some(Poll::Pending) | None => return Poll::Pending,
                }
            }
            if this.receiver.is_some() {
                let polled = this
                    .receiver
                    .as_mut()
                    .map(|receiver| Pin::new(receiver).poll(cx));
                match polled {
                    Some(Poll::Ready(Ok(result))) => {
                        this.receiver = None;
                        return Poll::Ready(result);
                    }
                    Some(Poll::Ready(Err(_))) => {
                        this.receiver = None;
                        return Poll::Ready(Err(SolenError::Internal {
                            component: "storage",
                            detail: "credential commit task ended without a result".to_owned(),
                        }));
                    }
                    Some(Poll::Pending) => return Poll::Pending,
                    None => {}
                }
            }
            return Poll::Ready(Err(SolenError::Internal {
                component: "storage",
                detail: "credential write polled after completion".to_owned(),
            }));
        }
    }
}

impl Drop for SecretWriteTask {
    fn drop(&mut self) {
        let Some(mut inner) = self.inner.take() else {
            return;
        };
        if !self.committing.load(Ordering::Acquire) {
            // Never reached commit: dropping rolls back or cancels the queued writer.
            return;
        }
        // Commit was already issued: finish the boundary, synchronously when the outcome is
        // ready, otherwise on a detached task that outlives this dropped future.
        let mut context = Context::from_waker(std::task::Waker::noop());
        if inner.as_mut().poll(&mut context).is_ready() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            drop(handle.spawn(async move {
                drop(inner.await);
            }));
        }
    }
}

impl SolenStorage {
    #[cfg(test)]
    pub(crate) fn set_commit_gate(&mut self, gate: Option<Arc<super::test_support::CommitGate>>) {
        self.commit_gate = gate;
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use tokio::sync::watch;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum GateState {
        Armed,
        Entered,
        Released,
        Completed,
    }

    /// Test-only pause between a durable credential commit and its in-memory revision update.
    ///
    /// Lets the dropped-future regression hold a write pending at the commit boundary
    /// deterministically instead of depending on `SQLite` worker thread scheduling.
    pub(crate) struct CommitGate {
        state: watch::Sender<GateState>,
        receiver: watch::Receiver<GateState>,
    }

    impl CommitGate {
        pub(crate) fn new() -> Arc<Self> {
            let (state, receiver) = watch::channel(GateState::Armed);
            Arc::new(Self { state, receiver })
        }

        pub(crate) fn entered(&self) -> bool {
            !matches!(*self.receiver.borrow(), GateState::Armed)
        }

        pub(crate) async fn wait_entered(&self) {
            let mut receiver = self.receiver.clone();
            drop(
                receiver
                    .wait_for(|state| !matches!(*state, GateState::Armed))
                    .await
                    .expect("commit gate channel closed"),
            );
        }

        pub(crate) fn release(&self) {
            self.state.send_replace(GateState::Released);
        }

        pub(crate) async fn wait_completed(&self) {
            let mut receiver = self.receiver.clone();
            drop(
                receiver
                    .wait_for(|state| *state == GateState::Completed)
                    .await
                    .expect("commit gate channel closed"),
            );
        }

        pub(super) async fn hold(&self) {
            self.state.send_replace(GateState::Entered);
            let mut receiver = self.receiver.clone();
            drop(
                receiver
                    .wait_for(|state| matches!(*state, GateState::Released | GateState::Completed))
                    .await
                    .expect("commit gate channel closed"),
            );
        }

        pub(super) fn complete(&self) {
            self.state.send_replace(GateState::Completed);
        }
    }
}

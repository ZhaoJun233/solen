//! Layer 0 port traits decoupling pure Bot orchestration from concrete IO adapters.

mod budget;
mod channel;
mod clock;
mod control;
mod llm;
mod local_ipc;
mod reminders;
mod storage;
mod tools;

pub use budget::*;
pub use channel::*;
pub use clock::*;
pub use control::*;
pub use llm::*;
pub use local_ipc::*;
pub use reminders::*;
pub use storage::*;
pub use tools::*;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::error::SolenError;

/// Object-safe boxed future alias used across Layer 0 async port traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Health readiness probe implemented by runtime subsystems.
pub trait ReadinessProbe: Send + Sync {
    /// Stable component name reported in readiness summaries.
    fn component_name(&self) -> &'static str;
    /// Returns `true` when the component is ready to serve traffic.
    fn is_ready(&self) -> bool;
}

// Existing non-administrative adapters must never report successful changes by default.
pub(super) fn unsupported_admin_operation<'a, T: 'a>() -> BoxFuture<'a, Result<T, SolenError>> {
    Box::pin(async {
        Err(SolenError::PolicyDenied {
            component: "storage",
            reason: "admin_operation_unsupported",
        })
    })
}

/// Runtime-agnostic cancellation hook passed across Layer 0 ports (keeps L0 free of `tokio`).
pub trait CancelTokenPort: Send + Sync {
    /// Returns `true` when cancellation has already been requested.
    fn is_cancelled(&self) -> bool;
    /// Resolves as soon as cancellation is triggered.
    fn cancelled(&self) -> BoxFuture<'_, ()>;
    /// Returns an owned `'static` probe that synchronously reports the real cancellation state.
    ///
    /// The probe must agree with [`CancelTokenPort::is_cancelled`], remain valid after the
    /// borrowed port ends, and return `true` only after cancellation was requested — never for a
    /// bare waker notification. There is no default so no caller can silently fall back to a
    /// stale snapshot.
    fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync>;
}

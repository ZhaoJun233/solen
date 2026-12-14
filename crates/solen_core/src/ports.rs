//! Layer 0 port traits decoupling business logic from concrete IO adapters.

/// Health readiness probe implemented by runtime subsystems.
pub trait ReadinessProbe: Send + Sync {
    /// Stable component name reported in readiness summaries.
    fn component_name(&self) -> &'static str;
    /// Returns `true` when the component is ready to serve traffic.
    fn is_ready(&self) -> bool;
}

/// Minimal storage port boundary expanded in Phase 1.
pub trait StoragePort: Send + Sync {
    /// Returns the canonical active database path string for diagnostics.
    fn database_location(&self) -> &str;
}

//! Pure domain primitives, multimodal blocks, error taxonomy, RBAC policy, configuration DTOs,
//! privacy redaction, and port traits for Solen.
//!
//! Layer 0 crate: zero filesystem, environment, database, HTTP, or framework IO dependencies.

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

pub mod channel;
pub mod config;
pub mod content;
pub mod cron;
pub mod error;
pub mod migration;
pub mod net_policy;
pub mod policy;
pub mod ports;
pub mod redaction;

/// Canonical product name.
pub const PRODUCT_NAME: &str = "Solen";
/// Canonical daemon service identifier.
pub const DAEMON_NAME: &str = "solend";
/// Canonical `SQLite` database filename under `<data_dir>`.
pub const DATABASE_FILENAME: &str = "solen.db";

//! Focused built-in Rust tools (feature-gated, enabled by default):
//! - `websearch` (`read_only = true`, feature `builtin-websearch`)
//! - `fetch_doc` (`read_only = true`, feature `builtin-fetch-doc`)
//! - `memory_write` (`read_only = false`, feature `builtin-memory-write`, locked to `ctx.conversation_key`)
//! - `reminder` (`read_only = false`, feature `reminders`, locked to `ctx.conversation_key`)
#![cfg_attr(
    not(any(
        feature = "builtin-websearch",
        feature = "builtin-fetch-doc",
        feature = "builtin-memory-write",
        feature = "reminders"
    )),
    expect(
        dead_code,
        unused_imports,
        unused_variables,
        unused_mut,
        reason = "feature-gated builtins leave shared fixtures unused when all builtin features are disabled"
    )
)]

#[cfg(feature = "builtin-fetch-doc")]
mod fetch_doc;
#[cfg(feature = "builtin-memory-write")]
mod memory_write;
#[cfg(feature = "reminders")]
mod reminder;
#[cfg(feature = "builtin-websearch")]
mod websearch;

use std::sync::Arc;

use aster_forge_utils::time::TimeSource;
use serde_json::{Value, json};
use solen_core::config::ToolsConfig;
use solen_core::error::SolenError;
use solen_core::policy::ToolMutability;
#[cfg(any(feature = "builtin-memory-write", feature = "reminders"))]
use solen_core::ports::DEFAULT_TOOL_TIMEOUT_MS;
#[cfg(feature = "reminders")]
use solen_core::ports::ReminderStorePort;
use solen_core::ports::{
    BoxFuture, MemoryRepo, SecretStore, ToolCallContext, ToolName, ToolOutput, ToolProvider,
    ToolSpec,
};

use crate::ssrf::SsrfSafeHttpClient;

/// Dependencies injected by Layer 3 (`solen_server`) into [`BuiltinToolsProvider`].
///
/// Layer 1 purity invariant: accesses storage strictly via Layer 0 Port Traits (`MemoryRepo`,
/// `ReminderStorePort`, `SecretStore`), never importing `solen_storage`.
pub struct BuiltinToolDeps {
    /// Shared SSRF-hardened HTTP client for `websearch` and `fetch_doc`.
    pub http: SsrfSafeHttpClient,
    /// Optional secret store for `websearch` API key resolution.
    pub secret_store: Option<Arc<dyn SecretStore>>,
    /// Optional scoped memory repository backing `memory_write`.
    pub memory_repo: Option<Arc<dyn MemoryRepo>>,
    /// Optional reminder persistence port backing `reminder` (`reminders` feature).
    #[cfg(feature = "reminders")]
    pub reminder_store: Option<Arc<dyn ReminderStorePort>>,
    /// Injected wall-clock time source (never calls `SystemTime::now()` / `Utc::now()`).
    pub time_source: Arc<dyn TimeSource>,
}

/// Built-in Rust tool provider aggregating all enabled native tools under `provider_id = "builtin"`.
pub struct BuiltinToolsProvider {
    config: ToolsConfig,
    deps: BuiltinToolDeps,
    specs: Vec<ToolSpec>,
}
impl std::fmt::Debug for BuiltinToolsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltinToolsProvider")
            .field("tool_count", &self.specs.len())
            .finish_non_exhaustive()
    }
}
impl BuiltinToolsProvider {
    /// Builds [`BuiltinToolsProvider`] registering every tool enabled by both Cargo feature flags,
    /// [`ToolsConfig`], and injected Layer 0 ports.
    #[must_use]
    pub fn new(config: ToolsConfig, deps: BuiltinToolDeps) -> Self {
        let mut specs = Vec::new();
        let default_timeout = config.default_timeout_ms.max(1);
        push_read_builtin_specs(&config, default_timeout, &mut specs);
        push_write_builtin_specs(&config, &deps, default_timeout, &mut specs);
        Self {
            config,
            deps,
            specs,
        }
    }
}

fn push_read_builtin_specs(config: &ToolsConfig, default_timeout: u64, specs: &mut Vec<ToolSpec>) {
    #[cfg(feature = "builtin-websearch")]
    if config.builtin.websearch.enabled
        && config
            .builtin
            .websearch
            .endpoint
            .as_deref()
            .is_some_and(|endpoint| !endpoint.trim().is_empty())
        && let Ok(name) = ToolName::parse("websearch")
    {
        specs.push(ToolSpec {
            name,
            description:
                "Search the web via the configured search API endpoint and return concise snippets."
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string", "description": "Search query string" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 20 }
                }
            }),
            mutability: ToolMutability::ReadOnly,
            timeout_ms: config
                .builtin
                .websearch
                .timeout_ms
                .unwrap_or(default_timeout),
        });
    }
    #[cfg(feature = "builtin-fetch-doc")]
    if config.builtin.fetch_doc.enabled
        && let Ok(name) = ToolName::parse("fetch_doc")
    {
        specs.push(ToolSpec {
            name,
            description: "Fetch a public HTTP/HTTPS document or webpage, stripping HTML markup to clean text."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string", "description": "Public http:// or https:// URL" }
                }
            }),
            mutability: ToolMutability::ReadOnly,
            timeout_ms: config
                .builtin
                .fetch_doc
                .timeout_ms
                .unwrap_or(default_timeout),
        });
    }
}

fn push_write_builtin_specs(
    config: &ToolsConfig,
    deps: &BuiltinToolDeps,
    default_timeout: u64,
    specs: &mut Vec<ToolSpec>,
) {
    #[cfg(feature = "builtin-memory-write")]
    if config.builtin.memory_write.enabled
        && deps.memory_repo.is_some()
        && let Ok(name) = ToolName::parse("memory_write")
    {
        specs.push(ToolSpec {
            name,
            description: "Explicitly save a concise long-term memory fact scoped to the current conversation."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["content"],
                "properties": {
                    "category": { "type": "string", "description": "Category label (e.g. preference, profile, note)" },
                    "content": { "type": "string", "description": "Concise fact text to remember" },
                    "subject_id": { "type": "string", "description": "Optional subject identifier" }
                }
            }),
            mutability: ToolMutability::Mutating,
            timeout_ms: default_timeout.min(DEFAULT_TOOL_TIMEOUT_MS),
        });
    }
    #[cfg(feature = "reminders")]
    if config.reminders.enabled
        && deps.reminder_store.is_some()
        && let Ok(name) = ToolName::parse("reminder")
    {
        specs.push(ToolSpec {
            name,
            description: "Create, list, or cancel one-shot or 5-field UTC cron reminders for the current conversation."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["create", "list", "cancel"] },
                    "text": { "type": "string", "description": "Reminder message text (required for create)" },
                    "once_at_unix": { "type": "integer", "description": "Future Unix timestamp in seconds for one-shot reminder" },
                    "cron": { "type": "string", "description": "5-field UTC cron expression for recurring reminder" },
                    "job_id": { "type": "string", "description": "Job ID to cancel (required for cancel)" }
                }
            }),
            mutability: ToolMutability::Mutating,
            timeout_ms: default_timeout.min(DEFAULT_TOOL_TIMEOUT_MS),
        });
    }
}

impl ToolProvider for BuiltinToolsProvider {
    fn provider_id(&self) -> &'static str {
        "builtin"
    }
    fn list_tools(&self) -> &[ToolSpec] {
        &self.specs
    }
    fn call<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            match tool_name {
                #[cfg(feature = "builtin-websearch")]
                "websearch" => self.run_websearch(ctx, &arguments).await,
                #[cfg(feature = "builtin-fetch-doc")]
                "fetch_doc" => self.run_fetch_doc(ctx, &arguments).await,
                #[cfg(feature = "builtin-memory-write")]
                "memory_write" => self.run_memory_write(ctx, &arguments).await,
                #[cfg(feature = "reminders")]
                "reminder" => self.run_reminder(ctx, &arguments).await,
                _ => Err(SolenError::PolicyDenied {
                    component: "builtin",
                    reason: "unknown_builtin_tool",
                }),
            }
        })
    }
}

#[cfg(any(feature = "builtin-memory-write", feature = "reminders"))]
#[expect(
    clippy::disallowed_methods,
    reason = "solen_plugins has no aster_forge_db dependency; reads injected TimeSource directly"
)]
fn read_now_unix(source: &dyn TimeSource) -> i64 {
    source.now().timestamp()
}

#[cfg(test)]
mod tests;

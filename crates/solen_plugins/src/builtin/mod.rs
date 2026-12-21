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

use std::sync::Arc;
use std::time::Duration;

use aster_forge_utils::time::TimeSource;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};
use solen_core::config::ToolsConfig;
#[cfg(feature = "reminders")]
use solen_core::cron::CronExpr;
use solen_core::error::SolenError;
use solen_core::policy::ToolMutability;
use solen_core::ports::{
    BoxFuture, DEFAULT_TOOL_TIMEOUT_MS, MemoryFact, MemoryRepo, SecretStore, ToolCallContext,
    ToolName, ToolOutput, ToolProvider, ToolSpec,
};
#[cfg(feature = "reminders")]
use solen_core::ports::{NewScheduledJob, ReminderStorePort, ScheduleKind};
#[cfg(feature = "reminders")]
use uuid::Uuid;

#[cfg(feature = "builtin-fetch-doc")]
use crate::html::{looks_like_html, strip_html_to_text};
use crate::mcp_http::resolve_optional_secret;
use crate::ssrf::{SsrfRequest, SsrfSafeHttpClient};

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

        #[cfg(feature = "builtin-websearch")]
        if config.builtin.websearch.enabled
            && let Ok(name) = ToolName::parse("websearch")
        {
            specs.push(ToolSpec {
                name,
                description: "Search the web via the configured search API endpoint and return concise snippets."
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

        Self {
            config,
            deps,
            specs,
        }
    }
    #[cfg(feature = "builtin-websearch")]
    async fn run_websearch(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        let Some(endpoint) = self
            .config
            .builtin
            .websearch
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(SolenError::Permanent {
                component: "builtin.websearch",
                detail: "websearch endpoint is not configured".to_owned(),
            });
        };
        let query = arguments
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.websearch",
                detail: "missing non-empty 'query' argument".to_owned(),
            })?;
        let requested_max = arguments
            .get("max_results")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(self.config.builtin.websearch.max_results)
            .clamp(1, self.config.builtin.websearch.max_results.clamp(1, 20));

        let api_key = resolve_optional_secret(
            self.config.builtin.websearch.api_key_ref.as_deref(),
            self.deps.secret_store.as_ref(),
        )
        .await?;

        let timeout = Duration::from_millis(
            self.config
                .builtin
                .websearch
                .timeout_ms
                .unwrap_or(self.config.default_timeout_ms)
                .max(1),
        );
        let payload = serde_json::to_vec(&json!({
            "query": query,
            "max_results": requested_max,
        }))
        .map_err(|_ser| SolenError::Internal {
            component: "builtin.websearch",
            detail: "failed to encode websearch JSON request".to_owned(),
        })?;

        let mut req = SsrfRequest::post(endpoint, payload);
        req.timeout = timeout;
        req.headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(secret) = api_key {
            let auth =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_hdr| {
                    SolenError::Permanent {
                        component: "builtin.websearch",
                        detail: "websearch api_key contains invalid header bytes".to_owned(),
                    }
                })?;
            req.headers.insert(AUTHORIZATION, auth);
        }

        let resp = self
            .deps
            .http
            .send_buffered(req, 512 * 1024, None)
            .await
            .map_err(|err| err.into_solen_error("builtin.websearch"))?;

        if !resp.status.is_success() {
            let code = resp.status.as_u16();
            return Err(if resp.status.is_server_error() || code == 429 {
                SolenError::Transient {
                    component: "builtin.websearch",
                    detail: format!("websearch upstream returned HTTP {code}"),
                }
            } else {
                SolenError::Permanent {
                    component: "builtin.websearch",
                    detail: format!("websearch upstream rejected request with HTTP {code}"),
                }
            });
        }

        let formatted = format_search_response(&resp.body, requested_max);
        Ok(ToolOutput::ok_bounded(&formatted, ctx.max_output_bytes))
    }
    #[cfg(feature = "builtin-fetch-doc")]
    async fn run_fetch_doc(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        let url = arguments
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.fetch_doc",
                detail: "missing non-empty 'url' argument".to_owned(),
            })?;
        let timeout = Duration::from_millis(
            self.config
                .builtin
                .fetch_doc
                .timeout_ms
                .unwrap_or(self.config.default_timeout_ms)
                .max(1),
        );
        let mut req = SsrfRequest::get(url);
        req.timeout = timeout;

        let resp = self
            .deps
            .http
            .send_buffered(req, self.config.builtin.fetch_doc.max_response_bytes, None)
            .await
            .map_err(|err| err.into_solen_error("builtin.fetch_doc"))?;

        if !resp.status.is_success() {
            let code = resp.status.as_u16();
            return Err(if resp.status.is_server_error() || code == 429 {
                SolenError::Transient {
                    component: "builtin.fetch_doc",
                    detail: format!("fetch_doc returned HTTP {code}"),
                }
            } else {
                SolenError::Permanent {
                    component: "builtin.fetch_doc",
                    detail: format!("fetch_doc rejected with HTTP {code}"),
                }
            });
        }

        let content_type = resp.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
        let raw_text = String::from_utf8_lossy(&resp.body);
        let cleaned = if looks_like_html(content_type, &raw_text) {
            strip_html_to_text(&raw_text)
        } else {
            raw_text.into_owned()
        };
        Ok(ToolOutput::ok_bounded(&cleaned, ctx.max_output_bytes))
    }
    #[cfg(feature = "builtin-memory-write")]
    async fn run_memory_write(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        if ctx.conversation_key.is_official() {
            return Err(SolenError::PolicyDenied {
                component: "builtin",
                reason: "official_memory_write_forbidden",
            });
        }
        // Security invariant: reject any LLM attempt to inject or override a foreign scope_key or conversation_key.
        for field in ["scope_key", "conversation_key"] {
            if let Some(requested_scope) = arguments.get(field).and_then(Value::as_str)
                && requested_scope != ctx.conversation_key.as_str()
            {
                return Err(SolenError::PolicyDenied {
                    component: "builtin.memory_write",
                    reason: "cross_scope_memory_write_forbidden",
                });
            }
        }
        let Some(memory_repo) = self.deps.memory_repo.as_ref() else {
            return Err(SolenError::Internal {
                component: "builtin.memory_write",
                detail: "memory repository is not configured".to_owned(),
            });
        };
        let content = arguments
            .get("content")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.memory_write",
                detail: "missing non-empty 'content' argument".to_owned(),
            })?;
        if content.len() > self.config.builtin.memory_write.max_fact_bytes {
            return Err(SolenError::Permanent {
                component: "builtin.memory_write",
                detail: format!(
                    "memory fact content exceeds {} bytes",
                    self.config.builtin.memory_write.max_fact_bytes
                ),
            });
        }
        let category = arguments
            .get("category")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("note")
            .chars()
            .take(48)
            .collect::<String>();
        let subject_id = arguments
            .get("subject_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| Some(ctx.caller_id.clone()));

        let now_unix = read_now_unix(&*self.deps.time_source);
        let fact = MemoryFact {
            id: 0,
            // Hard-locked to the active conversation scope; never controllable by LLM arguments.
            scope_key: ctx.conversation_key.clone(),
            subject_id,
            category,
            content: content.to_owned(),
            updated_unix: now_unix,
        };
        let fact_id = memory_repo.write_fact(&fact).await?;
        let summary = format!("Saved memory fact #{fact_id} in current conversation scope.");
        Ok(ToolOutput::ok_bounded(&summary, ctx.max_output_bytes))
    }
    #[cfg(feature = "reminders")]
    async fn run_reminder(
        &self,
        ctx: &ToolCallContext,
        arguments: &Value,
    ) -> Result<ToolOutput, SolenError> {
        if ctx.conversation_key.is_official() {
            return Err(SolenError::PolicyDenied {
                component: "builtin",
                reason: "official_reminder_forbidden",
            });
        }
        // Security invariant: reject any attempt to operate on a foreign conversation_key.
        if let Some(foreign) = arguments.get("conversation_key").and_then(Value::as_str)
            && foreign != ctx.conversation_key.as_str()
        {
            return Err(SolenError::PolicyDenied {
                component: "builtin.reminder",
                reason: "cross_scope_reminder_forbidden",
            });
        }
        let Some(store) = self.deps.reminder_store.as_ref() else {
            return Err(SolenError::Internal {
                component: "builtin.reminder",
                detail: "reminder store is not configured".to_owned(),
            });
        };
        let action = arguments
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.reminder",
                detail: "missing 'action' (expected create, list, or cancel)".to_owned(),
            })?;
        let now_unix = read_now_unix(&*self.deps.time_source);

        match action {
            "create" => self.reminder_create(ctx, store, arguments, now_unix).await,
            "list" => {
                let jobs = store
                    .list_jobs_for_conversation(&ctx.conversation_key)
                    .await?;
                let payload = json!({
                    "count": jobs.len(),
                    "reminders": jobs.iter().map(|j| json!({
                        "id": j.id,
                        "kind": j.schedule_kind.as_str(),
                        "cron": j.cron_expr,
                        "next_run_at": j.next_run_at,
                        "text": j.payload_text,
                    })).collect::<Vec<_>>(),
                });
                Ok(ToolOutput::ok_bounded(
                    &payload.to_string(),
                    ctx.max_output_bytes,
                ))
            }
            "cancel" => {
                let job_id = arguments
                    .get("job_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| SolenError::Permanent {
                        component: "builtin.reminder",
                        detail: "missing non-empty 'job_id' for cancel".to_owned(),
                    })?;
                let cancelled = store
                    .cancel_job_for_conversation(&ctx.conversation_key, job_id, now_unix)
                    .await?;
                let text = if cancelled {
                    format!("Cancelled reminder '{job_id}'.")
                } else {
                    format!("Reminder '{job_id}' not found in current conversation.")
                };
                Ok(ToolOutput::ok_bounded(&text, ctx.max_output_bytes))
            }
            other => Err(SolenError::Permanent {
                component: "builtin.reminder",
                detail: format!("unsupported reminder action '{other}'"),
            }),
        }
    }
    #[cfg(feature = "reminders")]
    async fn reminder_create(
        &self,
        ctx: &ToolCallContext,
        store: &Arc<dyn ReminderStorePort>,
        arguments: &Value,
        now_unix: i64,
    ) -> Result<ToolOutput, SolenError> {
        let text = arguments
            .get("text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SolenError::Permanent {
                component: "builtin.reminder",
                detail: "missing non-empty 'text' for reminder create".to_owned(),
            })?;
        if text.len() > 1_024 {
            return Err(SolenError::Permanent {
                component: "builtin.reminder",
                detail: "reminder text exceeds 1024 bytes".to_owned(),
            });
        }

        let existing = store
            .list_jobs_for_conversation(&ctx.conversation_key)
            .await?;
        if existing.len() >= self.config.reminders.max_jobs_per_conversation {
            return Err(SolenError::PolicyDenied {
                component: "builtin.reminder",
                reason: "reminder_quota_exceeded",
            });
        }

        let (schedule_kind, cron_expr, next_run_at) = parse_reminder_schedule(
            arguments,
            now_unix,
            self.config.reminders.min_cron_interval_secs,
        )?;

        let job = store
            .create_job(&NewScheduledJob {
                id: format!("rem-{}", Uuid::new_v4()),
                conversation_key: ctx.conversation_key.clone(),
                created_by: ctx.caller_id.clone(),
                schedule_kind,
                cron_expr,
                next_run_at,
                payload_text: text.to_owned(),
                now_unix,
            })
            .await?;
        let out = json!({
            "id": job.id,
            "kind": job.schedule_kind.as_str(),
            "next_run_at": job.next_run_at,
            "cron": job.cron_expr,
        });
        Ok(ToolOutput::ok_bounded(
            &out.to_string(),
            ctx.max_output_bytes,
        ))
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
#[cfg(feature = "reminders")]
fn parse_reminder_schedule(
    arguments: &Value,
    now_unix: i64,
    min_cron_interval_secs: u64,
) -> Result<(ScheduleKind, Option<String>, i64), SolenError> {
    let once_at = arguments.get("once_at_unix").and_then(Value::as_i64);
    let cron_raw = arguments
        .get("cron")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (once_at, cron_raw) {
        (Some(ts), None) => {
            if ts <= now_unix {
                return Err(SolenError::Permanent {
                    component: "builtin.reminder",
                    detail: "once_at_unix must be strictly in the future".to_owned(),
                });
            }
            Ok((ScheduleKind::Once, None, ts))
        }
        (None, Some(expr_str)) => {
            let parsed = CronExpr::parse(expr_str).map_err(|err| SolenError::Permanent {
                component: "builtin.reminder",
                detail: format!("invalid 5-field cron expression: {err}"),
            })?;
            // Verify calendar satisfiability first so impossible dates (e.g. Feb 31) return
            // Permanent rather than being misclassified as an interval policy violation.
            let next_ts = parsed
                .next_after(now_unix)
                .ok_or_else(|| SolenError::Permanent {
                    component: "builtin.reminder",
                    detail: "cron expression has no upcoming firing time".to_owned(),
                })?;
            let min_allowed = i64::try_from(min_cron_interval_secs).unwrap_or(300);
            if parsed.min_interval_secs(now_unix).unwrap_or(0) < min_allowed {
                return Err(SolenError::PolicyDenied {
                    component: "builtin.reminder",
                    reason: "reminder_interval_too_short",
                });
            }
            Ok((
                ScheduleKind::Cron,
                Some(parsed.as_str().to_owned()),
                next_ts,
            ))
        }
        (Some(_), Some(_)) => Err(SolenError::Permanent {
            component: "builtin.reminder",
            detail: "specify either 'once_at_unix' or 'cron', not both".to_owned(),
        }),
        (None, None) => Err(SolenError::Permanent {
            component: "builtin.reminder",
            detail: "reminder create requires either 'once_at_unix' or 'cron'".to_owned(),
        }),
    }
}
#[cfg(feature = "builtin-websearch")]
fn format_search_response(body: &[u8], max_results: usize) -> String {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return String::from_utf8_lossy(body).into_owned();
    };
    let Some(results) = val.get("results").and_then(Value::as_array) else {
        return val.to_string();
    };
    let mut lines = Vec::new();
    for (idx, item) in results.iter().take(max_results).enumerate() {
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("(untitled)");
        let url = item.get("url").and_then(Value::as_str).unwrap_or("");
        let snippet = item
            .get("content")
            .or_else(|| item.get("snippet"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let rank = idx.saturating_add(1);
        lines.push(format!("{rank}. {title}\n   URL: {url}\n   {snippet}"));
    }
    if lines.is_empty() {
        "No search results found.".to_owned()
    } else {
        lines.join("\n")
    }
}
#[expect(
    clippy::disallowed_methods,
    reason = "solen_plugins has no aster_forge_db dependency; reads injected TimeSource directly"
)]
fn read_now_unix(source: &dyn TimeSource) -> i64 {
    source.now().timestamp()
}
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aster_forge_utils::time::TimeSource;
    use chrono::{DateTime, Utc};
    use serde_json::json;
    use solen_core::channel::ConversationKey;
    use solen_core::config::ToolsConfig;
    use solen_core::error::ErrorKind;
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::{MAX_TOOL_OUTPUT_BYTES, ToolCallContext, ToolProvider};

    use super::{BuiltinToolDeps, BuiltinToolsProvider};
    use crate::ssrf::SsrfSafeHttpClient;

    struct FixedClock(i64);
    impl TimeSource for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(self.0, 0).expect("ts")
        }
    }
    #[tokio::test]
    async fn builtin_tools_provider_rejects_unknown_tool_under_any_feature_set() {
        let provider = BuiltinToolsProvider::new(
            ToolsConfig::default(),
            BuiltinToolDeps {
                http: SsrfSafeHttpClient::new(),
                secret_store: None,
                memory_repo: None,
                #[cfg(feature = "reminders")]
                reminder_store: None,
                time_source: Arc::new(FixedClock(1_000)),
            },
        );
        let ctx = ToolCallContext {
            authorization: None,
            conversation_key: ConversationKey::parse("local:minimal").expect("key"),
            caller_role: PrincipalRole::Owner,
            caller_id: "u1".to_owned(),
            max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
        };
        let err = provider
            .call(&ctx, "nonexistent_tool", json!({}))
            .await
            .expect_err("unknown tool must be denied");
        assert_eq!(err.kind(), ErrorKind::PolicyDenied);
    }
    #[cfg(all(
        feature = "builtin-websearch",
        feature = "builtin-fetch-doc",
        feature = "builtin-memory-write",
        feature = "reminders"
    ))]
    mod full_features {
        use std::sync::{Arc, Mutex};

        use axum::Router;
        use axum::body::Body;
        use axum::http::StatusCode;
        use axum::response::Response;
        use axum::routing::{get, post};
        use serde_json::json;
        use solen_core::channel::ConversationKey;
        use solen_core::config::ToolsConfig;
        use solen_core::error::{ErrorKind, SolenError};
        use solen_core::policy::PrincipalRole;
        use solen_core::ports::{
            BoxFuture, ConversationSummary, MAX_TOOL_OUTPUT_BYTES, MemoryFact, MemoryRepo,
            NewScheduledJob, ReminderStorePort, ScheduledJob, ToolCallContext, ToolProvider,
        };
        use tokio::net::TcpListener;

        use super::{BuiltinToolDeps, BuiltinToolsProvider, FixedClock};
        use crate::ssrf::SsrfSafeHttpClient;

        #[derive(Default)]
        struct MockRepos {
            facts: Mutex<Vec<MemoryFact>>,
            jobs: Mutex<Vec<ScheduledJob>>,
        }

        impl MemoryRepo for MockRepos {
            fn get_summary<'a>(
                &'a self,
                _key: &'a ConversationKey,
            ) -> BoxFuture<'a, Result<Option<ConversationSummary>, SolenError>> {
                Box::pin(async { Ok(None) })
            }
            fn upsert_summary<'a>(
                &'a self,
                _summary: &'a ConversationSummary,
            ) -> BoxFuture<'a, Result<(), SolenError>> {
                Box::pin(async { Ok(()) })
            }
            fn delete_summary<'a>(
                &'a self,
                _key: &'a ConversationKey,
            ) -> BoxFuture<'a, Result<(), SolenError>> {
                Box::pin(async { Ok(()) })
            }
            fn write_fact<'a>(
                &'a self,
                fact: &'a MemoryFact,
            ) -> BoxFuture<'a, Result<i64, SolenError>> {
                let mut copy = fact.clone();
                let mut guard = self.facts.lock().expect("lock");
                let id = i64::try_from(guard.len()).unwrap_or(0).saturating_add(1);
                copy.id = id;
                guard.push(copy);
                Box::pin(async move { Ok(id) })
            }
            fn search_facts<'a>(
                &'a self,
                _scope_key: &'a ConversationKey,
                _query: &'a str,
                _limit: usize,
            ) -> BoxFuture<'a, Result<Vec<MemoryFact>, SolenError>> {
                Box::pin(async { Ok(Vec::new()) })
            }
        }

        impl ReminderStorePort for MockRepos {
            fn create_job<'a>(
                &'a self,
                job: &'a NewScheduledJob,
            ) -> BoxFuture<'a, Result<ScheduledJob, SolenError>> {
                let rec = ScheduledJob {
                    id: job.id.clone(),
                    conversation_key: job.conversation_key.clone(),
                    created_by: job.created_by.clone(),
                    schedule_kind: job.schedule_kind,
                    cron_expr: job.cron_expr.clone(),
                    next_run_at: job.next_run_at,
                    payload_text: job.payload_text.clone(),
                    enabled: true,
                    last_run_at: None,
                    created_at: job.now_unix,
                    updated_at: job.now_unix,
                };
                self.jobs.lock().expect("lock").push(rec.clone());
                Box::pin(async move { Ok(rec) })
            }
            fn list_jobs_for_conversation<'a>(
                &'a self,
                conversation_key: &'a ConversationKey,
            ) -> BoxFuture<'a, Result<Vec<ScheduledJob>, SolenError>> {
                let list = self
                    .jobs
                    .lock()
                    .expect("lock")
                    .iter()
                    .filter(|j| j.enabled && &j.conversation_key == conversation_key)
                    .cloned()
                    .collect();
                Box::pin(async move { Ok(list) })
            }
            fn cancel_job_for_conversation<'a>(
                &'a self,
                conversation_key: &'a ConversationKey,
                job_id: &'a str,
                now_unix: i64,
            ) -> BoxFuture<'a, Result<bool, SolenError>> {
                let mut found = false;
                for j in self.jobs.lock().expect("lock").iter_mut() {
                    if j.enabled && j.id == job_id && &j.conversation_key == conversation_key {
                        j.enabled = false;
                        j.updated_at = now_unix;
                        found = true;
                    }
                }
                Box::pin(async move { Ok(found) })
            }
            fn claim_due_jobs(
                &self,
                _now_unix: i64,
                _limit: usize,
            ) -> BoxFuture<'_, Result<Vec<ScheduledJob>, SolenError>> {
                Box::pin(async { Ok(Vec::new()) })
            }
        }

        async fn spawn_mock_web_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let app = Router::new()
                .route(
                    "/search",
                    post(|| async {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                json!({
                                    "results": [
                                        {"title": "Solen Docs", "url": "https://example.com/solen", "content": "Lightweight pure bot"}
                                    ]
                                })
                                .to_string(),
                            ))
                            .expect("search resp")
                    }),
                )
                .route(
                    "/page",
                    get(|| async {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/html")
                            .body(Body::from(
                                "<html><body><script>bad()</script><h1>Title</h1><p>Clean body</p></body></html>",
                            ))
                            .expect("html resp")
                    }),
                );
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let task = tokio::spawn(async move {
                drop(axum::serve(listener, app).await);
            });
            (addr, task)
        }

        async fn assert_reminder_tool_guards(
            provider: &BuiltinToolsProvider,
            ctx: &ToolCallContext,
        ) {
            let dos_cron = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "create", "text": "spam", "cron": "* * * * *"}),
                )
                .await
                .expect_err("1-minute cron violates 300s min interval");
            assert_eq!(dos_cron.kind(), ErrorKind::PolicyDenied);

            // R2 regression: sneaky cron with 06:59 -> 07:00 (60s gap) beyond 24 samples must be blocked.
            let sneaky_cron = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "create", "text": "sneaky", "cron": "0,10,20,30,40,50,59 0,2,4,6,7 * * *"}),
                )
                .await
                .expect_err("sneaky 60s cross-hour cron must be denied");
            assert_eq!(sneaky_cron.kind(), ErrorKind::PolicyDenied);

            // R2 regression: impossible calendar dates must fail as Permanent, not PolicyDenied.
            let impossible_date = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "create", "text": "never", "cron": "0 0 31 2 *"}),
                )
                .await
                .expect_err("Feb 31 must fail as Permanent");
            assert_eq!(impossible_date.kind(), ErrorKind::Permanent);

            // R3 regression: valid leap-day cron ("0 0 29 2 *") must NOT be misclassified as too short.
            let leap_created = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "create", "text": "Leap day check", "cron": "0 0 29 2 *"}),
                )
                .await
                .expect("Feb 29 leap-day cron must succeed");
            assert!(leap_created.content.contains("0 0 29 2 *"));

            let foreign_reminder_err = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "list", "conversation_key": "group:99999"}),
                )
                .await
                .expect_err("cross-scope reminder must be denied");
            assert_eq!(foreign_reminder_err.kind(), ErrorKind::PolicyDenied);

            let created = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "create", "text": "Standup", "cron": "*/15 * * * *"}),
                )
                .await
                .expect("create valid cron reminder");
            let parsed: serde_json::Value = serde_json::from_str(&created.content).expect("json");
            let job_id = parsed
                .get("id")
                .and_then(serde_json::Value::as_str)
                .expect("job id")
                .to_owned();
            let listed = provider
                .call(ctx, "reminder", json!({"action": "list"}))
                .await
                .expect("list reminders");
            assert!(listed.content.contains(&job_id));
            let cancelled = provider
                .call(
                    ctx,
                    "reminder",
                    json!({"action": "cancel", "job_id": job_id}),
                )
                .await
                .expect("cancel reminder");
            assert!(cancelled.content.contains("Cancelled"));
        }

        #[tokio::test]
        async fn builtin_tools_enforce_scope_locking_cron_min_interval_and_html_stripping() {
            let (addr, server_task) = spawn_mock_web_server().await;
            let repos = Arc::new(MockRepos::default());
            let mut cfg = ToolsConfig::default();
            cfg.builtin.websearch.endpoint = Some(format!("http://{addr}/search"));
            let provider = BuiltinToolsProvider::new(
                cfg,
                BuiltinToolDeps {
                    http: SsrfSafeHttpClient::new().with_allow_loopback_for_test(),
                    secret_store: None,
                    memory_repo: Some(Arc::clone(&repos) as Arc<dyn MemoryRepo>),
                    reminder_store: Some(Arc::clone(&repos) as Arc<dyn ReminderStorePort>),
                    time_source: Arc::new(FixedClock(1_000)),
                },
            );
            assert_eq!(provider.list_tools().len(), 4);

            let ctx = ToolCallContext {
                authorization: None,
                conversation_key: ConversationKey::parse("group:10001").expect("key"),
                caller_role: PrincipalRole::Owner,
                caller_id: "u1".to_owned(),
                max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
            };

            let official = ToolCallContext {
                conversation_key: ConversationKey::parse("OffIcial:dm:10001").expect("key"),
                ..ctx.clone()
            };
            for name in ["memory_write", "reminder"] {
                let err = provider
                    .call(&official, name, json!({}))
                    .await
                    .expect_err("official write");
                assert_eq!(err.kind(), ErrorKind::PolicyDenied);
            }
            let ws = provider
                .call(&ctx, "websearch", json!({"query": "solen"}))
                .await
                .expect("websearch");
            assert!(ws.content.contains("Solen Docs"));

            let doc = provider
                .call(
                    &ctx,
                    "fetch_doc",
                    json!({"url": format!("http://{addr}/page")}),
                )
                .await
                .expect("fetch_doc");
            assert_eq!(doc.content, "Title\nClean body");

            let memory_hijack_err = provider
                .call(
                    &ctx,
                    "memory_write",
                    json!({"scope_key": "group:99999", "content": "hijack"}),
                )
                .await
                .expect_err("cross-scope memory_write must be denied");
            assert_eq!(memory_hijack_err.kind(), ErrorKind::PolicyDenied);

            // R2 regression: foreign conversation_key parameter symmetry with reminder.
            let conv_hijack_err = provider
                .call(
                    &ctx,
                    "memory_write",
                    json!({"conversation_key": "group:99999", "content": "hijack"}),
                )
                .await
                .expect_err("foreign conversation_key memory_write must be denied");
            assert_eq!(conv_hijack_err.kind(), ErrorKind::PolicyDenied);

            let ok_mem = provider
                .call(
                    &ctx,
                    "memory_write",
                    json!({"content": "Prefers green tea"}),
                )
                .await
                .expect("memory_write");
            assert!(ok_mem.content.contains("Saved memory fact"));
            assert_eq!(
                repos
                    .facts
                    .lock()
                    .expect("lock")
                    .first()
                    .map(|f| f.scope_key.as_str()),
                Some("group:10001")
            );

            assert_reminder_tool_guards(&provider, &ctx).await;
            server_task.abort();
        }
    }
}

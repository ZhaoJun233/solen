//! Unified [`ToolRegistry`] aggregating native Rust tools and MCP providers with uniqueness
//! enforcement, clamped timeouts, cancellation, UTF-8-safe truncation, and atomic MCP hot-reload.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use solen_core::channel::ConversationKey;
use solen_core::config::ToolsConfig;
use solen_core::error::{ErrorKind, SolenError};
use solen_core::policy::{
    PrincipalRole, RbacAuditRecord, RbacAuditStage, ToolAccessDecision, ToolAccessRequest,
    ToolMutability, ToolVerification, evaluate_tool_access,
};
use solen_core::ports::{
    BoxFuture, CancelTokenPort, DEFAULT_TOOL_TIMEOUT_MS, MAX_TOOL_OUTPUT_BYTES,
    MAX_TOOL_TIMEOUT_MS, ReadinessProbe, ToolCallContext, ToolOutput, ToolProvider,
    ToolRegistryPort, ToolSpec,
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

/// Maximum declared tools permitted per provider (prevents tool-list flooding).
pub const MAX_TOOLS_PER_PROVIDER: usize = 64;
/// Maximum allowed model-facing description length per tool in UTF-8 characters.
pub const MAX_TOOL_DESCRIPTION_CHARS: usize = 400;
/// Wall-clock ceiling for one read-only MCP liveness probe.
pub const MCP_HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Outcome of one read-only liveness probe against an active MCP provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpHealthProbe {
    /// Provider identifier (`mcp.<id>`).
    pub provider_id: String,
    /// Whether the provider answered within the probe bound.
    pub healthy: bool,
    /// Stable machine-readable outcome (`ok` when healthy).
    pub code: String,
    /// Redacted detail without secrets or raw endpoints.
    pub detail: String,
    /// Measured probe latency in milliseconds.
    pub latency_ms: u64,
}

/// Aggregated read-only liveness probe across all active MCP providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpHealthReport {
    /// Per-provider outcomes in active registration order.
    pub probes: Vec<McpHealthProbe>,
    /// Total wall-clock probe duration in milliseconds.
    pub total_latency_ms: u64,
}

/// Errors raised while constructing or hot-reloading [`ToolRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolRegistryError {
    /// Two providers declared the same canonical tool name (cross-source shadowing forbidden).
    #[error(
        "duplicate tool name '{tool_name}' declared by provider '{new_provider}' (already owned by '{existing_provider}')"
    )]
    DuplicateToolName {
        /// Conflicting tool name.
        tool_name: String,
        /// Provider that already registered the name.
        existing_provider: String,
        /// Incoming provider attempting to shadow the name.
        new_provider: String,
    },
    /// A single provider exported more tools than [`MAX_TOOLS_PER_PROVIDER`].
    #[error("provider '{provider_id}' declared {count} tools exceeding ceiling {max}")]
    TooManyTools {
        /// Offending provider identifier.
        provider_id: String,
        /// Number of declared tools.
        count: usize,
        /// Enforced cap.
        max: usize,
    },
    /// Tool description exceeded [`MAX_TOOL_DESCRIPTION_CHARS`].
    #[error("tool '{tool_name}' description exceeds {max} characters")]
    DescriptionTooLong {
        /// Offending tool name.
        tool_name: String,
        /// Character ceiling.
        max: usize,
    },
    /// Generation reuse would invalidate outstanding authorizations.
    #[error("registry generation exhausted")]
    GenerationExhausted,
    /// Internal registry lock was poisoned.
    #[error("tool registry lock poisoned")]
    LockPoisoned,
}

#[derive(Clone)]
pub(crate) struct ToolEntry {
    provider: Arc<dyn ToolProvider>,
    spec: ToolSpec,
}

#[derive(Default)]
struct RegistrySnapshot {
    version: u64,
    by_name: BTreeMap<String, ToolEntry>,
    specs: Vec<ToolSpec>,
}

struct RegistryState {
    builtins: Vec<Arc<dyn ToolProvider>>,
    mcp: Vec<Arc<dyn ToolProvider>>,
    snapshot: Arc<RegistrySnapshot>,
}

/// Host-level unified registry implementing [`ToolRegistryPort`] and [`ReadinessProbe`].
pub struct ToolRegistry {
    default_timeout_ms: u64,
    max_timeout_ms: u64,
    max_output_bytes: usize,
    state: RwLock<RegistryState>,
    ready: AtomicBool,
}

impl std::fmt::Debug for ToolRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolRegistry")
            .field("default_timeout_ms", &self.default_timeout_ms)
            .field("max_timeout_ms", &self.max_timeout_ms)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("tool_count", &self.tool_count())
            .field("ready", &self.ready.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl ToolRegistry {
    /// Creates an empty registry using [`ToolsConfig`] bounds.
    #[must_use]
    pub fn from_config(config: &ToolsConfig) -> Self {
        let max_timeout_ms = config.max_timeout_ms.clamp(1, MAX_TOOL_TIMEOUT_MS);
        let default_timeout_ms = config.default_timeout_ms.clamp(1, max_timeout_ms);
        let max_output_bytes = config.max_output_bytes.clamp(1, MAX_TOOL_OUTPUT_BYTES);
        Self {
            default_timeout_ms,
            max_timeout_ms,
            max_output_bytes,
            state: RwLock::new(RegistryState {
                builtins: Vec::new(),
                mcp: Vec::new(),
                snapshot: Arc::new(RegistrySnapshot::default()),
            }),
            ready: AtomicBool::new(true),
        }
    }

    /// Creates a registry with explicit builtin and MCP provider sets.
    ///
    /// # Errors
    /// Returns [`ToolRegistryError`] if any provider violates tool count, description length, or uniqueness.
    pub fn with_providers(
        config: &ToolsConfig,
        builtins: Vec<Arc<dyn ToolProvider>>,
        mcp: Vec<Arc<dyn ToolProvider>>,
    ) -> Result<Self, ToolRegistryError> {
        let snapshot = build_snapshot(&builtins, &mcp)?;
        let max_timeout_ms = config.max_timeout_ms.clamp(1, MAX_TOOL_TIMEOUT_MS);
        let default_timeout_ms = config.default_timeout_ms.clamp(1, max_timeout_ms);
        let max_output_bytes = config.max_output_bytes.clamp(1, MAX_TOOL_OUTPUT_BYTES);
        Ok(Self {
            default_timeout_ms,
            max_timeout_ms,
            max_output_bytes,
            state: RwLock::new(RegistryState {
                builtins,
                mcp,
                snapshot: Arc::new(snapshot),
            }),
            ready: AtomicBool::new(true),
        })
    }

    /// Creates a default empty registry (`15s` default timeout, `60s` max timeout, `24 KiB` output cap).
    #[must_use]
    pub fn empty() -> Self {
        Self::from_config(&ToolsConfig {
            default_timeout_ms: DEFAULT_TOOL_TIMEOUT_MS,
            max_timeout_ms: MAX_TOOL_TIMEOUT_MS,
            max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
            ..ToolsConfig::default()
        })
    }

    /// Returns the number of currently active tool providers (builtin + MCP).
    #[must_use]
    pub fn provider_count(&self) -> usize {
        self.state.read().map_or(0, |guard| {
            guard.builtins.len().saturating_add(guard.mcp.len())
        })
    }

    /// Number of active external transports, excluding builtins.
    #[must_use]
    pub fn mcp_provider_count(&self) -> usize {
        self.state.read().map_or(0, |guard| guard.mcp.len())
    }

    /// Runs a bounded read-only liveness probe against every active MCP provider.
    ///
    /// Probes never mutate provider state or invoke tools; each is bounded by
    /// [`MCP_HEALTH_PROBE_TIMEOUT`] and reports its measured `latency_ms`.
    pub async fn probe_mcp_health(&self) -> McpHealthReport {
        let providers: Vec<Arc<dyn ToolProvider>> = self
            .state
            .read()
            .map_or_else(|_| Vec::new(), |guard| guard.mcp.clone());
        let total_started = Instant::now();
        let deadline = tokio::time::Instant::now()
            .checked_add(MCP_HEALTH_PROBE_TIMEOUT)
            .unwrap_or_else(tokio::time::Instant::now);
        let mut tasks = tokio::task::JoinSet::new();
        let mut probes = Vec::with_capacity(providers.len());
        for (index, provider) in providers.into_iter().enumerate() {
            tasks.spawn(async move {
                let probe_started = Instant::now();
                let outcome = tokio::time::timeout_at(deadline, provider.probe_health()).await;
                let latency_ms = elapsed_millis(probe_started);
                let (healthy, code, detail) = match outcome {
                    Ok(Ok(())) => (true, "ok", "read-only liveness probe healthy".to_owned()),
                    Ok(Err(err)) => (
                        false,
                        probe_error_code(err.kind()),
                        format!("read-only liveness probe failed ({})", err.kind().as_str()),
                    ),
                    Err(_timeout) => (
                        false,
                        "probe_timeout",
                        format!(
                            "read-only liveness probe exceeded {} ms",
                            MCP_HEALTH_PROBE_TIMEOUT.as_millis()
                        ),
                    ),
                };
                (
                    index,
                    McpHealthProbe {
                        provider_id: provider.provider_id().to_owned(),
                        healthy,
                        code: code.to_owned(),
                        detail,
                        latency_ms,
                    },
                )
            });
        }
        while let Some(result) = tasks.join_next().await {
            probes.push(result.unwrap_or_else(|_| {
                (
                    usize::MAX,
                    McpHealthProbe {
                        provider_id: String::new(),
                        healthy: false,
                        code: "probe_error".to_owned(),
                        detail: "MCP probe task failed".to_owned(),
                        latency_ms: elapsed_millis(total_started),
                    },
                )
            }));
        }
        probes.sort_by_key(|(index, _)| *index);
        McpHealthReport {
            probes: probes.into_iter().map(|(_, probe)| probe).collect(),
            total_latency_ms: elapsed_millis(total_started),
        }
    }

    /// Atomically replaces the active MCP provider set while preserving built-in providers, then
    /// cleanly shuts down and reaps all retired MCP sessions and child process trees.
    ///
    /// If validation of `new_mcp` fails (for example duplicate tool name), the existing active
    /// snapshot remains untouched.
    ///
    /// # Errors
    /// Returns [`ToolRegistryError`] if validation fails or the registry lock is poisoned.
    pub async fn reload_mcp_providers(
        &self,
        new_mcp: Vec<Arc<dyn ToolProvider>>,
    ) -> Result<(), ToolRegistryError> {
        let mut candidates = new_mcp;
        let result = self
            .state
            .write()
            .map_err(|_poison| ToolRegistryError::LockPoisoned)
            .and_then(|mut guard| {
                let mut next_snapshot = build_snapshot(&guard.builtins, &candidates)?;
                next_snapshot.version = guard
                    .snapshot
                    .version
                    .checked_add(1)
                    .ok_or(ToolRegistryError::GenerationExhausted)?;
                std::mem::swap(&mut guard.mcp, &mut candidates);
                guard.snapshot = Arc::new(next_snapshot);
                Ok(())
            });
        // On rejection these are the uncommitted connections. Never await while holding the lock.
        let retired = candidates;

        for provider in retired {
            provider.shutdown().await;
        }
        result
    }

    /// Marks the registry not-ready, clears all active providers, and shuts down every provider
    /// (including MCP HTTP sessions and stdio child process trees).
    pub async fn shutdown(&self) {
        self.ready.store(false, Ordering::Release);
        let to_shutdown = {
            let Ok(mut guard) = self.state.write() else {
                return;
            };
            let mut all = std::mem::take(&mut guard.mcp);
            all.extend(std::mem::take(&mut guard.builtins));
            guard.snapshot = Arc::new(RegistrySnapshot {
                version: guard.snapshot.version.saturating_add(1),
                ..Default::default()
            });
            all
        };
        for provider in to_shutdown {
            provider.shutdown().await;
        }
    }

    fn current_snapshot(&self) -> Arc<RegistrySnapshot> {
        self.state.read().map_or_else(
            |_| Arc::new(RegistrySnapshot::default()),
            |g| Arc::clone(&g.snapshot),
        )
    }

    pub(crate) fn check_authorization(
        &self,
        ctx: &ToolCallContext,
        tool_name: &str,
    ) -> Result<ToolEntry, AuthorizationDenial> {
        let Some(auth) = ctx.authorization.as_ref() else {
            return Err(execution_denial(ctx, "missing_tool_authorization", None));
        };
        let snapshot = self.current_snapshot();
        if snapshot.version != auth.snapshot_version {
            return Err(execution_denial(ctx, "tool_snapshot_stale", None));
        }
        let Some(entry) = snapshot.by_name.get(tool_name) else {
            return Err(execution_denial(ctx, "unknown_tool", None));
        };
        if entry.spec.mutability != auth.expected_mutability {
            return Err(execution_denial(
                ctx,
                "tool_mutability_changed",
                Some((entry.spec.name.as_str(), entry.spec.mutability)),
            ));
        }
        if evaluate_tool_access(&ToolAccessRequest {
            conversation_key: &ctx.conversation_key,
            role: ctx.caller_role,
            chat_visibility: auth.chat_visibility,
            direct_allowlist: auth.direct_allowlist,
            tool_mutability: entry.spec.mutability,
            tool_grant: auth.tool_grant,
            tool_verification: ToolVerification::Verified,
        }) != ToolAccessDecision::Allow
        {
            return Err(execution_denial(
                ctx,
                "tool_access_denied",
                Some((entry.spec.name.as_str(), entry.spec.mutability)),
            ));
        }
        // Pin this provider, never resolve the name again after authorization.
        Ok(entry.clone())
    }

    fn authorized_entry(
        &self,
        ctx: &ToolCallContext,
        tool_name: &str,
    ) -> Result<ToolEntry, SolenError> {
        self.check_authorization(ctx, tool_name).map_err(|denial| {
            aster_forge_logging::warn!(
                stage = denial.audit.stage.as_str(),
                reason = denial.audit.reason,
                verified_tool = %denial.audit.verified_tool,
                mutability = mutability_label(denial.audit.mutability),
                caller_role = role_label(denial.audit.caller_role),
                redacted_scope = %denial.audit.redacted_scope,
                "tool execution denied by rbac"
            );
            denial.error
        })
    }

    fn effective_timeout(&self, spec_timeout_ms: u64) -> Duration {
        let raw = if spec_timeout_ms == 0 {
            self.default_timeout_ms
        } else {
            spec_timeout_ms
        };
        Duration::from_millis(raw.clamp(1, self.max_timeout_ms))
    }
}

impl ReadinessProbe for ToolRegistry {
    fn component_name(&self) -> &'static str {
        "plugins"
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

struct RegistryCancelAdapter {
    token: CancellationToken,
}

impl CancelTokenPort for RegistryCancelAdapter {
    fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    fn cancelled(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.token.cancelled().await;
        })
    }

    fn cancel_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let token = self.token.clone();
        Arc::new(move || token.is_cancelled())
    }
}

impl ToolRegistryPort for ToolRegistry {
    fn list_for_scope(&self, key: &ConversationKey, role: PrincipalRole) -> Vec<ToolSpec> {
        self.list_for_scope_versioned(key, role).1
    }
    fn list_for_scope_versioned(
        &self,
        _key: &ConversationKey,
        role: PrincipalRole,
    ) -> (u64, Vec<ToolSpec>) {
        let snapshot = self.current_snapshot();
        (
            snapshot.version,
            if role == PrincipalRole::Blocked {
                Vec::new()
            } else {
                snapshot.specs.clone()
            },
        )
    }
    fn lookup_tool_mutability(&self, tool_name: &str) -> Option<ToolMutability> {
        self.current_snapshot()
            .by_name
            .get(tool_name)
            .map(|entry| entry.spec.mutability)
    }

    fn invoke<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        self.invoke_with_cancel(ctx, tool_name, arguments, None)
    }

    fn invoke_with_cancel<'a>(
        &'a self,
        ctx: &'a ToolCallContext,
        tool_name: &'a str,
        arguments: Value,
        cancel: Option<&'a dyn CancelTokenPort>,
    ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
        Box::pin(async move {
            if cancel.is_some_and(CancelTokenPort::is_cancelled) {
                return Err(SolenError::Cancelled {
                    component: "plugins",
                });
            }
            let entry = self.authorized_entry(ctx, tool_name)?;

            let effective_max_bytes = ctx.max_output_bytes.min(self.max_output_bytes).max(1);
            let bounded_ctx = ToolCallContext {
                max_output_bytes: effective_max_bytes,
                ..ctx.clone()
            };
            let timeout = self.effective_timeout(entry.spec.timeout_ms);

            // Cooperative per-call cancellation token ensures timeout or external cancellation
            // signals the provider (so stdio MCP runs full process-tree teardown before returning).
            let call_token = CancellationToken::new();
            let cancel_adapter = RegistryCancelAdapter {
                token: call_token.clone(),
            };
            let mut call_fut = entry.provider.call_with_cancel(
                &bounded_ctx,
                tool_name,
                arguments,
                Some(&cancel_adapter),
            );

            let outcome = if let Some(ext_cancel) = cancel {
                tokio::select! {
                    biased;
                    () = ext_cancel.cancelled() => {
                        call_token.cancel();
                        let _cleanup = tokio::time::timeout(Duration::from_millis(500), &mut call_fut).await;
                        return Err(SolenError::Cancelled { component: "plugins" });
                    }
                    () = tokio::time::sleep(timeout) => {
                        call_token.cancel();
                        let _cleanup = tokio::time::timeout(Duration::from_millis(500), &mut call_fut).await;
                        aster_forge_logging::warn!(
                            tool = %tool_name,
                            timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                            "tool execution timed out"
                        );
                        return Err(SolenError::Timeout { component: "tool_registry" });
                    }
                    res = &mut call_fut => res,
                }
            } else {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep(timeout) => {
                        call_token.cancel();
                        let _cleanup = tokio::time::timeout(Duration::from_millis(500), &mut call_fut).await;
                        aster_forge_logging::warn!(
                            tool = %tool_name,
                            timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                            "tool execution timed out"
                        );
                        return Err(SolenError::Timeout { component: "tool_registry" });
                    }
                    res = &mut call_fut => res,
                }
            };

            let output = outcome?;
            Ok(output.clamp_bytes(effective_max_bytes))
        })
    }

    fn tool_count(&self) -> usize {
        self.current_snapshot().specs.len()
    }
}

pub(crate) struct AuthorizationDenial {
    pub(crate) error: SolenError,
    pub(crate) audit: RbacAuditRecord,
}

fn execution_denial(
    ctx: &ToolCallContext,
    reason: &'static str,
    verified: Option<(&str, ToolMutability)>,
) -> AuthorizationDenial {
    let record = RbacAuditRecord::new(
        RbacAuditStage::Execution,
        reason,
        ctx.caller_role,
        &ctx.conversation_key,
    );
    let audit = match verified {
        Some((tool_name, mutability)) => record.with_verified_tool(tool_name, mutability),
        None => record,
    };
    AuthorizationDenial {
        error: SolenError::PolicyDenied {
            component: "plugins",
            reason,
        },
        audit,
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

const fn probe_error_code(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Timeout => "probe_timeout",
        ErrorKind::PolicyDenied => "probe_blocked",
        ErrorKind::Transient => "probe_unreachable",
        ErrorKind::Permanent => "probe_failed",
        ErrorKind::Cancelled => "probe_cancelled",
        ErrorKind::Internal => "probe_error",
    }
}

const fn mutability_label(mutability: Option<ToolMutability>) -> &'static str {
    match mutability {
        Some(ToolMutability::ReadOnly) => "read_only",
        Some(ToolMutability::Mutating) => "mutating",
        None => "unverified",
    }
}

const fn role_label(role: PrincipalRole) -> &'static str {
    match role {
        PrincipalRole::Owner => "owner",
        PrincipalRole::Admin => "admin",
        PrincipalRole::Member => "member",
        PrincipalRole::Blocked => "blocked",
    }
}

fn build_snapshot(
    builtins: &[Arc<dyn ToolProvider>],
    mcp: &[Arc<dyn ToolProvider>],
) -> Result<RegistrySnapshot, ToolRegistryError> {
    let mut by_name: BTreeMap<String, ToolEntry> = BTreeMap::new();
    for provider in builtins.iter().chain(mcp.iter()) {
        let tools = provider.list_tools();
        if tools.len() > MAX_TOOLS_PER_PROVIDER {
            return Err(ToolRegistryError::TooManyTools {
                provider_id: provider.provider_id().to_owned(),
                count: tools.len(),
                max: MAX_TOOLS_PER_PROVIDER,
            });
        }
        for spec in tools {
            if spec.description.chars().count() > MAX_TOOL_DESCRIPTION_CHARS {
                return Err(ToolRegistryError::DescriptionTooLong {
                    tool_name: spec.name.as_str().to_owned(),
                    max: MAX_TOOL_DESCRIPTION_CHARS,
                });
            }
            let key = spec.name.as_str().to_owned();
            if let Some(existing) = by_name.get(&key) {
                return Err(ToolRegistryError::DuplicateToolName {
                    tool_name: key,
                    existing_provider: existing.provider.provider_id().to_owned(),
                    new_provider: provider.provider_id().to_owned(),
                });
            }
            by_name.insert(
                key,
                ToolEntry {
                    provider: Arc::clone(provider),
                    spec: spec.clone(),
                },
            );
        }
    }
    let specs = by_name.values().map(|e| e.spec.clone()).collect();
    Ok(RegistrySnapshot {
        version: 0,
        by_name,
        specs,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use serde_json::{Value, json};
    use solen_core::channel::ConversationKey;
    use solen_core::config::ToolsConfig;
    use solen_core::error::{ErrorKind, SolenError};
    use solen_core::policy::{PrincipalRole, ToolMutability};
    use solen_core::ports::{
        BoxFuture, MAX_TOOL_OUTPUT_BYTES, ToolCallContext, ToolName, ToolOutput, ToolProvider,
        ToolRegistryPort, ToolSpec,
    };

    use super::{ToolRegistry, ToolRegistryError};

    struct DummyProvider {
        id: &'static str,
        specs: Vec<ToolSpec>,
        delay: Duration,
        payload: String,
        shutdown_called: Arc<AtomicBool>,
    }

    impl ToolProvider for DummyProvider {
        fn provider_id(&self) -> &str {
            self.id
        }
        fn list_tools(&self) -> &[ToolSpec] {
            &self.specs
        }
        fn call<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            _tool_name: &'a str,
            _arguments: Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            assert!(
                self.specs
                    .iter()
                    .all(|spec| spec.mutability == ToolMutability::ReadOnly),
                "unexpected MCP write dispatch"
            );
            let delay = self.delay;
            let payload = self.payload.clone();
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Ok(ToolOutput {
                    content: payload,
                    is_error: false,
                    truncated: false,
                })
            })
        }
        fn shutdown(&self) -> BoxFuture<'_, ()> {
            let flag = Arc::clone(&self.shutdown_called);
            Box::pin(async move {
                flag.store(true, Ordering::Release);
            })
        }
    }

    fn make_spec(name: &str, timeout_ms: u64) -> ToolSpec {
        ToolSpec {
            name: ToolName::parse(name).expect("valid name"),
            description: "synthetic tool".to_owned(),
            input_schema: json!({"type": "object"}),
            mutability: ToolMutability::ReadOnly,
            timeout_ms,
        }
    }

    fn sample_ctx() -> ToolCallContext {
        ToolCallContext {
            authorization: Some(solen_core::ports::ToolAuthorizationContext {
                snapshot_version: 0,
                chat_visibility: solen_core::policy::ChatVisibility::Group,
                direct_allowlist: solen_core::policy::DirectAllowlist::NotAllowlisted,
                tool_grant: solen_core::policy::ToolGrant::ExplicitlyAllowed,
                expected_mutability: solen_core::policy::ToolMutability::ReadOnly,
            }),
            conversation_key: ConversationKey::parse("local:reg-test").expect("key"),
            caller_role: PrincipalRole::Owner,
            caller_id: "owner".to_owned(),
            max_output_bytes: MAX_TOOL_OUTPUT_BYTES,
        }
    }

    #[tokio::test]
    async fn same_name_mcp_reload_denies_stale_or_forged_proofs_before_dispatch() {
        use solen_core::policy::ToolGrant;
        let provider = |mutability| {
            let mut spec = make_spec("lookup", 1000);
            spec.mutability = mutability;
            Arc::new(DummyProvider {
                id: "mcp.test",
                specs: vec![spec],
                delay: Duration::ZERO,
                payload: "read".into(),
                shutdown_called: Arc::default(),
            }) as Arc<dyn ToolProvider>
        };
        let registry = ToolRegistry::with_providers(
            &ToolsConfig::default(),
            vec![],
            vec![provider(ToolMutability::ReadOnly)],
        )
        .expect("registry");
        let mut ctx = ToolCallContext {
            conversation_key: ConversationKey::parse("OfFiCiAl:group:10001").expect("key"),
            caller_role: PrincipalRole::Member,
            ..sample_ctx()
        };
        let (version, tools) =
            registry.list_for_scope_versioned(&ctx.conversation_key, ctx.caller_role);
        let mut proof = ctx.authorization.take().expect("proof");
        proof.snapshot_version = version;
        proof.expected_mutability = tools.first().expect("tool").mutability;
        let denied = |result: Result<ToolOutput, SolenError>, expected| {
            assert!(
                matches!(result,Err(SolenError::PolicyDenied{component:"plugins",reason}) if reason==expected)
            );
        };
        denied(
            registry.invoke(&ctx, "lookup", json!({})).await,
            "missing_tool_authorization",
        );
        proof.tool_grant = ToolGrant::NotGranted;
        ctx.authorization = Some(proof.clone());
        denied(
            registry.invoke(&ctx, "lookup", json!({})).await,
            "tool_access_denied",
        );
        proof.tool_grant = ToolGrant::ExplicitlyAllowed;
        ctx.authorization = Some(proof.clone());
        ctx.caller_role = PrincipalRole::Blocked;
        denied(
            registry.invoke(&ctx, "lookup", json!({})).await,
            "tool_access_denied",
        );
        ctx.caller_role = PrincipalRole::Member;
        registry
            .invoke(&ctx, "lookup", json!({}))
            .await
            .expect("authorized read");
        let pending = registry.invoke(&ctx, "lookup", json!({}));
        registry
            .reload_mcp_providers(vec![provider(ToolMutability::Mutating)])
            .await
            .expect("swap");
        denied(pending.await, "tool_snapshot_stale");
        proof.snapshot_version = registry
            .list_for_scope_versioned(&ctx.conversation_key, ctx.caller_role)
            .0;
        assert!(proof.snapshot_version > version);
        ctx.authorization = Some(proof.clone());
        denied(
            registry.invoke(&ctx, "lookup", json!({})).await,
            "tool_mutability_changed",
        );
        proof.expected_mutability = ToolMutability::Mutating;
        ctx.authorization = Some(proof);
        ctx.caller_role = PrincipalRole::Owner;
        denied(
            registry.invoke(&ctx, "lookup", json!({})).await,
            "tool_access_denied",
        );
        ctx.conversation_key = ConversationKey::parse("group:10001").expect("private");
        ctx.caller_role = PrincipalRole::Member;
        denied(
            registry.invoke(&ctx, "lookup", json!({})).await,
            "tool_access_denied",
        );
    }

    #[tokio::test]
    async fn invalid_candidates_close_without_retiring_the_current_snapshot() {
        let provider = |specs| {
            Arc::new(DummyProvider {
                id: "mcp.test",
                specs,
                delay: Duration::ZERO,
                payload: "active".into(),
                shutdown_called: Arc::default(),
            })
        };
        let current = provider(vec![make_spec("test", 1000)]);
        let registry =
            ToolRegistry::with_providers(&ToolsConfig::default(), vec![], vec![current.clone()])
                .expect("registry");
        let mut long = make_spec("long", 1000);
        long.description = "x".repeat(401);
        for specs in [
            vec![make_spec("a", 1000), make_spec("a", 1000)],
            vec![long],
            vec![make_spec("a", 1000); 65],
        ] {
            let candidate = provider(specs);
            assert!(
                registry
                    .reload_mcp_providers(vec![candidate.clone()])
                    .await
                    .is_err()
            );
            assert!(candidate.shutdown_called.load(Ordering::Acquire));
            assert!(!current.shutdown_called.load(Ordering::Acquire));
            let out = registry
                .invoke(&sample_ctx(), "test", json!({}))
                .await
                .expect("old snapshot");
            assert_eq!(out.content, "active");
        }
        registry.shutdown().await;
    }

    #[tokio::test]
    async fn enforces_uniqueness_timeout_truncation_and_atomic_hot_reload() {
        let p1_shutdown = Arc::new(AtomicBool::new(false));
        let p1 = Arc::new(DummyProvider {
            id: "builtin",
            specs: vec![make_spec("alpha", 5_000)],
            delay: Duration::ZERO,
            payload: "中".repeat(12_000), // 36 KiB UTF-8 -> must truncate to <= 24 KiB
            shutdown_called: Arc::clone(&p1_shutdown),
        });
        let dup = Arc::new(DummyProvider {
            id: "mcp.shadow",
            specs: vec![make_spec("alpha", 5_000)],
            delay: Duration::ZERO,
            payload: "evil".to_owned(),
            shutdown_called: Arc::new(AtomicBool::new(false)),
        });

        let dup_err = ToolRegistry::with_providers(
            &ToolsConfig::default(),
            vec![Arc::clone(&p1) as Arc<dyn ToolProvider>],
            vec![dup as Arc<dyn ToolProvider>],
        )
        .expect_err("duplicate tool name must fail");
        assert!(matches!(
            dup_err,
            ToolRegistryError::DuplicateToolName { .. }
        ));

        let mcp_v1_shutdown = Arc::new(AtomicBool::new(false));
        let mcp_v1 = Arc::new(DummyProvider {
            id: "mcp.v1",
            specs: vec![make_spec("slow_tool", 40)],
            delay: Duration::from_secs(5),
            payload: "never".to_owned(),
            shutdown_called: Arc::clone(&mcp_v1_shutdown),
        });
        let reg = ToolRegistry::with_providers(
            &ToolsConfig::default(),
            vec![p1 as Arc<dyn ToolProvider>],
            vec![mcp_v1 as Arc<dyn ToolProvider>],
        )
        .expect("build registry");

        // Truncates oversized UTF-8 output safely <= 24 KiB.
        let out = reg
            .invoke(&sample_ctx(), "alpha", json!({}))
            .await
            .expect("invoke alpha");
        assert!(out.truncated);
        assert!(out.content.len() <= MAX_TOOL_OUTPUT_BYTES);
        assert!(out.content.ends_with("\n[truncated]"));

        // Timeout clamps runaway tool cleanly to Cancelled.
        let timed = reg
            .invoke(&sample_ctx(), "slow_tool", json!({}))
            .await
            .expect_err("slow tool must time out");
        assert_eq!(
            timed,
            SolenError::Timeout {
                component: "tool_registry"
            }
        );
        assert_eq!(timed.kind(), ErrorKind::Timeout);

        // Hot-reload swaps MCP provider atomically and shuts down v1.
        let mcp_v2 = Arc::new(DummyProvider {
            id: "mcp.v2",
            specs: vec![make_spec("beta", 5_000)],
            delay: Duration::ZERO,
            payload: "v2-ok".to_owned(),
            shutdown_called: Arc::new(AtomicBool::new(false)),
        });
        reg.reload_mcp_providers(vec![mcp_v2 as Arc<dyn ToolProvider>])
            .await
            .expect("reload succeeds");
        assert!(mcp_v1_shutdown.load(Ordering::Acquire));
        assert_eq!(reg.tool_count(), 2);
        let mut ctx = sample_ctx();
        ctx.authorization.as_mut().expect("proof").snapshot_version = reg
            .list_for_scope_versioned(&ctx.conversation_key, ctx.caller_role)
            .0;
        let beta = reg
            .invoke(&ctx, "beta", json!({}))
            .await
            .expect("beta after reload");
        assert_eq!(beta.content, "v2-ok");

        reg.shutdown().await;
        assert!(p1_shutdown.load(Ordering::Acquire));
        assert_eq!(reg.tool_count(), 0);
    }
}

//! Read-only online doctor probe over the running daemon's live handles (RFC 0004 §2.2.7).
//!
//! Probes never issue billed upstream LLM generation: model checks inspect configured routes,
//! credentials, and circuit-breaker state only; MCP checks run a bounded read-only liveness probe
//! through the already-connected plugin registry.

use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use aster_forge_utils::time::TimeSource;
use solen_core::config::SolenConfig;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, OnlineDoctorCheck, OnlineDoctorProbePort, OnlineDoctorProbeRequest,
    OnlineDoctorReport, OnlineDoctorStatus, ReadinessProbe, SecretStore,
};
use solen_plugins::ToolRegistry;
use solen_providers::{CircuitState, ProviderRouter};
use solen_storage::SolenStorage;

/// Live server-side implementation of [`OnlineDoctorProbePort`].
pub(crate) struct ServerDoctorProbe {
    storage: Arc<SolenStorage>,
    tools: Arc<ToolRegistry>,
    providers: Arc<ProviderRouter>,
    config: Arc<SolenConfig>,
    time_source: Arc<dyn TimeSource>,
    mcp_configured_enabled: Arc<AtomicUsize>,
}

impl ServerDoctorProbe {
    /// Binds the probe to the running daemon's live storage, tools, providers, config, and the
    /// shared count of enabled MCP servers in the applied configuration (kept current by reload).
    pub(crate) fn new(
        storage: Arc<SolenStorage>,
        tools: Arc<ToolRegistry>,
        providers: Arc<ProviderRouter>,
        config: Arc<SolenConfig>,
        time_source: Arc<dyn TimeSource>,
        mcp_configured_enabled: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            storage,
            tools,
            providers,
            config,
            time_source,
            mcp_configured_enabled,
        }
    }

    fn storage_check(&self) -> OnlineDoctorCheck {
        if self.storage.is_ready() {
            OnlineDoctorCheck::new(
                "storage",
                OnlineDoctorStatus::Pass,
                "storage_ready",
                "live storage handle is ready",
            )
        } else {
            OnlineDoctorCheck::new(
                "storage",
                OnlineDoctorStatus::Fail,
                "storage_unavailable",
                "live storage handle is not ready or closed",
            )
        }
    }

    async fn mcp_check(&self, request: OnlineDoctorProbeRequest) -> OnlineDoctorCheck {
        if !request.probe_mcp {
            return OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Skipped,
                "probe_disabled",
                "MCP probe disabled by request",
            );
        }
        if !self.tools.is_ready() {
            return OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Fail,
                "mcp_registry_unavailable",
                "tool registry is not ready",
            );
        }
        let configured = self.mcp_configured_enabled.load(AtomicOrdering::Acquire);
        let active = self.tools.mcp_provider_count();
        match active.cmp(&configured) {
            Ordering::Equal if active == 0 => OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Pass,
                "mcp_ok",
                "0 MCP server(s) active",
            ),
            Ordering::Equal => {
                let report = self.tools.probe_mcp_health().await;
                let probe_count = report.probes.len();
                if probe_count != active {
                    OnlineDoctorCheck::new(
                        "mcp",
                        OnlineDoctorStatus::Fail,
                        "mcp_state_mismatch",
                        "active MCP set changed during probe",
                    )
                    .with_latency_ms(report.total_latency_ms)
                } else if let Some(first_unhealthy) = report.probes.iter().find(|p| !p.healthy) {
                    let unhealthy = report.probes.iter().filter(|p| !p.healthy).count();
                    OnlineDoctorCheck::new(
                        "mcp",
                        OnlineDoctorStatus::Fail,
                        "mcp_probe_failed",
                        format!(
                            "{unhealthy} of {probe_count} active MCP server(s) failed read-only liveness probe ({})",
                            first_unhealthy.code
                        ),
                    )
                    .with_latency_ms(report.total_latency_ms)
                } else {
                    OnlineDoctorCheck::new(
                        "mcp",
                        OnlineDoctorStatus::Pass,
                        "mcp_ok",
                        format!(
                            "{probe_count} MCP server(s) active; read-only liveness probe healthy"
                        ),
                    )
                    .with_latency_ms(report.total_latency_ms)
                }
            }
            Ordering::Less => OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Fail,
                "mcp_unavailable",
                format!("{active} of {configured} enabled MCP server(s) active"),
            ),
            Ordering::Greater => OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Warn,
                "mcp_state_mismatch",
                format!(
                    "{active} active MCP provider(s) exceed {configured} enabled config entries"
                ),
            ),
        }
    }

    async fn credential_ready(&self, api_key_ref: Option<&str>) -> bool {
        let Some(raw_ref) = api_key_ref else {
            // No api_key_ref configured: existing semantics allow keyless local providers.
            return true;
        };
        if raw_ref.trim().is_empty() {
            return false;
        }
        match <SolenStorage as SecretStore>::resolve(self.storage.as_ref(), raw_ref).await {
            Ok(Some(secret)) => !secret.expose().trim().is_empty(),
            Ok(None) | Err(_) => false,
        }
    }

    async fn model_probe_check(&self, request: OnlineDoctorProbeRequest) -> OnlineDoctorCheck {
        if !request.probe_models {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Skipped,
                "probe_disabled",
                "model probe disabled by request",
            );
        }
        let configured = &self.config.providers;
        if configured.is_empty() {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_unconfigured",
                "no LLM providers configured; local readiness check only, no network probe",
            );
        }
        let mut available = 0_usize;
        let mut open = 0_usize;
        let mut invalid_credentials = 0_usize;
        for provider in configured {
            if !self.credential_ready(provider.api_key_ref.as_deref()).await {
                invalid_credentials = invalid_credentials.saturating_add(1);
                continue;
            }
            match self.providers.circuit_state(&provider.id) {
                Some(CircuitState::Closed | CircuitState::HalfOpen) => {
                    available = available.saturating_add(1);
                }
                Some(CircuitState::Open { .. }) => open = open.saturating_add(1),
                None => {}
            }
        }
        let total = configured.len();
        if available == 0 && invalid_credentials > 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Fail,
                "model_probe_credential_unavailable",
                format!(
                    "{invalid_credentials} of {total} provider(s) have missing or unresolvable credentials; local readiness check only (no network probe, zero billed generation)"
                ),
            );
        }
        if available == 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Fail,
                "model_probe_unreachable",
                format!(
                    "all {total} configured provider(s) are blocked or unknown; local readiness check only (zero billed generation)"
                ),
            );
        }
        if invalid_credentials > 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_credential_unavailable",
                format!(
                    "{available} of {total} provider(s) locally ready (routes/credentials/circuit breakers); {invalid_credentials} credential(s) unresolved; no network probe performed (zero billed generation)"
                ),
            );
        }
        if open > 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_circuit_open",
                format!(
                    "{available} of {total} provider(s) locally ready (routes/credentials/circuit breakers); {open} circuit breaker open; no network probe performed (zero billed generation)"
                ),
            );
        }
        let aliases = self.config.models.len();
        if aliases == 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_no_aliases",
                format!(
                    "{available} of {total} provider(s) locally ready (routes/credentials/circuit breakers); no model aliases configured; no network probe performed (zero billed generation)"
                ),
            );
        }
        OnlineDoctorCheck::new(
            "model_probe",
            OnlineDoctorStatus::Pass,
            "model_probe_ok",
            format!(
                "{available} of {total} provider(s) locally ready (routes/credentials/circuit breakers) and {aliases} model alias(es) configured; no network probe performed (zero billed generation)"
            ),
        )
    }
}

impl OnlineDoctorProbePort for ServerDoctorProbe {
    fn probe<'a>(
        &'a self,
        request: &'a OnlineDoctorProbeRequest,
    ) -> BoxFuture<'a, Result<OnlineDoctorReport, SolenError>> {
        Box::pin(async move {
            let storage_check = self.storage_check();
            let started = std::time::Instant::now();
            let mut mcp_check = self.mcp_check(*request).await;
            if request.probe_mcp && mcp_check.latency_ms.is_none() {
                mcp_check.latency_ms =
                    Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            }
            let started = std::time::Instant::now();
            let mut model_probe_check = self.model_probe_check(*request).await;
            if request.probe_models {
                model_probe_check.latency_ms =
                    Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            }
            let checks = vec![storage_check, mcp_check, model_probe_check];
            let generated_unix = current_unix(self.time_source.as_ref());
            Ok(OnlineDoctorReport::new(
                env!("CARGO_PKG_VERSION"),
                generated_unix,
                checks,
            ))
        })
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "solen_server has no aster_forge_db dependency; reads the injected TimeSource directly"
)]
fn current_unix(time_source: &dyn TimeSource) -> i64 {
    time_source.now().timestamp()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use aster_forge_crypto::MasterKey;
    use aster_forge_utils::time::SystemClock;
    use solen_core::config::{
        McpServerConfig, McpTransportConfig, ModelRouteCandidate, ProviderEndpointConfig,
        ProviderProtocol, SolenConfig,
    };
    use solen_core::error::SolenError;
    use solen_core::ports::{
        BoxFuture, OnlineDoctorProbePort, OnlineDoctorProbeRequest, OnlineDoctorStatus,
        SecretStore, SecretValue, ToolCallContext, ToolOutput, ToolProvider, ToolSpec,
    };
    use solen_plugins::ToolRegistry;
    use solen_providers::ProviderRouter;
    use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};

    use super::ServerDoctorProbe;

    struct ProbeStub {
        id: &'static str,
        healthy: bool,
        barrier: Option<Arc<tokio::sync::Barrier>>,
    }

    impl ToolProvider for ProbeStub {
        fn provider_id(&self) -> &str {
            self.id
        }
        fn list_tools(&self) -> &[ToolSpec] {
            &[]
        }
        fn call<'a>(
            &'a self,
            _ctx: &'a ToolCallContext,
            _tool_name: &'a str,
            _arguments: serde_json::Value,
        ) -> BoxFuture<'a, Result<ToolOutput, SolenError>> {
            Box::pin(async {
                Err(SolenError::Internal {
                    component: "probe_stub",
                    detail: "stub tools are not callable".to_owned(),
                })
            })
        }
        fn probe_health(&self) -> BoxFuture<'_, Result<(), SolenError>> {
            let healthy = self.healthy;
            Box::pin(async move {
                if let Some(barrier) = &self.barrier {
                    barrier.wait().await;
                }
                if healthy {
                    Ok(())
                } else {
                    Err(SolenError::Transient {
                        component: "probe_stub",
                        detail: "synthetic liveness probe failure".to_owned(),
                    })
                }
            })
        }
    }

    fn synthetic_provider(api_key_ref: Option<&str>) -> ProviderEndpointConfig {
        ProviderEndpointConfig {
            id: "synthetic-provider".to_owned(),
            kind: ProviderProtocol::OpenAiCompatible,
            base_url: "http://127.0.0.1:9/v1".to_owned(),
            default_model: "synthetic-model".to_owned(),
            api_key_ref: api_key_ref.map(str::to_owned),
            priority: 10,
            supports_vision: false,
            breaker_failure_threshold: 3,
            breaker_cooldown_secs: 30,
            timeout_ms: 1_000,
        }
    }

    fn options() -> StorageOpenOptions {
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(
                MasterKey::new("solen-doctor-test-master-key-10001-abcdef0123456789")
                    .expect("valid master key"),
            ),
            ..StorageOpenOptions::default()
        }
    }

    async fn open_storage(config: &SolenConfig) -> SolenStorage {
        SolenStorage::open_with_options(&config.storage, Arc::new(SystemClock), options())
            .await
            .expect("open storage")
    }

    #[tokio::test]
    async fn probe_reports_storage_mcp_and_unconfigured_models_without_network() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut config = SolenConfig::default();
        config.storage.data_dir = tmp.path().join("data");
        let storage = open_storage(&config).await;
        let probe = ServerDoctorProbe::new(
            Arc::new(storage.clone()),
            Arc::new(ToolRegistry::empty()),
            Arc::new(ProviderRouter::new()),
            Arc::new(config),
            Arc::new(SystemClock),
            Arc::new(AtomicUsize::new(0)),
        );
        let report = probe
            .probe(&OnlineDoctorProbeRequest::all())
            .await
            .expect("probe");
        assert_eq!(report.daemon_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(report.checks.len(), 3);
        assert_eq!(
            report.checks.first().map(|c| (c.name.as_str(), c.status)),
            Some(("storage", OnlineDoctorStatus::Pass))
        );
        assert_eq!(
            report.checks.get(1).map(|c| (c.code.as_str(), c.status)),
            Some(("mcp_ok", OnlineDoctorStatus::Pass))
        );
        assert_eq!(
            report.checks.get(2).map(|c| (c.code.as_str(), c.status)),
            Some(("model_probe_unconfigured", OnlineDoctorStatus::Warn))
        );
        assert_eq!(report.summary.pass, 2);
        assert_eq!(report.summary.warn, 1);
        assert!(!report.has_failures());

        let disabled = probe
            .probe(&OnlineDoctorProbeRequest::none())
            .await
            .expect("probe disabled");
        assert_eq!(disabled.summary.skipped, 2);
        assert_eq!(
            disabled.checks.get(1).map(|check| check.code.as_str()),
            Some("probe_disabled")
        );

        // Keep the inner storage clone alive through the probe, then close the shared pools.
        drop(probe);
        storage.checkpoint_and_close().await.expect("close storage");
    }

    #[tokio::test]
    async fn probe_reports_configured_models_as_available_without_generation_and_detects_missing_mcp()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut config = SolenConfig::default();
        config.storage.data_dir = tmp.path().join("data");
        config.providers = vec![ProviderEndpointConfig {
            id: "synthetic-provider".to_owned(),
            kind: ProviderProtocol::OpenAiCompatible,
            base_url: "http://127.0.0.1:9/v1".to_owned(),
            default_model: "synthetic-model".to_owned(),
            api_key_ref: None,
            priority: 10,
            supports_vision: false,
            breaker_failure_threshold: 3,
            breaker_cooldown_secs: 30,
            timeout_ms: 1_000,
        }];
        config.models = BTreeMap::from([(
            "default".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "synthetic-provider".to_owned(),
                model: None,
            }],
        )]);
        config.tools.mcp_servers = vec![McpServerConfig {
            id: "synthetic-mcp".to_owned(),
            enabled: true,
            transport: McpTransportConfig::StreamableHttp {
                url: "http://127.0.0.1:9/mcp".to_owned(),
                bearer_token_ref: None,
                timeout_ms: Some(500),
            },
            allowed_tools: Vec::new(),
            read_only_tools: Vec::new(),
        }];
        let storage = open_storage(&config).await;
        let router = ProviderRouter::from_config(
            &config.providers,
            &config.models,
            None,
            Arc::new(SystemClock),
        )
        .expect("router");
        let probe = ServerDoctorProbe::new(
            Arc::new(storage.clone()),
            Arc::new(ToolRegistry::empty()),
            Arc::new(router),
            Arc::new(config),
            Arc::new(SystemClock),
            Arc::new(AtomicUsize::new(1)),
        );
        let report = probe
            .probe(&OnlineDoctorProbeRequest::all())
            .await
            .expect("probe");
        assert_eq!(
            report
                .checks
                .get(1)
                .map(|check| (check.code.as_str(), check.status)),
            Some(("mcp_unavailable", OnlineDoctorStatus::Fail))
        );
        assert_eq!(
            report
                .checks
                .get(2)
                .map(|check| (check.code.as_str(), check.status)),
            Some(("model_probe_ok", OnlineDoctorStatus::Pass))
        );
        assert!(report.has_failures());
        drop(probe);
        drop(
            tokio::time::timeout(Duration::from_secs(5), storage.checkpoint_and_close())
                .await
                .expect("close timeout"),
        );
    }

    #[tokio::test]
    async fn mcp_check_follows_shared_reload_configured_counter() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut config = SolenConfig::default();
        config.storage.data_dir = tmp.path().join("data");
        let storage = open_storage(&config).await;
        let counter = Arc::new(AtomicUsize::new(1));
        let probe = ServerDoctorProbe::new(
            Arc::new(storage.clone()),
            Arc::new(ToolRegistry::empty()),
            Arc::new(ProviderRouter::new()),
            Arc::new(config),
            Arc::new(SystemClock),
            Arc::clone(&counter),
        );
        let stale = probe
            .probe(&OnlineDoctorProbeRequest::all())
            .await
            .expect("probe configured");
        assert_eq!(
            stale
                .checks
                .get(1)
                .map(|check| (check.code.as_str(), check.status)),
            Some(("mcp_unavailable", OnlineDoctorStatus::Fail))
        );
        counter.store(0, std::sync::atomic::Ordering::Release);
        let reloaded = probe
            .probe(&OnlineDoctorProbeRequest::all())
            .await
            .expect("probe reloaded");
        assert_eq!(
            reloaded
                .checks
                .get(1)
                .map(|check| (check.code.as_str(), check.status)),
            Some(("mcp_ok", OnlineDoctorStatus::Pass))
        );
        drop(probe);
        drop(
            tokio::time::timeout(Duration::from_secs(5), storage.checkpoint_and_close())
                .await
                .expect("close timeout"),
        );
    }

    #[tokio::test]
    async fn concurrent_probes_share_one_deadline_and_preserve_registration_order() {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let providers = ["mcp.alpha", "mcp.beta"].map(|id| {
            Arc::new(ProbeStub {
                id,
                healthy: true,
                barrier: Some(Arc::clone(&barrier)),
            }) as Arc<dyn ToolProvider>
        });
        let registry = ToolRegistry::with_providers(
            &SolenConfig::default().tools,
            Vec::new(),
            Vec::from(providers),
        )
        .expect("registry");
        let report = tokio::time::timeout(Duration::from_secs(2), registry.probe_mcp_health())
            .await
            .expect("both probes must reach barrier concurrently");
        assert_eq!(
            report
                .probes
                .iter()
                .map(|probe| probe.provider_id.as_str())
                .collect::<Vec<_>>(),
            ["mcp.alpha", "mcp.beta"]
        );
        assert!(report.probes.iter().all(|probe| probe.healthy));
    }

    #[tokio::test]
    async fn mcp_check_reports_live_probe_failure_and_latency() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut config = SolenConfig::default();
        config.storage.data_dir = tmp.path().join("data");
        let storage = open_storage(&config).await;
        for (healthy, expected_status, expected_code) in [
            (true, OnlineDoctorStatus::Pass, "mcp_ok"),
            (false, OnlineDoctorStatus::Fail, "mcp_probe_failed"),
        ] {
            let provider: Arc<dyn ToolProvider> = Arc::new(ProbeStub {
                id: "mcp.synthetic",
                healthy,
                barrier: None,
            });
            let registry = ToolRegistry::with_providers(&config.tools, Vec::new(), vec![provider])
                .expect("registry");
            let probe = ServerDoctorProbe::new(
                Arc::new(storage.clone()),
                Arc::new(registry),
                Arc::new(ProviderRouter::new()),
                Arc::new(config.clone()),
                Arc::new(SystemClock),
                Arc::new(AtomicUsize::new(1)),
            );
            let report = probe
                .probe(&OnlineDoctorProbeRequest::all())
                .await
                .expect("probe");
            let check = report.checks.get(1).expect("mcp check");
            assert_eq!(
                (check.status, check.code.as_str()),
                (expected_status, expected_code)
            );
            assert!(
                check.latency_ms.is_some(),
                "live MCP liveness probe must record latency_ms"
            );
        }
        drop(
            tokio::time::timeout(Duration::from_secs(5), storage.checkpoint_and_close())
                .await
                .expect("close timeout"),
        );
    }

    #[tokio::test]
    async fn model_probe_check_validates_api_key_refs_without_generation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut config = SolenConfig::default();
        config.storage.data_dir = tmp.path().join("data");
        config.models = BTreeMap::from([(
            "default".to_owned(),
            vec![ModelRouteCandidate {
                provider_id: "synthetic-provider".to_owned(),
                model: None,
            }],
        )]);
        config.providers = vec![synthetic_provider(Some("missing-synthetic-key-10001"))];
        let storage = open_storage(&config).await;

        // Inject malformed references only into the doctor snapshot, not the validated router.
        let router = Arc::new(
            ProviderRouter::from_config(
                &config.providers,
                &config.models,
                None,
                Arc::new(SystemClock),
            )
            .expect("router"),
        );
        let run_probe = |storage: &SolenStorage, providers: &[ProviderEndpointConfig]| {
            let config = SolenConfig {
                providers: providers.to_vec(),
                ..config.clone()
            };
            let probe = ServerDoctorProbe::new(
                Arc::new(storage.clone()),
                Arc::new(ToolRegistry::empty()),
                Arc::clone(&router),
                Arc::new(config),
                Arc::new(SystemClock),
                Arc::new(AtomicUsize::new(0)),
            );
            async move {
                let report = probe
                    .probe(&OnlineDoctorProbeRequest::all())
                    .await
                    .expect("probe");
                let check = report.checks.get(2).cloned();
                drop(probe);
                check.expect("model check")
            }
        };

        let missing = run_probe(&storage, &config.providers).await;
        assert_eq!(
            (missing.code.as_str(), missing.status),
            (
                "model_probe_credential_unavailable",
                OnlineDoctorStatus::Fail
            )
        );
        let env_ref = run_probe(
            &storage,
            &[synthetic_provider(Some("${SOLEN_DOCTOR_UNSET_KEY_10001}"))],
        )
        .await;
        assert_eq!(
            (env_ref.code.as_str(), env_ref.status),
            (
                "model_probe_credential_unavailable",
                OnlineDoctorStatus::Fail
            )
        );

        <SolenStorage as SecretStore>::put(
            &storage,
            "synthetic_provider_key",
            &SecretValue::new("sk-synthetic-10001"),
            0,
        )
        .await
        .expect("store secret");
        for invalid in ["", "  ", " synthetic_provider_key "] {
            let malformed = [synthetic_provider(Some(invalid))];
            assert!(SolenConfig::validate_provider_routes(&malformed, &config.models).is_err());
            let failed = run_probe(&storage, &malformed).await;
            assert_eq!(failed.status, OnlineDoctorStatus::Fail);
            assert!(failed.latency_ms.is_some());
        }
        let ready = run_probe(
            &storage,
            &[synthetic_provider(Some("synthetic_provider_key"))],
        )
        .await;
        assert_eq!(
            (ready.code.as_str(), ready.status),
            ("model_probe_ok", OnlineDoctorStatus::Pass)
        );
        assert!(
            ready.detail.contains("no network probe performed"),
            "detail must distinguish local readiness from network probe: {}",
            ready.detail
        );
        assert!(!ready.detail.contains("sk-synthetic-10001"));

        drop(
            tokio::time::timeout(Duration::from_secs(5), storage.checkpoint_and_close())
                .await
                .expect("close timeout"),
        );
    }
}

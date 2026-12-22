//! Read-only online doctor probe over the running daemon's live handles (RFC 0004 §2.2.7).
//!
//! Probes never issue billed upstream LLM generation: model checks inspect configured routes and
//! circuit-breaker state only, and MCP checks inspect the already-connected registry.

use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use aster_forge_utils::time::TimeSource;
use solen_core::config::SolenConfig;
use solen_core::error::SolenError;
use solen_core::ports::{
    BoxFuture, OnlineDoctorCheck, OnlineDoctorProbePort, OnlineDoctorProbeRequest,
    OnlineDoctorReport, OnlineDoctorStatus, ReadinessProbe,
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

    fn mcp_check(&self, request: OnlineDoctorProbeRequest) -> OnlineDoctorCheck {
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
            Ordering::Equal => OnlineDoctorCheck::new(
                "mcp",
                OnlineDoctorStatus::Pass,
                "mcp_ok",
                format!("{active} MCP server(s) active"),
            ),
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

    fn model_probe_check(&self, request: OnlineDoctorProbeRequest) -> OnlineDoctorCheck {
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
                "no LLM providers configured; non-billing probe skipped",
            );
        }
        let mut available = 0_usize;
        let mut open = 0_usize;
        for provider in configured {
            match self.providers.circuit_state(&provider.id) {
                Some(CircuitState::Closed | CircuitState::HalfOpen) => {
                    available = available.saturating_add(1);
                }
                Some(CircuitState::Open { .. }) => open = open.saturating_add(1),
                None => {}
            }
        }
        let total = configured.len();
        if available == 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Fail,
                "model_probe_unreachable",
                format!("all {total} configured provider(s) are blocked or unknown"),
            );
        }
        if open > 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_circuit_open",
                format!(
                    "{available} of {total} provider(s) available; {open} circuit breaker open"
                ),
            );
        }
        let aliases = self.config.models.len();
        if aliases == 0 {
            return OnlineDoctorCheck::new(
                "model_probe",
                OnlineDoctorStatus::Warn,
                "model_probe_no_aliases",
                format!("{total} provider(s) available; no model aliases configured"),
            );
        }
        OnlineDoctorCheck::new(
            "model_probe",
            OnlineDoctorStatus::Pass,
            "model_probe_ok",
            format!(
                "{total} provider(s) available and {aliases} model alias(es) configured; non-billing probe only"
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
            let checks = vec![
                self.storage_check(),
                self.mcp_check(*request),
                self.model_probe_check(*request),
            ];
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
    use solen_core::ports::{OnlineDoctorProbePort, OnlineDoctorProbeRequest, OnlineDoctorStatus};
    use solen_plugins::ToolRegistry;
    use solen_providers::ProviderRouter;
    use solen_storage::{MasterKeySource, SolenStorage, StorageOpenOptions};

    use super::ServerDoctorProbe;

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
}

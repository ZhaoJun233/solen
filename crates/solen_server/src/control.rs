use crate::reload::ReloadGate;
use sha2::{Digest, Sha256};
use solen_core::{
    channel::ConversationKey,
    config::{ServerConfig, valid_control_token},
    policy::{RuleValidationError, validate_access_rule, validate_official_tools},
    ports::{
        AccessRule, AccessRuleRepo, BackpressureStatus, BotControlPort, ChannelStatus,
        ControlAdminPort, ControlAuthPort, ControlFuture, ControlPortError as Error,
        ControlRuntime, ControlStatus, ConversationDetail, ConversationListQuery, ConversationPage,
        ConversationPatch, ConversationRecord, ConversationRepo, MemoryFact, MemoryRepo,
        ProviderStatus, ReloadResult, ReminderMetadata, SecretStore, SecretValue, SummaryWatermark,
        ToolRegistryPort,
    },
};
use solen_engine::EngineRuntime;
use solen_plugins::ToolRegistry;
use solen_providers::{CircuitState, ProviderRouter};
use solen_storage::{SecretCipher, SolenStorage};
use std::{path::PathBuf, sync::Arc};
use tokio_util::sync::CancellationToken;

pub(super) struct AuthSnapshot(Option<[u8; 32]>);
impl AuthSnapshot {
    pub(super) async fn resolve(config: &ServerConfig, store: &dyn SecretStore) -> Self {
        // An explicit but broken reference must never authorize the environment fallback.
        let reference = config
            .control_token_ref
            .as_deref()
            .unwrap_or("${SOLEN_CONTROL_TOKEN}");
        let value = store.resolve(reference).await.ok().flatten();
        Self(
            value
                .filter(|v| valid_control_token(v.expose()))
                .map(|v| Sha256::digest(v.expose().as_bytes()).into()),
        )
    }
}
impl ControlAuthPort for AuthSnapshot {
    fn expected_token_sha256(&self) -> Option<[u8; 32]> {
        self.0
    }
}

pub(super) struct ControlFacade {
    pub storage: Arc<SolenStorage>,
    pub engine: Arc<EngineRuntime>,
    pub tools: Arc<ToolRegistry>,
    pub providers: Arc<ProviderRouter>,
    pub channels: Vec<solen_channels::ChannelDescriptor>,
    pub control_key: Option<String>,
    pub reminders_enabled: bool,
    pub config_path: Option<PathBuf>,
    pub reload: Arc<ReloadGate>,
    pub shutdown: CancellationToken,
}
const NO_CONVERSATION: Error = Error::NotFound {
    code: "conversation_not_found",
};
const DISABLED: Error = Error::FeatureDisabled {
    code: "feature_disabled",
};
fn invalid(code: &'static str) -> Error {
    Error::InvalidRequest {
        code,
        message: "Invalid credential input".into(),
    }
}
fn rule_error(error: RuleValidationError) -> Error {
    let message = error.to_string();
    let code = error.code();
    if code == "invalid_request" {
        Error::InvalidRequest { code, message }
    } else {
        Error::Forbidden { code, message }
    }
}
impl ControlAdminPort for ControlFacade {
    fn status(&self) -> ControlFuture<'_, ControlStatus> {
        Box::pin(async move {
            let mut counts = self.engine.runtime_status().await?;
            let metrics = self.engine.backpressure_metrics();
            let dropped_turns = metrics
                .dropped_low_priority
                .saturating_add(metrics.dropped_high_priority);
            let providers = self
                .providers
                .providers()
                .iter()
                .map(|p| ProviderStatus {
                    id: p.id.clone(),
                    kind: p.kind,
                    default_model: p.default_model.clone(),
                    priority: p.priority,
                    supports_vision: p.supports_vision,
                    circuit_state: match self.providers.circuit_state(&p.id) {
                        Some(CircuitState::Closed) => "closed",
                        Some(CircuitState::Open { .. }) => "open",
                        Some(CircuitState::HalfOpen) => "half_open",
                        None => "unknown",
                    }
                    .into(),
                })
                .collect::<Vec<_>>();
            counts.provider_count = providers.len();
            Ok(ControlStatus {
                runtime: ControlRuntime {
                    counts,
                    reminders_compiled: cfg!(feature = "reminders"),
                    reminders_enabled: self.reminders_enabled,
                    backpressure: BackpressureStatus {
                        dropped_turns,
                        mailbox_full: dropped_turns.saturating_add(metrics.evicted_low_priority),
                    },
                    rss_kib: None,
                    token_budget: None,
                },
                channels: self
                    .channels
                    .iter()
                    .map(|c| ChannelStatus {
                        kind: c.kind,
                        label: c.label.into(),
                    })
                    .collect(),
                providers,
            })
        })
    }
    fn conversations(&self, query: ConversationListQuery) -> ControlFuture<'_, ConversationPage> {
        Box::pin(async move { Ok(self.storage.list_conversations(&query).await?) })
    }
    fn conversation(&self, key: ConversationKey) -> ControlFuture<'_, ConversationDetail> {
        Box::pin(async move {
            let conversation = self.storage.get(&key).await?.ok_or(NO_CONVERSATION)?;
            let summary = self
                .storage
                .get_summary(&key)
                .await?
                .map(|s| SummaryWatermark {
                    present: true,
                    covered_until_msg_id: Some(s.covered_until_msg_id),
                    updated_unix: Some(s.updated_unix),
                    chars: s.summary_text.chars().count(),
                })
                .unwrap_or_default();
            Ok(ConversationDetail {
                conversation,
                summary,
            })
        })
    }
    fn patch(
        &self,
        key: ConversationKey,
        patch: ConversationPatch,
    ) -> ControlFuture<'_, ConversationRecord> {
        Box::pin(async move {
            self.storage
                .patch_conversation(&key, &patch)
                .await?
                .ok_or(NO_CONVERSATION)
        })
    }
    fn clear_context(&self, key: ConversationKey) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            self.storage.get(&key).await?.ok_or(NO_CONVERSATION)?;
            Ok(self.engine.clear_conversation_context(&key).await?)
        })
    }
    fn facts(
        &self,
        scope: ConversationKey,
        q: String,
        limit: usize,
    ) -> ControlFuture<'_, Vec<MemoryFact>> {
        Box::pin(async move {
            Ok(if q.is_empty() {
                self.storage.list_facts(&scope, limit).await?
            } else {
                self.storage.search_facts(&scope, &q, limit).await?
            })
        })
    }
    fn rules(&self, scope: Option<String>) -> ControlFuture<'_, Vec<AccessRule>> {
        Box::pin(async move {
            let mut rules = self.storage.list_rules().await?;
            if let Some(filter) = scope {
                rules.retain(|rule| rule.scope_key == filter);
            }
            Ok(rules)
        })
    }
    fn put_rule(&self, rule: AccessRule) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            validate_access_rule(&rule).map_err(rule_error)?;
            if ConversationKey::parse(&rule.scope_key).is_ok_and(|key| key.is_official()) {
                validate_official_tools(&rule.allowed_tools, |name| {
                    self.tools.lookup_tool_mutability(name)
                })
                .map_err(rule_error)?;
            }
            Ok(self.storage.upsert_rule(&rule).await?)
        })
    }
    fn delete_rule(&self, scope: String, principal: String) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            if !self.storage.delete_rule(&scope, &principal).await? {
                return Err(Error::NotFound {
                    code: "access_rule_not_found",
                });
            }
            Ok(())
        })
    }
    fn secret_names(&self) -> ControlFuture<'_, Vec<String>> {
        Box::pin(async move { Ok(self.storage.list_names().await?) })
    }
    fn put_secret(&self, name: String, value: SecretValue, now: i64) -> ControlFuture<'_, bool> {
        Box::pin(async move {
            SecretCipher::validate_secret_name(&name)
                .map_err(|_err| invalid("invalid_secret_name"))?;
            let restart = self.control_key.as_ref() == Some(&name);
            let raw = value.expose();
            if raw.is_empty()
                || raw.len() > 8192
                || raw.contains('\0')
                || (restart && !valid_control_token(raw))
            {
                return Err(invalid("invalid_secret_value"));
            }
            self.storage.put(&name, &value, now).await?;
            Ok(restart)
        })
    }
    fn delete_secret(&self, name: String) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            SecretCipher::validate_secret_name(&name)
                .map_err(|_err| invalid("invalid_secret_name"))?;
            if self.control_key.as_ref() == Some(&name) {
                return Err(Error::Forbidden {
                    code: "protected_control_secret",
                    message: "Control credential is protected".into(),
                });
            }
            if !self.storage.delete_secret_checked(&name).await? {
                return Err(Error::NotFound {
                    code: "secret_not_found",
                });
            }
            Ok(())
        })
    }
    fn reload_mcp(&self) -> ControlFuture<'_, ReloadResult> {
        Box::pin(self.reload.run(
            self.config_path.clone(),
            self.tools.clone(),
            self.storage.clone(),
            self.shutdown.clone(),
        ))
    }
    fn reminders_enabled(&self) -> bool {
        self.reminders_enabled
    }
    fn reminders(&self, key: ConversationKey) -> ControlFuture<'_, Vec<ReminderMetadata>> {
        Box::pin(async move {
            #[cfg(feature = "reminders")]
            if self.reminders_enabled {
                use solen_core::ports::ReminderStorePort;
                return Ok(self
                    .storage
                    .list_jobs_for_conversation(&key)
                    .await?
                    .into_iter()
                    .map(ReminderMetadata::from_job)
                    .collect());
            }
            drop(key);
            Err(DISABLED)
        })
    }
    fn cancel_reminder(&self, key: ConversationKey, id: String, now: i64) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            #[cfg(feature = "reminders")]
            if self.reminders_enabled {
                use solen_core::ports::ReminderStorePort;
                if !self
                    .storage
                    .cancel_job_for_conversation(&key, &id, now)
                    .await?
                {
                    return Err(Error::NotFound {
                        code: "reminder_not_found",
                    });
                }
                return Ok(());
            }
            drop((key, id, now));
            Err(DISABLED)
        })
    }
}

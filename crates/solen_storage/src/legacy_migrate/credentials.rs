use super::{
    Error, Json, MigrationMode, Plan, Result, SecretValue, UnreadableSecretPolicy, Value,
    env_map::{Environment, safe_url},
    field, number,
    schema::Source,
    string, text,
};
use crate::SecretCipher;
use solen_core::config::{ModelRouteCandidate, ProviderEndpointConfig, ProviderProtocol};
use solen_core::net_policy::EndpointSchemeKind;

fn permitted(name: &str) -> bool {
    SecretCipher::validate_secret_name(name).is_ok()
        && match name {
            "apiKey" | "feishuAppSecret" | "feishuEncryptKey" | "feishuVerificationToken" => true,
            "model:primary" | "model:unconfigured" => false,
            _ => name
                .strip_prefix("model:")
                .or_else(|| name.strip_prefix("mcp_server_token:"))
                .is_some_and(|id| !id.trim().is_empty()),
        }
}
fn unreadable(value: &str) -> bool {
    let prefix = value
        .trim_start()
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    value.contains(char::is_control)
        || [
            "enc:",
            "aesgcm:",
            "dpapi:",
            "age1",
            "vault:",
            "-----begin age",
        ]
        .iter()
        .any(|s| prefix.starts_with(s))
}
async fn secrets(
    source: &Source<'_>,
    policy: UnreadableSecretPolicy,
    plan: &mut Plan,
) -> Result<()> {
    for row in source.rows("secrets", "name, value ORDER BY name").await? {
        let name = text(&row, "name")?;
        let reason = if permitted(&name) {
            let value = text(&row, "value")?;
            if value.trim().is_empty() {
                plan.count("empty_secret_skipped");
                "empty_secret_skipped"
            } else if unreadable(&value) {
                if plan.report.mode == MigrationMode::Apply
                    && policy == UnreadableSecretPolicy::FailClosed
                {
                    return Err(Error::UnsupportedSecretEnvelope { name });
                }
                plan.warn("secret_requires_manual_rotation", &name, 1);
                "secret_requires_manual_rotation"
            } else {
                plan.report.migrated_secret_names.push(name.clone());
                plan.secrets.insert(name, SecretValue::new(value));
                continue;
            }
        } else if name == "panelPassword" {
            "retired_password_hash"
        } else {
            "not_allowlisted"
        };
        plan.report.skipped_secret_names.insert(name, reason);
    }
    Ok(())
}
fn reference(raw: &str, plan: &mut Plan) -> Option<String> {
    let fallback = || Some("${BOTAGENT_API_KEY}".into());
    match raw {
        "env:QQCHAT_API_KEY" => {
            plan.count("legacy_env_prefix_remapped");
            fallback()
        }
        "model:primary" if plan.secrets.contains_key("apiKey") => Some("apiKey".into()),
        "model:primary" => fallback(),
        "model:unconfigured" => {
            plan.count("provider_credential_unconfigured");
            None
        }
        _ => {
            if let Some(var) = raw.strip_prefix("env:") {
                let key = format!("${{{var}}}");
                if matches!(SecretCipher::parse_env_reference(&key), Ok(Some(_))) {
                    return Some(key);
                }
            } else if let Some(key) = raw
                .strip_prefix("secret:")
                .or_else(|| raw.starts_with("model:").then_some(raw))
                && SecretCipher::validate_secret_name(key).is_ok()
                && key != "model:"
            {
                if !plan.secrets.contains_key(key) {
                    plan.count("provider_secret_missing");
                }
                return Some(key.into());
            }
            plan.count("provider_credential_unconfigured");
            None
        }
    }
}
fn protocol(n: i64, plan: &mut Plan) -> Option<ProviderProtocol> {
    match n {
        0 => (),
        1 => plan.count("protocol_responses_mapped_to_chat"),
        2 => return Some(ProviderProtocol::Anthropic),
        3 => return Some(ProviderProtocol::Gemini),
        4 => plan.count("azure_options_require_manual_url_review"),
        5 => plan.count("ollama_verify_v1_suffix"),
        _ => {
            plan.skip("model_providers", "unknown_provider_protocol");
            return None;
        }
    }
    Some(ProviderProtocol::OpenAiCompatible)
}
fn register(provider: ProviderEndpointConfig, enabled: i64, plan: &mut Plan) {
    plan.insert(
        "model_providers",
        vec![
            provider.id.clone().into(),
            provider.kind.as_str().into(),
            provider.base_url.clone().into(),
            provider.default_model.clone().into(),
            Value::String(provider.api_key_ref.clone()),
            i64::from(provider.priority).into(),
            i64::from(enabled != 0).into(),
            plan.now.into(),
        ],
    );
    if enabled != 0 {
        plan.config.providers.push(provider);
    }
}

pub(super) async fn convert(
    source: &Source<'_>,
    env: &Environment,
    settings: &Json,
    policy: UnreadableSecretPolicy,
    plan: &mut Plan,
) -> Result<()> {
    secrets(source, policy, plan).await?;
    let timeout_ms = env
        .bound("BOTAGENT_MODEL_TIMEOUT_SECONDS", 1000, 5000, 180_000, plan)
        .unwrap_or(30000);
    let mut primary = false;
    for row in source
        .rows(
            "model_providers",
            "id,priority,base_url,model_name,secret_key_ref,protocol,is_enabled ORDER BY id",
        )
        .await?
    {
        let id = text(&row, "id")?;
        primary |= id == "primary";
        let Some(kind) = protocol(number(&row, "protocol")?, plan) else {
            continue;
        };
        let base_url = text(&row, "base_url")?;
        let default_model = text(&row, "model_name")?;
        if !safe_url(&base_url, EndpointSchemeKind::Http)
            || default_model.trim().is_empty()
            || id.trim().is_empty()
        {
            plan.skip("model_providers", "provider_endpoint_rejected");
            continue;
        }
        let priority = u16::try_from(number(&row, "priority")?.clamp(0, i64::from(u16::MAX)))
            .map_err(|_err| Error::InvalidConfig)?;
        let api_key_ref = reference(&text(&row, "secret_key_ref")?, plan);
        register(
            ProviderEndpointConfig {
                id,
                kind,
                base_url,
                default_model,
                priority,
                api_key_ref,
                supports_vision: false,
                breaker_failure_threshold: 3,
                breaker_cooldown_secs: 30,
                timeout_ms,
            },
            number(&row, "is_enabled")?,
            plan,
        );
    }
    if !primary
        && let (Some(url), Some(model)) = (
            env.get("BOTAGENT_BASE_URL")
                .or_else(|| env.get("OPENAI_BASE_URL")),
            env.get("BOTAGENT_MODEL")
                .or_else(|| env.get("OPENAI_MODEL")),
        )
    {
        if !safe_url(url, EndpointSchemeKind::Http) {
            return Err(Error::InvalidConfig);
        }
        register(
            ProviderEndpointConfig {
                id: "primary".into(),
                kind: ProviderProtocol::OpenAiCompatible,
                base_url: url.into(),
                default_model: model.into(),
                priority: 10,
                api_key_ref: Some("${BOTAGENT_API_KEY}".into()),
                supports_vision: false,
                breaker_failure_threshold: 3,
                breaker_cooldown_secs: 30,
                timeout_ms,
            },
            1,
            plan,
        );
    }
    configure_routes(env, settings, plan);
    Ok(())
}
fn configure_routes(env: &Environment, settings: &Json, plan: &mut Plan) {
    let cfg = &mut plan.config;
    cfg.providers
        .sort_by(|a, b| (a.priority, &a.id).cmp(&(b.priority, &b.id)));
    if !cfg.providers.is_empty() {
        let route = |model: Option<&str>| {
            cfg.providers
                .iter()
                .map(|p| ModelRouteCandidate {
                    provider_id: p.id.clone(),
                    model: model.map(str::to_owned),
                })
                .collect()
        };
        cfg.models.insert("default".into(), route(None));
        let fast = string(settings, "FastModel").trim();
        let model = if fast.is_empty() {
            env.get("BOTAGENT_FAST_MODEL")
        } else {
            Some(fast)
        };
        if field(settings, "FastReply")
            .as_bool()
            .unwrap_or_else(|| env.enabled("BOTAGENT_FAST_REPLY"))
            && model.is_some()
        {
            cfg.models.insert("fast".into(), route(model));
        }
    }
}

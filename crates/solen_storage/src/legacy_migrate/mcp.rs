use super::{
    Error, Json, Plan, Result,
    env_map::{Environment, safe_url},
    field,
    schema::{Meta, entries},
    string,
};
use crate::SecretCipher;
use solen_core::config::{McpServerConfig, McpTransportConfig};
use solen_core::net_policy::EndpointSchemeKind;
use solen_core::ports::ToolName;
use std::collections::{BTreeMap, BTreeSet};

#[derive(PartialEq, Eq, Clone, Copy)]
enum Origin {
    Database,
    Environment,
}
fn tools(item: &Json, key: &str, plan: &mut Plan) -> Vec<ToolName> {
    let mut names = Vec::new();
    for value in field(item, key).as_array().into_iter().flatten() {
        if let Some(name) = value.as_str().and_then(|s| ToolName::parse(s).ok()) {
            if !names.contains(&name) {
                names.push(name);
            }
        } else {
            plan.count("invalid_mcp_tool");
        }
    }
    names
}
fn token(item: &Json, origin: Origin, id: &str, plan: &mut Plan) -> Option<String> {
    if origin == Origin::Database {
        let name = format!("mcp_server_token:{id}");
        return plan.secrets.contains_key(&name).then_some(name);
    }
    let mut reference = None;
    for raw in [string(item, "tokenSecret"), string(item, "authToken")]
        .into_iter()
        .filter(|s| !s.trim().is_empty())
    {
        if !matches!(SecretCipher::parse_env_reference(raw), Ok(Some(_))) {
            plan.warn("mcp_env_literal_token_not_migrated", id, 1);
            return None;
        }
        reference = Some(raw.to_owned());
    }
    reference
}
fn server(item: &Json, origin: Origin, id: &str, plan: &mut Plan) -> Option<McpServerConfig> {
    let transport = field(item, "transport");
    if !field(item, "command").is_null()
        || !field(item, "stdio").is_null()
        || !field(transport, "command").is_null()
        || [
            string(item, "kind"),
            string(item, "type"),
            string(item, "transport"),
            string(transport, "kind"),
        ]
        .iter()
        .any(|s| s.eq_ignore_ascii_case("stdio"))
    {
        plan.warn("mcp_stdio_requires_manual_config", id, 1);
        return None;
    }
    let endpoint = string(item, "endpoint");
    let url = if endpoint.is_empty() && origin == Origin::Environment {
        string(item, "url")
    } else {
        endpoint
    };
    if !safe_url(url, EndpointSchemeKind::Http) {
        plan.warn("mcp_endpoint_rejected", id, 1);
        return None;
    }
    let allowed_tools = tools(item, "allowedTools", plan);
    let mut read_only_tools = tools(item, "readOnlyTools", plan);
    read_only_tools.retain(|tool| {
        if allowed_tools.contains(tool) {
            true
        } else {
            plan.warn("mcp_read_only_tool_not_allowed", id, 1);
            false
        }
    });
    let timeout_ms = field(item, "callTimeoutSeconds")
        .as_i64()
        .unwrap_or(15)
        .clamp(1, 60)
        .unsigned_abs()
        .saturating_mul(1000);
    let bearer_token_ref = token(item, origin, id, plan);
    Some(McpServerConfig {
        id: id.to_owned(),
        enabled: match field(item, "enabled") {
            Json::Null => true,
            Json::Bool(value) => *value,
            Json::Number(n) => n.as_i64() == Some(1),
            Json::String(value) => value == "1" || value.eq_ignore_ascii_case("true"),
            Json::Array(_) | Json::Object(_) => false,
        },
        allowed_tools,
        read_only_tools,
        transport: McpTransportConfig::StreamableHttp {
            url: url.into(),
            bearer_token_ref,
            timeout_ms: Some(timeout_ms),
        },
    })
}
pub(super) fn convert(env: &Environment, meta: &Meta, plan: &mut Plan) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut servers = BTreeMap::new();
    let mut add = |item: &Json, origin| {
        let id = string(item, "id");
        if ToolName::parse(id).is_err() {
            plan.count("mcp_invalid_id");
            return;
        }
        // Even an invalid DB endpoint must shadow its environment counterpart.
        let candidate = server(item, origin, id, plan);
        if !seen.insert(id.to_owned()) {
            plan.count("mcp_duplicate_id");
            return;
        }
        if let Some(server) = candidate {
            servers.insert(id.to_owned(), server);
        }
    };
    for item in entries(meta, "configuration_mcp_servers", "servers")? {
        add(item, Origin::Database);
    }
    if env.get("BOTAGENT_MCP_ENABLED") == Some("1")
        && let Some(raw) = env.get("BOTAGENT_MCP_SERVERS")
    {
        let value: Json = serde_json::from_str(raw).map_err(|_err| Error::InvalidConfig)?;
        for item in value
            .as_array()
            .or_else(|| field(&value, "servers").as_array())
            .ok_or(Error::InvalidConfig)?
        {
            add(item, Origin::Environment);
        }
    }
    plan.config.tools.mcp_servers = servers.into_values().collect();
    Ok(())
}

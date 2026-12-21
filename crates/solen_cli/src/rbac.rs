//! `solen rbac`: online control-API management (default) and explicit `--offline` storage access.
//!
//! Online mode talks to a running `solend` `/api/v1/access-rules` endpoints so the daemon's
//! dynamic tool registry verifies official-scope tools. Offline mode takes the exclusive
//! `solen.lock` through `SolenStorage`, writes `AccessRuleRepo` directly, and fails closed when an
//! official rule references tools that cannot be verified without a live registry.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aster_forge_db::clock::WaitBound;
use aster_forge_http::{HttpClient, HttpRequestBuilder, read_reqwest_body_limited};
use aster_forge_utils::time::SystemClock;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use solen_core::channel::ConversationKey;
use solen_core::config::{EnvOverrides, PortPolicy, SolenConfig, valid_control_token};
use solen_core::policy::{
    DirectAllowlist, PrincipalRole, validate_access_rule_fields, validate_rule_key,
};
use solen_core::ports::{AccessRule, AccessRuleRepo};
use solen_core::redaction::redact_text_shape;
use solen_storage::{
    ENV_MASTER_KEY, MASTER_KEY_FILENAME, MasterKeySource, SolenStorage, StorageError,
    StorageLayout, StorageOpenOptions, load_config_file,
};
use url::Url;

use crate::CliError;
use crate::config_path::resolve_config_path;
use crate::status::OutputFormat;

const MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Arguments for `solen rbac`.
#[derive(Debug, Args)]
pub struct RbacArgs {
    /// Common connection and output options (accepted before or after the action).
    #[command(flatten)]
    pub(crate) common: RbacCommon,
    /// RBAC management action.
    #[command(subcommand)]
    pub(crate) action: RbacAction,
}

/// RBAC actions.
#[derive(Debug, Subcommand)]
pub enum RbacAction {
    /// List access rules (redacted by default).
    List(RbacListArgs),
    /// Insert or replace a full access rule.
    Set(RbacSetArgs),
    /// Write an explicit blocked rule for a scope/principal pair.
    Block(RbacBlockArgs),
    /// Delete an exact rule.
    Delete(RbacDeleteArgs),
}

/// Shared options for every `solen rbac` action.
#[derive(Debug, Args)]
pub struct RbacCommon {
    /// Optional path to `config.toml` (or `SOLEN_CONFIG`).
    #[arg(long, env = "SOLEN_CONFIG", global = true)]
    pub(crate) config: Option<PathBuf>,
    /// Write storage directly under the exclusive instance lock instead of calling `solend`.
    #[arg(long, global = true)]
    pub(crate) offline: bool,
    /// Control API base URL (online mode; defaults to the local `solend` address).
    #[arg(long, conflicts_with = "offline", global = true)]
    pub(crate) url: Option<String>,
    /// Environment variable holding the control bearer token (online mode).
    #[arg(long, default_value = "SOLEN_CONTROL_TOKEN", global = true)]
    pub(crate) token_env: String,
    /// Overall HTTP request deadline in milliseconds (online mode).
    #[arg(long, default_value_t = 3000, value_parser = clap::value_parser!(u64).range(200..=30000), global = true)]
    pub(crate) timeout_ms: u64,
    /// Output encoding.
    #[arg(long, value_enum, default_value = "text", global = true)]
    pub(crate) format: OutputFormat,
}

/// Arguments for `solen rbac list`.
#[derive(Debug, Args)]
pub struct RbacListArgs {
    /// Optional exact scope key filter.
    #[arg(long)]
    pub(crate) scope_key: Option<String>,
    /// Print raw scope keys and principal identifiers instead of redacted labels.
    #[arg(long)]
    pub(crate) show_raw: bool,
}

/// Arguments for `solen rbac set`.
#[derive(Debug, Args)]
pub struct RbacSetArgs {
    /// Exact conversation scope key or `*` for the global default.
    #[arg(long)]
    pub(crate) scope_key: String,
    /// Principal identifier (`*` for the scope default).
    #[arg(long)]
    pub(crate) principal_id: String,
    /// Role granted to the principal in this scope.
    #[arg(long, value_enum)]
    pub(crate) role: RbacRoleArg,
    /// Explicitly allowlist direct-message mutating tools for this principal.
    #[arg(long)]
    pub(crate) direct_allowlisted: bool,
    /// Explicitly allowed tool names (repeatable).
    #[arg(long = "tool")]
    pub(crate) tools: Vec<String>,
}

/// Arguments for `solen rbac block`.
#[derive(Debug, Args)]
pub struct RbacBlockArgs {
    /// Exact conversation scope key or `*`.
    #[arg(long)]
    pub(crate) scope_key: String,
    /// Principal identifier to block.
    #[arg(long)]
    pub(crate) principal_id: String,
}

/// Arguments for `solen rbac delete`.
#[derive(Debug, Args)]
pub struct RbacDeleteArgs {
    /// Exact conversation scope key or `*`.
    #[arg(long)]
    pub(crate) scope_key: String,
    /// Principal identifier of the exact rule to delete.
    #[arg(long)]
    pub(crate) principal_id: String,
}

/// RBAC role accepted on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RbacRoleArg {
    /// Instance owner.
    Owner,
    /// Delegated administrator.
    Admin,
    /// Standard member.
    Member,
    /// Explicitly blocked principal.
    Blocked,
}

impl RbacRoleArg {
    const fn role(self) -> PrincipalRole {
        match self {
            Self::Owner => PrincipalRole::Owner,
            Self::Admin => PrincipalRole::Admin,
            Self::Member => PrincipalRole::Member,
            Self::Blocked => PrincipalRole::Blocked,
        }
    }
}

const fn role_str(role: PrincipalRole) -> &'static str {
    match role {
        PrincipalRole::Owner => "owner",
        PrincipalRole::Admin => "admin",
        PrincipalRole::Member => "member",
        PrincipalRole::Blocked => "blocked",
    }
}

/// Executes a `solen rbac` action.
///
/// # Errors
/// Returns [`CliError`] on validation failure, lock contention, remote error, or missing rule.
pub(crate) async fn run_rbac(
    args: RbacArgs,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let common = args.common;
    match args.action {
        RbacAction::List(args) => {
            if common.offline {
                offline_list(&args, &common, env, out, storage_options).await
            } else {
                online_list(&args, &common, env, out).await
            }
        }
        RbacAction::Set(args) => {
            if common.offline {
                offline_set(&args, &common, env, out, storage_options).await
            } else {
                online_set(&args, &common, env, out).await
            }
        }
        RbacAction::Block(args) => {
            if common.offline {
                offline_block(&args, &common, env, out, storage_options).await
            } else {
                online_block(&args, &common, env, out).await
            }
        }
        RbacAction::Delete(args) => {
            if common.offline {
                offline_delete(&args, &common, env, out, storage_options).await
            } else {
                online_delete(&args, &common, env, out).await
            }
        }
    }
}

fn build_rule(
    scope_key: &str,
    principal_id: &str,
    role: PrincipalRole,
    direct_allowlist: DirectAllowlist,
    tools: &[String],
) -> Result<AccessRule, CliError> {
    validate_access_rule_fields(scope_key, principal_id, role, direct_allowlist, tools)
        .map_err(CliError::Policy)?;
    Ok(AccessRule {
        scope_key: scope_key.to_owned(),
        principal_id: principal_id.to_owned(),
        role,
        direct_allowlisted: direct_allowlist == DirectAllowlist::Allowlisted,
        allowed_tools: tools.to_vec(),
        updated_unix: 0,
    })
}

fn ensure_offline_official_tools(scope_key: &str, tools: &[String]) -> Result<(), CliError> {
    let official = ConversationKey::parse(scope_key).is_ok_and(|key| key.is_official());
    if official && !tools.is_empty() {
        return Err(CliError::Rbac(
            "offline mode cannot verify the dynamic tool registry for official scope tools; use the online command or remove --tool entries".to_owned(),
        ));
    }
    Ok(())
}

fn load_offline_config(common: &RbacCommon, env: &EnvOverrides) -> Result<SolenConfig, CliError> {
    let path = resolve_config_path(common.config.clone());
    Ok(load_config_file(
        path.as_deref(),
        env,
        PortPolicy::RequireExplicitPort,
    )?)
}

fn master_key_available(key_path: &Path, options: &StorageOpenOptions) -> bool {
    if key_path.is_file() {
        return true;
    }
    match &options.master_key {
        MasterKeySource::Explicit(_) => true,
        MasterKeySource::EnvOrKeyFile => match &options.env_lookup {
            Some(lookup) => lookup(ENV_MASTER_KEY).is_some_and(|value| !value.is_empty()),
            None => std::env::var(ENV_MASTER_KEY).is_ok_and(|value| !value.is_empty()),
        },
    }
}

async fn open_offline(
    config: &SolenConfig,
    storage_options: StorageOpenOptions,
) -> Result<SolenStorage, CliError> {
    let layout = StorageLayout::from_config(&config.storage);
    if !layout.database_path().is_file() {
        return Err(CliError::Rbac(format!(
            "database not initialized at {}; run `solen init` first",
            layout.database_path().display()
        )));
    }
    let key_path = layout.data_dir().join(MASTER_KEY_FILENAME);
    if !master_key_available(&key_path, &storage_options) {
        return Err(CliError::Rbac(
            "master.key is missing and SOLEN_MASTER_KEY is not configured; refusing to create a new key".to_owned(),
        ));
    }
    SolenStorage::open_with_options(&config.storage, Arc::new(SystemClock), storage_options)
        .await
        .map_err(CliError::Storage)
}

fn storage_now(storage: &SolenStorage) -> Result<i64, CliError> {
    Ok(storage
        .clock()
        .now_unlocked(WaitBound::NoLock)
        .map_err(StorageError::from)?
        .timestamp())
}

async fn offline_list(
    args: &RbacListArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    if let Some(scope) = &args.scope_key {
        validate_rule_key(scope, "*").map_err(CliError::Policy)?;
    }
    let loaded = load_offline_config(common, env)?;
    let storage = open_offline(&loaded, storage_options).await?;
    let rules_res = storage.list_rules().await;
    let close_res = storage.checkpoint_and_close().await;
    let rules = rules_res?;
    close_res?;
    let filtered: Vec<AccessRule> = match &args.scope_key {
        Some(scope) => rules
            .into_iter()
            .filter(|rule| rule.scope_key == *scope)
            .collect(),
        None => rules,
    };
    let visibility = if args.show_raw {
        FieldVisibility::Raw
    } else {
        FieldVisibility::Redacted
    };
    render_rule_list(&filtered, common.format, visibility, out)
}

async fn offline_set(
    args: &RbacSetArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let allowlist = if args.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    let mut rule = build_rule(
        &args.scope_key,
        &args.principal_id,
        args.role.role(),
        allowlist,
        &args.tools,
    )?;
    ensure_offline_official_tools(&args.scope_key, &args.tools)?;
    let loaded = load_offline_config(common, env)?;
    let storage = open_offline(&loaded, storage_options).await?;
    rule.updated_unix = storage_now(&storage)?;
    let put_res = storage.upsert_rule(&rule).await;
    let close_res = storage.checkpoint_and_close().await;
    put_res?;
    close_res?;
    write_action_receipt(out, common.format, "set", &rule)
}

async fn offline_block(
    args: &RbacBlockArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let mut rule = build_rule(
        &args.scope_key,
        &args.principal_id,
        PrincipalRole::Blocked,
        DirectAllowlist::NotAllowlisted,
        &[],
    )?;
    let loaded = load_offline_config(common, env)?;
    let storage = open_offline(&loaded, storage_options).await?;
    rule.updated_unix = storage_now(&storage)?;
    let put_res = storage.upsert_rule(&rule).await;
    let close_res = storage.checkpoint_and_close().await;
    put_res?;
    close_res?;
    write_action_receipt(out, common.format, "block", &rule)
}

async fn offline_delete(
    args: &RbacDeleteArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    validate_rule_key(&args.scope_key, &args.principal_id).map_err(CliError::Policy)?;
    let loaded = load_offline_config(common, env)?;
    let storage = open_offline(&loaded, storage_options).await?;
    let delete_res = storage
        .delete_rule(&args.scope_key, &args.principal_id)
        .await;
    let close_res = storage.checkpoint_and_close().await;
    let deleted = delete_res?;
    close_res?;
    if !deleted {
        return Err(CliError::RuleNotFound);
    }
    write_delete_receipt(out, common.format, &args.scope_key, &args.principal_id)
}

fn url_error() -> CliError {
    CliError::InvalidInput(
        "expected an HTTP(S) base URL without credentials, query, or fragment".to_owned(),
    )
}

fn local_control_addr(config: &SolenConfig) -> Result<SocketAddr, CliError> {
    let addr = config.server.socket_addr()?;
    let ip: IpAddr = if addr.ip().is_unspecified() {
        if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        }
    } else {
        addr.ip()
    };
    Ok(SocketAddr::new(ip, addr.port()))
}

fn online_endpoint(common: &RbacCommon, env: &EnvOverrides) -> Result<Url, CliError> {
    let raw = if let Some(raw) = &common.url {
        raw.clone()
    } else {
        let loaded = load_offline_config(common, env)?;
        format!("http://{}", local_control_addr(&loaded)?)
    };
    let mut url = Url::parse(&raw).map_err(|_err| url_error())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(url_error());
    }
    let path = format!("{}/api/v1/access-rules", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

fn online_token(common: &RbacCommon, env: &EnvOverrides) -> Result<String, CliError> {
    let raw = if common.token_env == "SOLEN_CONTROL_TOKEN" {
        env.control_token.clone()
    } else {
        std::env::var(&common.token_env).ok()
    };
    raw.filter(|value| valid_control_token(value))
        .ok_or_else(|| {
            CliError::Rbac(format!(
                "missing or invalid control token in environment variable {}",
                common.token_env
            ))
        })
}

fn online_client(common: &RbacCommon) -> Result<HttpClient, CliError> {
    let timeout = Duration::from_millis(common.timeout_ms);
    HttpClient::builder()
        .no_proxy()
        .connect_timeout(timeout)
        .read_timeout(timeout)
        .timeout(timeout)
        .build()
        .map_err(|_err| CliError::Rbac("HTTP client unavailable".to_owned()))
}

async fn send_online(request: HttpRequestBuilder) -> Result<(u16, Vec<u8>), CliError> {
    let response = request
        .send()
        .await
        .map_err(|_err| CliError::Rbac("control request failed or timed out".to_owned()))?;
    let status = response.status().as_u16();
    let bytes = read_reqwest_body_limited(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|_err| CliError::Rbac("control response unreadable or too large".to_owned()))?;
    Ok((status, bytes))
}

fn remote_error_suffix(bytes: &[u8]) -> String {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/code")
                .and_then(Value::as_str)
                .map(|code| code.chars().take(64).collect::<String>())
        })
        .map_or_else(String::new, |code| format!(" ({code})"))
}

fn ensure_online_success(status: u16, bytes: &[u8]) -> Result<(), CliError> {
    if status == 200 {
        return Ok(());
    }
    if status == 404 {
        return Err(CliError::RuleNotFound);
    }
    Err(CliError::Rbac(format!(
        "control API returned HTTP {status}{}",
        remote_error_suffix(bytes)
    )))
}

async fn online_list(
    args: &RbacListArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
) -> Result<(), CliError> {
    if let Some(scope) = &args.scope_key {
        validate_rule_key(scope, "*").map_err(CliError::Policy)?;
    }
    let mut url = online_endpoint(common, env)?;
    if let Some(scope) = &args.scope_key {
        url.query_pairs_mut().append_pair("scope_key", scope);
    }
    let token = online_token(common, env)?;
    let client = online_client(common)?;
    let request = client.get(url.as_str()).bearer_auth(token.as_str());
    let (status, bytes) = send_online(request).await?;
    ensure_online_success(status, &bytes)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_err| CliError::Rbac("invalid access-rules response".to_owned()))?;
    let items = value
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::Rbac("invalid access-rules response".to_owned()))?;
    let rules: Result<Vec<AccessRule>, _> = items
        .iter()
        .cloned()
        .map(serde_json::from_value::<AccessRule>)
        .collect();
    let rules = rules.map_err(|_err| CliError::Rbac("invalid access-rules response".to_owned()))?;
    let visibility = if args.show_raw {
        FieldVisibility::Raw
    } else {
        FieldVisibility::Redacted
    };
    render_rule_list(&rules, common.format, visibility, out)
}

async fn online_put(
    rule: &AccessRule,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
    action: &'static str,
) -> Result<(), CliError> {
    let url = online_endpoint(common, env)?;
    let token = online_token(common, env)?;
    let client = online_client(common)?;
    let body = json!({
        "scope_key": &rule.scope_key,
        "principal_id": &rule.principal_id,
        "role": role_str(rule.role),
        "direct_allowlisted": rule.direct_allowlisted,
        "allowed_tools": &rule.allowed_tools,
    });
    let request = client
        .put(url.as_str())
        .bearer_auth(token.as_str())
        .json(&body);
    let (status, bytes) = send_online(request).await?;
    ensure_online_success(status, &bytes)?;
    write_action_receipt(out, common.format, action, rule)
}

async fn online_set(
    args: &RbacSetArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let allowlist = if args.direct_allowlisted {
        DirectAllowlist::Allowlisted
    } else {
        DirectAllowlist::NotAllowlisted
    };
    let rule = build_rule(
        &args.scope_key,
        &args.principal_id,
        args.role.role(),
        allowlist,
        &args.tools,
    )?;
    online_put(&rule, common, env, out, "set").await
}

async fn online_block(
    args: &RbacBlockArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let rule = build_rule(
        &args.scope_key,
        &args.principal_id,
        PrincipalRole::Blocked,
        DirectAllowlist::NotAllowlisted,
        &[],
    )?;
    online_put(&rule, common, env, out, "block").await
}

async fn online_delete(
    args: &RbacDeleteArgs,
    common: &RbacCommon,
    env: &EnvOverrides,
    out: &mut impl Write,
) -> Result<(), CliError> {
    validate_rule_key(&args.scope_key, &args.principal_id).map_err(CliError::Policy)?;
    let mut url = online_endpoint(common, env)?;
    url.query_pairs_mut()
        .append_pair("scope_key", &args.scope_key)
        .append_pair("principal_id", &args.principal_id);
    let token = online_token(common, env)?;
    let client = online_client(common)?;
    let request = client.delete(url.as_str()).bearer_auth(token.as_str());
    let (status, bytes) = send_online(request).await?;
    ensure_online_success(status, &bytes)?;
    write_delete_receipt(out, common.format, &args.scope_key, &args.principal_id)
}

/// Whether sensitive scope/principal identifiers are displayed redacted or raw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldVisibility {
    Redacted,
    Raw,
}

impl FieldVisibility {
    fn field(self, raw: &str) -> String {
        match self {
            Self::Raw => raw.to_owned(),
            Self::Redacted => redact_text_shape(raw),
        }
    }
}

fn render_rule_list(
    rules: &[AccessRule],
    format: OutputFormat,
    visibility: FieldVisibility,
    out: &mut impl Write,
) -> Result<(), CliError> {
    match format {
        OutputFormat::Text => {
            if rules.is_empty() {
                writeln!(out, "no access rules")?;
            }
            for rule in rules {
                let tools = if rule.allowed_tools.is_empty() {
                    "(none)".to_owned()
                } else {
                    rule.allowed_tools.join(",")
                };
                writeln!(
                    out,
                    "rule: scope={} principal={} role={} direct_allowlisted={} tools={} updated_unix={}",
                    visibility.field(&rule.scope_key),
                    visibility.field(&rule.principal_id),
                    role_str(rule.role),
                    rule.direct_allowlisted,
                    tools,
                    rule.updated_unix
                )?;
            }
        }
        OutputFormat::Json => {
            let items: Vec<Value> = rules
                .iter()
                .map(|rule| {
                    json!({
                        "scope_key": visibility.field(&rule.scope_key),
                        "principal_id": visibility.field(&rule.principal_id),
                        "role": role_str(rule.role),
                        "direct_allowlisted": rule.direct_allowlisted,
                        "allowed_tools": rule.allowed_tools,
                        "updated_unix": rule.updated_unix,
                    })
                })
                .collect();
            serde_json::to_writer(&mut *out, &json!({ "items": items }))
                .map_err(std::io::Error::other)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

fn write_action_receipt(
    out: &mut impl Write,
    format: OutputFormat,
    action: &'static str,
    rule: &AccessRule,
) -> Result<(), CliError> {
    let scope = redact_text_shape(&rule.scope_key);
    let principal = redact_text_shape(&rule.principal_id);
    match format {
        OutputFormat::Text => {
            writeln!(
                out,
                "rbac {action} ok: scope={scope} principal={principal} role={}",
                role_str(rule.role)
            )?;
        }
        OutputFormat::Json => {
            serde_json::to_writer(
                &mut *out,
                &json!({
                    "ok": true,
                    "action": action,
                    "scope_key": scope,
                    "principal_id": principal,
                    "role": role_str(rule.role),
                    "direct_allowlisted": rule.direct_allowlisted,
                    "allowed_tools": rule.allowed_tools,
                }),
            )
            .map_err(std::io::Error::other)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

fn write_delete_receipt(
    out: &mut impl Write,
    format: OutputFormat,
    scope_key: &str,
    principal_id: &str,
) -> Result<(), CliError> {
    let scope = redact_text_shape(scope_key);
    let principal = redact_text_shape(principal_id);
    match format {
        OutputFormat::Text => {
            writeln!(out, "rbac delete ok: scope={scope} principal={principal}")?;
        }
        OutputFormat::Json => {
            serde_json::to_writer(
                &mut *out,
                &json!({
                    "ok": true,
                    "action": "delete",
                    "scope_key": scope,
                    "principal_id": principal,
                }),
            )
            .map_err(std::io::Error::other)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FieldVisibility, build_rule, ensure_offline_official_tools, role_str};
    use crate::CliError;
    use solen_core::policy::{DirectAllowlist, PrincipalRole, RuleValidationError};

    #[test]
    fn static_rule_validation_reuses_core_policy() {
        let rule = build_rule(
            "group:10001",
            "10001",
            PrincipalRole::Member,
            DirectAllowlist::NotAllowlisted,
            &[],
        )
        .expect("valid member rule");
        assert_eq!(role_str(rule.role), "member");
        let invalid = build_rule(
            "",
            "10001",
            PrincipalRole::Member,
            DirectAllowlist::NotAllowlisted,
            &[],
        )
        .expect_err("empty scope rejected");
        assert!(matches!(
            invalid,
            CliError::Policy(RuleValidationError::InvalidScopeKey)
        ));
        let global = build_rule(
            "*",
            "*",
            PrincipalRole::Member,
            DirectAllowlist::Allowlisted,
            &[],
        )
        .expect_err("global allowlist rejected");
        assert!(matches!(
            global,
            CliError::Policy(RuleValidationError::GlobalAllowlistForbidden)
        ));
    }

    #[test]
    fn offline_official_tools_fail_closed_only_when_tools_need_registry_verification() {
        assert!(ensure_offline_official_tools("official:group:10001", &[]).is_ok());
        assert!(ensure_offline_official_tools("group:10001", &["fetch_doc".to_owned()]).is_ok());
        assert!(matches!(
            ensure_offline_official_tools("official:group:10001", &["fetch_doc".to_owned()]),
            Err(CliError::Rbac(_))
        ));
    }

    #[test]
    fn field_visibility_redacts_by_default_and_shows_raw_on_request() {
        let redacted = FieldVisibility::Redacted.field("group:10001");
        assert!(!redacted.contains("10001"));
        assert_eq!(FieldVisibility::Raw.field("group:10001"), "group:10001");
    }

    #[test]
    fn common_flags_parse_before_and_after_the_subcommand() {
        use clap::Parser as _;
        for argv in [
            vec!["solen", "rbac", "--offline", "list", "--config", "cfg.toml"],
            vec!["solen", "rbac", "list", "--offline", "--config", "cfg.toml"],
        ] {
            let cli = crate::Cli::try_parse_from(argv).expect("parse rbac list");
            let crate::Command::Rbac(args) = cli.command else {
                panic!("expected rbac command");
            };
            assert!(args.common.offline);
            assert_eq!(
                args.common.config,
                Some(std::path::PathBuf::from("cfg.toml"))
            );
        }
        let conflict = crate::Cli::try_parse_from([
            "solen",
            "rbac",
            "list",
            "--offline",
            "--url",
            "http://127.0.0.1:1",
        ]);
        assert!(conflict.is_err());
    }
}

//! `solen init`: validate first, stage a private config, verify storage, then publish atomically.
//!
//! Invariants:
//! - Every input is validated in memory before any file is created.
//! - An existing `config.toml` is never replaced without `--force` and never silently overwritten
//!   when its content differs.
//! - An existing database without its original master key is rejected before any write or storage
//!   open, so `master.key`, ciphertext, and config stay untouched.
//! - `master.key` and stored ciphertext are never regenerated or rewritten; the initial owner rule
//!   is inserted only when the rule table is empty.
//! - The config target never resolves to `data_dir` or a reserved storage path (`master.key`,
//!   `solen.db*`, `solen.lock`), even via `--force`, `SOLEN_CONFIG`, relative or Windows aliases
//!   (including trailing-dot/trailing-space components) or any other ambiguous trailing alias.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aster_forge_db::clock::WaitBound;
use aster_forge_utils::time::SystemClock;
use clap::{Args, ValueEnum};
use solen_core::config::{
    DEFAULT_BIND_HOST, DEFAULT_DATA_DIR, DEFAULT_MAX_API_BODY_BYTES, DEFAULT_PORT, EnvOverrides,
    PortPolicy, ProviderProtocol, SolenConfig,
};
use solen_core::policy::{
    DirectAllowlist, PrincipalRole, RuleValidationError, validate_access_rule,
    validate_access_rule_fields,
};
use solen_core::ports::{AccessRule, AccessRuleRepo, SecretStore, SecretValue};
use solen_storage::{
    ENV_MASTER_KEY, MASTER_KEY_FILENAME, MasterKeySource, SecretCipher, SolenStorage, StorageError,
    StorageLayout, StorageOpenOptions, load_config_from_str,
};

use crate::CliError;
use crate::config_path::{
    PreparedConfigWrite, PublishMode, default_config_path, ensure_config_path_not_reserved,
    prepare_private_atomic,
};
use crate::status::OutputFormat;

/// Provider protocol selector accepted by `solen init --provider-kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InitProviderKind {
    /// `OpenAI` Chat Completions compatible HTTP endpoint.
    #[value(name = "openai_compatible")]
    OpenAiCompatible,
    /// Anthropic Messages HTTP+SSE endpoint.
    Anthropic,
    /// Google Gemini `streamGenerateContent` endpoint.
    Gemini,
}

impl InitProviderKind {
    const fn wire_name(self) -> &'static str {
        match self {
            Self::OpenAiCompatible => "openai_compatible",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
        }
    }
}

/// Arguments for `solen init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Configuration path to create or update (defaults to `./config.toml`).
    #[arg(long, env = "SOLEN_CONFIG")]
    pub(crate) config: Option<PathBuf>,
    /// Runtime data directory written into `[storage].data_dir`.
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,
    /// Control API bind IP written into `[server].bind_host`.
    #[arg(long)]
    pub(crate) bind_host: Option<String>,
    /// Control API TCP port written into `[server].port`.
    #[arg(long)]
    pub(crate) port: Option<u16>,
    /// Concrete owner principal identifier for the initial global (`*`) rule.
    #[arg(long)]
    pub(crate) owner: Option<String>,
    /// Optional upstream provider identifier to write into `[[providers]]`.
    #[arg(long)]
    pub(crate) provider_id: Option<String>,
    /// Provider protocol (`openai_compatible`, `anthropic`, `gemini`).
    #[arg(long, value_enum)]
    pub(crate) provider_kind: Option<InitProviderKind>,
    /// Provider base URL (required when `--provider-id` is set).
    #[arg(long)]
    pub(crate) provider_base_url: Option<String>,
    /// Provider default model (required when `--provider-id` is set).
    #[arg(long)]
    pub(crate) provider_model: Option<String>,
    /// Optional secret reference for the provider API key (`${ENV_VAR}` or secret name).
    #[arg(long)]
    pub(crate) provider_api_key_ref: Option<String>,
    /// Control credential reference written into `[server].control_token_ref`
    /// (defaults to `${SOLEN_CONTROL_TOKEN}`).
    #[arg(long)]
    pub(crate) control_token_ref: Option<String>,
    /// Read the control token from non-terminal stdin and store it AEAD-encrypted in `solen.db`.
    #[arg(long)]
    pub control_token_stdin: bool,
    /// Never prompt; all required values must be supplied by flags or defaults.
    #[arg(long)]
    pub(crate) non_interactive: bool,
    /// Replace an existing config file that differs from the generated one.
    #[arg(long)]
    pub(crate) force: bool,
    /// Receipt output format.
    #[arg(long, value_enum, default_value = "text")]
    pub(crate) format: OutputFormat,
}

struct ProviderSpec {
    id: String,
    kind: &'static str,
    base_url: String,
    model: String,
    api_key_ref: Option<String>,
}

struct InitPlan {
    config_path: PathBuf,
    toml_text: String,
    loaded: SolenConfig,
    owner: String,
    control_secret: Option<(String, SecretValue)>,
    previous_bytes: Option<Vec<u8>>,
    needs_write: bool,
    control_token_ref: String,
}

struct InitOutcome {
    rule_status: &'static str,
    master_key_file_present: bool,
}

/// Executes `solen init` with explicit IO streams and storage options.
///
/// # Errors
/// Returns [`CliError`] when validation fails, an existing config refuses replacement, the
/// existing database lacks its original master key, or storage initialization fails (the staged
/// config temporary file is removed without touching the target config).
pub(crate) async fn run_init(
    args: InitArgs,
    env: &EnvOverrides,
    input: &mut impl BufRead,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let plan = build_plan(&args, env, input, out)?;
    ensure_existing_database_has_master_key(&plan.loaded.storage, &storage_options)?;
    let staged = if plan.needs_write {
        Some(prepare_private_atomic(
            &plan.config_path,
            plan.toml_text.as_bytes(),
        )?)
    } else {
        None
    };
    // Open/validate storage before publishing config: a missing key or unreadable database must
    // leave any existing config and ciphertext byte-for-byte untouched.
    let outcome = match initialize_storage(
        &plan.loaded,
        &plan.owner,
        plan.control_secret.as_ref(),
        storage_options,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => return Err(abort_staged_config(staged, error)),
    };
    if let Some(staged) = staged {
        let publish = if plan.previous_bytes.is_some() {
            PublishMode::Replace
        } else {
            PublishMode::Exclusive
        };
        staged.publish(publish)?;
        solen_storage::restrict_file_permissions_0600(&plan.config_path)?;
    }
    write_receipt(out, &args, &plan, &outcome)
}

fn abort_staged_config(staged: Option<PreparedConfigWrite>, primary: CliError) -> CliError {
    let Some(staged) = staged else {
        return primary;
    };
    match staged.abort() {
        Ok(()) => primary,
        Err(rollback) => CliError::InitRollback {
            primary: Box::new(primary),
            rollback: Box::new(rollback),
        },
    }
}

/// Rejects re-initializing an existing database when the original master key is unavailable,
/// because opening storage would otherwise silently generate a fresh `master.key`.
fn ensure_existing_database_has_master_key(
    storage_config: &solen_core::config::StorageConfig,
    storage_options: &StorageOpenOptions,
) -> Result<(), CliError> {
    let layout = StorageLayout::from_config(storage_config);
    let database = layout.database_path();
    if !database.exists() {
        return Ok(());
    }
    let key_file = layout.data_dir().join(MASTER_KEY_FILENAME);
    let key_available = match &storage_options.master_key {
        MasterKeySource::Explicit(_) => true,
        MasterKeySource::EnvOrKeyFile => {
            let external_env = match &storage_options.env_lookup {
                Some(lookup) => lookup(ENV_MASTER_KEY).is_some(),
                None => std::env::var_os(ENV_MASTER_KEY).is_some(),
            };
            external_env || key_file.exists()
        }
    };
    if key_available {
        return Ok(());
    }
    Err(CliError::MissingMasterKey {
        database: database.to_path_buf(),
        key_file,
    })
}

fn build_plan(
    args: &InitArgs,
    env: &EnvOverrides,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<InitPlan, CliError> {
    if !args.non_interactive && matches!(args.format, OutputFormat::Json) {
        return Err(CliError::InvalidInput(
            "--format json requires --non-interactive".to_owned(),
        ));
    }
    let inputs = collect_inputs(args, input, out)?;
    let owner = inputs.owner.trim().to_owned();
    validate_owner(&owner)?;
    let toml_text = render_config(&inputs);
    let loaded = load_config_from_str(Some(&toml_text), env, PortPolicy::RequireExplicitPort)?;
    solen_providers::validate_provider_urls(&loaded.providers)?;
    let config_path = args.config.clone().unwrap_or_else(default_config_path);
    // Reject reserved storage targets before reading, staging, or creating any directory.
    ensure_config_path_not_reserved(&config_path, &inputs.data_dir)?;
    ensure_config_path_not_reserved(&config_path, &loaded.storage.data_dir)?;
    let previous_bytes = read_previous_config(&config_path)?;
    let existing_matches = previous_bytes
        .as_deref()
        .is_some_and(|bytes| bytes == toml_text.as_bytes());
    if previous_bytes.is_some() && !existing_matches && !args.force {
        return Err(CliError::ConfigExists(config_path));
    }
    let needs_write = previous_bytes.is_none() || !existing_matches;
    Ok(InitPlan {
        config_path,
        toml_text,
        loaded,
        owner,
        control_secret: inputs.control_secret,
        previous_bytes,
        needs_write,
        control_token_ref: inputs.control_token_ref,
    })
}

fn read_previous_config(path: &Path) -> Result<Option<Vec<u8>>, CliError> {
    if !path.exists() {
        return Ok(None);
    }
    if !path.is_file() {
        return Err(CliError::InvalidInput(format!(
            "config path '{}' is not a regular file",
            path.display()
        )));
    }
    Ok(Some(std::fs::read(path)?))
}

fn validate_owner(owner: &str) -> Result<(), CliError> {
    if owner == "*" {
        return Err(CliError::InvalidInput(
            "owner principal id must be concrete, not '*'".to_owned(),
        ));
    }
    validate_access_rule_fields(
        "*",
        owner,
        PrincipalRole::Owner,
        DirectAllowlist::NotAllowlisted,
        &[],
    )
    .map_err(CliError::Policy)
}

struct InitInputs {
    data_dir: PathBuf,
    bind_host: String,
    port: u16,
    owner: String,
    provider: Option<ProviderSpec>,
    control_token_ref: String,
    control_secret: Option<(String, SecretValue)>,
}

fn collect_inputs(
    args: &InitArgs,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<InitInputs, CliError> {
    let data_default = args
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    let host_default = args
        .bind_host
        .clone()
        .unwrap_or_else(|| DEFAULT_BIND_HOST.to_owned());
    let port_default = args.port.unwrap_or(DEFAULT_PORT);
    if args.non_interactive {
        let owner = args.owner.clone().ok_or_else(|| {
            CliError::InvalidInput("--owner is required with --non-interactive".to_owned())
        })?;
        let provider = provider_from_flags(args)?;
        let (control_token_ref, control_secret) = resolve_control_token(args, input, None)?;
        return Ok(InitInputs {
            data_dir: data_default,
            bind_host: host_default,
            port: port_default,
            owner,
            provider,
            control_token_ref,
            control_secret,
        });
    }
    let data_default_text = data_default.display().to_string();
    let data_raw = prompt(input, out, "data directory", Some(&data_default_text))?;
    let bind_host = prompt(input, out, "bind host", Some(&host_default))?;
    let port_raw = prompt(input, out, "port", Some(&port_default.to_string()))?;
    let port = port_raw.trim().parse::<u16>().map_err(|_err| {
        CliError::InvalidInput("port must be an integer in 0..=65535".to_owned())
    })?;
    let owner = match &args.owner {
        Some(owner) => owner.clone(),
        None => prompt(input, out, "owner principal id", None)?,
    };
    let provider = provider_interactive(args, input, out)?;
    let control_default = args
        .control_token_ref
        .clone()
        .unwrap_or_else(|| "${SOLEN_CONTROL_TOKEN}".to_owned());
    let control_ref_raw = prompt(
        input,
        out,
        "control token reference",
        Some(&control_default),
    )?;
    let (control_token_ref, control_secret) =
        resolve_control_token(args, input, Some(control_ref_raw))?;
    Ok(InitInputs {
        data_dir: PathBuf::from(data_raw),
        bind_host,
        port,
        owner,
        provider,
        control_token_ref,
        control_secret,
    })
}

fn provider_from_flags(args: &InitArgs) -> Result<Option<ProviderSpec>, CliError> {
    let Some(id) = args.provider_id.clone() else {
        if args.provider_kind.is_some()
            || args.provider_base_url.is_some()
            || args.provider_model.is_some()
            || args.provider_api_key_ref.is_some()
        {
            return Err(CliError::InvalidInput(
                "provider flags require --provider-id".to_owned(),
            ));
        }
        return Ok(None);
    };
    let base_url = args.provider_base_url.clone().ok_or_else(|| {
        CliError::InvalidInput("--provider-base-url is required with --provider-id".to_owned())
    })?;
    let model = args.provider_model.clone().ok_or_else(|| {
        CliError::InvalidInput("--provider-model is required with --provider-id".to_owned())
    })?;
    Ok(Some(ProviderSpec {
        id,
        kind: args.provider_kind.map_or(
            ProviderProtocol::OpenAiCompatible.as_str(),
            InitProviderKind::wire_name,
        ),
        base_url,
        model,
        api_key_ref: args.provider_api_key_ref.clone(),
    }))
}

fn provider_interactive(
    args: &InitArgs,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<Option<ProviderSpec>, CliError> {
    let id = prompt(
        input,
        out,
        "provider id (blank to skip)",
        args.provider_id.as_deref(),
    )?;
    if id.is_empty() {
        return Ok(None);
    }
    let kind_default = args.provider_kind.map_or(
        ProviderProtocol::OpenAiCompatible.as_str(),
        InitProviderKind::wire_name,
    );
    let kind_raw = prompt(
        input,
        out,
        "provider kind (openai_compatible|anthropic|gemini)",
        Some(kind_default),
    )?;
    let parsed_kind = ProviderProtocol::parse_str(&kind_raw).ok_or_else(|| {
        CliError::InvalidInput(
            "provider kind must be one of openai_compatible, anthropic, gemini".to_owned(),
        )
    })?;
    let base_url = prompt(
        input,
        out,
        "provider base URL",
        args.provider_base_url.as_deref(),
    )?;
    if base_url.trim().is_empty() {
        return Err(CliError::InvalidInput(
            "provider base URL is required".to_owned(),
        ));
    }
    let model = prompt(
        input,
        out,
        "provider default model",
        args.provider_model.as_deref(),
    )?;
    if model.trim().is_empty() {
        return Err(CliError::InvalidInput(
            "provider default model is required".to_owned(),
        ));
    }
    let api_key_ref = prompt(
        input,
        out,
        "provider api_key_ref (blank for none)",
        args.provider_api_key_ref.as_deref(),
    )?;
    Ok(Some(ProviderSpec {
        id,
        kind: parsed_kind.as_str(),
        base_url,
        model,
        api_key_ref: (!api_key_ref.is_empty()).then_some(api_key_ref),
    }))
}

fn resolve_control_token(
    args: &InitArgs,
    input: &mut impl BufRead,
    prompted_ref: Option<String>,
) -> Result<(String, Option<(String, SecretValue)>), CliError> {
    if args.control_token_stdin {
        let name = prompted_ref
            .or_else(|| args.control_token_ref.clone())
            .unwrap_or_else(|| "control_token".to_owned());
        if name.starts_with("${") {
            return Err(CliError::InvalidInput(
                "--control-token-stdin requires a database secret name, not an ${ENV_VAR} reference"
                    .to_owned(),
            ));
        }
        SecretCipher::validate_secret_name(&name)
            .map_err(|err| CliError::InvalidInput(err.to_string()))?;
        let mut line = String::new();
        let read = input.read_line(&mut line)?;
        let token = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
        if read == 0 || line.is_empty() {
            return Err(CliError::InvalidInput(
                "no control token supplied on stdin".to_owned(),
            ));
        }
        let token = token.trim_end().to_owned();
        if !solen_core::config::valid_control_token(&token) {
            return Err(CliError::InvalidInput(
                "control token must be 16..=1024 visible ASCII characters without whitespace"
                    .to_owned(),
            ));
        }
        return Ok((name.clone(), Some((name, SecretValue::new(token)))));
    }
    let reference = prompted_ref
        .or_else(|| args.control_token_ref.clone())
        .unwrap_or_else(|| "${SOLEN_CONTROL_TOKEN}".to_owned());
    validate_control_ref(&reference)?;
    Ok((reference, None))
}

fn validate_control_ref(reference: &str) -> Result<(), CliError> {
    if reference.starts_with("${") {
        SecretCipher::parse_env_reference(reference)
            .map_err(|err| CliError::InvalidInput(err.to_string()))?
            .ok_or_else(|| CliError::InvalidInput("invalid control token reference".to_owned()))?;
        return Ok(());
    }
    SecretCipher::validate_secret_name(reference)
        .map_err(|err| CliError::InvalidInput(err.to_string()))?;
    Ok(())
}

fn prompt(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    default: Option<&str>,
) -> Result<String, CliError> {
    match default {
        Some(value) => write!(out, "{label} [{value}]: ")?,
        None => write!(out, "{label}: ")?,
    }
    out.flush()?;
    let mut line = String::new();
    let read = input.read_line(&mut line)?;
    if read == 0 {
        return Err(CliError::InvalidInput(format!(
            "interactive input ended while reading {label}"
        )));
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or_default().to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn render_config(inputs: &InitInputs) -> String {
    let mut text = String::new();
    text.push_str("# Solen configuration generated by `solen init`.\n");
    text.push_str(
        "# Credentials use ${ENV_VAR} references or encrypted database secret names.\n\n",
    );
    text.push_str("[server]\n");
    text.push_str("bind_host = ");
    text.push_str(&toml_string(&inputs.bind_host));
    text.push('\n');
    text.push_str("port = ");
    text.push_str(&inputs.port.to_string());
    text.push('\n');
    text.push_str("control_token_ref = ");
    text.push_str(&toml_string(&inputs.control_token_ref));
    text.push('\n');
    text.push_str("metrics_require_auth = true\n");
    text.push_str("max_api_body_bytes = ");
    text.push_str(&DEFAULT_MAX_API_BODY_BYTES.to_string());
    text.push_str("\n\n[storage]\ndata_dir = ");
    text.push_str(&toml_string(&inputs.data_dir.display().to_string()));
    text.push_str("\n\n[logging]\nlevel = \"info\"\n\n[[logging.outputs]]\nkind = \"console\"\nformat = \"text\"\n");
    if let Some(provider) = &inputs.provider {
        text.push_str("\n[[providers]]\nid = ");
        text.push_str(&toml_string(&provider.id));
        text.push_str("\nkind = ");
        text.push_str(&toml_string(provider.kind));
        text.push_str("\nbase_url = ");
        text.push_str(&toml_string(&provider.base_url));
        text.push_str("\ndefault_model = ");
        text.push_str(&toml_string(&provider.model));
        if let Some(reference) = &provider.api_key_ref {
            text.push_str("\napi_key_ref = ");
            text.push_str(&toml_string(reference));
        }
        text.push_str("\n\n[models]\ndefault = [{ provider_id = ");
        text.push_str(&toml_string(&provider.id));
        text.push_str(" }]\n");
    }
    text
}

fn toml_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => {
                let escaped = format!("\\u{:04x}", u32::from(control));
                out.push_str(&escaped);
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

async fn initialize_storage(
    config: &SolenConfig,
    owner: &str,
    control_secret: Option<&(String, SecretValue)>,
    storage_options: StorageOpenOptions,
) -> Result<InitOutcome, CliError> {
    prepare_private_data_dir(&config.storage.data_dir)?;
    let storage =
        SolenStorage::open_with_options(&config.storage, Arc::new(SystemClock), storage_options)
            .await?;
    let now = storage
        .clock()
        .now_unlocked(WaitBound::NoLock)
        .map_err(StorageError::from)?
        .timestamp();
    let mut operation: Result<&'static str, CliError> = Ok("preserved");
    if let Some((name, value)) = control_secret
        && let Err(err) = storage.put(name, value, now).await
    {
        operation = Err(CliError::Domain(err));
    }
    if operation.is_ok() {
        operation = ensure_owner_rule(&storage, owner, now).await;
    }
    let master_key_file_present = config.storage.data_dir.join(MASTER_KEY_FILENAME).is_file();
    let close_res = storage.checkpoint_and_close().await;
    let rule_status = operation?;
    close_res?;
    Ok(InitOutcome {
        rule_status,
        master_key_file_present,
    })
}

/// Creates `data_dir` (and missing parents) with owner-only permissions from the start on Unix.
fn prepare_private_data_dir(data_dir: &Path) -> Result<(), CliError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

async fn ensure_owner_rule(
    storage: &SolenStorage,
    owner: &str,
    now: i64,
) -> Result<&'static str, CliError> {
    let existing = storage.list_rules().await?;
    if !existing.is_empty() {
        return Ok("preserved");
    }
    let rule = AccessRule {
        scope_key: "*".to_owned(),
        principal_id: owner.to_owned(),
        role: PrincipalRole::Owner,
        direct_allowlisted: false,
        allowed_tools: Vec::new(),
        updated_unix: now,
    };
    validate_access_rule(&rule).map_err(|err: RuleValidationError| CliError::Policy(err))?;
    storage.upsert_rule(&rule).await?;
    Ok("created")
}

fn write_receipt(
    out: &mut impl Write,
    args: &InitArgs,
    plan: &InitPlan,
    outcome: &InitOutcome,
) -> Result<(), CliError> {
    let master_key = if outcome.master_key_file_present {
        "local-file"
    } else {
        "external"
    };
    match args.format {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "config": plan.config_path.display().to_string(),
                "config_written": plan.needs_write,
                "data_dir": plan.loaded.storage.data_dir.display().to_string(),
                "bind_host": plan.loaded.server.bind_host,
                "port": plan.loaded.server.port,
                "owner_rule": outcome.rule_status,
                "master_key": master_key,
                "control_token_ref": plan.control_token_ref,
            });
            serde_json::to_writer(&mut *out, &payload).map_err(std::io::Error::other)?;
            writeln!(out)?;
        }
        OutputFormat::Text => {
            writeln!(
                out,
                "init ok: config={} data_dir={} bind={} owner_rule={} master_key={} control_token_ref={}",
                plan.config_path.display(),
                plan.loaded.storage.data_dir.display(),
                plan.loaded.server.socket_addr()?,
                outcome.rule_status,
                master_key,
                plan.control_token_ref,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{InitProviderKind, toml_string};
    use solen_core::config::ProviderProtocol;

    #[test]
    fn toml_string_escapes_paths_and_control_characters() {
        assert_eq!(toml_string("C:\\data\\solen"), "\"C:\\\\data\\\\solen\"");
        assert_eq!(toml_string("line\nbreak"), "\"line\\nbreak\"");
        assert_eq!(toml_string("a\u{0007}b"), "\"a\\u0007b\"");
        assert_eq!(toml_string("quote\"here"), "\"quote\\\"here\"");
    }

    #[test]
    fn provider_kind_maps_to_wire_names() {
        assert_eq!(
            InitProviderKind::OpenAiCompatible.wire_name(),
            "openai_compatible"
        );
        assert_eq!(InitProviderKind::Anthropic.wire_name(), "anthropic");
        assert_eq!(InitProviderKind::Gemini.wire_name(), "gemini");
        assert_eq!(
            ProviderProtocol::parse_str(InitProviderKind::Gemini.wire_name()),
            Some(ProviderProtocol::Gemini)
        );
    }
}

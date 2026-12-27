//! Layer 3 CLI library (`solen`) for configuration validation, local chat (`--message` &
//! interactive), AEAD secret management, `VACUUM INTO` hot backups, runtime diagnostics, and
//! selective read-only `migrate-from-botagent` (RFC 0002).

// Uses `deny` rather than `forbid` solely because `clap::Parser`/`Subcommand` derive macros
// expand `#[allow(clippy::restriction)]`; `scripts/check-crate-layers.py` bans all manual
// suppressions of these six lints across every `src/**/*.rs` file.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

mod config_path;
mod doctor;
mod init;
#[cfg(unix)]
mod local_transport;
mod online;
mod rbac;
mod status;
#[cfg(test)]
mod tests;
pub use doctor::DoctorArgs;
pub use init::{InitArgs, InitProviderKind};
pub use rbac::RbacArgs;
pub use status::{OutputFormat, StatusArgs, StatusProbeMode};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_db::clock::WaitBound;
use aster_forge_utils::time::{SystemClock, TimeSource};
use clap::{Parser, Subcommand};
use solen_channels::LocalChannel;
use solen_core::channel::ChannelKind;
use solen_core::config::{ConfigError, EnvOverrides, PortPolicy, SolenConfig};
use solen_core::error::SolenError;
use solen_core::migration::{
    ArchivedPolicy, LegacyMigrationSpec, MigrationMode, UnreadableSecretPolicy,
};
use solen_core::policy::RuleValidationError;
use solen_core::ports::{
    AccessRuleRepo, ChannelOutboundPort, ConversationRepo, DedupRepo, LlmProviderPort,
    LlmStreamEvent, LlmStreamSink, MemoryRepo, MonotonicClock, SecretStore, SecretValue,
    SystemMonotonicClock, TokenBudgetPort,
};
use solen_engine::{
    DeterministicInterjectionDecider, EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig,
    ReplyPacingDefaults, TurnOutcome,
};
use solen_providers::{ProviderBuildError, ProviderRouter};
use solen_storage::{
    ConfigLoadError, LegacyMigrationError, SolenStorage, StorageError, StorageLayout,
    StorageOpenOptions, load_config_file, migrate_from_botagent,
};
use thiserror::Error;

/// Solen (`solen`) command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "solen",
    version,
    about = "Solen pure Bot assistant CLI (config check, local chat, AEAD secrets, hot backup, and read-only legacy migration)"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `solen` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Validate or inspect Solen configuration.
    Config {
        /// Config subcommand.
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Local dialogue session (interactive REPL or single-turn `--message` pipe mode).
    Chat {
        /// Optional path to `config.toml`.
        #[arg(long, env = "SOLEN_CONFIG")]
        config: Option<PathBuf>,
        /// Conversation session identifier (maps to `local:<session>`).
        #[arg(long, default_value = "cli")]
        session: String,
        /// Optional logical model alias override (for example `default`, `fast`, `vision`).
        #[arg(long)]
        model: Option<String>,
        /// Single-turn prompt message (enables non-interactive pipe mode).
        #[arg(long)]
        message: Option<String>,
        /// Offline zero-tool single-process mode (required on non-Linux; Linux defaults to UDS).
        #[arg(long)]
        standalone: bool,
    },
    /// Manage AEAD-encrypted secrets stored in `solen.db`.
    Secrets {
        /// Secrets subcommand.
        #[command(subcommand)]
        action: SecretsCommand,
    },
    /// Create an atomic online `VACUUM INTO` hot backup of `solen.db`.
    Backup {
        /// Destination file path for the new `SQLite` backup (must not already exist).
        #[arg(long)]
        output: PathBuf,
        /// Optional path to `config.toml`.
        #[arg(long, env = "SOLEN_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Probe daemon health, readiness or authenticated runtime status.
    Status(StatusArgs),
    /// Initialize configuration, storage, key handling, and the initial owner rule.
    Init(InitArgs),
    /// Run diagnostics (offline mode performs no network, subprocess, or write side effects).
    Doctor(DoctorArgs),
    /// Manage RBAC access rules online (default) or offline with `--offline`.
    Rbac(RbacArgs),
    /// Offline selective read-only migration from legacy `BotAgent` (`botagent.db` v14–v20 + `.env`).
    MigrateFromBotagent {
        /// Path to legacy `botagent.db` (opened strictly read-only; never modified).
        #[arg(long)]
        source_db: PathBuf,
        /// Optional path to legacy `.env` (`BOTAGENT_*`).
        #[arg(long)]
        source_env: Option<PathBuf>,
        /// Target output directory where fresh `solen.db` and `config.toml` will be written.
        #[arg(long)]
        output_dir: PathBuf,
        /// Apply migration writes instead of running dry-run preflight only.
        #[arg(long)]
        apply: bool,
        /// Explicit logical read-only preflight (default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Import archived history, still excluding recalls.
        #[arg(long)]
        include_archived: bool,
        /// Skip unknown secret envelopes instead of aborting apply.
        #[arg(long)]
        skip_unreadable_secrets: bool,
        /// Receipt output format.
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,
    },
}

/// Configuration inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Parse and validate `config.toml` together with `SOLEN_*` overrides.
    Check {
        /// Optional path to a TOML configuration file.
        #[arg(long, env = "SOLEN_CONFIG")]
        config: Option<PathBuf>,
    },
}

/// Encrypted secret management subcommands.
#[derive(Debug, Subcommand)]
pub enum SecretsCommand {
    /// Encrypt and store a secret by name (reads value from `--value` or one stdin line).
    Set {
        /// Secret key name (referenced from provider config without `${...}`).
        #[arg(long)]
        name: String,
        /// Optional secret value (if omitted, reads one line from stdin).
        #[arg(long)]
        value: Option<String>,
        /// Optional path to `config.toml`.
        #[arg(long, env = "SOLEN_CONFIG")]
        config: Option<PathBuf>,
    },
    /// List stored secret names (never reveals plaintext values).
    List {
        /// Optional path to `config.toml`.
        #[arg(long, env = "SOLEN_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Delete a stored secret by name.
    Delete {
        /// Secret key name to delete.
        #[arg(long)]
        name: String,
        /// Optional path to `config.toml`.
        #[arg(long, env = "SOLEN_CONFIG")]
        config: Option<PathBuf>,
    },
}

/// Errors produced by CLI command execution.
#[derive(Debug, Error)]
pub enum CliError {
    /// Configuration file reading, parsing, or validation failed.
    #[error(transparent)]
    ConfigLoad(#[from] ConfigLoadError),
    /// Pure domain configuration validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Storage initialization, locking, backup, or close failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// LLM provider client setup failed.
    #[error(transparent)]
    Providers(#[from] ProviderBuildError),
    /// Domain error from storage, provider, or engine ports.
    #[error(transparent)]
    Domain(#[from] SolenError),
    /// Redacted offline migration failure.
    #[error(transparent)]
    Migration(#[from] LegacyMigrationError),
    /// Invalid CLI input argument (for example blank secret value or invalid session key).
    #[error("invalid CLI input: {0}")]
    InvalidInput(String),
    /// Redacted daemon probe failure.
    #[error("status probe failed: {0}")]
    Status(&'static str),
    /// Daemon returned an unsuccessful HTTP response.
    #[error("status probe returned HTTP {0}")]
    HttpStatus(u16),
    /// Target config file already exists and `--force` was not supplied.
    #[error("config file already exists at '{0}'; pass --force to overwrite")]
    ConfigExists(PathBuf),
    /// Target config path collides with a reserved storage path under `data_dir`.
    #[error(
        "refusing to write config to '{config}': path collides with reserved storage path '{reserved}' under data_dir '{data_dir}'"
    )]
    ConfigPathReserved {
        /// Requested config path.
        config: PathBuf,
        /// Normalized storage path that the config target resolves to.
        reserved: PathBuf,
        /// Storage data directory owning the reserved path.
        data_dir: PathBuf,
    },
    /// Target config path contains a Windows trailing dot or space alias component.
    #[error(
        "refusing to write config to '{config}': path component '{component}' has a Windows trailing dot or space alias that could resolve to reserved storage; use an unambiguous path"
    )]
    ConfigPathAlias {
        /// Requested config path.
        config: PathBuf,
        /// Component containing the trailing dot or space.
        component: String,
    },
    /// RBAC policy validation failed.
    #[error(transparent)]
    Policy(#[from] RuleValidationError),
    /// Access rule was not found for deletion.
    #[error("access rule not found")]
    RuleNotFound,
    /// RBAC command failed.
    #[error("rbac failed: {0}")]
    Rbac(String),
    /// Offline doctor completed with failed checks.
    #[error("doctor found {0} failed check(s)")]
    DoctorFailed(usize),
    /// Online local chat over UDS is only available on Linux.
    #[error(
        "online local chat over the local UDS socket is only supported on Linux; pass --standalone for the offline zero-tool single-process mode"
    )]
    OnlineChatUnsupported,
    /// A completed chat request without a normal reply.
    #[error("chat failed: {0}")]
    ChatTurn(String),
    /// Local UDS IPC transport or protocol failure.
    #[error("local IPC failed: {0}")]
    LocalIpc(String),
    /// `--standalone` could not acquire the exclusive data directory lock.
    #[error(
        "cannot start --standalone offline chat: data directory is locked by a running solend (solen.lock held); stop the running daemon, or on Linux omit --standalone to connect through the local UDS socket"
    )]
    StandaloneLocked,
    /// Existing database has no original master key; refuse to generate a replacement.
    #[error(
        "refusing to initialize existing database '{database}': master key '{key_file}' is missing and SOLEN_MASTER_KEY is not set; restore the original master.key or provide SOLEN_MASTER_KEY"
    )]
    MissingMasterKey {
        /// Existing database that requires its original key.
        database: PathBuf,
        /// Expected local key file path.
        key_file: PathBuf,
    },
    /// `solen init` failed and cleanup of its staged config file also failed.
    #[error("init failed: {primary}; additionally failed to remove staged config: {rollback}")]
    InitRollback {
        /// Original initialization error.
        primary: Box<CliError>,
        /// Rollback cleanup failure.
        rollback: Box<CliError>,
    },
    /// Input/output stream failure.
    #[error("CLI IO failure: {0}")]
    Io(#[from] io::Error),
}

struct StreamingTextCapture {
    chunks: Mutex<Vec<String>>,
}

impl StreamingTextCapture {
    const fn new() -> Self {
        Self {
            chunks: Mutex::new(Vec::new()),
        }
    }

    fn take_text(&self) -> String {
        self.chunks.lock().map_or_else(
            |_| String::new(),
            |mut guard| std::mem::take(&mut *guard).concat(),
        )
    }
}

impl LlmStreamSink for StreamingTextCapture {
    fn on_event(&self, event: LlmStreamEvent) {
        if let LlmStreamEvent::TextDelta(delta) = event
            && let Ok(mut guard) = self.chunks.lock()
        {
            guard.push(delta);
        }
    }
}

/// Synchronous wrapper for non-async tests and legacy callers (`config check`, `status`,
/// `migrate-from-botagent`); spawns a current-thread Tokio runtime when async commands are invoked.
///
/// # Errors
/// Returns [`CliError`] on invalid configuration, failed migration preflight, or runtime errors.
pub fn execute(cli: Cli, env: &EnvOverrides, out: &mut impl Write) -> Result<(), CliError> {
    let mut empty_in = io::Cursor::new(Vec::<u8>::new());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(execute_async(
        cli,
        env,
        &mut empty_in,
        out,
        StorageOpenOptions::default(),
    ))
}

/// Executes any [`Cli`] subcommand asynchronously with explicit IO streams and storage options.
///
/// # Errors
/// Returns [`CliError`] on configuration, storage, provider, engine, or IO failure.
pub async fn execute_async(
    cli: Cli,
    env: &EnvOverrides,
    input: &mut impl BufRead,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    match cli.command {
        Command::Config {
            action: ConfigCommand::Check { config },
        } => {
            let resolved = config_path::resolve_config_path(config);
            let loaded =
                load_config_file(resolved.as_deref(), env, PortPolicy::RequireExplicitPort)?;
            let bind_addr = loaded.server.socket_addr()?;
            let layout = StorageLayout::from_config(&loaded.storage);
            writeln!(
                out,
                "config ok: bind={bind_addr} db={} log_level={}",
                layout.database_path().display(),
                loaded.logging.level.as_str()
            )?;
            Ok(())
        }
        Command::Chat {
            config,
            session,
            model,
            message,
            standalone,
        } => {
            let resolved = config_path::resolve_config_path(config);
            let mode = if standalone {
                ChatMode::Standalone
            } else {
                ChatMode::Online
            };
            run_chat(
                resolved.as_deref(),
                env,
                &session,
                model,
                message,
                mode,
                input,
                out,
                storage_options,
            )
            .await
        }
        Command::Secrets { action } => run_secrets(action, env, input, out, storage_options).await,
        Command::Backup { output, config } => {
            let resolved = config_path::resolve_config_path(config);
            run_backup(resolved.as_deref(), &output, env, out, storage_options).await
        }
        Command::Status(args) => {
            let summary = args.request(env).await?;
            writeln!(out, "{summary}")?;
            Ok(())
        }
        Command::Init(args) => init::run_init(args, env, input, out, storage_options).await,
        Command::Doctor(args) => doctor::run_doctor(args, env, out, &storage_options).await,
        Command::Rbac(args) => rbac::run_rbac(args, env, out, storage_options).await,
        Command::MigrateFromBotagent {
            source_db,
            source_env,
            output_dir,
            apply,
            dry_run: _,
            include_archived,
            skip_unreadable_secrets,
            format,
        } => {
            let mode = if apply {
                MigrationMode::Apply
            } else {
                MigrationMode::DryRun
            };
            let spec = LegacyMigrationSpec {
                source_db,
                source_env,
                output_dir,
                mode,
            };
            let archived = if include_archived {
                ArchivedPolicy::IncludeArchived
            } else {
                ArchivedPolicy::ExcludeArchived
            };
            let unreadable = if skip_unreadable_secrets {
                UnreadableSecretPolicy::SkipAndWarn
            } else {
                UnreadableSecretPolicy::FailClosed
            };
            let report = migrate_from_botagent(
                &spec,
                archived,
                unreadable,
                Arc::new(SystemClock),
                storage_options,
            )
            .await?;
            write_report(out, format, &report)
        }
    }
}

fn write_report(
    out: &mut impl Write,
    format: OutputFormat,
    report: &solen_core::migration::MigrationReport,
) -> Result<(), CliError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer(&mut *out, &report).map_err(io::Error::other)?;
            writeln!(out)?;
        }
        OutputFormat::Text => {
            writeln!(
                out,
                "{}: schema={} unchanged={} sha256={}",
                report.dry_run_scope,
                report.source_schema_version,
                report.source_unchanged,
                report.source_sha256_before
            )?;
            writeln!(
                out,
                "snapshot_sha256={} source_sha256_after={}",
                report.snapshot_sha256, report.source_sha256_after
            )?;
            for (name, source) in &report.source_tables {
                if source.status == "present" && source.bucket != "core" {
                    writeln!(
                        out,
                        "{name}: rows={} reason={}",
                        source.row_count, source.reason
                    )?;
                }
            }
            for (table, s) in &report.target_tables {
                writeln!(
                    out,
                    "{table} {:?}: raw={} candidates={} migrated={} skipped={} duplicates={} conflicts={}",
                    s.status,
                    s.raw_source_rows,
                    s.candidate_rows,
                    s.migrated_rows,
                    s.skipped_rows,
                    s.deduplicated_rows,
                    s.conflict_resolved_rows
                )?;
            }
            for warning in &report.warnings {
                writeln!(out, "warning: {} ({})", warning.code, warning.detail)?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChatMode {
    Online,
    Standalone,
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI chat subcommand aggregates parsed flags, IO streams, and testable storage options"
)]
async fn run_chat(
    config_path: Option<&Path>,
    env: &EnvOverrides,
    session: &str,
    model_alias: Option<String>,
    single_message: Option<String>,
    mode: ChatMode,
    input: &mut impl BufRead,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    if mode == ChatMode::Standalone {
        let loaded = load_config_file(config_path, env, PortPolicy::AllowEphemeral)?;
        return run_chat_standalone(
            loaded,
            session,
            model_alias,
            single_message,
            input,
            out,
            storage_options,
        )
        .await;
    }
    #[cfg(unix)]
    {
        let loaded = load_config_file(config_path, env, PortPolicy::AllowEphemeral)?;
        local_transport::run_chat_uds(&loaded, session, model_alias, single_message, input, out)
            .await
    }
    #[cfg(not(unix))]
    {
        let _ = (
            config_path,
            env,
            session,
            model_alias,
            single_message,
            input,
            out,
            storage_options,
        );
        Err(CliError::OnlineChatUnsupported)
    }
}

async fn run_chat_standalone(
    loaded: SolenConfig,
    session: &str,
    model_alias: Option<String>,
    single_message: Option<String>,
    input: &mut impl BufRead,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let time_source: Arc<dyn TimeSource> = Arc::new(SystemClock);
    let storage = match SolenStorage::open_with_options(
        &loaded.storage,
        Arc::clone(&time_source),
        storage_options,
    )
    .await
    {
        Ok(storage) => storage,
        Err(StorageError::Lock(solen_storage::LockError::AlreadyLocked { .. })) => {
            return Err(CliError::StandaloneLocked);
        }
        Err(err) => return Err(CliError::Storage(err)),
    };
    if single_message.is_none() {
        writeln!(
            out,
            "[standalone] offline single-process mode: zero tools enabled (no MCP or built-in tools are loaded or called)"
        )?;
    }
    let storage_arc = Arc::new(storage.clone());

    let monotonic: Arc<dyn MonotonicClock> = Arc::new(SystemMonotonicClock::new());
    let mut provider_router = ProviderRouter::from_config_with_clock(
        &loaded.providers,
        &loaded.models,
        Some(Arc::clone(&storage_arc) as Arc<dyn SecretStore>),
        Arc::clone(&time_source),
        Arc::clone(&monotonic),
    )?;
    // Budgeting stays entirely inert (zero ledger access) unless a daily hard limit is configured.
    if loaded.budget.is_enabled() {
        provider_router = provider_router.with_budget_guard(
            Arc::clone(&storage_arc) as Arc<dyn TokenBudgetPort>,
            loaded.budget.clone(),
        );
    }
    let providers = Arc::new(provider_router);
    let local_channel = LocalChannel::new();
    let guard = Arc::new(IngressGuard::with_clock(
        IngressGuardConfig {
            max_inflight_turns: loaded.engine.max_inflight_turns,
            rate_limit_burst: loaded.engine.rate_limit_burst,
            rate_limit_refill_per_sec: loaded.engine.rate_limit_refill_per_sec,
            ..IngressGuardConfig::default()
        },
        Arc::clone(&storage_arc) as Arc<dyn AccessRuleRepo>,
        Arc::clone(&storage_arc) as Arc<dyn DedupRepo>,
        Arc::clone(&monotonic),
    ));
    let mut channels: BTreeMap<ChannelKind, Arc<dyn ChannelOutboundPort>> = BTreeMap::new();
    channels.insert(
        ChannelKind::Local,
        Arc::new(local_channel.clone()) as Arc<dyn ChannelOutboundPort>,
    );
    let ports = Arc::new(EnginePorts {
        conversations: Arc::clone(&storage_arc) as Arc<dyn ConversationRepo>,
        memory: Arc::clone(&storage_arc) as Arc<dyn MemoryRepo>,
        llm: Arc::clone(&providers) as Arc<dyn LlmProviderPort>,
        channels,
        // Zero-tool offline boundary: no builtin, reminder, or MCP tool is registered or exposed.
        tools: None,
        time_source,
    });
    let engine = EngineRuntime::with_ports_decider_and_clock(
        loaded.engine.clone(),
        ReplyPacingDefaults::default(),
        guard,
        ports,
        Arc::new(DeterministicInterjectionDecider),
        monotonic,
    )
    .with_per_turn_max_tokens(loaded.budget.per_turn_max_tokens);

    let turn_res = if let Some(msg) = single_message {
        render_chat_turn(
            execute_single_chat_turn(&engine, &local_channel, session, &msg, model_alias).await,
            out,
        )
    } else {
        run_interactive_chat_loop(
            &engine,
            &local_channel,
            session,
            model_alias.as_deref(),
            input,
            out,
        )
        .await
    };

    engine
        .shutdown(Duration::from_secs(
            loaded.engine.shutdown_grace_secs.max(1),
        ))
        .await;
    let close_res = storage.checkpoint_and_close().await;
    turn_res?;
    close_res?;
    Ok(())
}

async fn execute_single_chat_turn(
    engine: &EngineRuntime,
    local: &LocalChannel,
    session: &str,
    text: &str,
    model_alias: Option<String>,
) -> Result<String, CliError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidInput(
            "chat message must not be empty".to_owned(),
        ));
    }
    let inbound = local
        .build_inbound(session, "cli-owner", "CLI", trimmed, model_alias)
        .map_err(|err| CliError::InvalidInput(err.to_string()))?;
    let sink = Arc::new(StreamingTextCapture::new());
    let outcome = engine
        .handle_message(
            inbound,
            Some(Arc::clone(&sink) as Arc<dyn LlmStreamSink>),
            None,
        )
        .await
        .map_err(|err| {
            let reason = err
                .chat_rejection()
                .map_or_else(|| err.kind().as_str(), |reason| reason.as_str());
            CliError::ChatTurn(reason.to_owned())
        })?;
    match outcome {
        TurnOutcome::Replied { status, .. } if !status.is_complete() => Err(CliError::ChatTurn(
            format!("delivery_incomplete ({})", status.as_str()),
        )),
        TurnOutcome::Replied { reply_text, .. } => {
            let streamed = sink.take_text();
            let rendered = if streamed.is_empty() {
                reply_text
            } else {
                streamed
            };
            Ok(rendered)
        }
        TurnOutcome::RepliedSafeError { .. } => {
            Err(CliError::ChatTurn("safe_error_delivered".into()))
        }
        TurnOutcome::SafeErrorDeliveryFailed { .. } => {
            Err(CliError::ChatTurn("safe_error_delivery_failed".into()))
        }
        TurnOutcome::SafeErrorDeliveryIncomplete { status, .. } => Err(CliError::ChatTurn(
            format!("safe_error_delivery_incomplete ({})", status.as_str()),
        )),
        TurnOutcome::Cancelled => Err(CliError::ChatTurn("cancelled".into())),
        TurnOutcome::Duplicate => Err(CliError::ChatTurn("duplicate".into())),
        TurnOutcome::Suppressed(_) => Err(CliError::ChatTurn("suppressed".into())),
        TurnOutcome::DroppedBackpressure => Err(CliError::ChatTurn("backpressure".into())),
    }
}

fn render_chat_turn(
    result: Result<String, CliError>,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let reply = result?;
    if reply.trim().is_empty() {
        return Err(CliError::ChatTurn("empty_reply".into()));
    }
    writeln!(out, "{reply}")?;
    out.flush()?;
    Ok(())
}

fn render_interactive_turn(
    result: Result<String, CliError>,
    out: &mut impl Write,
) -> Result<(), CliError> {
    match render_chat_turn(result, out) {
        Err(error @ CliError::ChatTurn(_)) => {
            writeln!(std::io::stderr().lock(), "{error}")?;
            Ok(())
        }
        other => other,
    }
}

async fn run_interactive_chat_loop(
    engine: &EngineRuntime,
    local: &LocalChannel,
    session: &str,
    model_alias: Option<&str>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = input.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "/exit" | "/quit") {
            break;
        }
        let result = execute_single_chat_turn(
            engine,
            local,
            session,
            trimmed,
            model_alias.map(str::to_owned),
        )
        .await;
        render_interactive_turn(result, out)?;
    }
    Ok(())
}

async fn run_secrets(
    action: SecretsCommand,
    env: &EnvOverrides,
    input: &mut impl BufRead,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    match action {
        SecretsCommand::Set {
            name,
            value,
            config,
        } => {
            let raw_value = if let Some(v) = value {
                v
            } else {
                let mut buf = String::new();
                let _ = input.read_line(&mut buf)?;
                buf.trim_end_matches(&['\r', '\n'][..]).to_owned()
            };
            if raw_value.is_empty() {
                return Err(CliError::InvalidInput(
                    "secret value must not be empty".to_owned(),
                ));
            }
            let resolved = config_path::resolve_config_path(config);
            let loaded = load_config_file(resolved.as_deref(), env, PortPolicy::AllowEphemeral)?;
            let storage = SolenStorage::open_with_options(
                &loaded.storage,
                Arc::new(SystemClock),
                storage_options,
            )
            .await?;
            let now_unix = storage
                .clock()
                .now_unlocked(WaitBound::NoLock)
                .map_err(StorageError::from)?
                .timestamp();
            let secret = SecretValue::new(raw_value);
            let put_res = storage.put(&name, &secret, now_unix).await;
            let close_res = storage.checkpoint_and_close().await;
            put_res?;
            close_res?;
            writeln!(out, "secret stored: {name}")?;
            Ok(())
        }
        SecretsCommand::List { config } => {
            let resolved = config_path::resolve_config_path(config);
            let loaded = load_config_file(resolved.as_deref(), env, PortPolicy::AllowEphemeral)?;
            let storage = SolenStorage::open_with_options(
                &loaded.storage,
                Arc::new(SystemClock),
                storage_options,
            )
            .await?;
            let names_res = storage.list_names().await;
            let close_res = storage.checkpoint_and_close().await;
            let names = names_res?;
            close_res?;
            for name in names {
                writeln!(out, "{name}")?;
            }
            Ok(())
        }
        SecretsCommand::Delete { name, config } => {
            let resolved = config_path::resolve_config_path(config);
            let loaded = load_config_file(resolved.as_deref(), env, PortPolicy::AllowEphemeral)?;
            let storage = SolenStorage::open_with_options(
                &loaded.storage,
                Arc::new(SystemClock),
                storage_options,
            )
            .await?;
            let del_res = storage.delete(&name).await;
            let close_res = storage.checkpoint_and_close().await;
            del_res?;
            close_res?;
            writeln!(out, "secret deleted: {name}")?;
            Ok(())
        }
    }
}

async fn run_backup(
    config_path: Option<&Path>,
    output: &Path,
    env: &EnvOverrides,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let loaded = load_config_file(config_path, env, PortPolicy::AllowEphemeral)?;
    #[cfg(unix)]
    if let Some(result) = local_transport::try_online_backup(&loaded, output).await {
        let path = result?;
        writeln!(out, "backup ok: {path}")?;
        return Ok(());
    }
    let storage =
        SolenStorage::open_with_options(&loaded.storage, Arc::new(SystemClock), storage_options)
            .await?;
    let backup_res = storage.backup_to(output).await;
    let close_res = storage.checkpoint_and_close().await;
    let path = backup_res?;
    close_res?;
    writeln!(out, "backup ok: {}", path.display())?;
    Ok(())
}

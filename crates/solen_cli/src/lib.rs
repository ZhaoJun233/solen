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

mod status;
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
use solen_core::config::{ConfigError, EnvOverrides, PortPolicy};
use solen_core::error::SolenError;
use solen_core::migration::{
    ArchivedPolicy, LegacyMigrationSpec, MigrationMode, UnreadableSecretPolicy,
};
use solen_core::ports::{
    AccessRuleRepo, ChannelOutboundPort, ConversationRepo, DedupRepo, LlmProviderPort,
    LlmStreamEvent, LlmStreamSink, MemoryRepo, SecretStore, SecretValue,
};
use solen_engine::{
    EnginePorts, EngineRuntime, IngressGuard, IngressGuardConfig, ReplyPacingDefaults, TurnOutcome,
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
        #[arg(long)]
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
            let loaded = load_config_file(config.as_deref(), env, PortPolicy::RequireExplicitPort)?;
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
        } => {
            run_chat(
                config.as_deref(),
                env,
                &session,
                model,
                message,
                input,
                out,
                storage_options,
            )
            .await
        }
        Command::Secrets { action } => run_secrets(action, env, input, out, storage_options).await,
        Command::Backup { output, config } => {
            run_backup(config.as_deref(), &output, env, out, storage_options).await
        }
        Command::Status(args) => {
            let summary = args.request(env).await?;
            writeln!(out, "{summary}")?;
            Ok(())
        }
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
    input: &mut impl BufRead,
    out: &mut impl Write,
    storage_options: StorageOpenOptions,
) -> Result<(), CliError> {
    let loaded = load_config_file(config_path, env, PortPolicy::AllowEphemeral)?;
    let time_source: Arc<dyn TimeSource> = Arc::new(SystemClock);
    let storage =
        SolenStorage::open_with_options(&loaded.storage, Arc::clone(&time_source), storage_options)
            .await?;
    let storage_arc = Arc::new(storage.clone());

    let providers = Arc::new(ProviderRouter::from_config(
        &loaded.providers,
        &loaded.models,
        Some(Arc::clone(&storage_arc) as Arc<dyn SecretStore>),
        Arc::clone(&time_source),
    )?);
    let local_channel = LocalChannel::new();
    let guard = Arc::new(IngressGuard::new(
        IngressGuardConfig {
            max_inflight_turns: loaded.engine.max_inflight_turns,
            rate_limit_burst: loaded.engine.rate_limit_burst,
            rate_limit_refill_per_sec: loaded.engine.rate_limit_refill_per_sec,
            ..IngressGuardConfig::default()
        },
        Arc::clone(&storage_arc) as Arc<dyn AccessRuleRepo>,
        Arc::clone(&storage_arc) as Arc<dyn DedupRepo>,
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
        tools: None,
        time_source,
    });
    let engine = EngineRuntime::with_ports(
        loaded.engine.clone(),
        ReplyPacingDefaults::default(),
        guard,
        ports,
    );

    let turn_res = if let Some(msg) = single_message {
        execute_single_chat_turn(&engine, &local_channel, session, &msg, model_alias, out).await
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
    out: &mut impl Write,
) -> Result<(), CliError> {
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
        .await?;
    match outcome {
        TurnOutcome::Replied { reply_text, .. } => {
            let streamed = sink.take_text();
            let rendered = if streamed.is_empty() {
                reply_text
            } else {
                streamed
            };
            writeln!(out, "{rendered}")?;
        }
        TurnOutcome::RepliedSafeError { safe_message, .. } => {
            writeln!(out, "{safe_message}")?;
        }
        TurnOutcome::SafeErrorDeliveryFailed { trace_id } => {
            writeln!(out, "[error delivery failed] [trace: {trace_id}]")?;
        }
        TurnOutcome::Cancelled => {
            writeln!(out, "[cancelled]")?;
        }
        TurnOutcome::Duplicate | TurnOutcome::Suppressed(_) | TurnOutcome::DroppedBackpressure => {}
    }
    out.flush()?;
    Ok(())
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
        execute_single_chat_turn(
            engine,
            local,
            session,
            trimmed,
            model_alias.map(str::to_owned),
            out,
        )
        .await?;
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
            let loaded = load_config_file(config.as_deref(), env, PortPolicy::AllowEphemeral)?;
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
            let loaded = load_config_file(config.as_deref(), env, PortPolicy::AllowEphemeral)?;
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
            let loaded = load_config_file(config.as_deref(), env, PortPolicy::AllowEphemeral)?;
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::PathBuf;

    use aster_forge_crypto::MasterKey;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::response::Response;
    use axum::routing::post;
    use axum::{Json, Router};
    use clap::Parser;
    use serde_json::Value;
    use solen_core::config::EnvOverrides;
    use solen_storage::{MasterKeySource, StorageOpenOptions};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    use super::{Cli, CliError, execute, execute_async};

    fn test_storage_options() -> StorageOpenOptions {
        let key = MasterKey::new("solen-cli-test-master-key-10001-abcdef0123456789")
            .expect("valid master key");
        StorageOpenOptions {
            master_key: MasterKeySource::Explicit(key),
            ..StorageOpenOptions::default()
        }
    }

    #[test]
    fn config_check_succeeds_on_defaults_ipv6_and_rejects_bad_env() {
        let cli = Cli::try_parse_from(["solen", "config", "check"]).expect("parse cli");
        let mut buf = Vec::new();
        execute(cli, &EnvOverrides::default(), &mut buf).expect("default config ok");
        let output = String::from_utf8(buf).expect("utf-8 output");
        assert!(output.contains("config ok: bind=127.0.0.1:18245"));
        assert!(output.contains("solen.db"));
        assert!(output.contains("log_level=info"));

        let cli_v6 = Cli::try_parse_from(["solen", "config", "check"]).expect("parse ipv6 cli");
        let v6_env = EnvOverrides {
            bind_host: Some("::1".to_owned()),
            port: Some("19456".to_owned()),
            ..EnvOverrides::default()
        };
        let mut buf_v6 = Vec::new();
        execute(cli_v6, &v6_env, &mut buf_v6).expect("ipv6 config ok");
        let output_v6 = String::from_utf8(buf_v6).expect("utf-8 ipv6 output");
        assert!(
            output_v6.contains("config ok: bind=[::1]:19456"),
            "expected bracketed IPv6 display, got: {output_v6}"
        );

        let cli2 = Cli::try_parse_from(["solen", "config", "check"]).expect("parse cli");
        let bad_env = EnvOverrides {
            port: Some("invalid".to_owned()),
            ..EnvOverrides::default()
        };
        let mut buf2 = Vec::new();
        assert!(matches!(
            execute(cli2, &bad_env, &mut buf2),
            Err(CliError::ConfigLoad(_))
        ));
    }

    #[test]
    fn migrate_command_rejects_missing_and_non_sqlite_sources_in_both_modes() {
        let cli = Cli::try_parse_from([
            "solen",
            "migrate-from-botagent",
            "--source-db",
            "missing-legacy.db",
            "--output-dir",
            "out-dir",
        ])
        .expect("parse migrate cli");
        let mut buf = Vec::new();
        assert!(matches!(
            execute(cli, &EnvOverrides::default(), &mut buf),
            Err(CliError::Migration(_))
        ));

        let existing_file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let out_dir = PathBuf::from("solen-cli-test-out-never-created");
        let cli_ok = Cli::try_parse_from([
            "solen",
            "migrate-from-botagent",
            "--source-db",
            existing_file.to_str().expect("manifest path str"),
            "--output-dir",
            out_dir.to_str().expect("out path str"),
        ])
        .expect("parse valid migrate cli");
        let mut out_buf = Vec::new();
        let res = execute(cli_ok, &EnvOverrides::default(), &mut out_buf);
        assert!(matches!(res, Err(CliError::Migration(_))));
        assert!(out_buf.is_empty());
        assert!(!out_dir.exists());

        let cli_apply = Cli::try_parse_from([
            "solen",
            "migrate-from-botagent",
            "--source-db",
            existing_file.to_str().expect("manifest path str"),
            "--output-dir",
            out_dir.to_str().expect("out path str"),
            "--apply",
        ])
        .expect("parse apply migrate cli");
        let mut apply_buf = Vec::new();
        let apply_res = execute(cli_apply, &EnvOverrides::default(), &mut apply_buf);
        assert!(
            matches!(apply_res, Err(CliError::Migration(_))),
            "--apply must reject invalid sources: {apply_res:?}"
        );
        assert!(apply_buf.is_empty());
        assert!(!out_dir.exists());
    }

    #[tokio::test]
    async fn secrets_set_list_delete_and_backup_cli_commands_work_end_to_end() {
        let tmp = TempDir::new().expect("tempdir");
        let env = EnvOverrides {
            data_dir: Some(tmp.path().to_string_lossy().into_owned()),
            ..EnvOverrides::default()
        };

        let mut empty_in = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let set_cli = Cli::try_parse_from([
            "solen",
            "secrets",
            "set",
            "--name",
            "openai_key",
            "--value",
            "sk-cli-secret-10001",
        ])
        .expect("parse secrets set");
        execute_async(
            set_cli,
            &env,
            &mut empty_in,
            &mut out,
            test_storage_options(),
        )
        .await
        .expect("secrets set");
        let set_out = String::from_utf8(out).expect("utf-8");
        assert!(set_out.contains("secret stored: openai_key"));
        assert!(!set_out.contains("sk-cli-secret-10001"));

        let mut list_out = Vec::new();
        let list_cli = Cli::try_parse_from(["solen", "secrets", "list"]).expect("parse list");
        execute_async(
            list_cli,
            &env,
            &mut empty_in,
            &mut list_out,
            test_storage_options(),
        )
        .await
        .expect("secrets list");
        assert_eq!(
            String::from_utf8(list_out).expect("utf-8").trim(),
            "openai_key"
        );

        let backup_dir = TempDir::new().expect("backup dir");
        let backup_file = backup_dir.path().join("snapshot.db");
        let mut backup_out = Vec::new();
        let backup_cli = Cli::try_parse_from([
            "solen",
            "backup",
            "--output",
            backup_file.to_str().expect("backup str"),
        ])
        .expect("parse backup");
        execute_async(
            backup_cli,
            &env,
            &mut empty_in,
            &mut backup_out,
            test_storage_options(),
        )
        .await
        .expect("backup command");
        assert!(backup_file.is_file());

        let mut del_out = Vec::new();
        let del_cli = Cli::try_parse_from(["solen", "secrets", "delete", "--name", "openai_key"])
            .expect("parse delete");
        execute_async(
            del_cli,
            &env,
            &mut empty_in,
            &mut del_out,
            test_storage_options(),
        )
        .await
        .expect("secrets delete");
        assert!(
            String::from_utf8(del_out)
                .expect("utf-8")
                .contains("secret deleted: openai_key")
        );
    }

    #[tokio::test]
    async fn chat_supports_single_message_pipe_and_interactive_multiturn_modes() {
        let app = Router::new().route(
            "/v1/chat/completions",
            post(|Json(body): Json<Value>| async move {
                let count = body
                    .get("messages")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"content\":\"cli-reply-{count}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(sse))
                    .expect("sse")
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            drop(axum::serve(listener, app).await);
        });

        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("config.toml");
        let data_dir = tmp.path().join("data");
        let cfg_toml = format!(
            "[storage]\ndata_dir = \"{}\"\n\n[[providers]]\nid = \"mock\"\nkind = \"openai_compatible\"\nbase_url = \"http://{addr}/v1\"\ndefault_model = \"mock-1\"\n",
            data_dir.to_string_lossy().replace('\\', "/")
        );
        std::fs::write(&cfg_path, cfg_toml).expect("write config.toml");

        // 1. Single-turn `--message` pipe mode.
        let mut empty_in = Cursor::new(Vec::<u8>::new());
        let mut pipe_out = Vec::new();
        let pipe_cli = Cli::try_parse_from([
            "solen",
            "chat",
            "--config",
            cfg_path.to_str().expect("cfg str"),
            "--session",
            "pipe1",
            "--message",
            "Hello CLI",
        ])
        .expect("parse chat --message");
        execute_async(
            pipe_cli,
            &EnvOverrides::default(),
            &mut empty_in,
            &mut pipe_out,
            test_storage_options(),
        )
        .await
        .expect("pipe chat ok");
        assert_eq!(
            String::from_utf8(pipe_out).expect("utf-8").trim(),
            "cli-reply-2"
        );

        // 2. Interactive mode continuing the same session across 2 lines then `/exit`.
        let mut repl_in = Cursor::new(b"Second turn\n/exit\n".to_vec());
        let mut repl_out = Vec::new();
        let repl_cli = Cli::try_parse_from([
            "solen",
            "chat",
            "--config",
            cfg_path.to_str().expect("cfg str"),
            "--session",
            "pipe1",
        ])
        .expect("parse interactive chat");
        execute_async(
            repl_cli,
            &EnvOverrides::default(),
            &mut repl_in,
            &mut repl_out,
            test_storage_options(),
        )
        .await
        .expect("interactive chat ok");
        // Re-reads Turn 1 from SQLite -> system + 2 history + current = 4 messages!
        assert_eq!(
            String::from_utf8(repl_out).expect("utf-8").trim(),
            "cli-reply-4"
        );

        server.abort();
    }

    #[test]
    fn cli_help_and_version_parse_cleanly() {
        let help = Cli::try_parse_from(["solen", "--help"]);
        assert!(help.is_err());
        if let Err(err) = help {
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        }

        let ver = Cli::try_parse_from(["solen", "--version"]);
        assert!(ver.is_err());
        if let Err(err) = ver {
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        }
    }
}

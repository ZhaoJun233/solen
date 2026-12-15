//! Layer 3 CLI library (`solen`) for configuration validation, runtime diagnostics, and the
//! frozen selective read-only `migrate-from-botagent` command contract (RFC 0002).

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

use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use solen_core::config::{ConfigError, EnvOverrides, PortPolicy};
use solen_core::migration::{CORE_TARGET_TABLES, LegacyMigrationSpec, MigrationMode};
use solen_storage::{
    ConfigLoadError, MigrationPreflightError, StorageLayout, load_config_file,
    preflight_legacy_migration,
};
use thiserror::Error;

/// Solen (`solen`) command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "solen",
    version,
    about = "Solen pure Bot assistant CLI (config validation, headless status, and selective read-only legacy migration)"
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
    /// Inspect runtime daemon status (expanded with `/api/v1/status` client in Phase 4).
    Status {
        /// Base URL of a running `solend` instance.
        #[arg(long, default_value = "http://127.0.0.1:18245")]
        url: String,
    },
    /// Offline selective read-only migration from legacy `BotAgent` (`botagent.db` v20 + `.env`).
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

/// Errors produced by CLI command execution.
#[derive(Debug, Error)]
pub enum CliError {
    /// Configuration file reading, parsing, or validation failed.
    #[error(transparent)]
    ConfigLoad(#[from] ConfigLoadError),
    /// Pure domain configuration validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Legacy migration preflight check failed.
    #[error(transparent)]
    MigrationPreflight(#[from] MigrationPreflightError),
    /// `--apply` write mode is explicitly refused until Phase 4 implements the selective converter.
    #[error(
        "migrate-from-botagent --apply is not yet implemented in Phase 0.5 (planned for Phase 4 selective core-table import); omit --apply for read-only preflight"
    )]
    MigrationApplyNotImplemented,
    /// Output writing failed.
    #[error("failed to write CLI output: {0}")]
    Io(#[from] io::Error),
}

/// Executes a parsed [`Cli`] command, writing all output to `out`.
///
/// # Errors
/// Returns [`CliError`] on invalid configuration, failed migration preflight, or IO errors.
pub fn execute(cli: Cli, env: &EnvOverrides, out: &mut impl Write) -> Result<(), CliError> {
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
        Command::Status { url } => {
            writeln!(
                out,
                "solen status target={url} (Phase 0.5 headless baseline: query GET {url}/healthz; /api/v1/status CLI client lands in Phase 4)"
            )?;
            Ok(())
        }
        Command::MigrateFromBotagent {
            source_db,
            source_env,
            output_dir,
            apply,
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
            preflight_legacy_migration(&spec)?;
            match mode {
                MigrationMode::DryRun => {
                    writeln!(
                        out,
                        "migrate-from-botagent preflight ok (read-only contract verified; mode=DryRun; selective core_tables={}; converter lands in Phase 4)",
                        CORE_TARGET_TABLES.len()
                    )?;
                    Ok(())
                }
                MigrationMode::Apply => Err(CliError::MigrationApplyNotImplemented),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, CliError, execute};
    use clap::Parser;
    use solen_core::config::EnvOverrides;
    use std::path::PathBuf;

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
    fn migrate_command_enforces_readonly_preflight_and_fails_closed_on_apply() {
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
            Err(CliError::MigrationPreflight(_))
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
        assert!(res.is_ok(), "dry-run preflight should succeed: {res:?}");
        let text = String::from_utf8(out_buf).expect("utf-8");
        assert!(text.contains("preflight ok"));
        assert!(text.contains("core_tables=10"));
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
            matches!(apply_res, Err(CliError::MigrationApplyNotImplemented)),
            "--apply must fail closed in Phase 0.5, got: {apply_res:?}"
        );
        assert!(apply_buf.is_empty());
        assert!(!out_dir.exists());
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

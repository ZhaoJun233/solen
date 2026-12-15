//! Binary entrypoint for `solend`.

// Uses `deny` rather than `forbid` solely because `clap::Parser` derive expands
// `#[allow(clippy::restriction)]`; `scripts/check-crate-layers.py` bans all manual suppressions.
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

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

/// Solen (`solend`) headless multi-channel Bot daemon.
#[derive(Debug, Parser)]
#[command(
    name = "solend",
    version,
    about = "Solen headless multi-channel Bot assistant daemon"
)]
struct DaemonArgs {
    /// Optional path to `config.toml` (defaults to built-in loopback defaults + `SOLEN_*` env).
    #[arg(long, env = "SOLEN_CONFIG")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = DaemonArgs::parse();
    match solen_server::run_process(args.config.as_deref()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            drop(writeln!(io::stderr().lock(), "solend failed: {error}"));
            ExitCode::FAILURE
        }
    }
}

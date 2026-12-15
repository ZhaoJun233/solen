//! Binary entrypoint for `solen`.

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unimplemented,
        clippy::todo
    )
)]

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::Parser;
use solen_cli::Cli;
use solen_storage::env_overrides_from_process;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let env = env_overrides_from_process();
    let mut stdout = io::stdout().lock();
    match solen_cli::execute(cli, &env, &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            drop(writeln!(io::stderr().lock(), "solen error: {error}"));
            ExitCode::FAILURE
        }
    }
}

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

use std::io::{self, IsTerminal as _, Write as _};
use std::process::ExitCode;

use clap::Parser;
use solen_cli::Cli;
use solen_storage::{StorageOpenOptions, env_overrides_from_process};

fn main() -> ExitCode {
    let cli = Cli::parse();
    if matches!(&cli.command, solen_cli::Command::Init(args) if args.control_token_stdin)
        && io::stdin().is_terminal()
    {
        drop(writeln!(
            io::stderr().lock(),
            "solen error: --control-token-stdin requires a pipe or redirected file; refusing terminal input"
        ));
        return ExitCode::FAILURE;
    }
    let env = env_overrides_from_process();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            drop(writeln!(
                io::stderr().lock(),
                "solen runtime error: {error}"
            ));
            return ExitCode::FAILURE;
        }
    };
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stdout = io::stdout().lock();
    match rt.block_on(solen_cli::execute_async(
        cli,
        &env,
        &mut stdin_lock,
        &mut stdout,
        StorageOpenOptions::default(),
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error @ solen_cli::CliError::ChatTurn(_)) => {
            drop(writeln!(io::stderr().lock(), "{error}"));
            ExitCode::FAILURE
        }
        Err(error) => {
            drop(writeln!(io::stderr().lock(), "solen error: {error}"));
            ExitCode::FAILURE
        }
    }
}

//! `erk` — the command-line face of erk.

mod cmd;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "erk", version, about = "erk: finds and removes secrets from text")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Event-bus demo: synthetic producers with a live counter report.
    Inspect(cmd::inspect::Args),
    /// Redact FILE (or stdin) and write the redacted text to stdout.
    ///
    /// Exit codes: 0 when nothing was found, 1 when at least one secret was found (the
    /// redacted output is still written), 2 on error (nothing on stdout).
    ///
    /// erk is a best effort, not a guarantee: a secret no detector knows passes through.
    Redact(cmd::redact::Args),
    /// Scan FILE (or stdin) and report each secret found, without printing the text.
    ///
    /// Exit codes: 0 when nothing was found, 1 when at least one secret was found,
    /// 2 on error (nothing on stdout).
    ///
    /// erk is a best effort, not a guarantee: a secret no detector knows is missed.
    Scan(cmd::scan::Args),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Inspect(args) => match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => match rt.block_on(cmd::inspect::run(args)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("erk: {err:?}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("erk: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Redact(args) => ExitCode::from(cmd::redact::run(args)),
        Command::Scan(args) => ExitCode::from(cmd::scan::run(args)),
    }
}

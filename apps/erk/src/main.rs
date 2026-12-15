//! `erk` — the command-line face of erk.

mod cmd;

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
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        match cli.command {
            Command::Inspect(a) => cmd::inspect::run(a).await,
        }
    })
}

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
    /// Mark a string as harmless once, so it is not flagged again; list and remove such marks.
    ///
    /// Only a `high-entropy` finding can be marked: a string that looks random, with nothing else
    /// that says it is a secret. The string is kept as a keyed hash, never in clear, and is
    /// recognized only whole.
    ///
    /// Exit codes: 0 on success, 1 when `remove` names an absent label, 2 on error (message on
    /// stderr, nothing on stdout).
    ///
    /// erk takes your word for it: mark a real secret and erk lets it through.
    Harmless(cmd::harmless::Args),
    /// Filter a Claude Code hook's JSON input from stdin: block or redact secrets.
    ///
    /// Reads one JSON object with a string `hook_event_name` and scans every string value and
    /// object key. With no finding it prints nothing and exits 0. With a finding it prints one
    /// valid JSON decision for the event and never the secret: block by default, or with
    /// `--redact` return redacted `updatedInput` (`PreToolUse`) or `updatedToolOutput`
    /// (`PostToolUse`) where Claude Code supports rewriting; other events block or warn with a
    /// `systemMessage`. Also matches enrolled known secrets and leaves out strings marked as
    /// harmless, each from its store in `--state-dir` when that exists, and fails closed (exit 2)
    /// if a store's key is missing or either store is malformed.
    ///
    /// Exit codes: 0 for any valid hook input (including a block decision), 2 on error (message on
    /// stderr, nothing on stdout).
    ///
    /// erk is a best effort, not a guarantee: a secret no detector knows passes through unseen.
    Hook(cmd::hook::Args),
    /// Event-bus demo: synthetic producers with a live counter report.
    Inspect(cmd::inspect::Args),
    /// Enroll, list and remove your own known secrets, by keyed hashes only.
    ///
    /// Values come from environment variables or a dotenv-style file and are never printed or
    /// stored in clear. Labels are clear text: do not put a secret in a label.
    ///
    /// Exit codes: 0 on success, 1 when `remove` names an absent label, 2 on error (message on
    /// stderr, nothing on stdout).
    ///
    /// erk is a best effort, not a guarantee: a transformed or unenrolled secret is missed.
    Known(cmd::known::Args),
    /// Redact FILE (or stdin) and write the redacted text to stdout.
    ///
    /// With `--transcript`, FILE is JSON Lines (a Claude Code transcript): each line is scanned as
    /// JSON (string values and object keys, and JSON a string holds, up to 24 levels below it; a
    /// string escaped deeper fails closed), clean lines are written back byte-for-byte, hit lines
    /// are re-serialized as compact valid JSON, and the hit report (line and field path, never the
    /// secret) goes to stderr; `--json` prints the summary instead. With `--diff`, a unified diff's
    /// hunk content lines are scanned while headers, paths, prefixes and line endings stay intact,
    /// so the output still applies as a diff; with `--log`, each log line is scanned independently
    /// and line endings are preserved, including for very long lines. A malformed diff fails
    /// closed (exit 2, nothing on stdout). `--json` prints the summary instead of the redacted
    /// text.
    ///
    /// Also matches enrolled known secrets and leaves out strings marked as harmless, each from
    /// its store in the state directory (`--state-dir`) when that exists; fails closed (exit 2) if
    /// a store's key is missing or either store is malformed.
    ///
    /// Exit codes: 0 when nothing was found, 1 when at least one secret was found (the
    /// redacted output is still written), 2 on error (nothing on stdout).
    ///
    /// erk is a best effort, not a guarantee: a secret no detector knows passes through.
    Redact(cmd::redact::Args),
    /// Scan FILE (or stdin) and report each secret found, without printing the text.
    ///
    /// With `--transcript`, FILE is JSON Lines (a Claude Code transcript): each line is scanned as
    /// JSON (string values and object keys, and JSON a string holds, up to 24 levels below it; a
    /// string escaped deeper fails closed) and each hit is reported by line and field path;
    /// `--json` prints the summary with `line` and `field`. With `--diff`, a unified diff is
    /// parsed and hits are reported by file path, line and column (the new side for context and
    /// added lines, the old side for deleted lines); with `--log`, each line is scanned
    /// independently and reported by line and column. `--json` prints the summary with `path`,
    /// `line` and `column`. A malformed diff fails closed (exit 2, nothing on stdout, path and
    /// line only on stderr).
    ///
    /// Also matches enrolled known secrets and leaves out strings marked as harmless, each from
    /// its store in the state directory (`--state-dir`) when that exists; fails closed (exit 2) if
    /// a store's key is missing or either store is malformed.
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
        Command::Harmless(args) => ExitCode::from(cmd::harmless::run(args)),
        Command::Hook(args) => ExitCode::from(cmd::hook::run(args)),
        Command::Known(args) => ExitCode::from(cmd::known::run(args)),
        Command::Redact(args) => ExitCode::from(cmd::redact::run(args)),
        Command::Scan(args) => ExitCode::from(cmd::scan::run(args)),
    }
}

//! `erk hook`: filter a Claude Code hook's JSON input before Claude acts on it.
//!
//! Reads one JSON object from stdin with a string `hook_event_name`, scans every string value and
//! object key with the same scanner as `scan`/`redact` (built-in detectors plus any enrolled known
//! secrets from `--state-dir`), and keeps the JSON valid. The pure JSON filter and decision table
//! live in `erk_scan::hook`; this module handles CLI arguments, the input and known-secret store
//! I/O, and stdout.
//!
//! Block-by-default: with no finding nothing is printed and the exit code is 0. With a finding it
//! prints one JSON decision and never the secret, only the finding count and kinds. Unknown event
//! names use the same safe block. `erk` is a best effort, not a guarantee: a secret no detector
//! knows passes through unseen.
//!
//! Exit codes: `0` for any valid hook input, including a block decision, and `2` on error
//! (invalid input or a known-secret store whose key is missing or that is malformed) with a safe
//! message on stderr and nothing on stdout.

#![deny(clippy::arithmetic_side_effects)]

use std::path::PathBuf;

use erk_scan::hook::HookInput;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Directory holding the known secrets (`known.json`), the strings marked as harmless
    /// (`harmless.json`) and their key (`key`).
    ///
    /// Defaults to `$XDG_DATA_HOME/erk`, else `$HOME/.local/share/erk` on Unix or
    /// `%APPDATA%\erk` on Windows. Either file may be missing; one that is there without the key, or
    /// is malformed, is an error (exit 2), so neither list is ever silently skipped.
    #[arg(long, value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,
    /// Return redacted content where Claude Code can rewrite it in flight (`updatedInput` for
    /// `PreToolUse`, `updatedToolOutput` for `PostToolUse`); block or warn elsewhere.
    #[arg(long)]
    pub(crate) redact: bool,
}

/// Runs the hook filter: `0` for any valid hook input, `2` on error (nothing on stdout).
pub(crate) fn run(args: Args) -> u8 {
    match run_inner(&args) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

fn run_inner(args: &Args) -> Result<(), String> {
    let state_dir = super::known::resolve_optional_state_dir(args.state_dir.as_deref())?;
    let (_, input) = super::io::read_input(None)?;
    let hook = HookInput::parse(&input).map_err(|err| err.to_string())?;
    let scanner = super::io::scanner(state_dir.as_deref())?;
    let out = hook.process(&scanner, args.redact).map_err(|err| err.to_string())?;
    if let Some(bytes) = out {
        super::io::write_stdout(&bytes)?;
    }
    Ok(())
}

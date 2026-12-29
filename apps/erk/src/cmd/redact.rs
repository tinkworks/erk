//! `erk redact`: write the input back with each secret replaced by its placeholder.

use std::path::PathBuf;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// File to redact, or `-` for stdin. Omit to read stdin.
    #[arg(value_name = "FILE")]
    pub(crate) file: Option<PathBuf>,
    /// Print a JSON summary instead of the redacted text.
    #[arg(long)]
    pub(crate) json: bool,
    /// Redact JSON Lines (a Claude Code transcript) line by line and field by field.
    ///
    /// Every string value and object key is scanned; clean lines and blank lines are written back
    /// byte-for-byte, and a line with a hit is re-serialized as compact valid JSON. The hit report
    /// goes to stderr so stdout stays a usable transcript; with `--json` only the summary goes to
    /// stdout and nothing to stderr. Invalid JSON or UTF-8 exits 2 naming only the input path and
    /// line, with nothing on stdout.
    #[arg(long, conflicts_with_all = ["diff", "log"])]
    pub(crate) transcript: bool,
    /// Redact a unified diff, scanning only hunk content lines and preserving the diff structure.
    ///
    /// Headers, paths, prefixes and line endings stay byte-identical, so the redacted diff still
    /// applies; lines without hits are unchanged. Hunk line counts are checked, and a malformed
    /// diff exits 2 naming only the input path and line, with nothing on stdout. With `--json`,
    /// only the summary is written to stdout.
    #[arg(long, conflicts_with_all = ["log", "transcript"])]
    pub(crate) diff: bool,
    /// Redact each log line independently, preserving line endings and very long lines.
    ///
    /// The redacted bytes are written to stdout; with `--json`, only the summary is written and
    /// findings carry `path: null`.
    #[arg(long, conflicts_with_all = ["diff", "transcript"])]
    pub(crate) log: bool,
    /// Directory holding the known secrets (`known.json`), the strings marked as harmless
    /// (`harmless.json`) and their key (`key`).
    ///
    /// Defaults to `$XDG_DATA_HOME/erk`, else `$HOME/.local/share/erk` on Unix or
    /// `%APPDATA%\erk` on Windows. Either file may be missing; one that is there without the key, or
    /// is malformed, is an error (exit 2), so neither list is ever silently skipped.
    #[arg(long, value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,
}

/// Runs the redaction: `0` nothing found, `1` at least one secret (the redacted output is
/// still written), `2` error (nothing on stdout; the input is never emitted unscanned).
pub(crate) fn run(args: Args) -> u8 {
    match run_inner(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

fn run_inner(args: &Args) -> Result<u8, String> {
    let state_dir = super::known::resolve_optional_state_dir(args.state_dir.as_deref())?;
    if args.transcript {
        let outcome = super::transcript::process(args.file.as_deref(), state_dir.as_deref())?;
        let code = u8::from(!outcome.hits.is_empty());
        if args.json {
            let mut out =
                super::transcript::json_summary(outcome.source.as_deref(), &outcome.hits, &super::io::scanner(state_dir.as_deref())?);
            out.push('\n');
            super::io::write_stdout(out.as_bytes())?;
        } else {
            super::io::write_stdout(&outcome.redacted)?;
            if !outcome.hits.is_empty() {
                let report = super::transcript::plain_report(outcome.source.as_deref(), &outcome.hits);
                super::io::write_stderr(report.as_bytes())?;
            }
        }
        return Ok(code);
    }
    if args.log || args.diff {
        let mode = if args.log { super::structured::Mode::Log } else { super::structured::Mode::Diff };
        let outcome = super::structured::process(mode, args.file.as_deref(), state_dir.as_deref())?;
        let code = u8::from(!outcome.hits.is_empty());
        if args.json {
            let mut out =
                super::structured::json_summary(outcome.source.as_deref(), &outcome.hits, &super::io::scanner(state_dir.as_deref())?);
            out.push('\n');
            super::io::write_stdout(out.as_bytes())?;
        } else {
            super::io::write_stdout(&outcome.redacted)?;
        }
        return Ok(code);
    }
    let (source, input) = super::io::read_input(args.file.as_deref())?;
    let scan = super::io::scan(&input, state_dir.as_deref())?;
    if args.json {
        let mut out = super::io::json_summary(source.as_deref(), &scan.report, &super::io::scanner(state_dir.as_deref())?);
        out.push('\n');
        super::io::write_stdout(out.as_bytes())?;
    } else {
        super::io::write_stdout(&scan.redacted)?;
    }
    Ok(super::io::exit_code(&scan.report))
}

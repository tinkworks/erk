//! `erk scan`: report where secrets are, without printing the text.

use std::path::PathBuf;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// File to scan, or `-` for stdin. Omit to read stdin.
    #[arg(value_name = "FILE")]
    pub(crate) file: Option<PathBuf>,
    /// Print a JSON summary instead of one line per finding.
    #[arg(long)]
    pub(crate) json: bool,
    /// Scan JSON Lines (a Claude Code transcript) line by line and field by field.
    ///
    /// Each non-blank line must be one valid JSON value; every string value and object key is
    /// scanned and each hit is reported by line and field path (for example
    /// `message.content[0].text`). All lines are parsed and scanned before anything is written, and
    /// an invalid line exits 2 naming only the input path and line. With `--json`, findings carry
    /// `line` and `field` instead of `start` and `end`.
    #[arg(long, conflicts_with_all = ["diff", "log"])]
    pub(crate) transcript: bool,
    /// Scan each line of a unified diff, reporting file path, line and byte column.
    ///
    /// Only hunk content lines (after the ` `, `+` or `-` prefix) are scanned; headers, paths,
    /// prefixes and line endings are preserved. Context and added lines report the new-side line,
    /// deleted lines the old-side line. Hunk line counts are checked, and a malformed diff exits 2
    /// naming only the input path and line, with nothing on stdout. With `--json`, findings carry
    /// `path`, `line` and `column`.
    #[arg(long, conflicts_with_all = ["log", "transcript"])]
    pub(crate) diff: bool,
    /// Scan each log line independently, reporting line and byte column; preserves line endings.
    ///
    /// Long lines are scanned on their own, so they are not truncated and stay linear. With
    /// `--json`, findings carry `path: null`, `line` and `column`.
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

/// Runs the scan: `0` nothing found, `1` at least one secret, `2` error (nothing on stdout).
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
        if args.json {
            let mut out =
                super::transcript::json_summary(outcome.source.as_deref(), &outcome.hits, &super::io::scanner(state_dir.as_deref())?);
            out.push('\n');
            super::io::write_stdout(out.as_bytes())?;
        } else if !outcome.hits.is_empty() {
            let report = super::transcript::plain_report(outcome.source.as_deref(), &outcome.hits);
            super::io::write_stdout(report.as_bytes())?;
        }
        return Ok(u8::from(!outcome.hits.is_empty()));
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
        } else if !outcome.hits.is_empty() {
            let report = super::structured::plain_report(outcome.source.as_deref(), &outcome.hits);
            super::io::write_stdout(report.as_bytes())?;
        }
        return Ok(code);
    }
    let (source, input) = super::io::read_input(args.file.as_deref())?;
    let scan = super::io::scan(&input, state_dir.as_deref())?;
    if args.json {
        let mut out = super::io::json_summary(source.as_deref(), &scan.report, &super::io::scanner(state_dir.as_deref())?);
        out.push('\n');
        super::io::write_stdout(out.as_bytes())?;
    } else if !scan.report.is_empty() {
        super::io::write_stdout(plain_report(source.as_deref(), &input, &scan.report).as_bytes())?;
    }
    Ok(super::io::exit_code(&scan.report))
}

/// Plain report lines, one per finding: `source:line:col kind placeholder`, plus ` label <label>` for
/// a known hit. The source is `-` for stdin. Never a secret.
fn plain_report(source: Option<&str>, input: &[u8], report: &erk_scan::Report) -> String {
    let source_label = source.unwrap_or("-");
    let mut out = String::new();
    let mut lines = super::io::Lines::new(input);
    for finding in report.findings() {
        let (line, col) = lines.line_col(finding.range().start);
        out.push_str(&format!("{source_label}:{line}:{col} {} {}", finding.kind(), finding.placeholder()));
        if let Some(label) = finding.label() {
            out.push_str(" label ");
            out.push_str(label);
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::work;
    use super::plain_report;

    /// A line number read from the start of the text for each finding makes the bytes read grow with
    /// the square of the findings; one that is not read through `Lines` at all counts none.
    #[test]
    fn issue_117_the_report_reads_the_text_once_whatever_the_number_of_findings() {
        for (findings, ending) in [(1, "\n"), (50, "\n"), (800, "\n"), (800, " ")] {
            let text: String = (0..findings).map(|i| format!("token ghp_{i:0>18}{}{ending}", "aB3".repeat(6))).collect();
            let report = erk_scan::Scanner::default().scan(text.as_bytes()).expect("scan").report;
            assert_eq!(report.findings().len(), findings);
            let (out, read) = work::of(|| plain_report(None, text.as_bytes(), &report));
            assert_eq!(out.lines().count(), findings);
            assert_eq!(read, report.findings().last().expect("a finding").range().start);
        }
    }
}

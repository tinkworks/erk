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
    /// Directory holding the known-secret store (`known.json`) and its key (`key`).
    ///
    /// Defaults to `$XDG_DATA_HOME/erk`, else `$HOME/.local/share/erk` on Unix or
    /// `%APPDATA%\erk` on Windows. A missing store is fine; a store whose key is missing is an
    /// error (exit 2), so known secrets are never silently skipped.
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
    let (source, input) = super::io::read_input(args.file.as_deref())?;
    let scan = super::io::scan(&input, state_dir.as_deref())?;
    if args.json {
        let mut out = super::io::json_summary(source.as_deref(), &scan.report);
        out.push('\n');
        super::io::write_stdout(out.as_bytes())?;
    } else if !scan.report.is_empty() {
        let source_label = source.as_deref().unwrap_or("-");
        let mut out = String::new();
        for finding in scan.report.findings() {
            let (line, col) = super::io::line_col(&input, finding.range().start);
            out.push_str(&format!("{source_label}:{line}:{col} {} {}", finding.kind(), finding.placeholder()));
            if let Some(label) = finding.label() {
                out.push_str(" label ");
                out.push_str(label);
            }
            out.push('\n');
        }
        super::io::write_stdout(out.as_bytes())?;
    }
    Ok(super::io::exit_code(&scan.report))
}

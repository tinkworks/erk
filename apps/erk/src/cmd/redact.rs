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
    let (source, input) = super::io::read_input(args.file.as_deref())?;
    let scan = super::io::scan(&input)?;
    if args.json {
        let mut out = super::io::json_summary(source.as_deref(), &scan.report);
        out.push('\n');
        super::io::write_stdout(out.as_bytes())?;
    } else {
        super::io::write_stdout(&scan.redacted)?;
    }
    Ok(super::io::exit_code(&scan.report))
}

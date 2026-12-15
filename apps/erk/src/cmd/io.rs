//! Shared input, output and reporting for `scan` and `redact`.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::Path;

use erk_scan::{Limits, Report, Scan, Scanner};

/// Reads the whole input, bounded one byte past the scanner's limit so an oversized input
/// fails in the scanner (exit 2) instead of being read without bound. `-` or no file is stdin.
///
/// Returns the source label (`None` for stdin) and the bytes. On error the message names the
/// path, never the input.
pub(crate) fn read_input(file: Option<&Path>) -> Result<(Option<String>, Vec<u8>), String> {
    let limit = u64::try_from(Limits::default().max_input_bytes).unwrap_or(u64::MAX).saturating_add(1);
    if file.is_none_or(|f| f == Path::new("-")) {
        let mut bytes = Vec::new();
        std::io::stdin().lock().take(limit).read_to_end(&mut bytes).map_err(|e| format!("erk: stdin: {e}"))?;
        return Ok((None, bytes));
    }
    let path = file.expect("a file that is not stdin");
    let mut bytes = Vec::new();
    std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut bytes)).map_err(|e| format!("erk: {}: {e}", path.display()))?;
    Ok((Some(path.to_string_lossy().into_owned()), bytes))
}

/// Scans `input` with the built-in detectors. A scan error names no byte of the input.
pub(crate) fn scan(input: &[u8]) -> Result<Scan, String> {
    Scanner::default().scan(input).map_err(|e| format!("erk: {e}"))
}

/// `0` when nothing was found, `1` when at least one secret was found.
pub(crate) fn exit_code(report: &Report) -> u8 {
    u8::from(!report.is_empty())
}

/// Writes `bytes` to stdout.
pub(crate) fn write_stdout(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(bytes).and_then(|()| stdout.flush()).map_err(|e| format!("erk: stdout: {e}"))
}

/// The fixed-shape JSON summary both commands print with `--json`:
/// `{"source":...,"findings":[{"kind":...,"placeholder":...,"start":...,"end":...}],"count":N}`
/// with byte offsets from each finding. `source` is `null` for stdin. No secret can appear:
/// a kind and a placeholder are made only by the scanner, and the source is escaped.
pub(crate) fn json_summary(source: Option<&str>, report: &Report) -> String {
    let mut out = String::from("{\"source\":");
    match source {
        Some(source) => {
            out.push('"');
            escape_json(&mut out, source);
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"findings\":[");
    for (i, finding) in report.findings().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let range = finding.range();
        out.push_str("{\"kind\":\"");
        escape_json(&mut out, &finding.kind().to_string());
        out.push_str("\",\"placeholder\":\"");
        escape_json(&mut out, finding.placeholder().as_str());
        let _ = write!(out, "\",\"start\":{},\"end\":{}}}", range.start, range.end);
    }
    let _ = write!(out, "],\"count\":{}}}", report.findings().len());
    out
}

fn escape_json(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
}

/// The 1-based line and byte column of byte offset `start` in `input`.
pub(crate) fn line_col(input: &[u8], start: usize) -> (usize, usize) {
    let before = input.get(..start).unwrap_or_default();
    let (mut line, mut last_newline) = (1usize, None);
    for (i, &b) in before.iter().enumerate() {
        if b == b'\n' {
            line = line.saturating_add(1);
            last_newline = Some(i);
        }
    }
    let col = match last_newline {
        Some(newline) => start.saturating_sub(newline),
        None => start.saturating_add(1),
    };
    (line, col)
}

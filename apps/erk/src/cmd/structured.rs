//! `--log` and `--diff` support for `scan` and `redact`: line-oriented logs and unified diffs.
//!
//! Both inputs are processed line by line on bytes: lines split on `\n` with their endings kept
//! (`\r\n` and a missing final newline are preserved), and each line's content is scanned by the
//! run's scanner separately. Redaction never adds or removes a newline, so line counts stay the
//! same, and a very long line is scanned on its own in linear time instead of limiting or
//! truncating the rest of the input.
//!
//! The lines of a private key are found in the whole input first ([`KeyLines`]), as a line alone does
//! not show that it is in one.
//!
//! With `--log`, every physical line is scanned independently and reported by 1-based line and
//! byte column. With `--diff`, a unified diff is parsed (file headers, hunk headers and content
//! lines), only the content after a hunk line's one-byte prefix (` `, `+`, `-`) is scanned, and
//! every header, path, prefix and line ending is preserved byte-for-byte so a redacted diff still
//! applies. Hunk line counts are checked against their headers, content on a `/dev/null` side is
//! an error, and a malformed diff fails closed with the input path and physical line only, never
//! the line's content or a secret. All lines are parsed and scanned before any output is written.
//!
//! Each hit is reported with the source, file path (diff lines only), 1-based line and byte column,
//! kind and placeholder; a known-secret hit also prints its label. Never a secret. `[erk:unscanned]`
//! stands for a file path that is too long ([`super::place::MAX_PATH`]).
//!
//! erk is a best effort, not a guarantee: a secret no detector knows passes through unseen.

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use erk_scan::{DocFinding, Field, Kind, Position, ReportDoc, ScanError, Scanner, private_key_lines};

use super::io::{read_input, scanner};
use super::place::{FilePath, Place};

/// Which line-oriented input format to process.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Mode {
    Log,
    Diff,
}

/// One structured-input hit: where it was and what the scanner reported, never the secret.
pub(crate) struct Hit {
    path: Option<Place>,
    line: usize,
    column: usize,
    kind: Kind,
    placeholder: String,
    label: Option<String>,
}

/// The whole input processed before anything is written: the redacted bytes (exactly the input when
/// clean), its hits in input order, and the source label (`None` for stdin).
pub(crate) struct Outcome {
    pub(crate) redacted: Vec<u8>,
    pub(crate) hits: Vec<Hit>,
    pub(crate) source: Option<String>,
}

/// Processes `file` (or stdin) as `mode`, returning the redacted bytes and hits. Fails closed on any
/// read, store, parse, limit or scan error, before any output.
pub(crate) fn process(mode: Mode, file: Option<&Path>, state_dir: Option<&Path>) -> Result<Outcome, String> {
    match mode {
        Mode::Log => process_log(file, state_dir),
        Mode::Diff => process_diff(file, state_dir),
    }
}

fn prepare(file: Option<&Path>, state_dir: Option<&Path>) -> Result<(Option<String>, Vec<u8>, Scanner), String> {
    let (source, input) = read_input(file)?;
    let scanner = scanner(state_dir)?;
    let limit = scanner.limits().max_input_bytes;
    if input.len() > limit {
        let source_label = source.as_deref().unwrap_or("-");
        return Err(format!("erk: {source_label}: input is {} bytes, over the scan limit of {limit} bytes", input.len()));
    }
    Ok((source, input, scanner))
}

/// Splits a line chunk into its content and its original terminator (`\n`, `\r\n` or empty for a
/// final line without a newline).
fn split_ending(chunk: &[u8]) -> (&[u8], &[u8]) {
    match chunk.strip_suffix(b"\n") {
        Some(without_lf) => match without_lf.strip_suffix(b"\r") {
            Some(without_cr) => (without_cr, &chunk[without_cr.len()..]),
            None => (without_lf, &chunk[without_lf.len()..]),
        },
        None => (chunk, &chunk[chunk.len()..]),
    }
}

/// One finding from scanning a line's content, with its 1-based byte column within that content.
struct LineHit {
    column: usize,
    kind: Kind,
    placeholder: String,
    label: Option<String>,
}

/// The lines of the input's private keys. A line scanned alone does not show that it is in one: its
/// first and last often look too regular for the entropy detector.
struct KeyLines {
    ranges: Vec<Range<usize>>,
    next: usize,
}

impl KeyLines {
    fn of(input: &[u8]) -> Self {
        Self { ranges: private_key_lines(input), next: 0 }
    }

    /// The part of a key in `content`, a range of the input after those asked for before, as a range of
    /// `content`.
    fn within(&mut self, content: Range<usize>) -> Option<Range<usize>> {
        while self.ranges.get(self.next).is_some_and(|key| key.end <= content.start) {
            self.next = self.next.saturating_add(1);
        }
        let key = self.ranges.get(self.next)?;
        let (start, end) = (key.start.max(content.start), key.end.min(content.end));
        (start < end).then(|| start.saturating_sub(content.start)..end.saturating_sub(content.start))
    }
}

fn scan_line(scanner: &Scanner, content: &[u8], key: Option<Range<usize>>) -> Result<(Vec<u8>, Vec<LineHit>), ScanError> {
    let scan = scanner.scan_with_keys(Field::NONE, content, key.as_slice())?;
    let hits = scan
        .report
        .findings()
        .iter()
        .map(|finding| LineHit {
            column: finding.range().start.saturating_add(1),
            kind: finding.kind(),
            placeholder: finding.placeholder().as_str().to_owned(),
            label: finding.label().map(str::to_owned),
        })
        .collect();
    Ok((scan.redacted, hits))
}

fn push_line_hits(
    hits: &mut Vec<Hit>,
    line_hits: Vec<LineHit>,
    max_hits: usize,
    source_label: &str,
    input_line: usize,
    report_line: usize,
    path: Option<FilePath<'_>>,
) -> Result<(), String> {
    if hits.len().saturating_add(line_hits.len()) > max_hits {
        return Err(format!("erk: {source_label}: line {input_line}: detectors reported more than {max_hits} hits, over the scan limit"));
    }
    for hit in line_hits {
        hits.push(Hit {
            // Made for a hit and not for a line: a clean diff with a long path would take time in
            // proportion to its lines times that path (#117).
            path: path.as_ref().map(Place::of),
            line: report_line,
            column: hit.column,
            kind: hit.kind,
            placeholder: hit.placeholder,
            label: hit.label,
        });
    }
    Ok(())
}

fn process_log(file: Option<&Path>, state_dir: Option<&Path>) -> Result<Outcome, String> {
    let (source, input, scanner) = prepare(file, state_dir)?;
    let source_label = source.as_deref().unwrap_or("-");
    let max_hits = scanner.limits().max_hits;
    let mut redacted = Vec::with_capacity(input.len());
    let mut hits = Vec::new();
    let mut keys = KeyLines::of(&input);
    let mut next = 0usize;
    for (line, chunk) in (1usize..).zip(input.split_inclusive(|&b| b == b'\n')) {
        let (content, ending) = split_ending(chunk);
        let start = next;
        next = start.saturating_add(chunk.len());
        let key = keys.within(start..start.saturating_add(content.len()));
        let (redacted_line, line_hits) =
            scan_line(&scanner, content, key).map_err(|err| format!("erk: {source_label}: line {line}: {err}"))?;
        if line_hits.is_empty() {
            redacted.extend_from_slice(chunk);
            continue;
        }
        push_line_hits(&mut hits, line_hits, max_hits, source_label, line, line, None)?;
        redacted.extend_from_slice(&redacted_line);
        redacted.extend_from_slice(ending);
    }
    Ok(Outcome { redacted, hits, source })
}

/// File header state for one file section of a unified diff.
#[derive(Default)]
struct FileCtx {
    old: Option<String>,
    new: Option<String>,
    strip: bool,
    after_headers: bool,
}

impl FileCtx {
    fn start_git(&mut self, old: String, new: String) {
        self.strip = old.starts_with("a/") && new.starts_with("b/");
        self.old = Some(old);
        self.new = Some(new);
        self.after_headers = false;
    }

    fn set_old(&mut self, path: String) {
        if self.after_headers {
            *self = Self::default();
        }
        self.old = Some(path);
        self.update_strip();
    }

    fn set_new(&mut self, path: String) {
        self.new = Some(path);
        self.update_strip();
        self.after_headers = true;
    }

    fn update_strip(&mut self) {
        if !self.strip
            && let (Some(old), Some(new)) = (&self.old, &self.new)
            && old.starts_with("a/")
            && new.starts_with("b/")
        {
            self.strip = true;
        }
    }

    fn old_path(&self) -> Option<&str> {
        self.old.as_deref().map(|raw| if self.strip { raw.strip_prefix("a/").unwrap_or(raw) } else { raw })
    }

    fn new_path(&self) -> Option<&str> {
        self.new.as_deref().map(|raw| if self.strip { raw.strip_prefix("b/").unwrap_or(raw) } else { raw })
    }
}

/// A hunk header: starting line numbers and expected old/new line counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HunkHeader {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
}

/// The active hunk's remaining line counts and next old/new file line numbers.
struct Hunk {
    old_remaining: usize,
    new_remaining: usize,
    old_line: usize,
    new_line: usize,
    had_content: bool,
}

#[derive(Clone, Copy)]
enum ContentKind {
    Context,
    Add,
    Delete,
}

const NO_NEWLINE: &[u8] = b"\\ No newline at end of file";

fn parse_usize(text: &str) -> Option<usize> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value = 0usize;
    for byte in text.bytes() {
        let digit = usize::from(byte.checked_sub(b'0')?);
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

fn parse_range(spec: &str) -> Option<(usize, usize)> {
    match spec.split_once(',') {
        Some((start, count)) => Some((parse_usize(start)?, parse_usize(count)?)),
        None => Some((parse_usize(spec)?, 1)),
    }
}

/// Parses `@@ -old_start[,old_count] +new_start[,new_count] @@`, allowing a trailing section
/// heading after the closing `@@`.
fn parse_hunk_header(text: &str) -> Option<HunkHeader> {
    let rest = text.strip_prefix("@@ -")?;
    let (old_spec, rest) = rest.split_once(' ')?;
    let rest = rest.strip_prefix('+')?;
    let (new_spec, tail) = rest.split_once(' ')?;
    let trailing = tail.strip_prefix("@@")?;
    if !trailing.is_empty() && !trailing.starts_with(' ') {
        return None;
    }
    let (old_start, old_count) = parse_range(old_spec)?;
    let (new_start, new_count) = parse_range(new_spec)?;
    if (old_count > 0 && old_start == 0) || (new_count > 0 && new_start == 0) {
        return None;
    }
    Some(HunkHeader { old_start, old_count, new_start, new_count })
}

/// Parses the old and new paths from the rest of a `diff --git ` line.
fn parse_git_paths(rest: &str) -> Option<(String, String)> {
    if let Some(body) = rest.strip_prefix("a/")
        && let Some(at) = body.find(" b/")
    {
        let old = body.get(..at)?;
        let new = body.get(at..)?.strip_prefix(' ')?;
        return Some((format!("a/{old}"), new.to_owned()));
    }
    let (old, new) = rest.split_once(' ')?;
    if old.is_empty() || new.is_empty() {
        return None;
    }
    Some((old.to_owned(), new.to_owned()))
}

fn is_metadata(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "index ",
        "new file mode ",
        "deleted file mode ",
        "old mode ",
        "new mode ",
        "similarity index ",
        "dissimilarity index ",
        "rename from ",
        "rename to ",
        "copy from ",
        "copy to ",
        "Binary files ",
    ];
    PREFIXES.iter().any(|prefix| text.starts_with(prefix))
}

fn diff_error(source_label: &str, line: usize, reason: &str) -> String {
    format!("erk: {source_label}: line {line}: {reason}")
}

fn utf8_header<'a>(content: &'a [u8], source_label: &str, line: usize) -> Result<&'a str, String> {
    std::str::from_utf8(content).map_err(|_| diff_error(source_label, line, "malformed diff header"))
}

#[expect(clippy::too_many_lines, reason = "one linear pass over the unified-diff grammar")]
fn process_diff(file: Option<&Path>, state_dir: Option<&Path>) -> Result<Outcome, String> {
    let (source, input, scanner) = prepare(file, state_dir)?;
    let source_label = source.as_deref().unwrap_or("-");
    let max_hits = scanner.limits().max_hits;
    let mut redacted = Vec::with_capacity(input.len());
    let mut hits = Vec::new();
    let mut ctx = FileCtx::default();
    let mut hunk: Option<Hunk> = None;
    let mut saw_hunk = false;
    let mut last_line = 0usize;
    // The markers of a hunk's lines may stand before a key's.
    let mut keys = KeyLines::of(&input);
    let mut next = 0usize;

    for (line, chunk) in (1usize..).zip(input.split_inclusive(|&b| b == b'\n')) {
        last_line = line;
        let (content, ending) = split_ending(chunk);
        let start = next;
        next = start.saturating_add(chunk.len());
        let incomplete = hunk.as_ref().is_some_and(|h| h.old_remaining > 0 || h.new_remaining > 0);
        if incomplete {
            let first = content.first().copied();
            if first == Some(b'\\') && content.starts_with(NO_NEWLINE) {
                let marker_ok = hunk.as_ref().is_some_and(|h| h.had_content);
                if !marker_ok {
                    return Err(diff_error(source_label, line, "unexpected no-newline marker"));
                }
                redacted.extend_from_slice(chunk);
                continue;
            }
            let kind = match first {
                Some(b' ') => ContentKind::Context,
                Some(b'+') => ContentKind::Add,
                Some(b'-') => ContentKind::Delete,
                _ => return Err(diff_error(source_label, line, "hunk line count mismatch")),
            };
            let path = match kind {
                ContentKind::Context | ContentKind::Add => ctx.new_path(),
                ContentKind::Delete => ctx.old_path(),
            }
            .ok_or_else(|| diff_error(source_label, line, "hunk without file headers"))?;
            if path == "/dev/null" {
                return Err(diff_error(source_label, line, "content line on /dev/null"));
            }
            let h = hunk.as_mut().ok_or_else(|| diff_error(source_label, line, "hunk line count mismatch"))?;
            let report_line = match kind {
                ContentKind::Context => {
                    if h.old_remaining == 0 || h.new_remaining == 0 {
                        return Err(diff_error(source_label, line, "hunk line count mismatch"));
                    }
                    h.old_remaining =
                        h.old_remaining.checked_sub(1).ok_or_else(|| diff_error(source_label, line, "hunk line count mismatch"))?;
                    h.new_remaining =
                        h.new_remaining.checked_sub(1).ok_or_else(|| diff_error(source_label, line, "hunk line count mismatch"))?;
                    let current = h.new_line;
                    h.old_line = h.old_line.checked_add(1).ok_or_else(|| diff_error(source_label, line, "malformed diff hunk header"))?;
                    h.new_line = h.new_line.checked_add(1).ok_or_else(|| diff_error(source_label, line, "malformed diff hunk header"))?;
                    current
                }
                ContentKind::Add => {
                    if h.new_remaining == 0 {
                        return Err(diff_error(source_label, line, "hunk line count mismatch"));
                    }
                    h.new_remaining =
                        h.new_remaining.checked_sub(1).ok_or_else(|| diff_error(source_label, line, "hunk line count mismatch"))?;
                    let current = h.new_line;
                    h.new_line = h.new_line.checked_add(1).ok_or_else(|| diff_error(source_label, line, "malformed diff hunk header"))?;
                    current
                }
                ContentKind::Delete => {
                    if h.old_remaining == 0 {
                        return Err(diff_error(source_label, line, "hunk line count mismatch"));
                    }
                    h.old_remaining =
                        h.old_remaining.checked_sub(1).ok_or_else(|| diff_error(source_label, line, "hunk line count mismatch"))?;
                    let current = h.old_line;
                    h.old_line = h.old_line.checked_add(1).ok_or_else(|| diff_error(source_label, line, "malformed diff hunk header"))?;
                    current
                }
            };
            h.had_content = true;
            let line_content = content.get(1..).unwrap_or_default();
            let key = keys.within(start.saturating_add(1)..start.saturating_add(content.len()));
            let (redacted_line, line_hits) =
                scan_line(&scanner, line_content, key).map_err(|err| format!("erk: {source_label}: line {line}: {err}"))?;
            if line_hits.is_empty() {
                redacted.extend_from_slice(chunk);
            } else {
                push_line_hits(&mut hits, line_hits, max_hits, source_label, line, report_line, Some(FilePath(path)))?;
                redacted.extend_from_slice(content.get(..1).unwrap_or_default());
                redacted.extend_from_slice(&redacted_line);
                redacted.extend_from_slice(ending);
            }
            continue;
        }

        // A complete hunk's optional trailing no-newline marker passes through.
        if content == NO_NEWLINE {
            if !hunk.as_ref().is_some_and(|h| h.had_content) {
                return Err(diff_error(source_label, line, "unexpected line in diff"));
            }
            redacted.extend_from_slice(chunk);
            continue;
        }
        hunk = None;

        if content.starts_with(b"diff --git ") {
            let text = utf8_header(content, source_label, line)?;
            let rest = text.strip_prefix("diff --git ").ok_or_else(|| diff_error(source_label, line, "malformed diff header"))?;
            let (old, new) = parse_git_paths(rest).ok_or_else(|| diff_error(source_label, line, "malformed diff header"))?;
            ctx.start_git(old, new);
            redacted.extend_from_slice(chunk);
            continue;
        }
        if let Some(rest) = content.strip_prefix(b"--- ") {
            let text = std::str::from_utf8(rest).map_err(|_| diff_error(source_label, line, "malformed diff header"))?;
            if text.is_empty() {
                return Err(diff_error(source_label, line, "malformed diff header"));
            }
            ctx.set_old(text.to_owned());
            redacted.extend_from_slice(chunk);
            continue;
        }
        if let Some(rest) = content.strip_prefix(b"+++ ") {
            if ctx.old.is_none() {
                return Err(diff_error(source_label, line, "malformed diff header"));
            }
            let text = std::str::from_utf8(rest).map_err(|_| diff_error(source_label, line, "malformed diff header"))?;
            if text.is_empty() {
                return Err(diff_error(source_label, line, "malformed diff header"));
            }
            ctx.set_new(text.to_owned());
            redacted.extend_from_slice(chunk);
            continue;
        }
        if content.starts_with(b"@@") {
            let text = utf8_header(content, source_label, line)?;
            let header = parse_hunk_header(text).ok_or_else(|| diff_error(source_label, line, "malformed diff hunk header"))?;
            if ctx.old.is_none() || ctx.new.is_none() {
                return Err(diff_error(source_label, line, "hunk without file headers"));
            }
            hunk = Some(Hunk {
                old_remaining: header.old_count,
                new_remaining: header.new_count,
                old_line: header.old_start,
                new_line: header.new_start,
                had_content: false,
            });
            saw_hunk = true;
            redacted.extend_from_slice(chunk);
            continue;
        }
        let text = utf8_header(content, source_label, line)?;
        if is_metadata(text) && (ctx.old.is_some() || ctx.new.is_some() || saw_hunk) {
            redacted.extend_from_slice(chunk);
            continue;
        }
        return Err(diff_error(source_label, line, "unexpected line in diff"));
    }

    if let Some(h) = &hunk
        && (h.old_remaining > 0 || h.new_remaining > 0)
    {
        return Err(diff_error(source_label, last_line, "hunk line count mismatch"));
    }
    if !input.is_empty() {
        if ctx.old.is_some() && ctx.new.is_none() {
            return Err(diff_error(source_label, last_line, "malformed diff header"));
        }
        if !saw_hunk {
            return Err(diff_error(source_label, last_line, "no diff content"));
        }
    }
    Ok(Outcome { redacted, hits, source })
}

/// Plain report lines, one per hit: `source:line:col kind placeholder` for logs and
/// `source:path:line:col kind placeholder` for diffs, plus ` label <label>` for a known hit. The
/// source is `-` for stdin. Never a secret.
pub(crate) fn plain_report(source: Option<&str>, hits: &[Hit]) -> String {
    let source_label = source.unwrap_or("-");
    let mut out = String::new();
    for hit in hits {
        if let Some(path) = &hit.path {
            let _ = write!(out, "{source_label}:{}:{}:{} {} {}", path.as_str(), hit.line, hit.column, hit.kind, hit.placeholder);
        } else {
            let _ = write!(out, "{source_label}:{}:{} {} {}", hit.line, hit.column, hit.kind, hit.placeholder);
        }
        if let Some(label) = &hit.label {
            out.push_str(" label ");
            out.push_str(label);
        }
        out.push('\n');
    }
    out
}

/// The `--json` summary: `{"version":1,"source":...,"findings":[{"path":...,"line":...,"column":...,
/// "kind":...,"placeholder":...}],"count":N}`, with `"label":"..."` after `placeholder` for a known
/// hit only. Log findings have `path: null`; diff findings have the reported file path. Every
/// string is escaped; no secret can appear. `source` is `null` for stdin.
pub(crate) fn json_summary(source: Option<&str>, hits: &[Hit], scanner: &Scanner) -> String {
    let findings = hits
        .iter()
        .map(|hit| DocFinding {
            kind: hit.kind.to_string(),
            placeholder: hit.placeholder.clone(),
            label: hit.label.clone(),
            position: Position::Cell {
                path: hit.path.as_ref().map(|path| path.as_str().to_owned()),
                line: hit.line as u64,
                column: hit.column as u64,
            },
        })
        .collect();
    let truncated = hits.iter().any(|hit| hit.path.as_ref().is_some_and(|path| !path.is_scanned()));
    ReportDoc { source: source.map(str::to_owned), findings, truncated }.to_json_with(scanner)
}

#[cfg(test)]
mod tests {
    use super::super::work;
    use super::*;

    #[test]
    fn issue_117_a_diff_copies_a_path_for_a_hit_and_not_for_a_line() {
        let scratch = erk_testkit::Scratch::new("diff-path");
        let file = scratch.path().join("change.diff");
        let path = "d/".repeat(500);
        let pat = format!("ghp_{}", "aB3".repeat(12));
        for hits in [0, 3] {
            let lines = "+a clean line\n".repeat(200) + &format!("+see {pat}\n").repeat(hits);
            let text = format!("--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,{} @@\n{lines}", 200 + hits);
            std::fs::write(&file, text).expect("write");
            let (outcome, copied) = work::of(|| process(Mode::Diff, Some(&file), None).expect("process"));
            assert_eq!(outcome.hits.len(), hits);
            assert!(outcome.hits.iter().all(|hit| hit.path.as_ref().map(Place::as_str) == Some(path.as_str())));
            assert_eq!(copied, hits * path.len());
        }
    }

    #[test]
    fn split_ending_keeps_lf_crlf_and_missing_newline() {
        assert_eq!(split_ending(b"abc\n"), (&b"abc"[..], &b"\n"[..]));
        assert_eq!(split_ending(b"abc\r\n"), (&b"abc"[..], &b"\r\n"[..]));
        assert_eq!(split_ending(b"abc"), (&b"abc"[..], &b""[..]));
        assert_eq!(split_ending(b"\n"), (&b""[..], &b"\n"[..]));
    }

    #[test]
    fn hunk_headers_parse_defaults_zero_counts_sections_and_reject_bad_forms() {
        assert_eq!(parse_hunk_header("@@ -1 +1 @@"), Some(HunkHeader { old_start: 1, old_count: 1, new_start: 1, new_count: 1 }));
        assert_eq!(parse_hunk_header("@@ -0,0 +1,3 @@"), Some(HunkHeader { old_start: 0, old_count: 0, new_start: 1, new_count: 3 }));
        assert_eq!(
            parse_hunk_header("@@ -21,6 +21,7 @@ DATABASES = {"),
            Some(HunkHeader { old_start: 21, old_count: 6, new_start: 21, new_count: 7 })
        );
        for bad in [
            "@@ -a,1 +1,1 @@",
            "@@ -1 +1 @",
            "@@ -1 +1",
            "@@ -0,1 +1,1 @@",
            "@@ -1,2 +1,2 @@x",
            "@@ -1,2,3 +1 @@",
            "@@ -99999999999999999999999999 +1 @@",
        ] {
            assert_eq!(parse_hunk_header(bad), None, "{bad}");
        }
    }

    #[test]
    fn git_paths_parse_standard_and_space_containing_paths() {
        assert_eq!(parse_git_paths("a/src/app.txt b/src/app.txt"), Some(("a/src/app.txt".to_owned(), "b/src/app.txt".to_owned())));
        assert_eq!(parse_git_paths("a/my file.txt b/my file.txt"), Some(("a/my file.txt".to_owned(), "b/my file.txt".to_owned())));
        assert_eq!(parse_git_paths("old new"), Some(("old".to_owned(), "new".to_owned())));
        assert_eq!(parse_git_paths(""), None);
        assert_eq!(parse_git_paths("only"), None);
    }

    #[test]
    fn report_paths_strip_prefixes_only_when_both_sides_use_them() {
        let mut ctx = FileCtx::default();
        ctx.set_old("a/src/app.txt".to_owned());
        ctx.set_new("b/src/app.txt".to_owned());
        assert_eq!(ctx.old_path(), Some("src/app.txt"));
        assert_eq!(ctx.new_path(), Some("src/app.txt"));

        let mut in_a = FileCtx::default();
        in_a.set_old("a/a/x".to_owned());
        in_a.set_new("b/a/x".to_owned());
        assert_eq!((in_a.old_path(), in_a.new_path()), (Some("a/x"), Some("a/x")));

        let mut plain = FileCtx::default();
        plain.set_old("src/old.txt".to_owned());
        plain.set_new("src/new.txt".to_owned());
        assert_eq!(plain.old_path(), Some("src/old.txt"));
        assert_eq!(plain.new_path(), Some("src/new.txt"));

        let mut new_file = FileCtx::default();
        new_file.start_git("a/new.txt".to_owned(), "b/new.txt".to_owned());
        new_file.set_old("/dev/null".to_owned());
        new_file.set_new("b/new.txt".to_owned());
        assert_eq!(new_file.new_path(), Some("new.txt"));
        assert_eq!(new_file.old_path(), Some("/dev/null"));
    }
}

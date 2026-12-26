//! `--transcript` support for `scan` and `redact`: JSON Lines transcripts.
//!
//! Each non-blank line is one JSON value; any value shape is accepted and scanned recursively.
//! Every JSON string value and object key is scanned after JSON decoding, so `\u` escapes cannot
//! hide a secret, with the run's scanner (built-in detectors plus enrolled known secrets from
//! `--state-dir`). A value is scanned with the name of its field ([`Field`]), so one that only the
//! name gives away is found as in the JSON text. Text a string holds as JSON (a tool's result, say) is
//! escaped once more for each level it is nested at, so the levels below each string are decoded and
//! scanned too, to [`nested::MAX_DEPTH`] levels ([`scan_text`]): a hit only there redacts the whole
//! string, and a string still escaped below the last level fails its line, as does the one that takes the
//! run over the bytes it may decode ([`nested::max_decoded`]). A redacted object key that
//! collides with another key gets a numeric suffix (`#2`, `#3`) so no field is dropped. Arrays and
//! objects keep their structure; so do booleans, nulls and numbers, except that a number which is a
//! secret by its field's name becomes its placeholder, a string. A line with a hit is re-serialized as
//! compact valid JSON, while a clean line (and every blank line) is written back byte-for-byte.
//!
//! Every hit is reported by 1-based line number and field path: object keys joined by `.` and array
//! indexes as `[i]` (for example `message.content[0].text` or `toolUseResult.stdout`), `$` for a
//! root-level string, and the redacted key name when the hit is in an object key; `[erk:unscanned]`
//! stands for a path that is too long ([`super::place::MAX_PATH`]). All lines are
//! parsed and scanned before any output is written; an invalid JSON or UTF-8 line fails closed with
//! exit 2 and a message that names only the input path and line number, never the content.
//!
//! erk is a best effort, not a guarantee: a secret no detector knows passes through unseen.

#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;

use erk_scan::{Blocks, DocFinding, Field, Kind, Position, ReportDoc, ScanError, Scanner};
use serde_json::{Map, Value};

use super::io::{read_input, scanner};
use super::nested;
use super::place::{Counted, Place};

/// One transcript hit: where it was (line and field path) and what the scanner reported, never the
/// secret.
pub(crate) struct Hit {
    line: usize,
    field: Place,
    kind: Kind,
    placeholder: String,
    label: Option<String>,
}

/// The whole transcript processed before anything is written: the redacted bytes (exactly the
/// input when clean), its hits in traversal order, and the source label (`None` for stdin).
pub(crate) struct Outcome {
    pub(crate) redacted: Vec<u8>,
    pub(crate) hits: Vec<Hit>,
    pub(crate) source: Option<String>,
}

/// What every string of a run is judged with: the scanner, and how many bytes may still be decoded from
/// the strings ([`nested::max_decoded`]).
struct Judge<'a> {
    scanner: &'a Scanner,
    max_decoded: usize,
    left: Cell<usize>,
}

impl<'a> Judge<'a> {
    fn new(scanner: &'a Scanner, max_decoded: usize) -> Self {
        Self { scanner, max_decoded, left: Cell::new(max_decoded) }
    }

    /// Takes a decoded level off what is left, or fails when it is longer than that.
    fn take(&self, level: &str) -> Result<(), String> {
        super::work::add(level.len());
        let left = self.left.get().checked_sub(level.len()).ok_or_else(|| {
            format!("the escaped text in the strings up to here decodes to more than {} bytes, too much to be scanned", self.max_decoded)
        })?;
        self.left.set(left);
        Ok(())
    }
}

/// Reads JSON Lines from `file` (or stdin), scans every line and returns the redacted transcript
/// and its hits. Fails closed on any read, store, parse, UTF-8 or scan error, before any output.
pub(crate) fn process(file: Option<&Path>, state_dir: Option<&Path>) -> Result<Outcome, String> {
    let (source, input) = read_input(file)?;
    let scanner = scanner(state_dir)?;
    let source_label = source.as_deref().unwrap_or("-");
    let limit = scanner.limits().max_input_bytes;
    if input.len() > limit {
        return Err(format!("erk: {source_label}: input is {} bytes, over the scan limit of {limit} bytes", input.len()));
    }
    let judge = Judge::new(&scanner, nested::max_decoded(input.len()));
    let mut redacted = Vec::with_capacity(input.len());
    let mut hits = Vec::new();
    for (line, chunk) in (1usize..).zip(input.split_inclusive(|&b| b == b'\n')) {
        let (content, ending) = split_ending(chunk);
        if content.iter().all(u8::is_ascii_whitespace) {
            redacted.extend_from_slice(chunk);
            continue;
        }
        let text = std::str::from_utf8(content).map_err(|_| format!("erk: {source_label}: line {line}: invalid UTF-8"))?;
        let value: Value = serde_json::from_str(text).map_err(|_| format!("erk: {source_label}: line {line}: invalid JSON"))?;
        let before = hits.len();
        let result = process_value(&value, Field::NONE, &judge, line, &FieldPath::Root, &mut hits)
            .map_err(|err| format!("erk: {source_label}: line {line}: {err}"))?;
        if hits.len() == before {
            redacted.extend_from_slice(chunk);
        } else {
            let line_json =
                serde_json::to_string(&result).map_err(|err| format!("erk: {source_label}: line {line}: output JSON: {err}"))?;
            redacted.extend_from_slice(line_json.as_bytes());
            redacted.extend_from_slice(ending);
        }
    }
    Ok(Outcome { redacted, hits, source })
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

/// One finding from scanning a single string, owned so its field path can be attached after a key
/// is made unique.
struct OwnedFinding {
    kind: Kind,
    placeholder: String,
    label: Option<String>,
    /// Whether the text it covers holds a backslash.
    escaped: bool,
}

/// Scans a decoded string, then the JSON it holds (#135): each level below it ([`nested`]) is
/// decoded from the one above and scanned, once from the string as it came and, when the string had
/// a hit, once from it as redacted. A hit below that the string's own scan did not redact (a secret
/// it missed, or a copy it left escaped) is at offsets that do not map back into the string, so the
/// string is replaced whole by the placeholders of everything found in it. A string that still
/// holds an escape at the last level cannot be judged and fails its line, as an invalid one does.
/// `field` is what the string's own name says about it; a string that is a secret by its name is
/// replaced whole, with nothing below it left to judge. `blocks` are those of the list that
/// `text` is in.
fn scan_text(text: &str, field: Field, blocks: &Blocks, judge: &Judge) -> Result<(String, Vec<OwnedFinding>), String> {
    let (redacted, mut findings) = scan_level(text, field, blocks, judge.scanner)?;
    if field != Field::NONE
        && let [only] = findings.as_slice()
        && only.placeholder == redacted
    {
        return Ok((redacted, findings));
    }
    let below = scan_below(text, judge)?;
    let mut seen: HashSet<String> = findings.iter().map(|finding| finding.placeholder.clone()).collect();
    let mut whole = below.iter().any(|finding| !seen.contains(&finding.placeholder));
    // A hit that covers a part of an escape changes how the text after it decodes, so a copy of a secret
    // found below may no longer be recognized in the redacted string.
    whole |= !below.is_empty() && findings.iter().any(|finding| finding.escaped);
    let below_redacted = if findings.is_empty() { Vec::new() } else { scan_below(&redacted, judge)? };
    whole |= !below_redacted.is_empty();
    if !whole {
        return Ok((redacted, findings));
    }
    for finding in below.into_iter().chain(below_redacted) {
        if seen.insert(finding.placeholder.clone()) {
            findings.push(finding);
        }
    }
    let mut placeholders: Vec<&str> = Vec::new();
    let mut written = HashSet::new();
    for finding in &findings {
        if written.insert(finding.placeholder.as_str()) {
            placeholders.push(&finding.placeholder);
        }
    }
    Ok((placeholders.join(" "), findings))
}

/// The findings of every level below `text`, each decoded from the one above as it is, and one for each
/// placeholder: a secret is often found again at the next level. Fails when the last level still holds an
/// escape, or the run has decoded all it may: what is left is not scanned.
fn scan_below(text: &str, judge: &Judge) -> Result<Vec<OwnedFinding>, String> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut scan = |level: &str| {
        judge.take(level)?;
        let findings = scan_level(level, Field::NONE, &Blocks::default(), judge.scanner)?.1;
        found.extend(findings.into_iter().filter(|finding| seen.insert(finding.placeholder.clone())));
        Ok::<_, String>(())
    };
    let mut level = Cow::Borrowed(text);
    for _ in 0..nested::MAX_DEPTH {
        if let Some(quoted) = nested::next_level_quoted(&level) {
            scan(&quoted)?;
        }
        let Some(next) = nested::next_level(&level) else { return Ok(found) };
        scan(&next)?;
        level = Cow::Owned(next);
    }
    if nested::next_level(&level).is_some() {
        return Err(format!("a string holds text escaped more than {} times over, too deep to be scanned", nested::MAX_DEPTH));
    }
    Ok(found)
}

/// Scans one level of a string: its redacted form (the text itself when clean) and its findings.
fn scan_level(text: &str, field: Field, blocks: &Blocks, scanner: &Scanner) -> Result<(String, Vec<OwnedFinding>), String> {
    let scan = scanner.scan_part(field, text.as_bytes(), blocks).map_err(|err| err.to_string())?;
    let findings = scan
        .report
        .findings()
        .iter()
        .map(|finding| OwnedFinding {
            kind: finding.kind(),
            placeholder: finding.placeholder().as_str().to_owned(),
            label: finding.label().map(str::to_owned),
            escaped: text.as_bytes().get(finding.range()).is_none_or(|found| found.contains(&b'\\')),
        })
        .collect();
    if scan.report.is_empty() {
        return Ok((text.to_owned(), findings));
    }
    let redacted = String::from_utf8(scan.redacted).map_err(|_| "redacted string is not valid UTF-8".to_owned())?;
    Ok((redacted, findings))
}

/// Where a value is in its line. Written out only for a hit: a path per value would take time in
/// proportion to the values times the length of the keys around them (#117).
enum FieldPath<'a> {
    Root,
    Key(&'a FieldPath<'a>, &'a str),
    Index(&'a FieldPath<'a>, usize),
}

impl std::fmt::Display for FieldPath<'_> {
    /// Object keys joined by `.` and array indexes as `[i]`, `$` for the root alone.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.write_to(&mut Counted(f))
    }
}

impl FieldPath<'_> {
    fn write_to(&self, out: &mut Counted<'_, '_>) -> std::fmt::Result {
        match self {
            Self::Root => return out.write_str("$"),
            Self::Key(parent, _) | Self::Index(parent, _) if parent.is_dollar() => {}
            Self::Key(parent, _) => {
                parent.write_to(out)?;
                out.write_str(".")?;
            }
            Self::Index(parent, _) => parent.write_to(out)?,
        }
        match self {
            Self::Root => Ok(()),
            Self::Key(_, key) => out.write_str(key),
            Self::Index(_, index) => write!(out, "[{index}]"),
        }
    }

    /// Whether the path is written `$`, which what follows it replaces: the root, and a key `$` in it.
    fn is_dollar(&self) -> bool {
        match self {
            Self::Root => true,
            Self::Key(parent, key) => *key == "$" && parent.is_dollar(),
            Self::Index(..) => false,
        }
    }
}

/// Adds a hit for each finding, or fails at the first one over `max_hits`, not at the end of its line.
fn record_findings(
    findings: Vec<OwnedFinding>,
    line: usize,
    path: &FieldPath<'_>,
    max_hits: usize,
    hits: &mut Vec<Hit>,
) -> Result<(), String> {
    for finding in findings {
        if hits.len() >= max_hits {
            return Err(ScanError::TooManyHits { limit: max_hits }.to_string());
        }
        hits.push(Hit { line, field: Place::of(path), kind: finding.kind, placeholder: finding.placeholder, label: finding.label });
    }
    Ok(())
}

/// Redacts one JSON value recursively: strings are scanned with what the name of their `field` says,
/// object keys are scanned and made unique, arrays keep their order. A number whose field makes it a
/// secret becomes a string, its placeholder; other numbers, booleans and null pass through unchanged.
fn process_value(
    value: &Value,
    field: Field,
    judge: &Judge,
    line: usize,
    path: &FieldPath<'_>,
    hits: &mut Vec<Hit>,
) -> Result<Value, String> {
    process_keyed(value, field, &Blocks::default(), judge, line, path, hits)
}

/// [`process_value`] for an item of a list, whose `blocks` are given.
fn process_keyed(
    value: &Value,
    field: Field,
    blocks: &Blocks,
    judge: &Judge,
    line: usize,
    path: &FieldPath<'_>,
    hits: &mut Vec<Hit>,
) -> Result<Value, String> {
    let mut scan = |text: &str| {
        let (redacted, findings) = scan_text(text, field, blocks, judge)?;
        let found = !findings.is_empty();
        record_findings(findings, line, path, judge.scanner.limits().max_hits, hits)?;
        Ok::<_, String>((redacted, found))
    };
    Ok(match value {
        Value::String(text) => Value::String(scan(text)?.0),
        Value::Number(number) if field.reads_number(&number.to_string()) => match scan(&number.to_string())? {
            (redacted, true) => Value::String(redacted),
            (_, false) => value.clone(),
        },
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            // The items may be the lines of a text, as a patch's are.
            let none = Blocks::default();
            let lines: Vec<_> = items.iter().map(Value::as_str).collect();
            // An item is replaced for a hit below it too ([`scan_text`]). One that cannot be judged fails there.
            let below = |item: &str| scan_below(item, judge).map_or(true, |found| !found.is_empty());
            let blocks = judge.scanner.blocks_of_list_with(&lines, field.element(), &below);
            for (index, item) in items.iter().enumerate() {
                let blocks = blocks.get(index).unwrap_or(&none);
                out.push(process_keyed(item, field.element(), blocks, judge, line, &FieldPath::Index(path, index), hits)?);
            }
            Value::Array(out)
        }
        Value::Object(map) => Value::Object(process_object(map, field, judge, line, path, hits)?),
        other => other.clone(),
    })
}

fn process_object(
    map: &Map<String, Value>,
    parent: Field,
    judge: &Judge,
    line: usize,
    path: &FieldPath<'_>,
    hits: &mut Vec<Hit>,
) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (key, value) in map {
        let (redacted_key, key_findings) = scan_text(key, Field::NONE, &Blocks::default(), judge)?;
        let unique = unique_key(&out, redacted_key);
        let field = parent.member(key, |member| map.get(member).and_then(Value::as_str));
        let below = FieldPath::Key(path, &unique);
        record_findings(key_findings, line, &below, judge.scanner.limits().max_hits, hits)?;
        let redacted_value = process_value(value, field, judge, line, &below, hits)?;
        out.insert(unique, redacted_value);
    }
    Ok(out)
}

/// `key` unless `out` already has it: then `key#2`, `key#3`, ... so a redacted key never overwrites
/// another field.
fn unique_key(out: &Map<String, Value>, key: String) -> String {
    if !out.contains_key(&key) {
        return key;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{key}#{n}");
        if !out.contains_key(&candidate) {
            return candidate;
        }
        let Some(next) = n.checked_add(1) else {
            return format!("{key}#{n}");
        };
        n = next;
    }
}

/// Plain report lines, one per hit: `source:line:field kind placeholder`, plus
/// ` label <label>` for a known hit. The source is `-` for stdin; a field path may contain spaces
/// or colons (JSON keys can), so the kind and placeholder are the final tokens. Never a secret.
pub(crate) fn plain_report(source: Option<&str>, hits: &[Hit]) -> String {
    let source_label = source.unwrap_or("-");
    let mut out = String::new();
    for hit in hits {
        let _ = write!(out, "{source_label}:{}:{} {} {}", hit.line, hit.field.as_str(), hit.kind, hit.placeholder);
        if let Some(label) = &hit.label {
            out.push_str(" label ");
            out.push_str(label);
        }
        out.push('\n');
    }
    out
}

/// The `--json` summary: `{"version":1,"source":...,"findings":[{"line":...,"field":...,"kind":...,
/// "placeholder":...}],"count":N}`, with `"label":"..."` after `placeholder` for a known hit only.
/// Every string is escaped; no secret can appear. `source` is `null` for stdin.
pub(crate) fn json_summary(source: Option<&str>, hits: &[Hit], scanner: &Scanner) -> String {
    let findings = hits
        .iter()
        .map(|hit| DocFinding {
            kind: hit.kind.to_string(),
            placeholder: hit.placeholder.clone(),
            label: hit.label.clone(),
            position: Position::Field { line: hit.line as u64, field: hit.field.as_str().to_owned() },
        })
        .collect();
    let truncated = hits.iter().any(|hit| !hit.field.is_scanned());
    ReportDoc { source: source.map(str::to_owned), findings, truncated }.to_json_with(scanner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With what a run on a short input may decode.
    fn judge(scanner: &Scanner) -> Judge<'_> {
        Judge::new(scanner, nested::max_decoded(0))
    }

    /// Text with `levels` levels below it, the last a line break, at 5 bytes a level: `\u005cu005c...n`.
    fn chain(levels: usize) -> String {
        format!("\\{}n", "u005c".repeat(levels.saturating_sub(1)))
    }

    #[test]
    fn paths_join_keys_with_dots_and_indexes_with_brackets() {
        let message = FieldPath::Key(&FieldPath::Root, "message");
        let content = FieldPath::Key(&message, "content");
        assert_eq!(FieldPath::Root.to_string(), "$");
        assert_eq!(message.to_string(), "message");
        assert_eq!(content.to_string(), "message.content");
        assert_eq!(FieldPath::Index(&FieldPath::Root, 0).to_string(), "[0]");
        assert_eq!(FieldPath::Key(&FieldPath::Index(&content, 2), "text").to_string(), "message.content[2].text");
    }

    /// As when a path was made by adding to its parent's text: `$` at the start is dropped, whether it
    /// is the root or a key.
    #[test]
    fn a_leading_dollar_key_is_written_only_when_nothing_follows_it() {
        let dollar = FieldPath::Key(&FieldPath::Root, "$");
        assert_eq!(dollar.to_string(), "$");
        assert_eq!(FieldPath::Key(&dollar, "a").to_string(), "a");
        assert_eq!(FieldPath::Index(&dollar, 1).to_string(), "[1]");
        assert_eq!(FieldPath::Key(&FieldPath::Key(&dollar, "$"), "a").to_string(), "a");
        assert_eq!(FieldPath::Key(&FieldPath::Key(&FieldPath::Root, "a"), "$").to_string(), "a.$");
        assert_eq!(FieldPath::Key(&FieldPath::Key(&FieldPath::Index(&dollar, 1), "$"), "a").to_string(), "[1].$.a");
    }

    /// The lines of a certificate as a patch in a list has them, their `/` still escaped: an item with one is
    /// a hit at the level below, so the items without one must be hits in the same run.
    #[test]
    fn a_list_with_an_escaped_certificate_is_redacted_the_same_twice() {
        let alphabet: Vec<char> = ('A'..='Z').chain('a'..='z').chain('0'..='9').collect();
        let body = |seed: usize| -> String { (0..64).map(|i| alphabet[(i * 23 + seed) % alphabet.len()]).collect() };
        let slashed = |seed: usize| body(seed).replacen(['A', 'b'], "/", 2);
        let certificate = |lines: [String; 3]| {
            let line = |text: &str| Value::String(format!("+    \"{}\",", text.replace('/', "\\/")));
            let mut items = vec![line("-----BEGIN CERTIFICATE-----")];
            items.extend(lines.iter().map(|text| line(text)));
            items.push(line("-----END CERTIFICATE-----"));
            Value::Array(items)
        };
        let escaped = certificate([slashed(1), body(5), slashed(9)]);
        let (once, _) = line(&escaped);
        for item in &once.as_array().expect("a list")[1..4] {
            assert!(item.as_str().is_some_and(|item| item.contains("[ERK:")), "with or without a slash: {once}");
        }
        assert_eq!(line(&once), (once.clone(), vec![]), "redacting twice");
        // With nothing escaped the block is public.
        let plain = certificate([body(1), body(5), body(9)]);
        assert_eq!(line(&plain), (plain.clone(), vec![]));
    }

    #[test]
    fn issue_117_a_path_is_written_for_a_hit_and_not_for_a_value() {
        let key = "long name ".repeat(100);
        let pat = format!("ghp_{}", "aB3".repeat(12));
        for secrets in [0, 3] {
            let mut items = vec![Value::String("clean".to_owned()); 200];
            items.extend(vec![Value::String(pat.clone()); secrets]);
            let mut map = Map::new();
            map.insert(key.clone(), Value::Array(items));
            let mut hits = Vec::new();
            let (_, written) = super::super::work::of(|| {
                process_value(&Value::Object(map), Field::NONE, &judge(&Scanner::default()), 1, &FieldPath::Root, &mut hits)
                    .expect("process")
            });
            let want: Vec<String> = (200..200 + secrets).map(|index| format!("{key}[{index}]")).collect();
            assert_eq!(hits.iter().map(|hit| hit.field.as_str().to_owned()).collect::<Vec<_>>(), want);
            assert_eq!(written, want.iter().map(String::len).sum::<usize>());
        }
    }

    /// The hits of one array of `count` keys, below a key of `key_len` bytes, under a limit.
    fn below_a_key(key_len: usize, count: usize, max_hits: usize) -> (Result<Value, String>, Vec<Hit>) {
        let pat = format!("ghp_{}", "aB3".repeat(12));
        let mut map = Map::new();
        map.insert("k".repeat(key_len), Value::Array(vec![Value::String(pat); count]));
        let scanner = Scanner::default().with_limits(erk_scan::Limits { max_hits, ..erk_scan::Limits::default() });
        let mut hits = Vec::new();
        (process_value(&Value::Object(map), Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut hits), hits)
    }

    #[test]
    fn the_hit_limit_holds_within_a_line() {
        let (result, hits) = below_a_key(1, 5, 5);
        assert!(result.is_ok());
        assert_eq!(hits.len(), 5);
        let (result, hits) = below_a_key(1, 500, 5);
        assert_eq!(result.expect_err("over the limit"), "detectors reported more than 5 hits, over the scan limit");
        assert_eq!(hits.len(), 5, "stopped at the limit, not at the end of the line");
    }

    /// The path with its index is one byte too long, or just fits.
    #[test]
    fn a_path_over_the_limit_is_reported_as_unscanned_and_its_secret_is_redacted() {
        let fits = super::super::place::MAX_PATH - "[0]".len();
        for (key_len, scanned) in [(fits, true), (fits + 1, false), (1_000_000, false)] {
            let (result, hits) = below_a_key(key_len, 2, 100);
            assert_eq!(result.expect("process").to_string().matches("\"[ERK:github-pat:").count(), 2);
            assert_eq!(hits.iter().map(|hit| hit.field.is_scanned()).collect::<Vec<_>>(), [scanned; 2]);
            let json = json_summary(None, &hits, &Scanner::default());
            let doc = ReportDoc::parse(json.as_bytes()).expect("read back");
            assert_eq!((doc.findings.len(), doc.truncated), (2, true), "cut or unscanned");
            let unscanned = json.matches("\"field\":\"[erk:unscanned]\"").count();
            assert_eq!(unscanned, if scanned { 0 } else { 2 });
        }
    }

    /// A secret made up here, the kind it is found as, and a text holding it: a YAML password, a
    /// token, a quoted env password (#135). None is a real secret; each is built at run time.
    fn planted(case: usize) -> (&'static str, String, String) {
        let made_up = format!("Zq{}", "x7Lm".repeat(4));
        let pat = format!("ghp_{}", "aB3".repeat(12));
        match case {
            0 => ("yaml-secret", made_up.clone(), format!("config:\n  db:\n    password: {made_up}\n")),
            1 => ("github-pat", pat.clone(), format!("token {pat}\n")),
            _ => ("env-secret", made_up.clone(), format!("export DB_PASSWORD=\"{made_up}\"\n")),
        }
    }

    /// `text` held as JSON in a string `depth` times over, as a tool's result is, with every `a` of
    /// the first level written `\u0061` when `unicode`. The tail after the secret starts `END`.
    fn nest(text: &str, depth: usize, unicode: bool) -> String {
        let mut text = format!("log: \"start\" in C:\\tmp\n{text}END of \"output\"\n");
        for level in 0..depth {
            let held = if level % 2 == 0 {
                serde_json::json!({"tool": "read", "output": text})
            } else {
                serde_json::json!([{"type": "text", "text": text}])
            };
            text = serde_json::to_string(&held).expect("encode");
            if unicode && level == 0 {
                text = text.replace('a', "\\u0061");
            }
        }
        text
    }

    /// Every level of `text` and below: what a reader decoding it again and again would see.
    fn levels(text: &str) -> Vec<String> {
        let mut out = vec![text.to_owned()];
        while let Some(next) = out.last().and_then(|last| nested::next_level(last)) {
            out.push(next);
        }
        out
    }

    /// Found only below the string (JSON in it, with every `a` written `\u0061`), a secret is
    /// reported with the placeholder it has at depth 0, and the string is replaced by it whole,
    /// since where it was in the string is not known.
    #[test]
    fn issue_135_a_string_with_a_hit_only_below_it_is_redacted_whole() {
        let scanner = Scanner::default();
        for case in 0..=2 {
            let (kind, _, text) = planted(case);
            let (_, at_depth_0) = scan_text(&text, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("scan depth 0");
            let held = serde_json::to_string(&serde_json::json!({"output": text})).expect("encode").replace('a', "\\u0061");
            assert!(
                scan_level(&held, Field::NONE, &Blocks::default(), &scanner).expect("scan").1.is_empty(),
                "{kind}: missed at the top, as in #135"
            );
            let (redacted, findings) = scan_text(&held, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("scan");
            assert_eq!(
                findings.iter().map(|f| (f.kind.to_string(), f.placeholder.clone())).collect::<Vec<_>>(),
                [(kind.to_owned(), at_depth_0[0].placeholder.clone())]
            );
            assert_eq!(redacted, at_depth_0[0].placeholder);
        }
    }

    /// A secret in JSON held in a string, at depths 1 to 3, whole or clipped after the secret, with
    /// or without `\u` escapes, is found, and no level of the redacted string holds it (#135).
    #[test]
    fn issue_135_a_secret_in_nested_json_is_found_at_depths_1_to_3() {
        use tear_pbt::prelude::*;
        use tear_pbt::property;
        let scanner = Scanner::default();
        let cases = (gens::usize_range(0..=2), gens::usize_range(1..=3), gens::bool(), gens::bool(), gens::usize_range(0..=1_000));
        property(cases, |cx, (case, depth, clip, unicode, cut): (usize, usize, bool, bool, usize)| {
            let (kind, secret, text) = planted(case);
            let mut nested = nest(&text, depth, unicode);
            if clip {
                let end = nested.find("END").expect("tail");
                nested.truncate(end + cut % (nested.len() - end));
            }
            cx.collect(format!("depth {depth}"));
            let mut map = Map::new();
            map.insert("content".to_owned(), Value::String(nested.clone()));
            let mut hits = Vec::new();
            let out = process_value(&Value::Object(map), Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut hits).expect("process");
            let found: Vec<_> = hits.iter().map(|hit| hit.field.as_str().to_owned()).collect();
            prop_assert!(
                !found.is_empty() && found.iter().all(|field| field == "content"),
                "{kind} at depth {depth}, clipped {clip}: {found:?}"
            );
            let Some(Value::String(redacted)) = out.get("content") else { panic!("a string") };
            cx.collect(if redacted.contains("END") { "redacted in place" } else { "redacted whole" });
            for level in levels(redacted) {
                prop_assert!(!level.contains(&secret[..8]), "{kind} at depth {depth}, clipped {clip}, unicode {unicode}: {level}");
            }
            let mut again = Vec::new();
            process_value(&out, Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut again).expect("again");
            prop_assert_eq!(again.len(), 0, "redacting the redacted line finds nothing");
        })
        .cover("depth 1", 20.0)
        .cover("depth 2", 20.0)
        .cover("depth 3", 20.0)
        .cover("redacted whole", 20.0)
        .check();
    }

    /// A secret that is in the string twice, as it is and in JSON two levels down, leaves with both: the hit
    /// on the escaped copy covers only the escapes before it (#135).
    #[test]
    fn issue_135_a_second_copy_deeper_down_is_redacted() {
        let scanner = Scanner::default();
        let made_up = format!("Zq{}", "x7Lm".repeat(4));
        let plain = format!("password = \"{made_up}\"\n");
        let held = serde_json::json!({ (plain.as_str()): 1 }).to_string();
        let text = format!("{}\n{plain}", serde_json::json!({ "output": held }));
        let (redacted, findings) = scan_text(&text, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("scan");
        assert!(!findings.is_empty());
        assert!(levels(&redacted).iter().all(|level| !level.contains(&made_up)), "{redacted}");
    }

    /// A name written with an escape is read next to its value, at depths 1 to 3 (#135).
    #[test]
    fn issue_135_a_value_after_an_escaped_name_is_found() {
        let scanner = Scanner::default();
        let made_up = format!("Zq{}", "x7Lm".repeat(4));
        for (name, escaped) in [("password", "pass\\u0077ord"), ("DB_PASSWORD", "DB\\u005fPASSWORD"), ("X-Api-Key", "X-Api\\u002dKey")] {
            let mut text = serde_json::json!({ (name): made_up }).to_string().replace(name, escaped);
            for depth in 1..=3 {
                let (redacted, findings) = scan_text(&text, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("scan");
                assert_eq!(findings.len(), 1, "{name} at depth {depth}");
                assert!(levels(&redacted).iter().all(|level| !level.contains(&made_up)), "{name} at depth {depth}");
                text = serde_json::json!({ "output": text }).to_string();
            }
        }
    }

    /// JSON nested 4 to 12 deep is scanned and its secret found, not refused (#141).
    #[test]
    fn issue_141_a_secret_nested_10_deep_is_found() {
        let scanner = Scanner::default();
        for (case, depth) in [(0, 4), (1, 5), (2, 7), (0, 10), (1, 10), (2, 10), (1, 12)] {
            let (kind, secret, text) = planted(case);
            let nested = nest(&text, depth, true);
            assert!(levels(&nested).len() > depth, "{kind}: {depth} levels");
            let (redacted, findings) = scan_text(&nested, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("judged");
            assert!(findings.iter().any(|finding| finding.kind.to_string() == kind), "{kind} at depth {depth}");
            assert!(levels(&redacted).iter().all(|level| !level.contains(&secret[..8])), "{kind} at depth {depth}");
        }
        let clean = nest("nothing here\n", 10, true);
        assert!(scan_text(&clean, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("judged").1.is_empty());
    }

    /// Text escaped once more than the levels scanned is not passed as clean: its line fails.
    #[test]
    fn issue_135_a_string_escaped_too_deep_fails_its_line() {
        let scanner = Scanner::default();
        let deepest = chain(nested::MAX_DEPTH);
        assert_eq!(levels(&deepest).len(), nested::MAX_DEPTH + 1);
        assert!(scan_text(&deepest, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("judged").1.is_empty());
        let too_deep = chain(nested::MAX_DEPTH + 1);
        let err = scan_text(&too_deep, Field::NONE, &Blocks::default(), &judge(&scanner)).map(|_| ()).expect_err("too deep");
        assert_eq!(err, "a string holds text escaped more than 24 times over, too deep to be scanned");
        let mut map = Map::new();
        map.insert("text".to_owned(), Value::String(too_deep));
        assert!(process_value(&Value::Object(map), Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut Vec::new()).is_err());
    }

    /// The strings of a run share what it may decode: the one that goes over it fails, though it would
    /// be judged alone (#141).
    #[test]
    fn issue_141_the_strings_of_a_run_share_the_bytes_it_may_decode() {
        let scanner = Scanner::default();
        let text = r"one\ntwo".to_owned();
        let decoded = levels(&text)[1..].iter().map(String::len).sum::<usize>();
        let value = Value::Array(vec![Value::String(text); 3]);
        let run = |max_decoded| {
            let judge = Judge::new(&scanner, max_decoded);
            process_value(&value, Field::NONE, &judge, 1, &FieldPath::Root, &mut Vec::new()).map(|_| judge.left.get())
        };
        assert_eq!(run(3 * decoded), Ok(0));
        assert_eq!(
            run(3 * decoded - 1),
            Err(format!(
                "the escaped text in the strings up to here decodes to more than {} bytes, too much to be scanned",
                3 * decoded - 1
            ))
        );
    }

    /// A megabyte of backslashes, quotes or escapes is judged as a whole, and costs a few times its length
    /// in decoded levels: each level of backslashes is half the one above.
    #[test]
    fn issue_135_a_hostile_string_costs_in_proportion_to_its_length() {
        let scanner = Scanner::default();
        let mib = 1 << 20;
        for text in [
            "\\".repeat(mib),
            "\"".repeat(mib),
            "\\\"".repeat(mib / 2),
            "\\\\\\\"".repeat(mib / 4),
            "\\u0041".repeat(mib / 6),
            format!("{}x", "\\".repeat(mib - 1)),
        ] {
            let (result, decoded) = super::super::work::of(|| {
                scan_text(&text, Field::NONE, &Blocks::default(), &judge(&scanner)).map(|(_, findings)| findings.len())
            });
            assert!(decoded <= 2 * text.len(), "{decoded} bytes decoded for {}", text.len());
            assert!(result.is_ok(), "{:?}", result.map_err(|_| ()));
        }
    }

    /// The text that goes deepest for its length ends at the last level, or before it at the bytes a run may
    /// decode, so twice the text costs twice as much and not four times (#141).
    #[test]
    fn issue_141_a_chain_of_escaped_backslashes_costs_in_proportion_to_its_length() {
        let scanner = Scanner::default();
        let cost = |len: usize, max_decoded| {
            let text = chain(len / 5);
            let judge = Judge::new(&scanner, max_decoded);
            let (result, decoded) = super::super::work::of(|| scan_text(&text, Field::NONE, &Blocks::default(), &judge).map(|_| ()));
            (result.expect_err("too deep"), decoded)
        };
        let len = 20_000;
        let (err, once) = cost(len, nested::max_decoded(len));
        assert!(err.contains("24 times over"), "{err}");
        assert!(once <= 2 * nested::MAX_DEPTH * len, "{once} bytes decoded for {len}");
        let (_, twice) = cost(2 * len, nested::max_decoded(2 * len));
        assert!(twice <= 2 * once + once / 10, "{twice} bytes decoded for twice the text, {once} for once");
        let (err, capped) = cost(len, 5 * len);
        assert!(err.contains("more than 100000 bytes"), "{err}");
        assert!(capped <= 6 * len, "stopped at the level that went over: {capped}");
    }

    /// A JSON line redacted, with the fields and kinds of its hits; the output is one JSON value and
    /// redacting it again finds nothing.
    fn line(value: &Value) -> (Value, Vec<(String, String)>) {
        let scanner = Scanner::default();
        let mut hits = Vec::new();
        let out = process_value(value, Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut hits).expect("process");
        let mut again = Vec::new();
        assert_eq!(process_value(&out, Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut again).expect("again"), out);
        assert_eq!(again.len(), 0, "redacting the redacted line finds nothing");
        (out, hits.iter().map(|hit| (hit.field.as_str().to_owned(), hit.kind.to_string())).collect())
    }

    /// Whether `value` is one placeholder of a named value and nothing else.
    fn is_placeholder(value: &Value) -> bool {
        let start = format!("[ERK:{}:", "json-secret");
        let digest = value.as_str().and_then(|text| text.strip_prefix(&start)).and_then(|text| text.strip_suffix(']'));
        digest.is_some_and(|digest| digest.len() == 8 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    /// A secret only its field's name gives away is found, and the name, the shape of the line and what
    /// is no secret stay.
    #[test]
    fn a_value_is_scanned_with_the_name_of_its_field() {
        let made_up = format!("Zq{}", "x7Lm".repeat(3));
        // The names are apart from their values, as this file is ordinary text to erk's own eval.
        let [password, api_key, pin, header] = ["password", "api_key", "pin_password", "Authorization"];
        let (out, hits) = line(&serde_json::json!({"tool_input": {
            (password): made_up, (api_key): made_up, (header): format!("Bearer {made_up}"), "tokens": [made_up, "the"],
            "env": [{"name": "DB_PASSWORD", "value": made_up}], (pin): 90210, "token": 1234, "max_tokens": 4096, "note": made_up,
        }}));
        let mut fields: Vec<_> = hits.iter().map(|(field, kind)| (field.trim_start_matches("tool_input."), kind.as_str())).collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                ("Authorization", "authorization-header"),
                ("api_key", "json-secret"),
                ("env[0].value", "json-secret"),
                ("password", "json-secret"),
                ("pin_password", "json-secret"),
                ("tokens[0]", "json-secret"),
            ]
        );
        let out = &out["tool_input"];
        assert_eq!(out[password], out[api_key], "one secret, one placeholder");
        assert_eq!(out["env"][0]["value"], out[password]);
        assert_eq!(out["env"][0]["name"], "DB_PASSWORD");
        assert!(is_placeholder(&out[pin]), "a number becomes a string");
        assert_eq!((&out["token"], &out["max_tokens"], &out["tokens"][1]), (&1234.into(), &4096.into(), &"the".into()));
        assert_eq!(out["note"], made_up.as_str(), "no name, no known form");
    }

    /// A string that is a secret by its name is replaced whole, whatever is nested in it, and one too deep
    /// to be judged hides nothing then.
    #[test]
    fn a_named_secret_with_escapes_in_it_is_replaced_whole() {
        let deep = chain(nested::MAX_DEPTH + 1);
        for value in [deep.as_str(), r"C:\new\table", r#"{"note":"x\ny"}"#] {
            let (out, hits) = line(&serde_json::json!({ ("secret"): value }));
            assert_eq!(hits, [("secret".to_owned(), "json-secret".to_owned())]);
            assert!(is_placeholder(&out["secret"]), "{out}");
        }
    }

    mod props {
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        use super::*;

        /// The same content gives the same hits as a parsed line, as JSON text in one line, as JSON text over
        /// several, and as JSON held in a string. Only one line of text may give more: the rest of the
        /// line after a header's name is read as its value when that is no string, whatever field it is in.
        #[test]
        fn json_text_and_parsed_json_give_the_same_hits() {
            const NAMES: &[&str] = &[
                "password",
                "api_key",
                "DB_PASSWORD",
                "clientSecret",
                "token",
                "tokens",
                "secrets",
                "API_KEYS",
                "Authorization",
                "cookie",
                "X-Api-Key",
                "max_tokens",
                "password_hint",
                "secret_name",
                "note",
                "name",
                "value",
                "db password",
            ];
            fn value_of(pick: usize) -> Value {
                let made_up = format!("Zq{}", "x7Lm".repeat(2));
                match pick {
                    0 => made_up.into(),
                    1 => format!("Bearer {made_up}").into(),
                    2 => format!("a=1; sid={made_up}; b=2").into(),
                    3 => "it is \"quoted\"\nand C:\\new".into(),
                    4 => "string".into(),
                    5 => "changeme".into(),
                    6 => "".into(),
                    7 => "DB_PASSWORD".into(),
                    8 => "Authorization".into(),
                    9 => "é1é2é3".into(),
                    10 => 1234.into(),
                    11 => 1_234_567.into(),
                    12 => 0.5.into(),
                    13 => Value::Null,
                    14 => true.into(),
                    _ => "word".into(),
                }
            }
            // One number picks a member's name, its shape and two values.
            let member = gens::usize_range(0..=NAMES.len() * 3 * 256 - 1);
            let scanner = Scanner::default();
            property(gens::vec(member, 1..=4), |cx, members: Vec<usize>| {
                let mut object = Map::new();
                for pick in members {
                    let (name, shape) = (pick / 768, pick / 256 % 3);
                    let (first, second) = (value_of(pick / 16 % 16), value_of(pick % 16));
                    let value = match shape {
                        0 => first,
                        1 => serde_json::json!([first, second]),
                        _ => serde_json::json!({"name": first, "value": second}),
                    };
                    object.insert(NAMES[name].to_owned(), value);
                }
                // In text, a list or an object between a name and its value member hides the one from the other.
                if object.contains_key("name") && object.contains_key("value") {
                    object.retain(|_, value| !value.is_array() && !value.is_object());
                }
                let open: Vec<&str> =
                    [("Authorization", "authorization-header"), ("X-Api-Key", "api-key-header"), ("cookie", "session-cookie")]
                        .into_iter()
                        .filter(|(name, _)| object.get(*name).is_some_and(|value| !value.is_string()))
                        .map(|(_, kind)| kind)
                        .collect();
                let value = Value::Object(object);
                let one_line = value.to_string();
                let sorted = |mut kinds: Vec<String>| {
                    kinds.sort_unstable();
                    kinds
                };
                let parsed = sorted(line(&value).1.into_iter().map(|(_, kind)| kind).collect());
                cx.collect(if parsed.is_empty() { "clean" } else { "hits" });
                let held = serde_json::json!({ "output": value.to_string() }).to_string();
                for text in [one_line.clone(), serde_json::to_string_pretty(&value).expect("encode"), held] {
                    let report = scanner.scan(text.as_bytes()).expect("scan").report;
                    let mut found = sorted(report.findings().iter().map(|finding| finding.kind().to_string()).collect());
                    for kind in open.iter().filter(|_| text == one_line) {
                        let count = |kinds: &[String]| kinds.iter().filter(|found| found == kind).count();
                        for _ in count(&parsed)..count(&found) {
                            let at = found.iter().position(|found| found == kind).expect("one more");
                            found.remove(at);
                        }
                    }
                    prop_assert_eq!(&found, &parsed, "{}", text);
                }
            })
            .cover("hits", 30.0)
            .cover("clean", 5.0)
            .check();
        }
    }

    #[test]
    fn unique_key_appends_a_counter_on_collision() {
        let mut map = Map::new();
        map.insert("x".to_owned(), Value::Null);
        assert_eq!(unique_key(&map, "x".to_owned()), "x#2");
        assert_eq!(unique_key(&map, "y".to_owned()), "y");
        map.insert("x#2".to_owned(), Value::Null);
        assert_eq!(unique_key(&map, "x".to_owned()), "x#3");
    }

    #[test]
    fn split_ending_keeps_lf_crlf_and_missing_newline() {
        assert_eq!(split_ending(b"abc\n"), (&b"abc"[..], &b"\n"[..]));
        assert_eq!(split_ending(b"abc\r\n"), (&b"abc"[..], &b"\r\n"[..]));
        assert_eq!(split_ending(b"abc"), (&b"abc"[..], &b""[..]));
        assert_eq!(split_ending(b"\n"), (&b""[..], &b"\n"[..]));
    }

    #[test]
    fn a_redacted_key_that_collides_gets_a_suffix_and_keeps_both_fields() {
        let value = format!("ghp_{}", "aB3".repeat(12));
        let scanner = Scanner::default();
        let (placeholder, findings) = scan_text(&value, Field::NONE, &Blocks::default(), &judge(&scanner)).expect("scan value");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind.to_string(), "github-pat");
        let mut map = Map::new();
        map.insert(placeholder.clone(), Value::String("literal".to_owned()));
        map.insert(value, Value::String("secret-value".to_owned()));
        let mut hits = Vec::new();
        let out = process_object(&map, Field::NONE, &judge(&scanner), 1, &FieldPath::Root, &mut hits).expect("process object");
        assert_eq!(out.len(), 2);
        assert_eq!(out.get(&placeholder), Some(&Value::String("literal".to_owned())));
        assert_eq!(out.get(&format!("{placeholder}#2")), Some(&Value::String("secret-value".to_owned())));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].field.as_str(), format!("{placeholder}#2"));
    }
}

//! The report as data: [`ReportDoc`] reads and writes the versioned JSON of
//! `docs/report.schema.json`, for the programs that show or store a report (waaagh, mek, reseetz).
//!
//! A reader gets text a stranger shaped, so it is bounded: the whole text, the findings and every
//! string have a limit, and an error names a position or a limit, never a byte of the text. It
//! reads version 1 and ignores fields it does not know, so a later additive field does not break it;
//! a different `version` is [`ReadError::UnsupportedVersion`], if the text is well-formed JSON.
//!
//! The writer keeps to the same limits, so the reader takes everything it writes: a string over its
//! limit is cut on a character boundary and ends with [`CUT_MARK`], and findings that would take the
//! text past [`MAX_REPORT_BYTES`] or [`MAX_FINDINGS`] are left out, as is a finding the reader would
//! refuse (a span with `start >= end`, a line or column 0, a kind or placeholder of the wrong form).
//! Any of these sets `"truncated":true`, so what `to_json` writes, `parse` reads.
//!
//! The names in a report (`source`, a diff's `path`, a transcript's `field`) come from the input and
//! can hold a secret: the writer scans each with a scanner and redacts it before it cuts it, so a
//! token across the cut is already a placeholder.

use std::fmt;
use std::fmt::Write as _;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::Scanner;
use crate::report::{REPORT_JSON_VERSION, Report, escape_json, placeholder_len};

/// The longest report text [`ReportDoc::parse`] reads, and the most [`ReportDoc::to_json`] writes
/// (before the caller's newline): 16 MiB.
pub const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
/// The most findings in one report; the same as the scanner's default hit limit.
pub const MAX_FINDINGS: usize = 100_000;
/// The longest `source`, `path` or `field`, in bytes.
pub const MAX_TEXT_BYTES: usize = 4096;
/// The longest `label`, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;
/// What ends a string the writer cut to its limit. A string that ends with it was cut: do not use
/// it as a path or a field name. The report also says `"truncated":true`.
pub const CUT_MARK: &str = "[erk:cut]";
const MAX_KIND_BYTES: usize = 64;
/// Room kept for the end of the text: `],"count":100000,"truncated":true}` and a newline.
const TAIL_RESERVE: usize = 64;
/// What stands for a name that was not scanned, being too large: never the name itself. The report also
/// says `"truncated":true`.
pub const UNSCANNED: &str = "[erk:unscanned]";

/// A report read from JSON, or ready to be written as JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDoc {
    /// The input's name (a path or any label), or `None` for stdin.
    pub source: Option<String>,
    pub findings: Vec<DocFinding>,
    /// The report is not the whole story: a string was cut or findings were left out. The input was
    /// still redacted in full; only this report is short.
    pub truncated: bool,
}

/// One finding: what, which rule, where and what replaced it. Never the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocFinding {
    pub kind: String,
    pub placeholder: String,
    /// The label of a known-secret hit.
    pub label: Option<String>,
    pub position: Position,
}

/// Where a finding is: one shape per way of scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Position {
    /// A whole-input scan: byte offsets, `end` after `start`.
    Span { start: u64, end: u64 },
    /// A transcript: a 1-based line and the field path in its JSON.
    Field { line: u64, field: String },
    /// A diff (`path`) or a log (`None`): 1-based line and byte column.
    Cell { path: Option<String>, line: u64, column: u64 },
}

/// Why a report was not read. It names a place or a limit and holds no byte of the text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadError {
    TooLarge,
    /// Not JSON of the schema's shape, at this line and column.
    Malformed {
        line: usize,
        column: usize,
    },
    UnsupportedVersion(u64),
    TooManyFindings,
    /// A string over its limit, or a kind, a placeholder or a position the schema does not allow,
    /// in the finding at this index (`None` for `source`).
    Invalid {
        finding: Option<usize>,
    },
    /// `count` is not the number of findings.
    CountMismatch,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "report is larger than {MAX_REPORT_BYTES} bytes"),
            Self::Malformed { line, column } => write!(f, "report is not valid at line {line}, column {column}"),
            Self::UnsupportedVersion(v) => write!(f, "report version {v} is not supported (this reader reads {REPORT_JSON_VERSION})"),
            Self::TooManyFindings => write!(f, "report has more than {MAX_FINDINGS} findings"),
            Self::Invalid { finding: Some(i) } => write!(f, "finding {i} is not valid"),
            Self::Invalid { finding: None } => write!(f, "source is not valid"),
            Self::CountMismatch => write!(f, "count is not the number of findings"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Every key of the report object, each once; a key of another name is skipped.
struct RawDoc {
    source: Option<String>,
    findings: Vec<RawFinding>,
    count: u64,
    truncated: bool,
}

/// Every key of a finding, each once, and `null` only where the schema allows it (`path`). A key
/// that is absent is `None`, so a missing `path` is not a `null` one.
struct RawFinding {
    kind: String,
    placeholder: String,
    label: Option<String>,
    start: Option<u64>,
    end: Option<u64>,
    line: Option<u64>,
    field: Option<String>,
    path: Option<Path>,
    column: Option<u64>,
}

/// A `path` that is present: a string, or `null` (a log cell).
enum Path {
    Null,
    Text(String),
}

/// The `version` alone, read before the rest so another version's shape is not "malformed".
struct Head(u64);

fn once<T, E: de::Error>(slot: &mut Option<T>, value: T, name: &'static str) -> Result<(), E> {
    match slot.replace(value) {
        Some(_) => Err(E::duplicate_field(name)),
        None => Ok(()),
    }
}

fn required<T, E: de::Error>(slot: Option<T>, name: &'static str) -> Result<T, E> {
    slot.ok_or_else(|| E::missing_field(name))
}

macro_rules! map_visitor {
    ($visitor:ident, $value:ty, $what:literal, |$map:ident| $body:block) => {
        struct $visitor;

        impl<'de> Visitor<'de> for $visitor {
            type Value = $value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($what)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut $map: A) -> Result<$value, A::Error> $body
        }

        impl<'de> Deserialize<'de> for $value {
            /// Only a JSON object: a struct written as an array is refused.
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserializer.deserialize_map($visitor)
            }
        }
    };
}

map_visitor!(HeadVisitor, Head, "a report object", |map| {
    let mut version = None;
    while let Some(key) = map.next_key::<String>()? {
        if key == "version" {
            once(&mut version, map.next_value::<u64>()?, "version")?;
        } else {
            map.next_value::<IgnoredAny>()?;
        }
    }
    Ok(Head(required(version, "version")?))
});

map_visitor!(DocVisitor, RawDoc, "a report object", |map| {
    let (mut source, mut findings, mut count, mut truncated) = (None, None, None, None);
    while let Some(key) = map.next_key::<String>()? {
        match key.as_str() {
            "source" => once(&mut source, map.next_value::<Option<String>>()?, "source")?,
            "findings" => once(&mut findings, map.next_value::<Vec<RawFinding>>()?, "findings")?,
            "count" => once(&mut count, map.next_value::<u64>()?, "count")?,
            "truncated" => once(&mut truncated, map.next_value::<bool>()?, "truncated")?,
            _ => {
                map.next_value::<IgnoredAny>()?;
            }
        }
    }
    Ok(RawDoc {
        source: required(source, "source")?,
        findings: required(findings, "findings")?,
        count: required(count, "count")?,
        truncated: truncated.unwrap_or(false),
    })
});

map_visitor!(FindingVisitor, RawFinding, "a finding object", |map| {
    let (mut kind, mut placeholder, mut label) = (None, None, None);
    let (mut start, mut end, mut line, mut field, mut path, mut column) = (None, None, None, None, None, None);
    while let Some(key) = map.next_key::<String>()? {
        match key.as_str() {
            "kind" => once(&mut kind, map.next_value::<String>()?, "kind")?,
            "placeholder" => once(&mut placeholder, map.next_value::<String>()?, "placeholder")?,
            "label" => once(&mut label, map.next_value::<String>()?, "label")?,
            "start" => once(&mut start, map.next_value::<u64>()?, "start")?,
            "end" => once(&mut end, map.next_value::<u64>()?, "end")?,
            "line" => once(&mut line, map.next_value::<u64>()?, "line")?,
            "field" => once(&mut field, map.next_value::<String>()?, "field")?,
            "path" => once(&mut path, map.next_value::<Option<String>>()?.map_or(Path::Null, Path::Text), "path")?,
            "column" => once(&mut column, map.next_value::<u64>()?, "column")?,
            _ => {
                map.next_value::<IgnoredAny>()?;
            }
        }
    }
    Ok(RawFinding {
        kind: required(kind, "kind")?,
        placeholder: required(placeholder, "placeholder")?,
        label,
        start,
        end,
        line,
        field,
        path,
        column,
    })
});

fn malformed(e: &serde_json::Error) -> ReadError {
    ReadError::Malformed { line: e.line(), column: e.column() }
}

impl ReportDoc {
    /// The document of a scan's report, with the same positions `Report::to_json` writes.
    pub fn from_report(report: &Report, source: Option<&str>) -> Self {
        let findings = report
            .findings()
            .iter()
            .map(|f| {
                let range = f.range();
                DocFinding {
                    kind: f.kind().name().to_owned(),
                    placeholder: f.placeholder().as_str().to_owned(),
                    label: f.label().map(str::to_owned),
                    position: Position::Span { start: range.start as u64, end: range.end as u64 },
                }
            })
            .collect();
        Self { source: source.map(str::to_owned), findings, truncated: false }
    }

    /// Reads a report: at most [`MAX_REPORT_BYTES`], version 1, unknown fields ignored, every
    /// limit checked. The version is read first: another one is `UnsupportedVersion` whatever shape
    /// the rest has. A key twice, a `null` where the schema has none, a key of another shape's
    /// position or a struct written as an array is refused.
    pub fn parse(text: &[u8]) -> Result<Self, ReadError> {
        if text.len() > MAX_REPORT_BYTES {
            return Err(ReadError::TooLarge);
        }
        let Head(version) = serde_json::from_slice(text).map_err(|e| malformed(&e))?;
        if version != u64::from(REPORT_JSON_VERSION) {
            return Err(ReadError::UnsupportedVersion(version));
        }
        let raw: RawDoc = serde_json::from_slice(text).map_err(|e| malformed(&e))?;
        if raw.findings.len() > MAX_FINDINGS {
            return Err(ReadError::TooManyFindings);
        }
        if raw.source.as_deref().is_some_and(|s| s.len() > MAX_TEXT_BYTES) {
            return Err(ReadError::Invalid { finding: None });
        }
        if usize::try_from(raw.count) != Ok(raw.findings.len()) {
            return Err(ReadError::CountMismatch);
        }
        let mut findings = Vec::with_capacity(raw.findings.len());
        for (i, f) in raw.findings.into_iter().enumerate() {
            findings.push(f.check().ok_or(ReadError::Invalid { finding: Some(i) })?);
        }
        Ok(Self { source: raw.source, findings, truncated: raw.truncated })
    }

    /// The report as one line of JSON, with the names scanned by a default [`Scanner`] (the
    /// built-in detectors); see [`ReportDoc::to_json_with`].
    pub fn to_json(&self) -> String {
        self.to_json_with(&Scanner::default())
    }

    /// The report as one line of JSON, keys in a fixed order, no trailing newline, at most
    /// [`MAX_REPORT_BYTES`] with room for one. `scanner` redacts each name (`source`, `path`,
    /// `field`) first, so pass the one that scanned the input to also catch its known secrets; a
    /// name it cannot scan is written as `[erk:unscanned]`. Then a string over its limit is cut and
    /// ends with [`CUT_MARK`]. Findings past [`MAX_FINDINGS`] or past the size, and findings the
    /// reader would refuse, are left out. Any of these writes `"truncated":true` after `count`,
    /// which is the number of findings written. For a report within the limits and with no secret
    /// in a name the text is the same as `Report::to_json`, and `parse` reads back what is written.
    pub fn to_json_with(&self, scanner: &Scanner) -> String {
        let mut truncated = self.truncated;
        let mut names = Names { scanner, seen: std::collections::HashMap::new(), unscanned: false };
        let mut out = format!("{{\"version\":{REPORT_JSON_VERSION},\"source\":");
        push_opt(&mut out, self.source.as_deref(), MAX_TEXT_BYTES, &mut names, &mut truncated);
        out.push_str(",\"findings\":[");
        let mut written = 0_usize;
        let mut one = String::new();
        for f in self.findings.iter().take(MAX_FINDINGS) {
            if !f.is_valid() {
                truncated = true;
                continue;
            }
            one.clear();
            f.write_json(&mut one, &mut names, &mut truncated);
            let comma = usize::from(written > 0);
            if out.len().saturating_add(comma).saturating_add(one.len()).saturating_add(TAIL_RESERVE) > MAX_REPORT_BYTES {
                truncated = true;
                break;
            }
            if written > 0 {
                out.push(',');
            }
            out.push_str(&one);
            written = written.saturating_add(1);
        }
        let _ = write!(out, "],\"count\":{written}");
        if truncated || names.unscanned || written < self.findings.len() {
            out.push_str(",\"truncated\":true");
        }
        out.push('}');
        out
    }
}

/// The names of one report, each scanned once.
struct Names<'a> {
    scanner: &'a Scanner,
    seen: std::collections::HashMap<String, String>,
    unscanned: bool,
}

impl Names<'_> {
    fn redacted(&mut self, name: &str) -> String {
        if let Some(done) = self.seen.get(name) {
            return done.clone();
        }
        let scanned = self.scanner.scan(name.as_bytes()).ok().and_then(|scan| String::from_utf8(scan.redacted).ok());
        let done = scanned.unwrap_or_else(|| {
            self.unscanned = true;
            UNSCANNED.to_owned()
        });
        self.seen.insert(name.to_owned(), done.clone());
        done
    }
}

impl DocFinding {
    /// What the reader accepts of a finding: a kind and placeholder of the right form and a
    /// position of one shape with `start < end` and a line and column from 1.
    fn is_valid(&self) -> bool {
        let position_ok = match &self.position {
            Position::Span { start, end } => start < end,
            Position::Field { line, .. } => *line >= 1,
            Position::Cell { line, column, .. } => *line >= 1 && *column >= 1,
        };
        position_ok && kind_and_placeholder_ok(&self.kind, &self.placeholder)
    }

    fn write_json(&self, out: &mut String, names: &mut Names<'_>, truncated: &mut bool) {
        out.push('{');
        match &self.position {
            Position::Span { .. } => {}
            Position::Field { line, field } => {
                let _ = write!(out, "\"line\":{line},\"field\":");
                push_name(out, field, MAX_TEXT_BYTES, names, truncated);
                out.push(',');
            }
            Position::Cell { path, line, column } => {
                out.push_str("\"path\":");
                push_opt(out, path.as_deref(), MAX_TEXT_BYTES, names, truncated);
                let _ = write!(out, ",\"line\":{line},\"column\":{column},");
            }
        }
        out.push_str("\"kind\":");
        push_str(out, &self.kind, usize::MAX, truncated);
        out.push_str(",\"placeholder\":");
        push_str(out, &self.placeholder, usize::MAX, truncated);
        if let Some(label) = &self.label {
            out.push_str(",\"label\":");
            push_str(out, label, MAX_LABEL_BYTES, truncated);
        }
        if let Position::Span { start, end } = self.position {
            let _ = write!(out, ",\"start\":{start},\"end\":{end}");
        }
        out.push('}');
    }
}

impl RawFinding {
    fn check(self) -> Option<DocFinding> {
        let short = |s: Option<&str>, max: usize| s.is_none_or(|s| s.len() <= max);
        if !(kind_and_placeholder_ok(&self.kind, &self.placeholder)
            && short(self.label.as_deref(), MAX_LABEL_BYTES)
            && short(self.path.as_ref().and_then(|p| if let Path::Text(t) = p { Some(t.as_str()) } else { None }), MAX_TEXT_BYTES)
            && short(self.field.as_deref(), MAX_TEXT_BYTES))
        {
            return None;
        }
        // Exactly one shape: every key of the others is absent, and `path` is present (a string or
        // `null`) only in a cell.
        let position = match (self.start, self.end, self.line, self.field, self.path, self.column) {
            (Some(start), Some(end), None, None, None, None) if start < end => Position::Span { start, end },
            (None, None, Some(line), Some(field), None, None) if line >= 1 => Position::Field { line, field },
            (None, None, Some(line), None, Some(path), Some(column)) if line >= 1 && column >= 1 => {
                Position::Cell { path: if let Path::Text(t) = path { Some(t) } else { None }, line, column }
            }
            _ => return None,
        };
        Some(DocFinding { kind: self.kind, placeholder: self.placeholder, label: self.label, position })
    }
}

fn kind_and_placeholder_ok(kind: &str, placeholder: &str) -> bool {
    let kind_ok =
        (1..=MAX_KIND_BYTES).contains(&kind.len()) && kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    kind_ok
        && placeholder_len(placeholder.as_bytes()) == Some(placeholder.len())
        && placeholder.strip_prefix("[ERK:").and_then(|p| p.strip_prefix(kind)).is_some_and(|p| p.starts_with([':', ']']))
}

/// `text` cut to `max` bytes on a character boundary, ending with [`CUT_MARK`] when it was cut.
fn bounded<'a>(text: &'a str, max: usize, truncated: &mut bool) -> std::borrow::Cow<'a, str> {
    if text.len() <= max {
        return std::borrow::Cow::Borrowed(text);
    }
    *truncated = true;
    let mut end = max.saturating_sub(CUT_MARK.len());
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    std::borrow::Cow::Owned(format!("{}{CUT_MARK}", &text[..end]))
}

fn push_str(out: &mut String, text: &str, max: usize, truncated: &mut bool) {
    out.push('"');
    escape_json(out, &bounded(text, max, truncated));
    out.push('"');
}

/// A name from the input: redacted, then cut.
fn push_name(out: &mut String, name: &str, max: usize, names: &mut Names<'_>, truncated: &mut bool) {
    let redacted = names.redacted(name);
    push_str(out, &redacted, max, truncated);
}

fn push_opt(out: &mut String, name: Option<&str>, max: usize, names: &mut Names<'_>, truncated: &mut bool) {
    match name {
        Some(name) => push_name(out, name, max, names, truncated),
        None => out.push_str("null"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLES: &[(&str, &str)] = &[
        ("whole", include_str!("../report-examples/whole.json")),
        ("transcript", include_str!("../report-examples/transcript.json")),
        ("diff", include_str!("../report-examples/diff.json")),
        ("log", include_str!("../report-examples/log.json")),
    ];

    #[test]
    fn the_examples_are_read_and_written_back_as_they_are() {
        for (name, text) in EXAMPLES {
            let doc = ReportDoc::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(doc.to_json(), text.trim_end(), "{name}");
        }
    }

    #[test]
    fn fields_a_reader_does_not_know_are_ignored() {
        let text = include_str!("../report-examples/unknown-fields.json");
        let doc = ReportDoc::parse(text.as_bytes()).expect("reads");
        assert_eq!(doc.findings.len(), 1);
        assert_eq!(doc.findings[0].position, Position::Span { start: 0, end: 40 });
    }

    #[test]
    fn another_version_is_refused() {
        let text = r#"{"version":2,"source":null,"findings":[],"count":0}"#;
        assert_eq!(ReportDoc::parse(text.as_bytes()), Err(ReadError::UnsupportedVersion(2)));
    }

    #[test]
    fn another_version_is_refused_whatever_its_shape() {
        for text in [r#"{"version":2,"results":[]}"#, r#"{"findings":{},"version":3}"#, r#"{"version":2,"findings":"x","count":"y"}"#] {
            let err = ReportDoc::parse(text.as_bytes());
            assert!(matches!(err, Err(ReadError::UnsupportedVersion(2 | 3))), "{text}: {err:?}");
        }
        for text in [r#"{"results":[]}"#, r#"{"version":"1"}"#, r#"{"version":1,"version":1}"#, "[1]", "7"] {
            assert!(matches!(ReportDoc::parse(text.as_bytes()), Err(ReadError::Malformed { .. })), "{text}");
        }
    }

    /// A finding of one shape with a key of another, a missing key, a null or a repeated key is
    /// refused, never read as a different shape.
    #[test]
    fn a_position_is_one_of_three_exact_shapes() {
        let p = r#""kind":"k","placeholder":"[ERK:k:0123abcd]""#;
        let refused = [
            format!(r#"{{{p},"start":0,"end":1,"path":"a"}}"#),
            format!(r#"{{{p},"start":0,"end":1,"path":null}}"#),
            format!(r#"{{{p},"start":0,"end":1,"line":1,"field":"f"}}"#),
            format!(r#"{{{p},"start":0,"end":1,"line":1,"column":1,"path":null}}"#),
            format!(r#"{{{p},"line":1,"field":"f","path":"a"}}"#),
            format!(r#"{{{p},"line":1,"field":"f","column":1}}"#),
            format!(r#"{{{p},"line":1,"column":1}}"#),
            format!(r#"{{{p},"line":1,"column":1,"field":"f","path":null}}"#),
            format!(r#"{{{p},"path":null,"line":1}}"#),
            format!(r#"{{{p},"start":0,"end":1,"line":null}}"#),
            format!(r#"{{{p},"start":0,"end":1,"label":null}}"#),
            format!(r#"{{{p},"start":0,"end":1,"start":0}}"#),
            format!(r#"{{{p},"start":0}}"#),
            format!("[{p},0]"),
            r#"["k","[ERK:k:0123abcd]",null,0,1,null,null,null,null]"#.to_owned(),
        ];
        for finding in refused {
            let text = format!(r#"{{"version":1,"source":null,"findings":[{finding}],"count":1}}"#);
            assert!(ReportDoc::parse(text.as_bytes()).is_err(), "{finding}");
        }
        let cell = |extra: &str| format!(r#"{{"version":1,"source":null,"findings":[{{{p},"line":2,"column":3{extra}}}],"count":1}}"#);
        assert!(ReportDoc::parse(cell("").as_bytes()).is_err(), "a diff cell without path is not a log cell");
        let log = ReportDoc::parse(cell(r#","path":null"#).as_bytes()).expect("a log cell");
        assert_eq!(log.findings[0].position, Position::Cell { path: None, line: 2, column: 3 });
        let diff = ReportDoc::parse(cell(r#","path":"a/b""#).as_bytes()).expect("a diff cell");
        assert_eq!(diff.findings[0].position, Position::Cell { path: Some("a/b".to_owned()), line: 2, column: 3 });
    }

    #[test]
    fn source_and_the_other_top_level_keys_are_required_and_exact() {
        for text in [
            r#"{"version":1,"findings":[],"count":0}"#,
            r#"{"version":1,"source":null,"count":0}"#,
            r#"{"version":1,"source":null,"findings":[]}"#,
            r#"{"version":1,"source":null,"findings":[],"count":0,"truncated":null}"#,
            r#"{"version":1,"source":null,"findings":[],"count":0,"count":0}"#,
            "[1,null,[],0]",
        ] {
            assert!(ReportDoc::parse(text.as_bytes()).is_err(), "{text}");
        }
        let doc = ReportDoc::parse(br#"{"version":1,"source":null,"findings":[],"count":0,"truncated":true}"#).expect("reads");
        assert!(doc.truncated);
        let doc = ReportDoc::parse(br#"{"version":1,"source":null,"findings":[],"count":0,"truncated":false}"#).expect("reads");
        assert!(!doc.truncated);
    }

    #[test]
    fn a_long_string_is_cut_on_a_character_boundary_with_a_mark() {
        let mut flag = false;
        assert_eq!(bounded("short", 8, &mut flag), "short");
        assert!(!flag);
        let text = "é".repeat(100);
        let cut = bounded(&text, 21, &mut flag);
        assert!(flag && cut.len() <= 21 && cut.ends_with(CUT_MARK), "{cut}");
        assert_eq!(&*bounded("abcdefghijkl", 12, &mut flag), "abcdefghijkl");
        assert_eq!(&*bounded("abcdefghijklm", 12, &mut flag), "abc[erk:cut]");
    }

    #[test]
    fn what_the_writer_writes_the_reader_reads_at_the_limits() {
        // A 5,000-byte transcript key and a 120-byte path on every one of 100,000 findings.
        let finding = |position| DocFinding {
            kind: "github-pat".to_owned(),
            placeholder: "[ERK:github-pat:0123abcd]".to_owned(),
            label: None,
            position,
        };
        let field = finding(Position::Field { line: 1, field: "k".repeat(5000) });
        let doc = ReportDoc { source: Some("s".repeat(9000)), findings: vec![field], truncated: false };
        let back = ReportDoc::parse(doc.to_json().as_bytes()).expect("a cut field is read");
        assert!(back.truncated);
        let Position::Field { field, .. } = &back.findings[0].position else { panic!("field") };
        assert!(field.len() <= MAX_TEXT_BYTES && field.ends_with(CUT_MARK));
        assert!(back.source.is_some_and(|s| s.len() <= MAX_TEXT_BYTES && s.ends_with(CUT_MARK)));

        let path = "p".repeat(120);
        let cells = (0..MAX_FINDINGS)
            .map(|i| finding(Position::Cell { path: Some(path.clone()), line: 1 + i as u64, column: 1 }))
            .collect::<Vec<_>>();
        let doc = ReportDoc { source: None, findings: cells, truncated: false };
        let json = doc.to_json();
        assert!(json.len() < MAX_REPORT_BYTES, "{}", json.len());
        let back = ReportDoc::parse(json.as_bytes()).expect("a report that fills the size is read");
        assert!(back.truncated && back.findings.len() < MAX_FINDINGS && !back.findings.is_empty());
        assert!(json.ends_with(r#","truncated":true}"#));

        let many = (0..=MAX_FINDINGS).map(|i| finding(Position::Span { start: i as u64, end: 1 + i as u64 })).collect::<Vec<_>>();
        let json = ReportDoc { source: None, findings: many, truncated: false }.to_json();
        let back = ReportDoc::parse(json.as_bytes()).expect("a report of the most findings is read");
        assert!(back.truncated && back.findings.len() == MAX_FINDINGS);
    }

    #[test]
    fn names_are_redacted_before_they_are_cut() {
        // No hex digit in the body: a placeholder's digest is 8 random ones, and would hold a window
        // like `abcd` or `0123` by chance.
        let token = format!("{}{}", "ghp_", "ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUV");
        let finding = |position| DocFinding {
            kind: "github-pat".to_owned(),
            placeholder: "[ERK:github-pat:f00dbabe]".to_owned(),
            label: None,
            position,
        };
        // The token starts just before the cut: unscanned, the cut would leave a prefix of it.
        let across = format!("{}{token}", "x/".repeat(MAX_TEXT_BYTES / 2 - 8));
        let doc = ReportDoc {
            source: Some(format!("dir/{token}/in.txt")),
            findings: vec![
                finding(Position::Cell { path: Some(format!("a/{token}")), line: 1, column: 1 }),
                finding(Position::Cell { path: Some(across.clone()), line: 1, column: 1 }),
                finding(Position::Field { line: 1, field: format!("{token}.key") }),
            ],
            truncated: false,
        };
        let json = doc.to_json();
        for window in token.as_bytes().windows(4) {
            assert!(!window.iter().all(u8::is_ascii_hexdigit), "a digest can hold {}", String::from_utf8_lossy(window));
            assert!(!json.as_bytes().windows(4).any(|w| w == window), "{}", String::from_utf8_lossy(window));
        }
        assert!(json.contains("[ERK:github-pat:"), "{json}");
        let back = ReportDoc::parse(json.as_bytes()).expect("reads");
        assert_eq!(back.findings.len(), 3);
        // Redacting a name is idempotent: a read report writes the same text.
        assert_eq!(back.to_json(), json);
        assert!(across.len() > MAX_TEXT_BYTES - 40, "the token is near the cut");
    }

    #[test]
    fn issue_108_a_redacted_name_holds_a_placeholder_and_does_not_set_truncated() {
        // A bundler's hashed file name: harmless, but it looks random. docs/report.md tells
        // consumers that a path with `[ERK:` in it is not a real one.
        let finding = DocFinding {
            kind: "github-pat".to_owned(),
            placeholder: "[ERK:github-pat:0123abcd]".to_owned(),
            label: None,
            position: Position::Cell { path: Some("assets/index-BxK9dQ2z.js".to_owned()), line: 3, column: 7 },
        };
        let json = ReportDoc { source: None, findings: vec![finding], truncated: false }.to_json();
        let back = ReportDoc::parse(json.as_bytes()).expect("reads");
        assert!(!back.truncated && !json.contains("truncated"), "{json}");
        let Position::Cell { path: Some(path), line: 3, column: 7 } = &back.findings[0].position else { panic!("{json}") };
        assert!(path.starts_with("[ERK:high-entropy:") && path.ends_with("].js"), "{path}");
    }

    #[test]
    fn a_finding_the_reader_would_refuse_is_left_out_and_marked() {
        let good = DocFinding {
            kind: "k".to_owned(),
            placeholder: "[ERK:k:0123abcd]".to_owned(),
            label: None,
            position: Position::Span { start: 0, end: 1 },
        };
        let bad = [
            Position::Span { start: 1, end: 1 },
            Position::Field { line: 0, field: String::new() },
            Position::Cell { path: None, line: 1, column: 0 },
        ];
        for position in bad {
            let doc = ReportDoc { source: None, findings: vec![DocFinding { position, ..good.clone() }, good.clone()], truncated: false };
            let back = ReportDoc::parse(doc.to_json().as_bytes()).expect("reads");
            assert_eq!(back.findings, vec![good.clone()]);
            assert!(back.truncated);
        }
        for (kind, placeholder) in [("K", "[ERK:K:0123abcd]"), ("k", "not a placeholder"), (&"k".repeat(65), "[ERK:k:0123abcd]")] {
            let finding = DocFinding { kind: kind.to_owned(), placeholder: placeholder.to_owned(), ..good.clone() };
            let back = ReportDoc::parse(ReportDoc { source: None, findings: vec![finding], truncated: false }.to_json().as_bytes())
                .expect("reads");
            assert!(back.findings.is_empty() && back.truncated);
        }
    }

    #[test]
    fn a_report_within_the_limits_is_not_marked() {
        let json = ReportDoc { source: Some("a".repeat(MAX_TEXT_BYTES)), findings: vec![], truncated: false }.to_json();
        assert!(!json.contains("truncated"));
    }

    #[test]
    fn the_limits_hold() {
        let ok = |count: usize| {
            let one = r#"{"kind":"k","placeholder":"[ERK:k:0123abcd]","start":0,"end":1}"#;
            format!(r#"{{"version":1,"source":null,"findings":[{}],"count":{count}}}"#, vec![one; count].join(","))
        };
        assert!(ReportDoc::parse(ok(3).as_bytes()).is_ok());
        assert_eq!(ReportDoc::parse(ok(MAX_FINDINGS.saturating_add(1)).as_bytes()), Err(ReadError::TooManyFindings));
        assert_eq!(ReportDoc::parse(&vec![b' '; MAX_REPORT_BYTES.saturating_add(1)]), Err(ReadError::TooLarge));
        let long = "a".repeat(MAX_TEXT_BYTES.saturating_add(1));
        let text = format!(r#"{{"version":1,"source":"{long}","findings":[],"count":0}}"#);
        assert_eq!(ReportDoc::parse(text.as_bytes()), Err(ReadError::Invalid { finding: None }));
        let text = ok(1).replace(r#""start":0,"end":1"#, r#""start":1,"end":1"#);
        assert_eq!(ReportDoc::parse(text.as_bytes()), Err(ReadError::Invalid { finding: Some(0) }));
        let text = ok(1).replace(r#""count":1"#, r#""count":2"#);
        assert_eq!(ReportDoc::parse(text.as_bytes()), Err(ReadError::CountMismatch));
    }

    #[test]
    fn a_placeholder_must_be_one_for_its_kind() {
        for placeholder in ["secret text", "[ERK:other:0123abcd]", "[ERK:k:0123abcd] tail", "[ERK:k:0123]"] {
            let text = format!(
                r#"{{"version":1,"source":null,"findings":[{{"kind":"k","placeholder":"{placeholder}","start":0,"end":1}}],"count":1}}"#
            );
            assert_eq!(ReportDoc::parse(text.as_bytes()), Err(ReadError::Invalid { finding: Some(0) }), "{placeholder}");
        }
    }

    #[test]
    fn an_error_holds_no_byte_of_the_text() {
        let text = r#"{"version":1,"source":"hunter2-planted","findings":"hunter2-planted","count":0}"#;
        let err = ReportDoc::parse(text.as_bytes()).expect_err("malformed");
        assert!(!format!("{err} {err:?}").contains("hunter2"));
    }

    #[test]
    fn a_whole_input_report_is_written_as_report_to_json_does() {
        let input = format!("token {}{} end", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
        let scan = crate::Scanner::default().scan(input.as_bytes()).expect("scans");
        assert!(!scan.report.is_empty());
        let doc = ReportDoc::from_report(&scan.report, Some("a.txt"));
        assert_eq!(doc.to_json(), scan.report.to_json(Some("a.txt")));
        assert_eq!(ReportDoc::parse(doc.to_json().as_bytes()), Ok(doc));
    }

    mod props {
        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        /// Upper-case letters no report field spells, as in the scanner's own property tests.
        const SAFE_UPPER: &[u8] = b"ABCDGHIJLMNOQTUVWXYZ";

        type Item = (u32, String, String, bool, u64, u64);
        type Raw = (u32, String, String, bool);
        type Bad = (u32, String, String, u64, u64);

        fn names(doc: &ReportDoc) -> Vec<&str> {
            let mut out: Vec<&str> = doc.source.as_deref().into_iter().collect();
            for f in &doc.findings {
                match &f.position {
                    Position::Field { field, .. } => out.push(field),
                    Position::Cell { path: Some(path), .. } => out.push(path),
                    _ => {}
                }
            }
            out
        }

        fn clip(text: String, max: usize) -> String {
            let mut end = text.len().min(max);
            while !text.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            text[..end].to_owned()
        }

        /// Any document, strings with quotes, controls and non-ASCII included, reads back as itself.
        #[test]
        fn reading_back_what_was_written_gives_the_same_report() {
            let one = gens::tuple((
                gens::u32_range(0..=2),
                gens::string().max_len(64),
                gens::string().max_len(64),
                gens::bool(),
                gens::u64_range(1..=u64::MAX / 2),
                gens::u64_range(1..=1000),
            ));
            property(
                (gens::vec(one, 0..=8), gens::bool(), gens::string().max_len(128)),
                |_cx, (items, has_source, source): (Vec<Item>, bool, String)| {
                    let findings = items
                        .into_iter()
                        .map(|(shape, text, label, has_label, a, b)| {
                            let position = match shape {
                                0 => Position::Span { start: a, end: a.saturating_add(b) },
                                1 => Position::Field { line: b, field: clip(text, MAX_TEXT_BYTES) },
                                _ => Position::Cell { path: has_label.then(|| clip(text, MAX_TEXT_BYTES)), line: a, column: b },
                            };
                            DocFinding {
                                kind: "github-pat".to_owned(),
                                placeholder: "[ERK:github-pat:0123abcd]".to_owned(),
                                label: has_label.then(|| clip(label, MAX_LABEL_BYTES)),
                                position,
                            }
                        })
                        .collect();
                    let doc = ReportDoc { source: has_source.then(|| clip(source, MAX_TEXT_BYTES)), findings, truncated: false };
                    let json = doc.to_json();
                    let back = ReportDoc::parse(json.as_bytes());
                    prop_assert!(back.is_ok(), "{back:?}");
                    let back = back.unwrap_or(doc.clone());
                    // Random text is no secret; if a detector took a stretch for one, the name says so.
                    if !names(&back).iter().any(|n| n.contains("[ERK:")) {
                        prop_assert_eq!(&back, &doc);
                    }
                    prop_assert_eq!(back.to_json(), json);
                },
            )
            .check();
        }

        /// Whatever strings, long or not, the writer writes, the reader reads: a cut string is within
        /// its limit and marked, and the report says it was cut.
        #[test]
        fn everything_written_is_read() {
            let long = gens::string().max_len(9000);
            let one = gens::tuple((gens::u32_range(0..=2), long.clone(), long.clone(), gens::bool()));
            property((gens::vec(one, 0..=6), gens::bool(), long), |_cx, (items, has_source, source): (Vec<Raw>, bool, String)| {
                let findings = items
                    .into_iter()
                    .map(|(shape, text, label, has_label)| DocFinding {
                        kind: "k".to_owned(),
                        placeholder: "[ERK:k:0123abcd]".to_owned(),
                        label: has_label.then_some(label),
                        position: match shape {
                            0 => Position::Span { start: 0, end: 1 },
                            1 => Position::Field { line: 1, field: text },
                            _ => Position::Cell { path: has_label.then_some(text), line: 1, column: 1 },
                        },
                    })
                    .collect();
                let doc = ReportDoc { source: has_source.then_some(source), findings, truncated: false };
                let json = doc.to_json();
                let back = ReportDoc::parse(json.as_bytes());
                prop_assert!(back.is_ok(), "{back:?}");
                let back = back.unwrap_or(doc.clone());
                if !back.truncated && !names(&back).iter().any(|n| n.contains("[ERK:")) {
                    prop_assert_eq!(&back, &doc);
                }
                prop_assert_eq!(back.to_json(), json);
            })
            .check();
        }

        /// Whatever `to_json` writes, `parse` reads, however wrong the document: a finding the reader
        /// would refuse is left out and the report says so.
        #[test]
        fn whatever_is_written_is_read_back_equal() {
            let one = gens::tuple((
                gens::u32_range(0..=2),
                gens::string().max_len(80),
                gens::string().max_len(40),
                gens::u64_range(0..=3),
                gens::u64_range(0..=3),
            ));
            property((gens::vec(one, 0..=8), gens::bool()), |_cx, (items, good_form): (Vec<Bad>, bool)| {
                let findings: Vec<DocFinding> = items
                    .into_iter()
                    .map(|(shape, text, kind, a, b)| {
                        let (kind, placeholder) =
                            if good_form { ("k".to_owned(), "[ERK:k:0123abcd]".to_owned()) } else { (kind, text.clone()) };
                        DocFinding {
                            kind,
                            placeholder,
                            label: None,
                            position: match shape {
                                0 => Position::Span { start: a, end: b },
                                1 => Position::Field { line: a, field: text },
                                _ => Position::Cell { path: None, line: a, column: b },
                            },
                        }
                    })
                    .collect();
                let doc = ReportDoc { source: None, findings, truncated: false };
                let json = doc.to_json();
                let back = ReportDoc::parse(json.as_bytes());
                prop_assert!(back.is_ok(), "{back:?} for {json}");
                let back = back.unwrap_or(doc.clone());
                prop_assert_eq!(back.to_json(), json.clone());
                let kept = doc.findings.iter().filter(|f| f.is_valid()).count();
                prop_assert_eq!(back.findings.len(), kept);
                prop_assert_eq!(back.truncated, kept < doc.findings.len() || json.contains("[erk:cut]"));
            })
            .check();
        }

        /// Random bytes never panic the reader.
        #[test]
        fn any_bytes_are_read_or_refused() {
            property(gens::bytes_len(0..=256), |_cx, bytes: Vec<u8>| {
                let _ = ReportDoc::parse(&bytes);
            })
            .check();
        }

        /// reseetz names a part of a receipt in `source` by its index, its SHA-256 commitment and the
        /// view, and refuses a report whose `source` is not that label byte for byte
        /// (tinkworks/reseetz#117). The digest must never be redacted as a random token.
        #[test]
        fn issue_108_a_reseetz_part_label_in_source_comes_back_unchanged() {
            property((gens::bytes_len(32..=32), gens::u32_range(0..=u32::MAX)), |_cx, (commitment, index): (Vec<u8>, u32)| {
                let hex: String = commitment.iter().map(|b| format!("{b:02x}")).collect();
                let report = crate::Scanner::default().scan(b"no secret").expect("scans").report;
                for prefix in ["reseetz-part", "reseetz-part-v2"] {
                    for view in ["raw", "text"] {
                        let label = format!("{prefix}:{index}:{hex}:{view}");
                        let json = report.to_json(Some(&label));
                        let back = ReportDoc::parse(json.as_bytes()).expect("reads");
                        prop_assert_eq!(back.source.as_deref(), Some(label.as_str()));
                        prop_assert!(!back.truncated);
                    }
                }
            })
            .check();
        }

        /// A secret planted in the input is in no part of the report's JSON, and the JSON reads back.
        #[test]
        fn no_report_holds_a_planted_secret() {
            let surrounding = gens::bytes_len(0..=24);
            let prop = property(
                (gens::bytes_len(40..=64), surrounding.clone(), surrounding),
                |cx, (mut body, prefix, suffix): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                    for (i, byte) in body.iter_mut().enumerate() {
                        let at = i.checked_rem(SAFE_UPPER.len()).unwrap_or(0);
                        if i.checked_rem(4) == Some(0) {
                            *byte = SAFE_UPPER[at];
                        } else {
                            *byte = b"abcdefghijklmnopqrstuvwxyz0123456789"[usize::from(*byte) % 36];
                        }
                    }
                    let mut secret = b"ghp_".to_vec();
                    secret.extend_from_slice(&body[..36]);
                    let mut input = prefix.clone();
                    input.push(b' ');
                    input.extend_from_slice(&secret);
                    input.push(b' ');
                    input.extend_from_slice(&suffix);
                    let scan = crate::Scanner::default().scan(&input).expect("scans");
                    let mut doc = ReportDoc::from_report(&scan.report, Some("input.txt"));
                    // The same secret in the names: a file name, a diff path, a transcript key, and a
                    // path whose token crosses the 4096-byte cut.
                    let token = String::from_utf8_lossy(&secret).into_owned();
                    doc.source = Some(format!("dir/{token}.txt"));
                    let finding = |position| DocFinding {
                        kind: "github-pat".to_owned(),
                        placeholder: "[ERK:github-pat:0123abcd]".to_owned(),
                        label: None,
                        position,
                    };
                    let long_path = format!("{}/{token}", "x".repeat(MAX_TEXT_BYTES - 10));
                    doc.findings.push(finding(Position::Cell { path: Some(format!("a/{token}/f.rs")), line: 1, column: 1 }));
                    doc.findings.push(finding(Position::Cell { path: Some(long_path), line: 1, column: 1 }));
                    doc.findings.push(finding(Position::Field { line: 1, field: format!("{token}.k") }));
                    let json = doc.to_json();
                    cx.collect("planted secret found");
                    prop_assert!(!scan.report.is_empty());
                    for window in secret.windows(4) {
                        prop_assert!(
                            !json.as_bytes().windows(4).any(|w| w == window),
                            "report holds {:?}",
                            String::from_utf8_lossy(window)
                        );
                    }
                    prop_assert!(ReportDoc::parse(json.as_bytes()).is_ok());
                },
            )
            .cover("planted secret found", 99.0);
            // The coverage check runs past the 100 runs that tear's 30 s budget is sized for. Only a
            // stress run sets a budget: a fixed one would not grow with `PBT_MAX_RUNS`.
            let prop = match crate::test_time::factor() {
                Some(_) => prop.total_generation_timeout_ms(u64::try_from(crate::test_time::cap(30).as_millis()).ok()),
                None => prop,
            };
            prop.check();
        }
    }
}

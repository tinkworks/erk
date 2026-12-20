//! The report as data: [`ReportDoc`] reads and writes the versioned JSON of
//! `docs/report.schema.json`, for the programs that show or store a report (waaagh, mek, reseetz).
//!
//! A reader gets text a stranger shaped, so it is bounded: the whole text, the findings and every
//! string have a limit, and an error names a position or a limit, never a byte of the text. It
//! reads version 1 and ignores fields it does not know, so a later additive field does not break it;
//! a different `version` is [`ReadError::UnsupportedVersion`].

use std::fmt;
use std::fmt::Write as _;

use serde::Deserialize;

use crate::report::{REPORT_JSON_VERSION, Report, escape_json, placeholder_len};

/// The longest report text [`ReportDoc::parse`] reads: 16 MiB, for the most findings at their
/// longest.
pub const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
/// The most findings in one report; the same as the scanner's default hit limit.
pub const MAX_FINDINGS: usize = 100_000;
/// The longest `source`, `path` or `field`, in bytes.
pub const MAX_TEXT_BYTES: usize = 4096;
/// The longest `label`, in bytes.
pub const MAX_LABEL_BYTES: usize = 64;
const MAX_KIND_BYTES: usize = 64;

/// A report read from JSON, or ready to be written as JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportDoc {
    /// The input's name (a path or any label), or `None` for stdin.
    pub source: Option<String>,
    pub findings: Vec<DocFinding>,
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

#[derive(Deserialize)]
struct RawDoc {
    version: u64,
    source: Option<String>,
    findings: Vec<RawFinding>,
    count: u64,
}

#[derive(Deserialize)]
struct RawFinding {
    kind: String,
    placeholder: String,
    label: Option<String>,
    start: Option<u64>,
    end: Option<u64>,
    line: Option<u64>,
    field: Option<String>,
    path: Option<String>,
    column: Option<u64>,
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
        Self { source: source.map(str::to_owned), findings }
    }

    /// Reads a report: at most [`MAX_REPORT_BYTES`], version 1, unknown fields ignored, every
    /// limit checked.
    pub fn parse(text: &[u8]) -> Result<Self, ReadError> {
        if text.len() > MAX_REPORT_BYTES {
            return Err(ReadError::TooLarge);
        }
        let raw: RawDoc = serde_json::from_slice(text).map_err(|e| ReadError::Malformed { line: e.line(), column: e.column() })?;
        if raw.version != u64::from(REPORT_JSON_VERSION) {
            return Err(ReadError::UnsupportedVersion(raw.version));
        }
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
        Ok(Self { source: raw.source, findings })
    }

    /// The report as one line of JSON, keys in a fixed order, no trailing newline. For a whole-input
    /// report the text is the same as `Report::to_json`.
    pub fn to_json(&self) -> String {
        let mut out = format!("{{\"version\":{REPORT_JSON_VERSION},\"source\":");
        push_opt(&mut out, self.source.as_deref());
        out.push_str(",\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('{');
            match &f.position {
                Position::Span { .. } => {}
                Position::Field { line, field } => {
                    let _ = write!(out, "\"line\":{line},\"field\":");
                    push_str(&mut out, field);
                    out.push(',');
                }
                Position::Cell { path, line, column } => {
                    out.push_str("\"path\":");
                    push_opt(&mut out, path.as_deref());
                    let _ = write!(out, ",\"line\":{line},\"column\":{column},");
                }
            }
            out.push_str("\"kind\":");
            push_str(&mut out, &f.kind);
            out.push_str(",\"placeholder\":");
            push_str(&mut out, &f.placeholder);
            if let Some(label) = &f.label {
                out.push_str(",\"label\":");
                push_str(&mut out, label);
            }
            if let Position::Span { start, end } = f.position {
                let _ = write!(out, ",\"start\":{start},\"end\":{end}");
            }
            out.push('}');
        }
        let _ = write!(out, "],\"count\":{}}}", self.findings.len());
        out
    }
}

impl RawFinding {
    fn check(self) -> Option<DocFinding> {
        let kind_ok = (1..=MAX_KIND_BYTES).contains(&self.kind.len())
            && self.kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let placeholder_ok = placeholder_len(self.placeholder.as_bytes()) == Some(self.placeholder.len())
            && self
                .placeholder
                .strip_prefix("[ERK:")
                .and_then(|p| p.strip_prefix(self.kind.as_str()))
                .is_some_and(|p| p.starts_with([':', ']']));
        let short = |s: &Option<String>, max: usize| s.as_ref().is_none_or(|s| s.len() <= max);
        if !(kind_ok
            && placeholder_ok
            && short(&self.label, MAX_LABEL_BYTES)
            && short(&self.path, MAX_TEXT_BYTES)
            && short(&self.field, MAX_TEXT_BYTES))
        {
            return None;
        }
        let position = match (self.start, self.end, self.line, self.field, self.column) {
            (Some(start), Some(end), None, None, None) if start < end => Position::Span { start, end },
            (None, None, Some(line), Some(field), None) if line >= 1 => Position::Field { line, field },
            (None, None, Some(line), None, Some(column)) if line >= 1 && column >= 1 => Position::Cell { path: self.path, line, column },
            _ => return None,
        };
        Some(DocFinding { kind: self.kind, placeholder: self.placeholder, label: self.label, position })
    }
}

fn push_str(out: &mut String, text: &str) {
    out.push('"');
    escape_json(out, text);
    out.push('"');
}

fn push_opt(out: &mut String, text: Option<&str>) {
    match text {
        Some(text) => push_str(out, text),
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
                    let doc = ReportDoc { source: has_source.then(|| clip(source, MAX_TEXT_BYTES)), findings };
                    let json = doc.to_json();
                    prop_assert_eq!(ReportDoc::parse(json.as_bytes()), Ok(doc.clone()));
                    prop_assert_eq!(ReportDoc::parse(json.as_bytes()).map(|d| d.to_json()), Ok(json));
                },
            )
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

        /// A secret planted in the input is in no part of the report's JSON, and the JSON reads back.
        #[test]
        fn no_report_holds_a_planted_secret() {
            let surrounding = gens::bytes_len(0..=24);
            property(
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
                    let doc = ReportDoc::from_report(&scan.report, Some("input.txt"));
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
                    prop_assert_eq!(ReportDoc::parse(json.as_bytes()), Ok(doc));
                },
            )
            .cover("planted secret found", 99.0)
            .check();
        }
    }
}

//! The report: what was found and where, never the secret.

use std::fmt;
use std::fmt::Write as _;
use std::ops::Range;

use crate::digest::{DIGEST_LEN, Digest};

/// The name of a family of secrets, such as `github-token` or `password-field`.
///
/// Names use `a`-`z`, `0`-`9` and `-`, which keeps placeholders parseable.
///
/// A `Kind` is made only by [`Kind::of`], from a type that implements [`KindName`]. The name is an
/// associated `const`: a `const` initializer runs at compile time, with no access to the input,
/// to a variable or to an allocation, so a `String` made at run time cannot become a name. (That
/// is why `Kind` has no `new(&'static str)`: `Box::leak` would turn any string into one.) Nothing
/// in a [`Report`], a placeholder or an error can therefore carry a byte of the input; a placeholder
/// adds only a keyed digest of the secret, which reveals nothing of it ([`Placeholder`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kind(&'static str);

/// The compile-time name of a [`Kind`]. Implement it on a unit type, one per kind:
///
/// ```text
/// struct GithubToken;
/// impl KindName for GithubToken {
///     const NAME: &'static str = "github-token";
/// }
/// let kind = Kind::of::<GithubToken>();
/// ```
pub trait KindName {
    /// `a`-`z`, `0`-`9` and `-`, not empty; anything else fails the build where [`Kind::of`] is used.
    const NAME: &'static str;
}

const fn check_name(name: &str) {
    let bytes = name.as_bytes();
    assert!(!bytes.is_empty(), "a kind needs a name");
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        assert!(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-', "a kind name is a-z, 0-9 and -");
        i = match i.checked_add(1) {
            Some(next) => next,
            None => break,
        };
    }
}

impl Kind {
    /// The kind named by `K`. A bad name is a compile error, not a panic at run time.
    pub const fn of<K: KindName>() -> Self {
        const { check_name(K::NAME) };
        Self(K::NAME)
    }

    pub const fn name(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// The text that replaces a secret in the output, such as `[ERK:github-pat:3f9a0c21]`: the
/// finding's [`Kind`], then a digest of the secret (eight hex digits) under a key that lives as long
/// as the [`Scanner`](crate::Scanner). The same secret gets the same placeholder in every scan of one
/// scanner, and different secrets almost never share one. Without the scanner's key the digest
/// reveals neither the secret's bytes nor its length, and every placeholder of a kind is as long as
/// every other. Within one scanner it links equal secrets and lets anyone who can scan text with it
/// confirm a guess, so do not share a long-lived scanner across users.
///
/// Only this crate makes one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Placeholder(String);

impl Placeholder {
    pub(crate) fn new(kind: Kind, digest: Digest) -> Self {
        Self(format!("[ERK:{kind}:{digest}]"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Placeholder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The longest kind name a placeholder is read with.
const MAX_KIND: usize = 64;

/// The length of the placeholder that starts `bytes`, if one does: `[ERK:<kind>:<digest>]`, or
/// `[ERK:<kind>]` as erk wrote it before placeholders had a digest. A kind is 1 to 64 bytes of
/// `a`-`z`, `0`-`9` and `-`, a digest exactly [`DIGEST_LEN`] lowercase hex digits. The detectors
/// skip a placeholder, so redacting twice changes nothing.
pub(crate) fn placeholder_len(bytes: &[u8]) -> Option<usize> {
    let rest = bytes.strip_prefix(b"[ERK:")?;
    let kind = rest.iter().take(MAX_KIND.saturating_add(1)).take_while(|&&b| is_kind_byte(b)).count();
    if !(1..=MAX_KIND).contains(&kind) {
        return None;
    }
    let tail = rest.get(kind..)?;
    let suffix = match tail.first()? {
        b']' => 1,
        b':' => {
            let digest = tail.get(1..)?.iter().take(DIGEST_LEN.saturating_add(1)).take_while(|&&b| is_digest_byte(b)).count();
            if digest != DIGEST_LEN || tail.get(DIGEST_LEN.saturating_add(1)) != Some(&b']') {
                return None;
            }
            DIGEST_LEN.saturating_add(2)
        }
        _ => return None,
    };
    Some(b"[ERK:".len().saturating_add(kind).saturating_add(suffix))
}

/// The placeholders in `text` whose kind `written` accepts, sorted and disjoint (a placeholder
/// holds no `[`, so none overlaps another). The scan passes the kinds of its own detectors: a
/// placeholder of another kind is text it did not write, and a key can hide in its kind
/// (`[ERK:key-<hex>]`), so it is read like any other text.
pub(crate) fn placeholder_spans(text: &[u8], written: impl Fn(&[u8]) -> bool) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let mut at = 0usize;
    while let Some(start) = find_open(text, at) {
        let rest = text.get(start..).unwrap_or_default();
        match placeholder_len(rest) {
            Some(len) => {
                let end = start.saturating_add(len);
                let kind = rest.get(b"[ERK:".len()..).unwrap_or_default();
                let kind = kind.get(..kind.iter().take_while(|&&b| is_kind_byte(b)).count()).unwrap_or_default();
                if written(kind) {
                    spans.push(start..end);
                }
                at = end;
            }
            None => at = start.saturating_add(1),
        }
    }
    spans
}

/// Where the first `[` at or after `at` is. Most texts have few, so it looks at [`OPEN_STEP`] bytes
/// together, read whole with no early end: that compiles to vector code.
fn find_open(text: &[u8], mut at: usize) -> Option<usize> {
    while let Some(step) = text.get(at..).and_then(<[u8]>::first_chunk::<OPEN_STEP>) {
        if step.iter().fold(0, |any, &b| any | u8::from(b == b'[')) != 0 {
            break;
        }
        at = at.saturating_add(OPEN_STEP);
    }
    text.get(at..)?.iter().position(|&b| b == b'[').map(|open| at.saturating_add(open))
}

/// How many bytes [`find_open`] looks at together.
const OPEN_STEP: usize = 32;

fn is_kind_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

fn is_digest_byte(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// `bytes` as text with each placeholder's digest dropped (`[ERK:<kind>:<digest>]` becomes
/// `[ERK:<kind>]`), for tests that compare output to a fixed string.
#[cfg(test)]
pub(crate) fn without_digests(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let rest = bytes.get(at..).unwrap_or_default();
        if let Some(len) = placeholder_len(rest) {
            let kind = rest.iter().skip(b"[ERK:".len()).take_while(|&&b| is_kind_byte(b)).count();
            out.extend_from_slice(rest.get(..b"[ERK:".len().saturating_add(kind)).unwrap_or_default());
            out.push(b']');
            at = at.saturating_add(len);
        } else {
            out.push(b);
            at = at.saturating_add(1);
        }
    }
    String::from_utf8(out).expect("utf-8")
}

/// One redacted secret: what it was, where it was in the input, and what replaced it.
///
/// The `label` is the user-chosen label of a known-secret hit (`kind` `known`), and `None` for
/// every other kind. It is user data chosen at enrollment, never bytes read from the input, and
/// it is not part of the placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    kind: Kind,
    range: Range<usize>,
    placeholder: Placeholder,
    label: Option<String>,
}

impl Finding {
    pub(crate) fn new(kind: Kind, range: Range<usize>, digest: Digest, label: Option<String>) -> Self {
        Self { kind, placeholder: Placeholder::new(kind, digest), range, label }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The secret's byte range in the input (not in the redacted output).
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    pub fn placeholder(&self) -> &Placeholder {
        &self.placeholder
    }

    /// The user-chosen label of a known-secret hit, and `None` for every other kind (or a known
    /// hit that was merged into another kind's finding).
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
}

/// The version of the JSON report written by [`Report::to_json`] and by the CLI's `--json`
/// summaries. A breaking change to the JSON shape bumps it; new optional finding fields may be
/// added within version 1.
pub const REPORT_JSON_VERSION: u32 = 1;

/// Every finding of one scan, in input order, none overlapping.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    findings: Vec<Finding>,
}

impl Report {
    pub(crate) fn new(findings: Vec<Finding>) -> Self {
        Self { findings }
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// True when nothing was found.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// The whole report as versioned JSON, one line with no trailing newline.
    ///
    /// The keys are always written in the same order:
    /// `{"version":1,"source":...,"findings":[...],"count":N}`. `source` is the string given (the
    /// input path, or any caller-chosen label) or `null` when `None`. Each finding lists `kind`,
    /// `placeholder`, `label` (only when [`Finding::label`] is `Some`), and `start` and `end` byte
    /// offsets in the input. A string is escaped like any JSON string; no byte of a secret is in
    /// the report, so none can appear here. A `source` over [`MAX_TEXT_BYTES`](crate::MAX_TEXT_BYTES) is
    /// cut, ending with [`CUT_MARK`](crate::CUT_MARK), and the report says `"truncated":true`. The CLI's `scan` and `redact` `--json` output is this
    /// string plus a newline.
    pub fn to_json(&self, source: Option<&str>) -> String {
        crate::ReportDoc::from_report(self, source).to_json()
    }
}

/// Escapes `text` for a JSON string body. Control characters below a space become `\u00xx`, and
/// the quote, backslash, newline, carriage return and tab get their short escapes.
pub(crate) fn escape_json(out: &mut String, text: &str) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_spans_are_the_placeholders_in_order() {
        let text = b"a [ERK:x:0123abcd] [ERK b [ERK:y] [[ERK:z:ffffffff]] [ERK:w:0123abc]";
        let found: Vec<&[u8]> = placeholder_spans(text, |_| true).into_iter().map(|r| &text[r]).collect();
        assert_eq!(found, [b"[ERK:x:0123abcd]".as_slice(), b"[ERK:y]", b"[ERK:z:ffffffff]"]);
        assert_eq!(placeholder_spans(b"", |_| true).len(), 0);
        let found: Vec<&[u8]> = placeholder_spans(text, |kind| kind != b"x").into_iter().map(|r| &text[r]).collect();
        assert_eq!(found, [b"[ERK:y]".as_slice(), b"[ERK:z:ffffffff]"]);
    }

    #[test]
    fn a_placeholder_is_found_wherever_it_starts() {
        for before in 0..3 * OPEN_STEP {
            for after in [0, 1, OPEN_STEP] {
                let text = format!("{}[ERK:x:0123abcd]{}", "a".repeat(before), "b".repeat(after));
                let spans = placeholder_spans(text.as_bytes(), |_| true);
                assert_eq!((spans.len(), spans.first()), (1, Some(&(before..before + 16))), "{before} before, {after} after");
            }
            assert_eq!(find_open("a".repeat(before).as_bytes(), 0), None);
        }
    }

    #[test]
    fn a_placeholder_is_read_with_or_without_its_digest() {
        for (text, len) in [
            ("[ERK:github-pat:0123abcd]", Some(25)),
            ("[ERK:github-pat:0123abcd] tail", Some(25)),
            ("[ERK:x:00000000]", Some(16)),
            ("[ERK:github-pat]", Some(16)),
            ("[ERK:github-pat:0123abc]", None),
            ("[ERK:github-pat:0123abcde]", None),
            ("[ERK:github-pat:0123ABCD]", None),
            ("[ERK:github-pat:]", None),
            ("[ERK::0123abcd]", None),
            ("[ERK:]", None),
            ("[ERK:Github:0123abcd]", None),
            ("[ERK:a:0123abcd:0123abcd]", None),
            ("[erk:github-pat:0123abcd]", None),
        ] {
            assert_eq!(placeholder_len(text.as_bytes()), len, "{text}");
        }
        let long = format!("[ERK:{}:0123abcd]", "a".repeat(64));
        assert_eq!(placeholder_len(long.as_bytes()), Some(long.len()));
        assert_eq!(placeholder_len(format!("[ERK:{}:0123abcd]", "a".repeat(65)).as_bytes()), None);
    }

    #[test]
    fn every_placeholder_of_a_kind_is_as_long_whatever_the_digest() {
        struct Name;
        impl KindName for Name {
            const NAME: &'static str = "github-pat";
        }
        let kind = Kind::of::<Name>();
        let key = crate::digest::DigestKey::random();
        let short = Placeholder::new(kind, crate::digest::digest(&key, b"x")).as_str().len();
        let long = Placeholder::new(kind, crate::digest::digest(&key, &[b'x'; 4096])).as_str().len();
        assert_eq!(short, long);
        assert_eq!(short, "[ERK:github-pat:]".len() + DIGEST_LEN);
    }

    #[test]
    fn without_digests_drops_only_the_digest() {
        assert_eq!(without_digests(b"a [ERK:x:0123abcd] b [ERK:y] [ERK:z:0123] c"), "a [ERK:x] b [ERK:y] [ERK:z:0123] c");
    }

    struct GithubPat;
    impl KindName for GithubPat {
        const NAME: &'static str = "github-pat";
    }

    struct Known;
    impl KindName for Known {
        const NAME: &'static str = "known";
    }

    #[test]
    fn report_json_is_versioned_and_has_deterministic_key_order() {
        assert_eq!(REPORT_JSON_VERSION, 1);
        assert_eq!(Report::default().to_json(None), r#"{"version":1,"source":null,"findings":[],"count":0}"#);
        assert_eq!(Report::default().to_json(Some("file.txt")), r#"{"version":1,"source":"file.txt","findings":[],"count":0}"#);

        let key = crate::digest::DigestKey::random();
        let first_digest = crate::digest::digest(&key, b"first");
        let second_digest = crate::digest::digest(&key, b"second");
        let github = Kind::of::<GithubPat>();
        let known = Kind::of::<Known>();
        let report = Report::new(vec![
            Finding::new(github, 0..40, first_digest, None),
            Finding::new(known, 41..50, second_digest, Some("my label".to_owned())),
        ]);
        let first = format!("[ERK:github-pat:{first_digest}]");
        let second = format!("[ERK:known:{second_digest}]");
        let expected = format!(
            "{{\"version\":1,\"source\":\"file.txt\",\"findings\":[{{\"kind\":\"github-pat\",\"placeholder\":\"{first}\",\"start\":0,\"end\":40}},{{\"kind\":\"known\",\"placeholder\":\"{second}\",\"label\":\"my label\",\"start\":41,\"end\":50}}],\"count\":2}}"
        );
        let json = report.to_json(Some("file.txt"));
        assert_eq!(json, expected);
        assert_eq!(json, report.to_json(Some("file.txt")), "the serializer is deterministic");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("report JSON parses");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["source"], "file.txt");
        assert_eq!(parsed["count"], 2);
        assert_eq!(parsed["findings"][0]["kind"], "github-pat");
        assert_eq!(parsed["findings"][0]["placeholder"], first);
        assert!(parsed["findings"][0].get("label").is_none(), "a format finding has no label");
        assert_eq!(parsed["findings"][0]["start"], 0);
        assert_eq!(parsed["findings"][0]["end"], 40);
        assert_eq!(parsed["findings"][1]["kind"], "known");
        assert_eq!(parsed["findings"][1]["placeholder"], second);
        assert_eq!(parsed["findings"][1]["label"], "my label");
        assert_eq!(parsed["findings"][1]["start"], 41);
        assert_eq!(parsed["findings"][1]["end"], 50);
    }

    #[test]
    fn report_json_escapes_source_and_label_and_stays_valid_json() {
        let source = "a\"b\\c\n\t\r\u{0001}é/路径.txt";
        let label = "line\n\"quote\"\\slash\t\u{0007}é";
        let key = crate::digest::DigestKey::random();
        let digest = crate::digest::digest(&key, b"secret");
        let report = Report::new(vec![Finding::new(Kind::of::<Known>(), 3..9, digest, Some(label.to_owned()))]);
        let json = report.to_json(Some(source));
        assert!(!json.contains('\n') && !json.contains('\t') && !json.contains('\r'), "raw control character in JSON: {json:?}");
        assert!(json.contains("\\\"b\\\\c\\n\\t\\r\\u0001"), "escaped source in: {json}");
        assert!(json.contains("\\\"quote\\\"\\\\slash\\t\\u0007é"), "escaped label in: {json}");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("escaped JSON parses");
        assert_eq!(parsed["source"], source);
        assert_eq!(parsed["findings"][0]["label"], label);
        assert_eq!(parsed["findings"][0]["kind"], "known");
        assert_eq!(parsed["findings"][0]["placeholder"], format!("[ERK:known:{digest}]"));
        assert_eq!(parsed["findings"][0]["start"], 3);
        assert_eq!(parsed["findings"][0]["end"], 9);
        assert_eq!(parsed["count"], 1);
    }

    #[test]
    fn report_json_from_a_real_scan_carries_no_secret_bytes() {
        let secret = format!("ghp_{}", "aB3".repeat(12));
        let input = format!("token {secret}\n");
        let scan = crate::Scanner::default().scan(input.as_bytes()).expect("scan input");
        let json = scan.report.to_json(None);
        assert!(!json.contains(&secret), "secret leaked into report JSON: {json}");
        assert!(!json.contains("aB3aB3"), "part of the secret leaked: {json}");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("report JSON parses");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["source"], serde_json::Value::Null);
        assert_eq!(parsed["count"], 1);
        assert_eq!(parsed["findings"][0]["kind"], "github-pat");
        assert!(parsed["findings"][0]["placeholder"].as_str().is_some_and(|p| p.starts_with("[ERK:github-pat:") && p.ends_with(']')));
        assert_eq!(parsed["findings"][0]["start"], 6);
        let end = 6usize.checked_add(secret.len()).expect("end fits");
        assert_eq!(parsed["findings"][0]["end"], end);
        assert!(parsed["findings"][0].get("label").is_none());
    }
}

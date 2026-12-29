//! The entry point: run the detectors, merge their hits, redact, report.

use std::ops::Range;

use crate::blocks::Blocks;
use crate::classifier::{Classifier, DecisionPolicy};
use crate::context::Field;
use crate::detect::{Detector, Hits, builtin, builtin_with_classifier};
use crate::digest::{DigestKey, digest};
use crate::error::{Limits, ScanError};
use crate::report::{Finding, Kind, Report, placeholder_spans};
use crate::stream::MAX_MATCH_SPAN;

/// The most passes of the detectors over one input: the first reads the input, and each later one the
/// redacted text, until one finds nothing new. Text with no secret takes one pass and text with
/// secrets two; a third or fourth is needed only where a redaction uncovers another secret (2 of
/// 1,000,000 random mixes of key, URL and header syntax needed four). A scan whose last pass still
/// finds something new fails with [`ScanError::Unsettled`]; a merged or fixed-point finding wider
/// than `MAX_MATCH_SPAN` fails with [`ScanError::MergedFindingTooLarge`]. Both fail closed with no
/// output.
pub const MAX_PASSES: usize = 8;

/// A detector's range with the detector's kind and optional user label (known hits only).
#[derive(Clone)]
struct Hit {
    kind: Kind,
    range: Range<usize>,
    label: Option<String>,
}

/// What one scan produced: the redacted input and the report of what was redacted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// The input with each finding's range replaced by its placeholder.
    pub redacted: Vec<u8>,
    pub report: Report,
}

/// A set of detectors and the limits they run under. Scanning takes `&self`, so one scanner can
/// serve every scan of a run.
///
/// A scanner is one run: it draws a random key when it is built, and the digest in each
/// [`Placeholder`](crate::Placeholder) is keyed with it. So a secret gets the same placeholder in
/// every scan of one scanner, and a different one from another scanner. Within one scanner, anyone
/// who can scan text of their choice and see the output can confirm a guess of a secret by its
/// digest, so build a new scanner per run or per user; do not share a long-lived one across users or
/// trust boundaries.
pub struct Scanner {
    /// Each detector with its [`Detector::shortest_text`], asked for once.
    detectors: Vec<(usize, Box<dyn Detector>)>,
    /// The name of each detector's kind, sorted once here and not for each text.
    kinds: Vec<&'static [u8]>,
    limits: Limits,
    key: DigestKey,
    /// The least [`Detector::shortest_text`] of the detectors: a shorter text has no hit.
    shortest: usize,
    /// True only for [`Scanner::default`] before its limits are changed: the built-in detectors
    /// under the default limits cannot fail on a small input, so streaming skips the per-feed
    /// probe for it.
    builtin_defaults: bool,
}

impl Default for Scanner {
    /// The [`builtin`] detectors under the default [`Limits`].
    fn default() -> Self {
        Self { builtin_defaults: true, ..Self::new(builtin()) }
    }
}

impl Scanner {
    pub fn new(detectors: Vec<Box<dyn Detector>>) -> Self {
        let detectors: Vec<_> = detectors.into_iter().map(|detector| (detector.shortest_text(), detector)).collect();
        let shortest = detectors.iter().map(|(shortest, _)| *shortest).min().unwrap_or(0);
        let mut kinds: Vec<&'static [u8]> = detectors.iter().map(|(_, detector)| detector.kind().name().as_bytes()).collect();
        kinds.sort_unstable();
        Self { detectors, kinds, limits: Limits::default(), key: DigestKey::random(), shortest, builtin_defaults: false }
    }

    /// The [`builtin`] detectors under the default [`Limits`] with `classifier` attached to the
    /// entropy detector only, and `policy` deciding when its decision suppresses a candidate.
    ///
    /// Only entropy candidates reach the classifier; provider-format, context and known-secret
    /// hits are never gated by a model. Chain [`Self::with_limits`] to change limits (the
    /// classifier stays attached). [`Self::default`] and [`builtin`] attach no classifier and
    /// scanning without one is unchanged. Use [`builtin_with_classifier`] directly to add
    /// detectors, such as a known-secret matcher, alongside the classifier.
    pub fn with_classifier(classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Self {
        Self::new(builtin_with_classifier(classifier, policy))
    }

    /// Whether a streaming feed should scan a small buffer immediately to surface errors: not for
    /// the default built-in scanner under unchanged limits, whose small inputs cannot fail.
    pub(crate) fn probes_small_streams(&self) -> bool {
        !self.builtin_defaults || self.limits != Limits::default()
    }

    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Scans `input` and returns it redacted, with a report. Fails closed: on an error there is no
    /// output (see the crate docs, "Errors and limits").
    ///
    /// Redaction runs to a fixed point, so redacting the output again changes nothing. Replacing a
    /// secret with its placeholder changes the text around it, and a detector that reads that text
    /// (a key's value, a URL, where a high-entropy word ends) can then find a secret it missed in the
    /// input: `token: ghp_… password=hunter2x` reads `password=…` only once the key is
    /// `[ERK:github-pat:…]`. So the detectors read each redacted text again. A hit there is mapped
    /// back to the input (a hit on part of a placeholder covers that placeholder's whole secret) and
    /// joins the hits so far, and the scan returns the output of the first pass that finds nothing
    /// new. Each pass is linear, and there are at most [`MAX_PASSES`].
    pub fn scan(&self, input: &[u8]) -> Result<Scan, ScanError> {
        self.scan_as(input, None, Vec::new(), Vec::new())
    }

    /// Scans `value` as [`Self::scan`] does, knowing it is the whole value of `field` in a parsed
    /// document. A text scan reads `"password": "…"` with the name next to the value; a caller that took
    /// the document apart has them separately, and this finds what the name gives away: the whole value,
    /// or its credentials when the name is a header's. With [`Field::NONE`] it is [`Self::scan`].
    pub fn scan_field(&self, field: Field, value: &[u8]) -> Result<Scan, ScanError> {
        // Most values are no secret by their name: those take the shorter way of any text. One with a hit
        // is read again with its name, as its redacted form may be a secret by it.
        if !field.names_secret(value) {
            let scan = self.scan(value)?;
            if field == Field::NONE || scan.report.is_empty() {
                return Ok(scan);
            }
        }
        self.scan_as(value, Some(field), Vec::new(), Vec::new())
    }

    /// Scans `input`, a part of a text, as [`Self::scan_field`] does, knowing which of it is in the text's
    /// PEM `blocks`. The lines of a private key are redacted and reported as `private-key-block`, and each
    /// takes a slot of the limit; the entropy detector reads no public block.
    pub fn scan_part(&self, field: Field, input: &[u8], blocks: &Blocks) -> Result<Scan, ScanError> {
        if blocks.is_empty() {
            return self.scan_field(field, input);
        }
        let kind = Kind::of::<crate::formats::PrivateKeyBlock>();
        if let Some(range) = blocks.keys.iter().find(|range| range.start >= range.end || range.end > input.len()) {
            return Err(ScanError::InvalidHit { kind, range: range.clone(), input_len: input.len() });
        }
        if blocks.keys.len() > self.limits.max_hits {
            return Err(ScanError::TooManyHits { limit: self.limits.max_hits });
        }
        let hits = blocks.keys.iter().map(|range| Hit { kind, range: widen_to_chars(input, range.clone()), label: None }).collect();
        self.scan_as(input, (field != Field::NONE).then_some(field), hits, blocks.public.clone())
    }

    /// `hits` are the ones known before any detector runs, and `public` the parts known to be public.
    fn scan_as(&self, input: &[u8], field: Option<Field>, mut hits: Vec<Hit>, public: Vec<Range<usize>>) -> Result<Scan, ScanError> {
        if input.len() > self.limits.max_input_bytes {
            return Err(ScanError::InputTooLarge { len: input.len(), limit: self.limits.max_input_bytes });
        }
        if hits.is_empty() && input.len() < field.map_or(self.shortest, |_| 1) {
            return Ok(Scan { redacted: input.to_vec(), report: Report::default() });
        }
        hits.extend(self.detect(input, field, hits.len(), public)?);
        let mut passes: usize = 1;
        loop {
            let merged = merge(hits.clone());
            if let Some(hit) = merged.iter().find(|hit| hit.range.len() > MAX_MATCH_SPAN) {
                return Err(ScanError::MergedFindingTooLarge { span: hit.range.len(), limit: MAX_MATCH_SPAN });
            }
            let findings = self.findings(input, merged);
            let (redacted, spans) = redact(input, &findings);
            if spans.is_empty() {
                return Ok(Scan { redacted, report: Report::new(findings) });
            }
            if passes >= MAX_PASSES {
                return Err(ScanError::Unsettled { passes });
            }
            passes = passes.saturating_add(1);
            // The public parts are elsewhere now. Reading them can only redact more.
            let found = self.detect(&redacted, field, hits.len(), Vec::new())?;
            if found.is_empty() {
                return Ok(Scan { redacted, report: Report::new(findings) });
            }
            hits.extend(found.into_iter().map(|hit| Hit { kind: hit.kind, range: to_input(&spans, hit.range), label: hit.label }));
        }
    }

    /// One pass of every detector over `text`, in order; `earlier` hits already took a slot of the
    /// limit each. A placeholder in `text` of a kind one of this scanner's detectors has is opaque
    /// (see [`Hits`]): an unlabeled hit inside one is dropped, so the same rule holds for text we
    /// just wrote and text we are given. Such a placeholder holds only a kind name and a digest, so
    /// no secret; one of any other kind (`[ERK:key-<hex>]`) is read like any other text, since a key
    /// fits in its kind. The hits are ranges of `text`, widened to whole characters and to whole
    /// opaque placeholders.
    fn detect(&self, text: &[u8], field: Option<Field>, earlier: usize, public: Vec<Range<usize>>) -> Result<Vec<Hit>, ScanError> {
        let opaque: std::sync::Arc<[Range<usize>]> = placeholder_spans(text, |kind| self.kinds.binary_search(&kind).is_ok()).into();
        let mut covered: Vec<Range<usize>> = Vec::new();
        let mut hits: Vec<Hit> = Vec::new();
        let pass = std::sync::Arc::new(crate::detect::Pass::knowing(field, public));
        // The shortest text of a detector counts the name in, which a field's value comes without.
        for (_, detector) in self.detectors.iter().filter(|(shortest, _)| field.is_some() || text.len() >= *shortest) {
            // A fresh, capped, append-only sink per detector: it cannot touch earlier hits.
            let taken = earlier.saturating_add(hits.len());
            let mut sink = Hits::sharing(
                self.limits.max_hits.saturating_sub(taken),
                self.limits.max_hits,
                std::mem::take(&mut covered),
                opaque.clone(),
                pass.clone(),
            );
            detector.detect(text, &mut sink);
            if sink.overflowed() {
                return Err(ScanError::TooManyHits { limit: self.limits.max_hits });
            }
            let parts = sink.into_parts();
            let (ranges, labels, before) = (parts.ranges, parts.labels, parts.covered);
            // The outermost hits so far: a later hit inside one of them takes no slot of the limit.
            covered = before;
            if ranges.is_empty() {
                continue;
            }
            let kind = detector.kind();
            for (range, label) in ranges.into_iter().zip(labels) {
                if range.start >= range.end || range.end > text.len() {
                    return Err(ScanError::InvalidHit { kind, range, input_len: text.len() });
                }
                let range = widen_to_placeholders(&opaque, widen_to_chars(text, range));
                covered.push(range.clone());
                hits.push(Hit { kind, range, label });
            }
            covered = outermost(covered);
        }
        Ok(hits)
    }

    /// Each merged hit as a finding, its placeholder keyed with this scanner's digest of the bytes
    /// it covers. `merged` are inside `input`.
    fn findings(&self, input: &[u8], merged: Vec<Hit>) -> Vec<Finding> {
        merged
            .into_iter()
            .map(|hit| {
                let secret = input.get(hit.range.clone()).unwrap_or_default();
                Finding::new(hit.kind, hit.range, digest(&self.key, secret), hit.label)
            })
            .collect()
    }
}

/// Widens a valid range so neither end falls inside a UTF-8 character: a start on a continuation
/// byte (`0b10xx_xxxx`) moves back to its lead byte, an end before one moves forward past it, at
/// most three bytes each way (the longest tail of a character).
fn widen_to_chars(input: &[u8], range: std::ops::Range<usize>) -> std::ops::Range<usize> {
    let continuation = |i: usize| input.get(i).is_some_and(|b| b & 0xC0 == 0x80);
    let (mut start, mut end) = (range.start, range.end);
    for _ in 0..3 {
        match start.checked_sub(1) {
            Some(prev) if continuation(start) => start = prev,
            _ => break,
        }
    }
    for _ in 0..3 {
        match end.checked_add(1) {
            Some(next) if continuation(end) => end = next,
            _ => break,
        }
    }
    start..end
}

/// Widens a range so neither end falls inside a placeholder: a placeholder a hit cuts into is
/// covered whole, as its secret is. `spans` are sorted and disjoint.
fn widen_to_placeholders(spans: &[Range<usize>], range: Range<usize>) -> Range<usize> {
    let mut start = range.start;
    let mut end = range.end;
    if let Some(span) = spans.get(spans.partition_point(|s| s.end <= range.start))
        && span.start < range.start
    {
        start = span.start;
    }
    if let Some(span) = spans.partition_point(|s| s.start < range.end).checked_sub(1).and_then(|i| spans.get(i))
        && span.end > range.end
    {
        end = span.end;
    }
    start..end
}

/// The ranges of `ranges` that lie inside no other, sorted: their starts and their ends both rise.
/// Ranges are kept whole, never joined, so a range lies inside one of `ranges` exactly when it lies
/// inside the last of these that starts at or before it. A hit inside a single earlier hit is folded
/// into that hit's finding, kind included, whether it is kept or not; a hit that only two earlier
/// hits cover together, touching or overlapping, can join them into one finding, so it is kept.
fn outermost(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_unstable_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut kept: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if kept.last().is_none_or(|last| range.end > last.end) {
            kept.push(range);
        }
    }
    kept
}

/// Sorts hits by start (longest first on a tie) and folds each overlapping run into one hit with the
/// first hit's kind and label, so it gets one placeholder. Touching hits (`a.end == b.start`) stay
/// separate. The sort is stable, so hits with the same range keep detector order (and, within one
/// detector, push order); a labeled known hit that merges into an earlier or longer hit of another
/// kind adds no label, and a non-known hit that merges into a labeled known representative keeps
/// the known label.
fn merge(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by(|a, b| a.range.start.cmp(&b.range.start).then(b.range.end.cmp(&a.range.end)));
    let mut merged: Vec<Hit> = Vec::with_capacity(hits.len());
    for hit in hits {
        match merged.last_mut() {
            Some(last) if hit.range.start < last.range.end => last.range.end = last.range.end.max(hit.range.end),
            _ => merged.push(hit),
        }
    }
    merged
}

/// Where one finding sits in the input and where its placeholder sits in the redacted output.
struct Span {
    input: Range<usize>,
    output: Range<usize>,
}

/// The input with each finding's range replaced by its placeholder, and where each placeholder went.
/// `findings` are sorted, disjoint and inside `input`.
fn redact(input: &[u8], findings: &[Finding]) -> (Vec<u8>, Vec<Span>) {
    let mut out = Vec::with_capacity(input.len());
    let mut spans = Vec::with_capacity(findings.len());
    let mut at = 0;
    for finding in findings {
        let range = finding.range();
        out.extend_from_slice(input.get(at..range.start).unwrap_or_default());
        let start = out.len();
        out.extend_from_slice(finding.placeholder().as_str().as_bytes());
        spans.push(Span { input: range.clone(), output: start..out.len() });
        at = range.end;
    }
    out.extend_from_slice(input.get(at..).unwrap_or_default());
    (out, spans)
}

/// A non-empty range of the redacted output as a range of the input: bytes outside placeholders map
/// one to one, and a range that starts or ends inside a placeholder covers that placeholder's whole
/// secret. `spans` are sorted, as [`redact`] makes them.
fn to_input(spans: &[Span], range: Range<usize>) -> Range<usize> {
    // Where output byte `at` came from: a placeholder's whole secret, or one byte of the input.
    let source = |at: usize| match spans.partition_point(|s| s.output.start <= at).checked_sub(1).and_then(|i| spans.get(i)) {
        None => at..at.saturating_add(1),
        Some(span) if at < span.output.end => span.input.clone(),
        Some(span) => {
            let byte = span.input.end.saturating_add(at.saturating_sub(span.output.end));
            byte..byte.saturating_add(1)
        }
    };
    source(range.start).start..source(range.end.saturating_sub(1)).end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{KindName, without_digests};

    struct TestSecretName;
    impl KindName for TestSecretName {
        const NAME: &'static str = "test-secret";
    }
    struct OtherName;
    impl KindName for OtherName {
        const NAME: &'static str = "other";
    }

    struct ThirdName;
    impl KindName for ThirdName {
        const NAME: &'static str = "third";
    }

    const TEST_SECRET: Kind = Kind::of::<TestSecretName>();
    const THIRD: Kind = Kind::of::<ThirdName>();
    const OTHER: Kind = Kind::of::<OtherName>();

    /// Finds every occurrence of a fixed needle.
    struct Needle(&'static [u8], Kind);

    impl Detector for Needle {
        fn kind(&self) -> Kind {
            self.1
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            let n = self.0.len();
            for start in 0..input.len().saturating_sub(n.saturating_sub(1)) {
                if input.get(start..start.saturating_add(n)) == Some(self.0) {
                    hits.push(start..start.saturating_add(n));
                }
            }
        }
    }

    /// A labeled hit, as a known-secret matcher reports it; nothing in redacted text, as the
    /// built-in detectors do.
    struct LabeledHit(Kind, Range<usize>, &'static str);

    impl Detector for LabeledHit {
        fn kind(&self) -> Kind {
            self.0
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            if input.windows(5).any(|w| w == b"[ERK:") {
                return;
            }
            hits.push_labeled(self.1.clone(), self.2.to_owned());
        }
    }

    /// Returns the ranges it was given, whatever the input, but nothing in redacted text (text with a
    /// placeholder), as the built-in detectors do: so the scan's second pass finds nothing new.
    struct Fixed(Kind, Vec<Range<usize>>);

    impl Detector for Fixed {
        fn kind(&self) -> Kind {
            self.0
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            if input.windows(5).any(|w| w == b"[ERK:") {
                return;
            }
            for range in &self.1 {
                hits.push(range.clone());
            }
        }
    }

    /// One `Fixed` detector per kind, in the order the kinds first appear.
    fn fixed(ranges: &[(Kind, Range<usize>)]) -> Scanner {
        let mut kinds: Vec<Kind> = Vec::new();
        for (kind, _) in ranges {
            if !kinds.contains(kind) {
                kinds.push(*kind);
            }
        }
        Scanner::new(
            kinds
                .into_iter()
                .map(|kind| {
                    let own = ranges.iter().filter(|(k, _)| *k == kind).map(|(_, r)| r.clone()).collect();
                    Box::new(Fixed(kind, own)) as Box<dyn Detector>
                })
                .collect(),
        )
    }

    /// Each finding's kind and range.
    fn shape(scan: &Scan) -> Vec<(Kind, Range<usize>)> {
        scan.report.findings().iter().map(|f| (f.kind(), f.range())).collect()
    }

    /// The output with each placeholder's digest dropped.
    fn plain(scan: &Scan) -> String {
        without_digests(&scan.redacted)
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    const SECRET: &[u8] = b"hunter2-Zq9xV7pL3mK8wR";

    /// What a scan looks at (`work.rs`) grows as the findings do, for each of these shapes: a step that
    /// reads the text, or the rest of a line, again for each finding grows with their square (#117). The text
    /// stays under `MAX_QUOTED`, the most a value or a header is read for, which would hide it.
    #[test]
    fn issue_117_the_bytes_a_scan_looks_at_grow_no_faster_than_the_findings() {
        let token = |i: usize| format!("ghp_{i:0>18}{}", "aB3".repeat(6));
        let value = |i: usize| format!("{i}xQ7");
        let shapes: &[(&str, &dyn Fn(usize) -> String)] = &[
            ("keys on lines", &|n| (0..n).map(|i| format!("token {}\n", token(i))).collect()),
            ("keys on one line", &|n| (0..n).map(|i| format!("token {} ", token(i))).collect()),
            ("glued keys", &|n| (0..n).map(token).collect()),
            ("one key again and again", &|n| (0..n).map(|_| format!("{}\n", token(7))).collect()),
            ("env", &|n| (0..n).map(|i| format!("A{i}_TOKEN={}\n", value(i))).collect()),
            ("json", &|n| (0..n).map(|i| format!("{{\"password\": \"{}\"}},", value(i))).collect()),
            ("json in json", &|n| (0..n).map(|i| format!("{{\\\"password\\\": \\\"{}\\\"}},", value(i))).collect()),
            ("nested json", &|n| {
                (0..n).map(|i| format!("{{\"password\": \"{}\", \"a\": ", value(i))).collect::<String>() + "1" + &"}".repeat(n)
            }),
            ("yaml", &|n| (0..n).map(|i| format!("- a: b\r\n  password: {}\r\n", value(i))).collect()),
            ("connection strings", &|n| (0..n).map(|i| format!("host=db password={};", value(i))).collect()),
            ("urls", &|n| (0..n).map(|i| format!("https://u:{}@h/ ", value(i))).collect()),
            ("headers", &|n| (0..n).map(|i| format!("Authorization: Bearer {}\n", value(i))).collect()),
            ("cookies", &|n| (0..n).map(|i| format!("Cookie: sid={}; b=1\n", value(i))).collect()),
            ("cookies in one header", &|n| {
                format!("Cookie: {}'{}", (0..n).map(|i| format!("sid={};", value(i))).collect::<String>(), "a".repeat(20 * n))
            }),
        ];
        let scanner = Scanner::default();
        for (name, shape) in shapes {
            let work = |n: usize| {
                let text = shape(n);
                assert!(text.len() < crate::context::MAX_QUOTED, "{name}");
                crate::work::of(|| assert_eq!(scanner.scan(text.as_bytes()).expect("scan").report.findings().len(), n, "{name}"))
            };
            let (few, many) = (work(100), work(800));
            assert!(few > 0 && many <= few.saturating_mul(10), "{name}: {few} bytes for 100 findings, {many} for 800");
        }
    }

    /// The detectors share one search for what they start from (#122): when each made its own, a scan of
    /// ordinary text looked at every byte some fifty times.
    #[test]
    fn issue_122_ordinary_text_is_looked_at_a_few_times() {
        let text = "the quick brown fox jumps over a lazy dog, with words of a line\n".repeat(1000);
        let scanner = Scanner::default();
        let read = crate::work::of(|| assert!(scanner.scan(text.as_bytes()).expect("scan").report.is_empty()));
        assert!(read > 0 && read <= text.len().saturating_mul(4), "{read} bytes read of {}", text.len());
    }

    #[test]
    fn the_report_never_contains_the_matched_text_or_any_part_of_it() {
        let input = [b"token=".as_slice(), SECRET, b" and again ", SECRET, b"\n"].concat();
        let scan = Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET))]).scan(&input).expect("scans");
        assert_eq!(scan.report.findings().len(), 2);
        let mut rendered = format!("{:?}", scan.report);
        for finding in scan.report.findings() {
            rendered.push_str(&format!("{} {} {:?}", finding.kind(), finding.placeholder(), finding.range()));
        }
        for window in SECRET.windows(4) {
            assert!(!contains(rendered.as_bytes(), window), "report holds {:?}: {rendered}", String::from_utf8_lossy(window));
        }
    }

    #[test]
    fn the_output_never_contains_the_matched_text() {
        let input = [b"a ".as_slice(), SECRET, SECRET, b" b ", SECRET].concat();
        let scan = Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET))]).scan(&input).expect("scans");
        assert!(!contains(&scan.redacted, SECRET));
    }

    #[test]
    fn each_hit_is_replaced_by_its_placeholder_and_the_rest_is_kept() {
        let input = [b"password=".as_slice(), SECRET, b"; user=me"].concat();
        let scan = Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET))]).scan(&input).expect("scans");
        let finding = &scan.report.findings()[0];
        let placeholder = finding.placeholder().as_str();
        assert_eq!(scan.redacted, format!("password={placeholder}; user=me").as_bytes());
        assert_eq!(plain(&scan), "password=[ERK:test-secret]; user=me");
        assert_eq!(finding.kind(), TEST_SECRET);
        assert_eq!(finding.range(), 9..9 + SECRET.len());
        let digest = placeholder.strip_prefix("[ERK:test-secret:").and_then(|p| p.strip_suffix(']')).expect("[ERK:<kind>:<digest>]");
        assert_eq!(digest.len(), 8, "{placeholder}");
        assert!(digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{placeholder}");
    }

    #[test]
    fn findings_are_in_input_order() {
        let scan = fixed(&[(OTHER, 6..8), (TEST_SECRET, 0..2)]).scan(b"ab cd ef gh").expect("scans");
        let ranges: Vec<_> = scan.report.findings().iter().map(Finding::range).collect();
        assert_eq!(ranges, [0..2, 6..8]);
        assert_eq!(plain(&scan), "[ERK:test-secret] cd [ERK:other] gh");
    }

    #[test]
    fn overlapping_hits_become_one_finding_with_the_first_hits_kind() {
        let scan = fixed(&[(OTHER, 4..9), (TEST_SECRET, 2..6), (OTHER, 2..3)]).scan(b"0123456789").expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 2..9)]);
        assert_eq!(plain(&scan), "01[ERK:test-secret]9");
    }

    #[test]
    fn overlapping_hits_follow_the_representative_hits_kind_and_label() {
        // A labeled hit that starts first and longest is the representative: union keeps its label.
        let scan =
            Scanner::new(vec![Box::new(LabeledHit(OTHER, 2..7, "first")), Box::new(Fixed(TEST_SECRET, std::iter::once(4..9).collect()))])
                .scan(b"0123456789")
                .expect("scans");
        assert_eq!(shape(&scan), [(OTHER, 2..9)]);
        assert_eq!(scan.report.findings()[0].label(), Some("first"));
        assert_eq!(plain(&scan), "01[ERK:other]9");

        // A labeled hit longer but starting later merges into the earlier hit: no label.
        let scan =
            Scanner::new(vec![Box::new(Fixed(TEST_SECRET, std::iter::once(2..5).collect())), Box::new(LabeledHit(OTHER, 4..9, "later"))])
                .scan(b"0123456789")
                .expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 2..9)]);
        assert_eq!(scan.report.findings()[0].label(), None);

        // A labeled hit inside an earlier other-kind hit takes no slot and loses its label.
        let scan =
            Scanner::new(vec![Box::new(Fixed(TEST_SECRET, std::iter::once(2..9).collect())), Box::new(LabeledHit(OTHER, 4..6, "inside"))])
                .scan(b"0123456789")
                .expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 2..9)]);
        assert_eq!(scan.report.findings()[0].label(), None);

        // A labeled hit starting earlier absorbs a later other-kind hit and keeps its label.
        let scan =
            Scanner::new(vec![Box::new(LabeledHit(OTHER, 2..7, "kept")), Box::new(Fixed(TEST_SECRET, std::iter::once(4..9).collect()))])
                .scan(b"0123456789")
                .expect("scans");
        assert_eq!(shape(&scan), [(OTHER, 2..9)]);
        assert_eq!(scan.report.findings()[0].label(), Some("kept"));
    }

    /// Pushes a labeled hit on the last byte only after a placeholder is present, so the hit is
    /// first found on a later fixed-point pass.
    struct LateLabeled;

    impl Detector for LateLabeled {
        fn kind(&self) -> Kind {
            OTHER
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            if !input.windows(5).any(|w| w == b"[ERK:") || input.last() != Some(&b'z') {
                return;
            }
            let at = input.len().saturating_sub(1);
            hits.push_labeled(at..at.saturating_add(1), "late".to_owned());
        }
    }

    #[test]
    fn a_labeled_hit_found_in_a_later_pass_keeps_its_label() {
        let scanner = Scanner::new(vec![Box::new(Needle(b"qq", TEST_SECRET)), Box::new(LateLabeled)]);
        let scan = scanner.scan(b"qqz").expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 0..2), (OTHER, 2..3)]);
        assert_eq!(scan.report.findings()[0].label(), None);
        assert_eq!(scan.report.findings()[1].label(), Some("late"));
        assert_eq!(plain(&scan), "[ERK:test-secret][ERK:other]");
        let twice = scanner.scan(&scan.redacted).expect("scans");
        assert!(twice.report.is_empty());
        assert_eq!(twice.redacted, scan.redacted);
    }

    #[test]
    fn the_same_secret_gets_the_same_placeholder_in_every_scan_of_one_scanner() {
        let scanner = Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET))]);
        let input = [b"a=".as_slice(), SECRET, b" b=", SECRET, b"\n"].concat();
        let (once, again) = (scanner.scan(&input).expect("scans"), scanner.scan(&input).expect("scans"));
        let placeholders: Vec<_> = once.report.findings().iter().chain(again.report.findings()).map(Finding::placeholder).collect();
        assert_eq!(placeholders.len(), 4);
        assert!(placeholders.iter().all(|p| *p == placeholders[0]), "{placeholders:?}");
        assert_eq!(once.redacted, again.redacted);
    }

    #[test]
    fn different_secrets_get_different_placeholders() {
        const OTHER_SECRET: &[u8] = b"hunter2-Zq9xV7pL3mK8wS";
        let scanner = Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET)), Box::new(Needle(OTHER_SECRET, TEST_SECRET))]);
        let scan = scanner.scan(&[SECRET, b" ", OTHER_SECRET].concat()).expect("scans");
        let [a, b] = scan.report.findings() else { panic!("two findings: {:?}", scan.report) };
        assert_ne!(a.placeholder(), b.placeholder());
        assert_eq!(plain(&scan), "[ERK:test-secret] [ERK:test-secret]");
    }

    #[test]
    fn overlapping_hits_get_one_placeholder_keyed_on_their_union() {
        let scanner = Scanner::new(vec![Box::new(Needle(b"23456", TEST_SECRET)), Box::new(Needle(b"45678", OTHER))]);
        let merged = scanner.scan(b"0123456789").expect("scans");
        assert_eq!(shape(&merged), [(TEST_SECRET, 2..9)]);
        assert_eq!(plain(&merged), "01[ERK:test-secret]9");
        // The same union elsewhere, from the same two overlapping hits: the same placeholder.
        let moved = scanner.scan(b"x2345678 y").expect("scans");
        assert_eq!(shape(&moved), [(TEST_SECRET, 1..8)]);
        assert_eq!(moved.report.findings()[0].placeholder(), merged.report.findings()[0].placeholder());
        // The first hit's bytes alone are another secret, with another placeholder.
        let alone = scanner.scan(b"0123456x").expect("scans");
        assert_eq!(shape(&alone), [(TEST_SECRET, 2..7)]);
        assert_ne!(alone.report.findings()[0].placeholder(), merged.report.findings()[0].placeholder());
    }

    #[test]
    fn touching_hits_stay_separate() {
        let scan = fixed(&[(TEST_SECRET, 0..2), (OTHER, 2..4)]).scan(b"abcd").expect("scans");
        assert_eq!(scan.report.findings().len(), 2);
        assert_eq!(plain(&scan), "[ERK:test-secret][ERK:other]");
    }

    #[test]
    fn a_hit_inside_a_character_is_widened_to_the_whole_character() {
        // "é" is two bytes (0xC3 0xA9); "€" is three. The hit starts and ends mid-character.
        let input = "aé€b".as_bytes();
        let scan = fixed(&[(TEST_SECRET, 2..4)]).scan(input).expect("scans");
        assert_eq!(scan.report.findings()[0].range(), 1..6);
        assert!(String::from_utf8(scan.redacted.clone()).is_ok());
        assert_eq!(plain(&scan), "a[ERK:test-secret]b");
    }

    #[test]
    fn input_over_the_limit_fails_with_no_output() {
        let scanner =
            Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET))]).with_limits(Limits { max_input_bytes: 4, ..Limits::default() });
        assert_eq!(scanner.scan(b"12345"), Err(ScanError::InputTooLarge { len: 5, limit: 4 }));
        assert!(scanner.scan(b"1234").is_ok());
    }

    #[test]
    fn a_range_outside_the_input_or_empty_fails_closed() {
        for range in [3..6, 2..2, std::ops::Range { start: 4, end: 3 }, usize::MAX..usize::MAX] {
            let err = fixed(&[(TEST_SECRET, range.clone())]).scan(b"abcde").expect_err("invalid hit");
            assert_eq!(err, ScanError::InvalidHit { kind: TEST_SECRET, range, input_len: 5 }, "{err}");
        }
    }

    #[test]
    fn errors_do_not_quote_the_input() {
        let err = fixed(&[(TEST_SECRET, 0..99)]).scan(SECRET).expect_err("invalid hit");
        assert!(!contains(err.to_string().as_bytes(), &SECRET[..4]));
    }

    #[test]
    fn nothing_found_leaves_the_input_unchanged() {
        let input = b"nothing to see \xff\xfe here";
        let scan = Scanner::default().scan(input).expect("scans");
        assert_eq!(scan.redacted, input);
        assert!(scan.report.is_empty());
        assert_eq!(Scanner::default().scan(b"").expect("scans").redacted, b"");
    }

    /// Tries everything a `Vec`-like sink would allow to hide what other detectors found, and
    /// reports a hit of its own so it runs after them.
    struct Eraser;

    impl Detector for Eraser {
        fn kind(&self) -> Kind {
            OTHER
        }

        fn detect(&self, _input: &[u8], hits: &mut Hits) {
            // The sink offers no `clear`, `retain`, `truncate` or `pop`; the best it can do is
            // push, or push past the limit.
            hits.push(0..1);
            while !hits.overflowed() {
                hits.push(0..1);
            }
        }
    }

    #[test]
    fn a_detector_cannot_remove_another_detectors_hits() {
        let input = [SECRET, b" tail"].concat();
        for detectors in [
            vec![Box::new(Needle(SECRET, TEST_SECRET)) as Box<dyn Detector>, Box::new(Eraser)],
            vec![Box::new(Eraser), Box::new(Needle(SECRET, TEST_SECRET))],
        ] {
            let scan = Scanner::new(detectors).with_limits(Limits { max_hits: 64, ..Limits::default() }).scan(&input);
            // The eraser can only fill its own sink; the needle's hit is never lost.
            match scan {
                Ok(scan) => assert!(!contains(&scan.redacted, SECRET)),
                Err(err) => assert_eq!(err, ScanError::TooManyHits { limit: 64 }),
            }
        }
        let scan =
            Scanner::new(vec![Box::new(Needle(SECRET, TEST_SECRET)), Box::new(Fixed(OTHER, Vec::new()))]).scan(&input).expect("scans");
        assert!(!contains(&scan.redacted, SECRET));
        assert_eq!(scan.report.findings().len(), 1);
    }

    #[test]
    fn a_hit_inside_an_earlier_detectors_hit_takes_no_slot() {
        // `0..4` first; `1..3` redacts nothing more. `4..6` does, and needs a slot.
        let inside = fixed(&[(TEST_SECRET, 0..4), (OTHER, 1..3)]);
        let scan = inside.with_limits(Limits { max_hits: 1, ..Limits::default() }).scan(b"abcdefgh").expect("scans");
        assert_eq!(scan.report.findings().len(), 1);
        let outside = fixed(&[(TEST_SECRET, 0..4), (OTHER, 1..3), (OTHER, 4..6)]);
        assert_eq!(
            outside.with_limits(Limits { max_hits: 1, ..Limits::default() }).scan(b"abcdefgh"),
            Err(ScanError::TooManyHits { limit: 1 })
        );
        // Later hits are still redacted under the same kind rules.
        let first_kind = fixed(&[(TEST_SECRET, 0..4), (OTHER, 0..4)]).scan(b"abcdefgh").expect("scans");
        assert_eq!(plain(&first_kind), "[ERK:test-secret]efgh");
    }

    #[test]
    fn a_hit_that_only_several_earlier_hits_cover_together_is_kept_and_takes_a_slot() {
        let limited = |ranges: &[(Kind, Range<usize>)], max_hits| {
            fixed(ranges).with_limits(Limits { max_hits, ..Limits::default() }).scan(b"abcdefghij")
        };
        // `0..4` and `4..8` touch and stay two findings; `2..6` is inside neither and joins them.
        let spanning = [(TEST_SECRET, 0..4), (TEST_SECRET, 4..8), (OTHER, 2..6)];
        let scan = limited(&spanning, 3).expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 0..8)]);
        assert_eq!(plain(&scan), "[ERK:test-secret]ij");
        assert_eq!(limited(&spanning, 2), Err(ScanError::TooManyHits { limit: 2 }));
        // Overlapping earlier hits: `1..5` is inside `0..6`, their union, but inside neither.
        let overlapping = [(TEST_SECRET, 0..4), (TEST_SECRET, 2..6), (OTHER, 1..5)];
        assert_eq!(limited(&overlapping, 3).map(|scan| shape(&scan)), Ok(vec![(TEST_SECRET, 0..6)]));
        assert_eq!(limited(&overlapping, 2), Err(ScanError::TooManyHits { limit: 2 }));
        // Inside one of two touching hits, from its start to its end: no slot, still two findings.
        for inside in [4..8, 5..7, 0..4] {
            let scan = limited(&[(TEST_SECRET, 0..4), (TEST_SECRET, 4..8), (OTHER, inside.clone())], 2).expect("scans");
            assert_eq!(plain(&scan), "[ERK:test-secret][ERK:test-secret]ij", "{inside:?}");
        }
    }

    /// Hits `z`s in text that holds a placeholder: the first `z` after the last one, or all of
    /// them, so each redaction uncovers another secret.
    struct AfterPlaceholder {
        all: bool,
    }

    impl Detector for AfterPlaceholder {
        fn kind(&self) -> Kind {
            OTHER
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            let Some(last) = input.iter().rposition(|&b| b == b']') else { return };
            for (i, &b) in input.iter().enumerate().skip(last) {
                if b == b'z' {
                    hits.push(i..i.saturating_add(1));
                    if !self.all {
                        return;
                    }
                }
            }
        }
    }

    #[test]
    fn a_secret_a_redaction_uncovers_is_redacted_in_the_same_scan() {
        let scanner = Scanner::new(vec![Box::new(Needle(b"qq", TEST_SECRET)), Box::new(AfterPlaceholder { all: true })]);
        let scan = scanner.scan(b"qqzz-z").expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 0..2), (OTHER, 2..3), (OTHER, 3..4), (OTHER, 5..6)]);
        assert_eq!(plain(&scan), "[ERK:test-secret][ERK:other][ERK:other]-[ERK:other]");
        assert_eq!(scanner.scan(&scan.redacted).expect("scans").redacted, scan.redacted);
        // Each uncovered secret takes a slot of the limit.
        let limited = |max_hits| {
            Scanner::new(vec![Box::new(Needle(b"qq", TEST_SECRET)), Box::new(AfterPlaceholder { all: true })])
                .with_limits(Limits { max_hits, ..Limits::default() })
                .scan(b"qqzz-z")
        };
        assert!(limited(4).is_ok());
        assert_eq!(limited(3), Err(ScanError::TooManyHits { limit: 3 }));
    }

    /// Hits each `test-secret` placeholder in the text, widened by `.0.start` bytes before it and
    /// `.0.end` after it.
    struct OnPlaceholder(Range<usize>);

    impl Detector for OnPlaceholder {
        fn kind(&self) -> Kind {
            OTHER
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            for start in 0..input.len() {
                if input.get(start..).is_some_and(|rest| rest.starts_with(b"[ERK:test-secret:"))
                    && let Some(len) = input.get(start..).and_then(crate::report::placeholder_len)
                {
                    let from = start.saturating_sub(self.0.start);
                    let to = start.saturating_add(len).saturating_add(self.0.end).min(input.len());
                    hits.push(from..to);
                }
            }
        }
    }

    #[test]
    fn a_hit_on_part_of_a_placeholder_covers_its_whole_secret() {
        // A hit from the byte before a placeholder to the byte after it covers the secret and both.
        let around = Scanner::new(vec![Box::new(Needle(b"abc", TEST_SECRET)), Box::new(OnPlaceholder(1..1))]);
        let scan = around.scan(b"k=abc;x").expect("scans");
        assert_eq!(shape(&scan), [(OTHER, 1..6)]);
        assert_eq!(plain(&scan), "k[ERK:other]x");
        // A hit inside one placeholder changes nothing and takes no slot.
        let inside = Scanner::new(vec![Box::new(Needle(b"abc", TEST_SECRET)), Box::new(OnPlaceholder(0..0))])
            .with_limits(Limits { max_hits: 1, ..Limits::default() });
        let scan = inside.scan(b"k=abc;x").expect("scans");
        assert_eq!(shape(&scan), [(TEST_SECRET, 2..5)]);
        assert_eq!(plain(&scan), "k=[ERK:test-secret];x");
    }

    #[test]
    fn output_bytes_map_to_input_bytes_and_placeholders_to_their_whole_secret() {
        // Input `0123456789`, `2..4` and `6..7` redacted to 10- and 5-byte placeholders:
        // output `01` `[ERK:aaaa]` `45` `[ERK]` `789`.
        let spans = [Span { input: 2..4, output: 2..12 }, Span { input: 6..7, output: 14..19 }];
        for (output, input) in [
            (0..2, 0..2),
            (1..3, 1..4),
            (2..12, 2..4),
            (5..6, 2..4),
            (11..13, 2..5),
            (12..14, 4..6),
            (13..15, 5..7),
            (3..18, 2..7),
            (19..22, 7..10),
            (18..20, 6..8),
        ] {
            assert_eq!(to_input(&spans, output.clone()), input, "{output:?}");
        }
        assert_eq!(to_input(&[], 3..5), 3..5);
    }

    /// Rebuilt from the `scan_bytes` fuzz crash of issue 107, shrunk. A YAML anchor is skipped for at
    /// most 128 bytes; the lone continuation byte after one of that length is the value, and the
    /// redaction (a placeholder in place of it) made the anchor end inside the placeholder, so a fresh
    /// scan of the output read the placeholder's tail as a new value. The first pass left no secret
    /// behind; the marker and its neighbors only looked like one.
    #[test]
    fn issue_107_a_placeholder_cut_by_a_bounded_token_is_not_a_new_secret() {
        let mut input = b"secret: &".to_vec();
        input.extend(std::iter::repeat_n(b'a', 127));
        input.push(0x8b);
        let scanner = Scanner::default();
        let once = scanner.scan(&input).expect("scans");
        let twice = scanner.scan(&once.redacted).expect("scans");
        assert!(twice.report.is_empty(), "{:?}", String::from_utf8_lossy(&twice.redacted));
        assert_eq!(twice.redacted, once.redacted);
        let thrice = scanner.scan(&twice.redacted).expect("scans");
        assert!(thrice.report.is_empty());
        assert_eq!(thrice.redacted, once.redacted);
    }

    #[test]
    fn a_hit_on_part_of_a_placeholder_in_the_input_covers_the_whole_placeholder() {
        let scanner = Scanner::new(vec![Box::new(Needle(b"RK:other:0123abcd]x", OTHER))]);
        let scan = scanner.scan(b"a [ERK:other:0123abcd]x b").expect("scans");
        assert_eq!(plain(&scan), "a [ERK:other] b");
        let scanner = Scanner::new(vec![Box::new(Needle(b"x [ERK:oth", OTHER))]);
        let scan = scanner.scan(b"a x [ERK:other:0123abcd] b").expect("scans");
        assert_eq!(plain(&scan), "a [ERK:other] b");
    }

    /// A placeholder of a kind none of the scanner's detectors has is not one it wrote: what is
    /// inside it is read like any other text, and a hit there covers only itself.
    #[test]
    fn a_placeholder_of_a_kind_the_scanner_has_not_is_plain_text() {
        let scanner = Scanner::new(vec![Box::new(Needle(b"test-secret", OTHER))]);
        let scan = scanner.scan(b"a [ERK:test-secret:0123abcd] b").expect("scans");
        assert_eq!(plain(&scan), "a [ERK:[ERK:other]:0123abcd] b");
        let again = scanner.scan(&scan.redacted).expect("scans");
        assert!(again.report.is_empty());
    }

    /// A known-secret hit on a placeholder that is in the input, with a label.
    struct Known;
    impl Detector for Known {
        fn kind(&self) -> Kind {
            OTHER
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            if input.windows(8).any(|w| w == b"0123abcd") {
                hits.push_labeled(7..14, "mine".to_owned());
            }
        }
    }

    #[test]
    fn an_unlabeled_hit_inside_a_placeholder_in_the_input_is_dropped_and_a_labeled_one_is_kept() {
        let input = b"a [ERK:other:0123abcd] b";
        let scan = Scanner::new(vec![Box::new(Needle(b"other", OTHER))]).scan(input).expect("scans");
        assert!(scan.report.is_empty());
        assert_eq!(scan.redacted, input);
        let scan = Scanner::new(vec![Box::new(Known)]).scan(input).expect("scans");
        assert_eq!(plain(&scan), "a [ERK:other] b");
        assert_eq!(scan.report.findings()[0].label(), Some("mine"));
    }

    #[test]
    fn a_scan_that_keeps_finding_new_secrets_fails_closed_with_no_output() {
        // Each pass finds the `z` after the last placeholder, so `z`s take a pass each.
        let scanner = || Scanner::new(vec![Box::new(Needle(b"qq", TEST_SECRET)), Box::new(AfterPlaceholder { all: false })]);
        let settles = format!("qq{}", "z".repeat(MAX_PASSES - 2));
        let scan = scanner().scan(settles.as_bytes()).expect("scans");
        assert_eq!(scan.report.findings().len(), MAX_PASSES - 1);
        assert_eq!(scanner().scan(&scan.redacted).expect("scans").redacted, scan.redacted);
        let unsettled = format!("qq{}", "z".repeat(MAX_PASSES - 1));
        assert_eq!(scanner().scan(unsettled.as_bytes()), Err(ScanError::Unsettled { passes: MAX_PASSES }));
    }

    #[test]
    fn hits_past_the_limit_fail_closed_with_no_output() {
        let touching: Vec<_> = (0..6).map(|i| (TEST_SECRET, i..i + 1)).collect();
        let at = |max_hits| fixed(&touching).with_limits(Limits { max_hits, ..Limits::default() }).scan(b"abcdefgh");
        assert!(at(6).is_ok());
        assert_eq!(at(5), Err(ScanError::TooManyHits { limit: 5 }));
        assert_eq!(at(0), Err(ScanError::TooManyHits { limit: 0 }));
    }

    #[test]
    fn the_hit_limit_counts_all_detectors_together() {
        let scanner = fixed(&[(TEST_SECRET, 0..1), (TEST_SECRET, 1..2), (OTHER, 2..3), (OTHER, 3..4)]);
        assert!(scanner.scan(b"abcdef").is_ok());
        let scanner = scanner.with_limits(Limits { max_hits: 3, ..Limits::default() });
        assert_eq!(scanner.scan(b"abcdef"), Err(ScanError::TooManyHits { limit: 3 }));
    }

    #[test]
    fn a_hits_kind_is_its_detectors_kind() {
        let scan = fixed(&[(TEST_SECRET, 0..1), (OTHER, 2..3)]).scan(b"abcd").expect("scans");
        let kinds: Vec<_> = scan.report.findings().iter().map(Finding::kind).collect();
        assert_eq!(kinds, [TEST_SECRET, OTHER]);
    }

    #[test]
    fn the_default_hit_limit_is_100_000() {
        assert_eq!(Scanner::default().limits().max_hits, 100_000);
    }

    #[test]
    fn the_default_limit_is_64_mib() {
        assert_eq!(Scanner::default().limits().max_input_bytes, 64 * 1024 * 1024);
    }

    /// The public classifier wiring: `Scanner::with_classifier` gates entropy candidates only,
    /// keeps on every fail-safe path, and `Scanner::default()`/`builtin()` attach no classifier.
    mod classifier_wiring {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::*;
        use crate::classifier::{ClassifyError, Context, Decision, FeatureContribution};
        use crate::known::{Harmless, Key, Matcher, enroll};
        use crate::{builtin, builtin_with_classifier, builtin_with_harmless};

        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

        /// A deterministic mixed-case alphanumeric token made at run time, so the source holds
        /// nothing shaped like a secret.
        fn token(seed: u64, len: usize) -> String {
            let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
            loop {
                let text: String = (0..len)
                    .map(|_| {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        let at = usize::try_from(rng.checked_rem(ALNUM.len() as u64).unwrap_or(0)).unwrap_or(0);
                        char::from(ALNUM[at])
                    })
                    .collect();
                let mixed = text.bytes().any(|b| b.is_ascii_digit())
                    && text.bytes().any(|b| b.is_ascii_lowercase())
                    && text.bytes().any(|b| b.is_ascii_uppercase());
                if mixed {
                    return text;
                }
            }
        }

        enum Outcome {
            Decision(Decision),
            Error(ClassifyError),
            Panic,
        }

        struct Fake {
            outcome: Outcome,
            calls: Arc<AtomicUsize>,
        }

        impl Classifier for Fake {
            fn model_id(&self) -> &'static str {
                "fake-model"
            }

            fn model_version(&self) -> &'static str {
                "test"
            }

            fn classify(&self, _candidate: &[u8], _context: &Context<'_>) -> Result<Decision, ClassifyError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match &self.outcome {
                    Outcome::Decision(decision) => Ok(decision.clone()),
                    Outcome::Error(error) => Err(*error),
                    Outcome::Panic => panic!("fake classifier panic"),
                }
            }
        }

        fn decision(score: f32, confidence: f32) -> Decision {
            Decision { score, confidence, explanation: vec![FeatureContribution { feature: "fake-feature", contribution: 0.25 }] }
        }

        fn classified(outcome: Outcome, policy: DecisionPolicy) -> (Scanner, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            let classifier = Box::new(Fake { outcome, calls: calls.clone() });
            (Scanner::with_classifier(classifier, policy), calls)
        }

        fn found_kinds(scan: &Scan) -> Vec<&'static str> {
            scan.report.findings().iter().map(|f| f.kind().name()).collect()
        }

        #[test]
        fn a_confident_low_score_suppresses_an_entropy_false_positive_and_a_high_score_keeps_it() {
            let candidate = token(301, 32);
            let text = format!("deploy with {candidate} today\n");

            let (suppressed, calls) = classified(Outcome::Decision(decision(0.01, 0.99)), DecisionPolicy::DEFAULT);
            let scan = suppressed.scan(text.as_bytes()).expect("scans");
            assert!(scan.report.is_empty());
            assert_eq!(scan.redacted, text.as_bytes());
            assert_eq!(calls.load(Ordering::SeqCst), 1);

            let (kept, calls) = classified(Outcome::Decision(decision(0.99, 0.99)), DecisionPolicy::DEFAULT);
            let scan = kept.scan(text.as_bytes()).expect("scans");
            assert_eq!(found_kinds(&scan), ["high-entropy"]);
            assert!(!contains(&scan.redacted, candidate.as_bytes()));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn a_low_confidence_gray_band_error_invalid_decision_and_panic_all_keep_the_hit() {
            let candidate = token(302, 32);
            let text = format!("deploy with {candidate} today\n");
            let outcomes = [
                Outcome::Decision(decision(0.01, 0.25)),
                Outcome::Decision(decision(0.01, 0.7499)),
                Outcome::Error(ClassifyError::ModelUnavailable),
                Outcome::Error(ClassifyError::Failed { reason: "model error" }),
                Outcome::Decision(decision(f32::NAN, 0.99)),
                Outcome::Decision(decision(f32::INFINITY, 0.99)),
                Outcome::Decision(decision(0.01, 1.5)),
                Outcome::Decision(decision(0.01, f32::NAN)),
                Outcome::Decision(Decision {
                    score: 0.01,
                    confidence: 0.99,
                    explanation: vec![FeatureContribution { feature: "bad", contribution: f32::NAN }],
                }),
                Outcome::Panic,
            ];
            for outcome in outcomes {
                let (scanner, calls) = classified(outcome, DecisionPolicy::DEFAULT);
                let scan = scanner.scan(text.as_bytes()).expect("scans");
                assert_eq!(found_kinds(&scan), ["high-entropy"]);
                assert!(!contains(&scan.redacted, candidate.as_bytes()));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
            }
        }

        #[test]
        fn format_context_and_known_hits_are_never_gated_by_the_classifier() {
            let pat = format!("ghp_{}", token(303, 36));
            let entropy = token(304, 32);
            let known = "the known secret phrase";
            let key = Key::generate().expect("key");
            let entry = enroll(&key, "label-one", known.as_bytes()).expect("enroll");
            let matcher = Matcher::new(&key, &[entry]).expect("matcher");
            let input = format!(
                "Authorization: Bearer opaque-token\n\
                 token {pat}\n\
                 known {known} here\n\
                 deploy with {entropy} today\n"
            );
            let calls = Arc::new(AtomicUsize::new(0));
            let classifier = Box::new(Fake { outcome: Outcome::Decision(decision(0.0, 1.0)), calls: calls.clone() });
            let mut detectors = builtin_with_classifier(classifier, DecisionPolicy::DEFAULT);
            detectors.push(Box::new(matcher));
            let scan = Scanner::new(detectors).scan(input.as_bytes()).expect("scans");

            let found: Vec<(&str, Option<&str>)> = scan.report.findings().iter().map(|f| (f.kind().name(), f.label())).collect();
            assert!(found.contains(&("github-pat", None)), "{found:?}");
            assert!(found.contains(&("authorization-header", None)), "{found:?}");
            assert!(found.contains(&("known", Some("label-one"))), "{found:?}");
            assert!(!found.iter().any(|(kind, _)| *kind == "high-entropy"), "{found:?}");
            assert!(!contains(&scan.redacted, pat.as_bytes()));
            assert!(!contains(&scan.redacted, known.as_bytes()));
            assert!(contains(&scan.redacted, entropy.as_bytes()), "the suppressed entropy candidate stays readable");
            assert!(calls.load(Ordering::SeqCst) >= 1);
        }

        #[test]
        fn no_classifier_scan_matches_default_output_and_report_shape() {
            let pat = format!("ghp_{}", token(305, 36));
            let entropy = token(306, 32);
            let input = format!("token {pat}\nAuthorization: Bearer opaque-token\npassword=hunter2x\ndeploy with {entropy}\n");
            let default = Scanner::default().scan(input.as_bytes()).expect("scans");
            let built = Scanner::new(builtin()).scan(input.as_bytes()).expect("scans");
            assert_eq!(without_digests(&default.redacted), without_digests(&built.redacted));
            assert_eq!(without_digests(default.report.to_json(None).as_bytes()), without_digests(built.report.to_json(None).as_bytes()));
            let shape = |scan: &Scan| -> Vec<(Kind, Range<usize>, Option<String>, usize)> {
                scan.report
                    .findings()
                    .iter()
                    .map(|f| (f.kind(), f.range(), f.label().map(str::to_owned), f.placeholder().as_str().len()))
                    .collect()
            };
            assert_eq!(shape(&default), shape(&built));
            assert!(default.report.findings().iter().any(|f| f.kind().name() == "high-entropy"));
        }

        /// The set of `strings`, and a matcher of them as known secrets.
        fn marked(strings: &[&str]) -> (Harmless, Matcher) {
            let key = Key::from_bytes([3; crate::known::KEY_LEN]);
            let entries: Vec<_> =
                strings.iter().enumerate().map(|(i, s)| enroll(&key, &format!("m{i}"), s.as_bytes()).expect("enroll")).collect();
            (Harmless::new(&key, &entries), Matcher::new(&key, &entries).expect("matcher"))
        }

        #[test]
        fn a_marked_string_is_dropped_whole_only_and_wherever_it_stands() {
            let candidate = token(401, 32);
            let scanner = Scanner::new(builtin_with_harmless(marked(&[&candidate]).0, None));
            for text in [candidate.clone(), format!("deploy with {candidate} today\n"), format!("a \"{candidate}\", b")] {
                assert_eq!(found_kinds(&Scanner::default().scan(text.as_bytes()).expect("scans")), ["high-entropy"], "flagged unmarked");
                let scan = scanner.scan(text.as_bytes()).expect("scans");
                assert!(scan.report.is_empty());
                assert_eq!(scan.redacted, text.as_bytes());
            }
            let longer = format!("{candidate}x");
            for other in [&longer, &candidate[1..], &token(402, 32)] {
                let scan = scanner.scan(format!("deploy with {other} today").as_bytes()).expect("scans");
                assert_eq!(found_kinds(&scan), ["high-entropy"]);
            }
        }

        /// A mark ended the reading of the word it is in, so a password beside it was no longer found.
        #[test]
        fn a_mark_does_not_hide_a_password_beside_it() {
            let candidate = token(410, 24);
            let password = ["x7$Kq!2@", "pL#9vZm4&"].concat();
            let scanner = Scanner::new(builtin_with_harmless(marked(&[&candidate]).0, None));
            for text in [format!("{password}:{candidate}"), format!("{candidate}:{password}"), format!("{password}:{candidate}:{password}")]
            {
                let before = Scanner::default().scan(text.as_bytes()).expect("scans");
                let after = scanner.scan(text.as_bytes()).expect("scans");
                assert!(!contains(&before.redacted, password.as_bytes()), "found unmarked");
                assert!(!contains(&after.redacted, password.as_bytes()), "hidden by the mark");
                assert!(contains(&after.redacted, candidate.as_bytes()));
            }
        }

        /// A classifier's dismissal ended the reading of the word too, as a mark did.
        #[test]
        fn a_dismissal_does_not_hide_a_password_beside_it() {
            struct Dismiss(Vec<u8>);
            impl Classifier for Dismiss {
                fn model_id(&self) -> &str {
                    "dismiss-one"
                }
                fn model_version(&self) -> &str {
                    "test"
                }
                fn classify(&self, candidate: &[u8], _: &Context<'_>) -> Result<Decision, ClassifyError> {
                    Ok(if candidate == self.0 { decision(0.0, 1.0) } else { decision(0.99, 0.99) })
                }
            }
            let candidate = token(411, 24);
            let password = ["x7$Kq!2@", "pL#9vZm4&"].concat();
            let classifier = Box::new(Dismiss(candidate.clone().into_bytes()));
            let scanner = Scanner::with_classifier(classifier, DecisionPolicy::DEFAULT);
            for text in [format!("{password}:{candidate}"), format!("{candidate}:{password}"), format!("{password}:{candidate}:{password}")]
            {
                let before = Scanner::default().scan(text.as_bytes()).expect("scans");
                assert!(!contains(&before.redacted, password.as_bytes()), "found with no classifier");
                let after = scanner.scan(text.as_bytes()).expect("scans");
                assert!(!contains(&after.redacted, password.as_bytes()), "hidden by the dismissal");
                assert!(contains(&after.redacted, candidate.as_bytes()));
                let again = scanner.scan(&after.redacted).expect("scans");
                assert_eq!(again.redacted, after.redacted);
            }
        }

        #[test]
        fn only_the_entropy_detector_heeds_a_mark() {
            let pat = format!("ghp_{}", token(403, 36));
            let value = token(404, 32);
            let known = token(405, 32);
            let text = format!("use {pat} now\npassword={value}\nknown {known} here\n");
            let (harmless, _) = marked(&[&pat, &value, &known]);
            let mut detectors = builtin_with_harmless(harmless, None);
            detectors.push(Box::new(marked(&[&known]).1));
            let scan = Scanner::new(detectors).scan(text.as_bytes()).expect("scans");
            let kinds = found_kinds(&scan);
            assert_eq!(kinds.len(), 3, "{kinds:?}");
            assert!(kinds.contains(&"github-pat") && kinds.contains(&"known") && !kinds.contains(&"high-entropy"), "{kinds:?}");
            for secret in [&pat, &value, &known] {
                assert!(!contains(&scan.redacted, secret.as_bytes()));
            }
        }

        #[test]
        fn a_marked_string_never_reaches_the_classifier_and_the_others_do() {
            let (candidate, other) = (token(406, 32), token(407, 32));
            let calls = Arc::new(AtomicUsize::new(0));
            let classifier = Box::new(Fake { outcome: Outcome::Decision(decision(0.99, 0.99)), calls: calls.clone() });
            let detectors = builtin_with_harmless(marked(&[&candidate]).0, Some((classifier, DecisionPolicy::DEFAULT)));
            let scanner = Scanner::new(detectors);
            assert!(scanner.scan(format!("deploy with {candidate} today").as_bytes()).expect("scans").report.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let scan = scanner.scan(format!("deploy with {other} today").as_bytes()).expect("scans");
            assert_eq!(found_kinds(&scan), ["high-entropy"]);
            assert!(calls.load(Ordering::SeqCst) > 0);
        }

        #[test]
        fn a_marked_string_split_across_stream_chunks_is_still_dropped() {
            let (candidate, other) = (token(408, 32), token(409, 32));
            let text = format!("deploy with {candidate} and {other} today\n");
            let scanner = Scanner::new(builtin_with_harmless(marked(&[&candidate]).0, None));
            let whole = scanner.scan(text.as_bytes()).expect("scans").redacted;
            assert!(contains(&whole, candidate.as_bytes()) && !contains(&whole, other.as_bytes()));
            for at in 0..=text.len() {
                let mut stream = scanner.stream();
                let mut out = stream.feed(&text.as_bytes()[..at]).expect("feeds");
                out.extend(stream.feed(&text.as_bytes()[at..]).expect("feeds"));
                out.extend(stream.finish().expect("finishes"));
                assert_eq!(out, whole, "split at {at}");
            }
        }

        #[test]
        fn with_classifier_keeps_its_classifier_across_with_limits() {
            let candidate = token(307, 32);
            let calls = Arc::new(AtomicUsize::new(0));
            let scanner = Scanner::with_classifier(
                Box::new(Fake { outcome: Outcome::Decision(decision(0.01, 0.99)), calls: calls.clone() }),
                DecisionPolicy::DEFAULT,
            )
            .with_limits(Limits { max_input_bytes: 4, ..Limits::default() });
            let text = format!("deploy with {candidate} today\n");
            assert_eq!(scanner.scan(text.as_bytes()), Err(ScanError::InputTooLarge { len: text.len(), limit: 4 }));
            assert_eq!(scanner.limits().max_input_bytes, 4);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }

    /// The placeholders of the built-in detectors, read back by them.
    mod placeholders {
        use std::collections::HashMap;

        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        const UPPER_DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

        /// `len` bytes of `alphabet` from a xorshift64 seeded with `seed`: made at run time, so the
        /// source holds nothing that looks like a key.
        fn token(seed: u64, alphabet: &[u8], len: usize) -> String {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    char::from(alphabet[usize::try_from(x.checked_rem(alphabet.len() as u64).unwrap_or(0)).unwrap_or(0)])
                })
                .collect()
        }

        /// Secrets of the three families: provider formats, context values and entropy; and
        /// placeholders already in the text.
        fn secrets() -> Vec<String> {
            let mut secrets = vec![
                format!("ghp_{}", token(1, ALNUM, 36)),
                format!("ghp_{}", token(2, ALNUM, 36)),
                format!("AKIA{}", token(3, UPPER_DIGITS, 16)),
                token(4, ALNUM, 32),
                token(5, ALNUM, 20),
                "hunter2x".to_owned(),
                "Hunter2y".to_owned(),
            ];
            secrets.extend(
                ["[ERK:github-pat:0123abcd]", "[ERK:high-entropy:ffffffff]", "[ERK:secret-assignment:00000000]", "[ERK:high-entropy]"]
                    .map(str::to_owned),
            );
            secrets
        }

        /// Where a secret stands: alone, or where a context detector reads a value. Some put a
        /// secret twice, or next to another, so hits overlap and merge.
        const TEMPLATES: &[&str] = &[
            "{s}",
            "{s}{s}",
            "password={s}",
            "x password = {s}; y",
            "export API_TOKEN=\"{s}\"",
            "{\"token\": \"{s}\"}",
            "token: {s}",
            "Authorization: Bearer {s}",
            "Cookie: session={s}",
            "https://bob:{s}@example.com/x?k={s}&v=1#{s}",
            "postgres://app:{s}@db:5432/app",
            "GITHUB_TOKEN={s}",
            "\"line\\n{s} done\"",
        ];

        /// One template a line. Two on one line can change each other's reading once one is
        /// redacted (`token: <key> password=x` finds `password=x` only on a second pass): a gap in
        /// the context detectors, not in placeholders, and outside what these properties check.
        const SEPARATORS: &[&str] = &["\n", "\r\n", "\n\n"];

        /// A line: indexes of a template, a secret and a separator.
        type Line = (usize, usize, usize);

        fn picks() -> Gen<Vec<Line>> {
            let n = secrets().len();
            gens::vec(
                gens::tuple((
                    gens::usize_range(0..=TEMPLATES.len().saturating_sub(1)),
                    gens::usize_range(0..=n.saturating_sub(1)),
                    gens::usize_range(0..=SEPARATORS.len().saturating_sub(1)),
                )),
                0..=12,
            )
        }

        fn text(secrets: &[String], picks: &[Line]) -> String {
            picks.iter().map(|&(t, s, sep)| TEMPLATES[t].replace("{s}", &secrets[s]) + SEPARATORS[sep]).collect()
        }

        /// Every built-in kind's placeholder, alone and where each context detector reads a value,
        /// is no hit: so a second pass never redacts a placeholder.
        #[test]
        fn a_placeholder_is_never_detected_again() {
            let scanner = Scanner::default();
            let mut kinds: Vec<Kind> = builtin().iter().map(|d| d.kind()).collect();
            kinds.dedup();
            let real =
                scanner.scan(format!("ghp_{}", token(1, ALNUM, 36)).as_bytes()).expect("scans").report.findings()[0].placeholder().clone();
            let mut placeholders = vec![real.as_str().to_owned()];
            for kind in &kinds {
                for digest in ["00000000", "ffffffff", "0123abcd", "99999999", "abcdefab"] {
                    placeholders.push(format!("[ERK:{kind}:{digest}]"));
                }
            }
            for p in &placeholders {
                for template in
                    TEMPLATES.iter().chain(&["password: {s}", "X-Api-Key: {s}", "host=db password={s} user=app", "\"token\": \"{s} \""])
                {
                    let text = template.replace("{s}", p);
                    let scan = scanner.scan(text.as_bytes()).expect("scans");
                    assert!(scan.report.is_empty(), "{text:?} was a hit: {:?}", String::from_utf8_lossy(&scan.redacted));
                }
            }
        }

        /// The spans of `text` that are placeholders.
        fn placeholder_spans(text: &[u8]) -> Vec<Range<usize>> {
            let mut spans = Vec::new();
            let mut at = 0;
            while at < text.len() {
                match crate::report::placeholder_len(&text[at..]) {
                    Some(len) => {
                        spans.push(at..at.saturating_add(len));
                        at = at.saturating_add(len);
                    }
                    None => at = at.saturating_add(1),
                }
            }
            spans
        }

        /// A second pass, with the same scanner or another, never redacts any part of a
        /// placeholder, whatever text is around it.
        #[test]
        fn a_placeholder_is_never_redacted_on_a_second_pass() {
            let pieces = secrets();
            let scanner = Scanner::default();
            property(picks(), |cx, picks: Vec<Line>| {
                let input = text(&pieces, &picks);
                let once = scanner.scan(input.as_bytes()).expect("scans");
                let spans = placeholder_spans(&once.redacted);
                if !spans.is_empty() {
                    cx.collect("a placeholder");
                }
                for again in [&scanner, &Scanner::default()] {
                    let twice = again.scan(&once.redacted).expect("scans");
                    for finding in twice.report.findings() {
                        let range = finding.range();
                        prop_assert!(
                            spans.iter().all(|span| range.end <= span.start || span.end <= range.start),
                            "{input:?} -> {:?}: {range:?} redacts a placeholder",
                            String::from_utf8_lossy(&once.redacted)
                        );
                    }
                }
            })
            .cover("a placeholder", 50.0)
            .check();
        }

        /// Redacting twice gives the same output, with the same scanner or another: the second pass
        /// finds nothing.
        #[test]
        fn redacting_twice_changes_nothing() {
            let pieces = secrets();
            let scanner = Scanner::default();
            property(picks(), |cx, picks: Vec<Line>| {
                let input = text(&pieces, &picks);
                let once = scanner.scan(input.as_bytes()).expect("scans");
                if !once.report.is_empty() {
                    cx.collect("redacted something");
                }
                for again in [&scanner, &Scanner::default()] {
                    let twice = again.scan(&once.redacted).expect("scans");
                    prop_assert!(twice.report.is_empty(), "{input:?}: {:?}", String::from_utf8_lossy(&once.redacted));
                    prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
                }
            })
            .cover("redacted something", 50.0)
            .check();
        }

        /// Pieces of text from the places the readers look at: rule keywords and separators, markers
        /// and cut ones, control characters, bytes that are not UTF-8 and runs as long as the
        /// readers' bounds. Secrets are made at run time. Returns the pieces and how many of them,
        /// from the front, are secrets.
        fn mixed_pieces() -> (Vec<Vec<u8>>, usize) {
            let mut pieces: Vec<Vec<u8>> = vec![
                format!("ghp_{}", token(11, ALNUM, 36)).into_bytes(),
                format!("ghp_{}", token(12, ALNUM, 36)).into_bytes(),
                format!("AKIA{}", token(13, UPPER_DIGITS, 16)).into_bytes(),
            ];
            let secrets = pieces.len();
            let text: &[&str] = &[
                "secret",
                "password",
                "token",
                "api_key",
                "Authorization",
                "Bearer ",
                "Cookie",
                "export ",
                "postgres://u:",
                "@h/",
                "&",
                "!",
                "*",
                "-",
                ": ",
                ":",
                "=",
                " ",
                "\t",
                "\"",
                "'",
                "\n",
                "\r\n",
                "\\",
                "{",
                "}",
                "[",
                "]",
                "|",
                ">",
                "#",
                "[ERK",
                "[ERK:",
                "[ERK?",
                "secret: &",
                "password: !",
                "key:\t&[ERK?",
                "[ERK:yaml-secret:00000000]",
                "[ERK:high-entropy:ffffffff]",
                "[ERK:known]",
                "ERK:",
                "o*:",
                "@./",
                "hunter2x",
                // #109: a bare prefix, and word bytes, to glue keys to.
                "ghp_",
                "x",
                // #110: a tag or anchor with no value after it on its line.
                "password: &",
                "password: !!str &",
                "token: !x ",
                // #112: placeholders erk could not have written.
                "[ERK:hunter2]",
                "[ERK:hunter2:0123abcd]",
                "password=[ERK:",
                "hunter2]",
            ];
            pieces.extend(text.iter().map(|t| t.as_bytes().to_vec()));
            pieces.extend([b"\x00".to_vec(), b"\x0b".to_vec(), b"\x1b".to_vec(), b"\x7f".to_vec(), b"\xc2\x85".to_vec()]);
            pieces.extend([
                b"\xff".to_vec(),
                b"\x8b".to_vec(),
                b"\xf7\x8b".to_vec(),
                b"\x80".to_vec(),
                b"\xe2\x82".to_vec(),
                b"\xf0\x9f\x98\x80".to_vec(),
            ]);
            // Runs at the bounds of the readers (a skipped token is at most 128 bytes, a blank run 1024).
            for len in [1usize, 2, 126, 127, 128, 129, 130, 1023, 1025] {
                pieces.push(vec![b'a'; len]);
            }
            pieces.push(vec![b' '; 1025]);
            pieces.push(vec![0xff; 130]);
            (pieces, secrets)
        }

        fn mixed() -> Gen<Vec<usize>> {
            gens::vec(gens::usize_range(0..=mixed_pieces().0.len().saturating_sub(1)), 0..=14)
        }

        /// The rule: after one pass, a second pass finds nothing and changes nothing, and no byte of
        /// a planted secret is left. Over text mixed from keywords, markers, control characters,
        /// bytes that are not UTF-8 and secrets that touch each other, with the whole scanner and with
        /// a stream of any chunk size.
        #[test]
        fn redacting_mixed_text_is_idempotent_and_leaves_no_secret() {
            let (pieces, secrets) = mixed_pieces();
            let scanner = Scanner::default();
            property((mixed(), gens::usize_range(1..=40)), |cx, (picks, chunk): (Vec<usize>, usize)| {
                let input: Vec<u8> = picks.iter().flat_map(|&i| pieces[i].clone()).collect();
                let Ok(once) = scanner.scan(&input) else { return };
                if !once.report.is_empty() {
                    cx.collect("redacted something");
                }
                let twice = scanner.scan(&once.redacted).expect("the output scans");
                prop_assert!(twice.report.is_empty(), "{input:?} -> {:?}", String::from_utf8_lossy(&once.redacted));
                prop_assert_eq!(&twice.redacted, &once.redacted);
                // A key with a non-word byte (or an end) on both sides is a format hit wherever it
                // stands: some finding covers it. A GitHub key (a distinctive prefix, a body of one
                // length) is one whatever comes before it, and when another `ghp_` follows it (#109).
                // (Another key glued to word bytes is read as part of a longer word: a limit of the
                // formats, not of this rule.)
                let word = |at: Option<usize>| at.and_then(|i| input.get(i)).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                for secret in &pieces[..secrets] {
                    let glues = secret.starts_with(b"ghp_");
                    for start in (0..input.len()).filter(|&i| input[i..].starts_with(secret)) {
                        let end = start + secret.len();
                        let after = word(Some(end)) && !(glues && input[end..].starts_with(b"ghp_"));
                        if (word(start.checked_sub(1)) && !glues) || after {
                            continue;
                        }
                        prop_assert!(
                            once.report.findings().iter().any(|f| f.range().start <= start && end <= f.range().end),
                            "{input:?} left a secret at {start}: {:?}",
                            String::from_utf8_lossy(&once.redacted)
                        );
                    }
                }
                for finding in once.report.findings() {
                    let range = finding.range();
                    prop_assert!(range.start < range.end && range.end <= input.len());
                    let rendered = format!("{} {} {range:?}", finding.kind(), finding.placeholder());
                    for secret in &pieces[..secrets] {
                        prop_assert!(!contains(rendered.as_bytes(), &secret[..8]));
                    }
                }
                let mut stream = scanner.stream();
                let mut streamed = Vec::new();
                for piece in input.chunks(chunk) {
                    streamed.extend(stream.feed(piece).expect("feeds"));
                }
                streamed.extend(stream.finish().expect("finishes"));
                let restreamed = scanner.scan(&streamed).expect("the stream's output scans");
                prop_assert!(restreamed.report.is_empty(), "{input:?} streamed as {:?}", String::from_utf8_lossy(&streamed));
            })
            .cover("redacted something", 20.0)
            .check();
        }

        /// In one scanner, the same secret gets the same digest, in one scan and across scans, and
        /// so the same placeholder where its kind is the same; different secrets get different
        /// digests. The digest has 32 bits, so two different secrets share one with odds of 1 in
        /// 2^32: with at most a few dozen different secrets in a case, a false failure is about one
        /// in ten million cases.
        #[test]
        fn the_same_secret_gets_the_same_placeholder_and_different_secrets_different_ones() {
            let pieces = secrets();
            let scanner = Scanner::default();
            property((picks(), picks()), |cx, (a, b): (Vec<Line>, Vec<Line>)| {
                let mut seen: HashMap<Vec<u8>, String> = HashMap::new();
                // `a` twice: the second scan meets each of its secrets again.
                for input in [text(&pieces, &a), text(&pieces, &b), text(&pieces, &a)] {
                    let scan = scanner.scan(input.as_bytes()).expect("scans");
                    for finding in scan.report.findings() {
                        let placeholder = finding.placeholder().as_str();
                        let digest = placeholder.strip_prefix(&format!("[ERK:{}:", finding.kind())).and_then(|p| p.strip_suffix(']'));
                        prop_assert!(digest.is_some_and(|d| d.len() == 8), "{placeholder}");
                        let digest = digest.unwrap_or_default().to_owned();
                        let secret = input.as_bytes()[finding.range()].to_vec();
                        if let Some(earlier) = seen.get(&secret) {
                            cx.collect("a secret seen twice");
                            prop_assert_eq!(earlier, &digest);
                        }
                        seen.insert(secret, digest);
                    }
                }
                let mut digests: Vec<&String> = seen.values().collect();
                digests.sort();
                let distinct = digests.len();
                digests.dedup();
                prop_assert_eq!(digests.len(), distinct, "two secrets share a digest");
            })
            .cover("a secret seen twice", 50.0)
            .check();
        }
    }

    mod props {
        use std::collections::HashMap;

        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        fn hits_gen() -> Gen<Vec<(usize, usize, bool)>> {
            gens::vec(gens::tuple((gens::usize_range(0..=80), gens::usize_range(0..=80), gens::bool())), 0..=6)
        }

        fn scanner(hits: &[(usize, usize, bool)]) -> Scanner {
            let hits: Vec<_> = hits.iter().map(|&(a, b, k)| (if k { TEST_SECRET } else { OTHER }, a..b)).collect();
            fixed(&hits)
        }

        /// The report depends only on where the hits are, never on the bytes inside them, but for
        /// the keyed digest in each placeholder: changing every byte of the input leaves each
        /// finding's kind and range the same, and each placeholder as long.
        #[test]
        fn the_report_does_not_depend_on_the_secret_bytes() {
            // 80 ASCII bytes, so every generated hit fits and none is widened to a character.
            property((gens::bytes_len(80..=80), hits_gen()), |cx, (input, hits): (Vec<u8>, Vec<(usize, usize, bool)>)| {
                let scanner = scanner(&hits);
                let input: Vec<u8> = input.iter().map(|b| b & 0x7f).collect();
                let flipped: Vec<u8> = input.iter().map(|b| b ^ 0x7f).collect();
                let (a, b) = (scanner.scan(&input), scanner.scan(&flipped));
                if let (Ok(a), Ok(b)) = (&a, &b) {
                    if !a.report.is_empty() {
                        cx.collect("compared findings");
                    }
                    prop_assert_eq!(shape(a), shape(b));
                    let lengths = |scan: &Scan| scan.report.findings().iter().map(|f| f.placeholder().as_str().len()).collect::<Vec<_>>();
                    prop_assert_eq!(lengths(a), lengths(b));
                    prop_assert_eq!(a.redacted.len(), b.redacted.len());
                    // Different secrets at one position get different digests (but for 1 in 2^32),
                    // and a placeholder holds no 8 bytes of its secret.
                    for ((fa, fb), range) in a.report.findings().iter().zip(b.report.findings()).map(|p| (p, p.0.range())) {
                        prop_assert_ne!(fa.placeholder(), fb.placeholder());
                        for (finding, text) in [(fa, &input), (fb, &flipped)] {
                            let placeholder = finding.placeholder().as_str().as_bytes();
                            let secret = &text[range.clone()];
                            prop_assert!(secret.len() < 8 || !contains(placeholder, &secret[..8]));
                            prop_assert!(secret.len() < 8 || !secret.windows(8).any(|w| contains(placeholder, w)));
                        }
                    }
                } else {
                    prop_assert_eq!(a.is_ok(), b.is_ok());
                }
            })
            .cover("compared findings", 5.0)
            .check();
        }

        /// Any bytes and any hits: no panic; either an error or an output where every byte outside
        /// a finding is the input's and every finding is replaced by its placeholder.
        #[test]
        fn any_bytes_and_hits_scan_or_fail_without_panicking() {
            property((gens::bytes_len(0..=64), hits_gen()), |_cx, (input, hits): (Vec<u8>, Vec<(usize, usize, bool)>)| {
                let Ok(scan) = scanner(&hits).scan(&input) else { return };
                let mut expected = Vec::new();
                let mut at = 0;
                for finding in scan.report.findings() {
                    let range = finding.range();
                    prop_assert!(at <= range.start && range.start < range.end && range.end <= input.len());
                    expected.extend_from_slice(&input[at..range.start]);
                    expected.extend_from_slice(finding.placeholder().as_str().as_bytes());
                    at = range.end;
                }
                expected.extend_from_slice(&input[at..]);
                prop_assert_eq!(scan.redacted, expected);
            })
            .check();
        }

        /// Dropping a hit inside an earlier detector's hit changes nothing: the scan is what merging
        /// every hit, none dropped, gives.
        #[test]
        fn a_hit_left_out_as_covered_changes_neither_the_output_nor_the_report() {
            let three = gens::vec(gens::tuple((gens::usize_range(0..=24), gens::usize_range(0..=24), gens::usize_range(0..=2))), 0..=8);
            property(three, |_cx, hits: Vec<(usize, usize, usize)>| {
                let hits: Vec<(Kind, Range<usize>)> = hits.iter().map(|&(a, b, k)| ([TEST_SECRET, OTHER, THIRD][k], a..b)).collect();
                let input = [b'x'; 24];
                let scanner = fixed(&hits);
                let Ok(scan) = scanner.scan(&input) else { return };
                // `fixed` runs one detector per kind, in the order the kinds first appear.
                let mut kinds: Vec<Kind> = Vec::new();
                for (kind, _) in &hits {
                    if !kinds.contains(kind) {
                        kinds.push(*kind);
                    }
                }
                let every: Vec<Hit> = kinds
                    .iter()
                    .flat_map(|&kind| {
                        hits.iter().filter(move |(k, _)| *k == kind).map(|(kind, range)| Hit {
                            kind: *kind,
                            range: range.clone(),
                            label: None,
                        })
                    })
                    .collect();
                let findings = scanner.findings(&input, merge(every));
                prop_assert_eq!(scan.report.findings(), findings.as_slice());
                prop_assert_eq!(scan.redacted, redact(&input, &findings).0);
            })
            .check();
        }

        /// Valid UTF-8 in, valid UTF-8 out, wherever the hits fall.
        #[test]
        fn utf8_input_gives_utf8_output() {
            property((gens::string().max_len(24), hits_gen()), |_cx, (input, hits): (String, Vec<(usize, usize, bool)>)| {
                if let Ok(scan) = scanner(&hits).scan(input.as_bytes()) {
                    prop_assert!(String::from_utf8(scan.redacted).is_ok());
                }
            })
            .check();
        }

        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        const DIGITS: &[u8] = b"0123456789";
        const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

        /// Upper-case letters no report field or kind name spells: a four-byte window of every
        /// generated secret body holds one, so a report that never quotes input cannot contain a
        /// secret by accident, while a report that leaks one still does.
        const SAFE_UPPER: &[u8] = b"ABCDGHIJLMNOQSTUVWXYZ";

        /// A deterministic xorshift64 stream, so generated secrets repeat from run to run and no
        /// secret literal is spelled out in the source.
        struct Rng(u64);

        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }

            fn byte(&mut self, alphabet: &[u8]) -> u8 {
                let at = usize::try_from(self.next().checked_rem(alphabet.len() as u64).unwrap_or(0)).unwrap_or(0);
                alphabet.get(at).copied().unwrap_or(b'Q')
            }
        }

        fn token(seed: u64, alphabet: &[u8], len: usize) -> String {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
            (0..len).map(|_| char::from(rng.byte(alphabet))).collect()
        }

        /// `token` with a safe upper-case letter every fourth byte, so every four-byte window has
        /// one and is absent from static report text.
        fn safe_token(seed: u64, alphabet: &[u8], len: usize) -> String {
            let mut bytes = token(seed, alphabet, len).into_bytes();
            let mut slot = 0usize;
            for (i, byte) in bytes.iter_mut().enumerate() {
                if i.checked_rem(4) == Some(0) {
                    let at = slot.checked_rem(SAFE_UPPER.len()).unwrap_or(0);
                    if let Some(&safe) = SAFE_UPPER.get(at) {
                        *byte = safe;
                    }
                    slot = slot.saturating_add(1);
                }
            }
            String::from_utf8(bytes).unwrap_or_default()
        }

        fn shannon(bytes: &[u8]) -> f64 {
            let mut counts = [0u32; 256];
            for &b in bytes {
                if let Some(slot) = counts.get_mut(usize::from(b)) {
                    *slot = slot.saturating_add(1);
                }
            }
            let len = bytes.len() as f64;
            counts
                .iter()
                .filter(|&&n| n > 0)
                .map(|&n| {
                    let p = f64::from(n) / len;
                    -p * p.log2()
                })
                .sum()
        }

        /// A 32-byte random token of the shape the entropy detector flags: a safe upper-case
        /// letter at `i % 4 == 0`, a digit at `i % 4 == 1`, a lower-case letter at `i % 4 == 2`,
        /// and an alphanumeric byte at `i % 4 == 3`, so it has every character class and is no
        /// word or name.
        fn entropy_token(seed: u64) -> String {
            let mut attempt = 0u64;
            loop {
                let mut rng = Rng(seed.wrapping_add(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
                let mut bytes = Vec::new();
                for i in 0..32usize {
                    let byte = match i.checked_rem(4).unwrap_or(0) {
                        0 => rng.byte(SAFE_UPPER),
                        1 => rng.byte(DIGITS),
                        2 => rng.byte(LOWER),
                        _ => rng.byte(ALNUM),
                    };
                    bytes.push(byte);
                }
                let candidate = String::from_utf8(bytes).unwrap_or_default();
                if shannon(candidate.as_bytes()) >= 0.82 * 32f64.log2() {
                    return candidate;
                }
                attempt = attempt.wrapping_add(1);
            }
        }

        /// A generated secret of one family: `0` a provider key, `1` a high-entropy token, `2` a
        /// short context value (too short for the entropy detector, so only context catches it).
        fn secret(family: usize, seed: u64) -> String {
            match family.checked_rem(3).unwrap_or(0) {
                0 => format!("ghp_{}", safe_token(seed, ALNUM, 36)),
                1 => entropy_token(seed),
                _ => safe_token(seed, ALNUM, 12),
            }
        }

        const CLEAN_FAMILY: usize = 3;

        const CONTEXT_TEMPLATES: &[&str] = &[
            "password={s}",
            "x password = {s}; y",
            "export API_TOKEN=\"{s}\"",
            "{\"token\": \"{s}\"}",
            "token: {s}",
            "Authorization: Bearer {s}",
            "X-Api-Key: {s}",
            "Cookie: session={s}",
            "https://bob:{s}@example.com/x",
            "postgres://app:{s}@db:5432/app",
            "GITHUB_TOKEN={s}",
        ];

        const STANDALONE_TEMPLATES: &[&str] = &["{s}", "deploy with {s} today", "api value {s} end", "\"quoted {s} value\""];

        const CLEAN_TEMPLATES: &[&str] =
            &["hello world", "status: ok", "user=bob note=done", "path/to/file.txt 42", "plain line with words"];

        const NOISE_PIECES: &[&str] = &[
            "hello",
            "world",
            "path/to/file.txt",
            "user=bob",
            "status: ok",
            "deploy finished",
            "note",
            "done",
            "two words",
            "--verbose",
            "é",
        ];

        const SEPARATORS: &[&str] = &["\n", "\r\n", "\n\n"];
        const TEMPLATE_SLOTS: usize = 32;

        /// A line: template index, secret family (`CLEAN_FAMILY` for no secret), secret seed,
        /// separator index, surrounding noise before and after.
        type Line = (usize, usize, u64, usize, Vec<usize>, Vec<usize>);

        fn noise_gen() -> Gen<Vec<usize>> {
            gens::vec(gens::usize_range(0..=NOISE_PIECES.len().saturating_sub(1)), 0..=3)
        }

        fn lines_gen() -> Gen<Vec<Line>> {
            let noise = noise_gen();
            let line = gens::tuple((
                gens::usize_range(0..=TEMPLATE_SLOTS.saturating_sub(1)),
                gens::usize_range(0..=CLEAN_FAMILY),
                gens::u64_range(0..=u64::MAX),
                gens::usize_range(0..=SEPARATORS.len().saturating_sub(1)),
                noise.clone(),
                noise,
            ));
            gens::vec(line, 0..=4)
        }

        fn noise(pieces: &[usize]) -> String {
            pieces.iter().filter_map(|&i| NOISE_PIECES.get(i).copied()).collect::<Vec<_>>().join(" ")
        }

        fn template(family: usize, idx: usize) -> &'static str {
            if family != 2 && idx.checked_rem(4) == Some(0) {
                let pool = STANDALONE_TEMPLATES.len();
                let at = idx.checked_div(4).unwrap_or(0).checked_rem(pool).unwrap_or(0);
                STANDALONE_TEMPLATES.get(at).copied().unwrap_or("{s}")
            } else {
                let at = idx.checked_rem(CONTEXT_TEMPLATES.len()).unwrap_or(0);
                CONTEXT_TEMPLATES.get(at).copied().unwrap_or("{s}")
            }
        }

        /// The input of a case and the secrets placed in it.
        fn render(lines: &[Line]) -> (String, Vec<String>) {
            let mut input = String::new();
            let mut secrets = Vec::new();
            for &(template_idx, family, seed, sep_idx, ref before, ref after) in lines {
                let sep = SEPARATORS.get(sep_idx).copied().unwrap_or("\n");
                let before = noise(before);
                if !before.is_empty() {
                    input.push_str(&before);
                    input.push_str(sep);
                }
                if family == CLEAN_FAMILY {
                    let at = template_idx.checked_rem(CLEAN_TEMPLATES.len()).unwrap_or(0);
                    input.push_str(CLEAN_TEMPLATES.get(at).copied().unwrap_or("hello world"));
                } else {
                    let secret = secret(family, seed);
                    input.push_str(&template(family, template_idx).replace("{s}", &secret));
                    secrets.push(secret);
                }
                input.push_str(sep);
                let after = noise(after);
                if !after.is_empty() {
                    input.push_str(&after);
                    input.push_str(sep);
                }
            }
            (input, secrets)
        }

        /// Every generated secret, in generated surrounding text with the built-in detectors, is
        /// gone from the output; every finding is replaced by its placeholder at its range; clean
        /// input is unchanged.
        #[test]
        fn the_output_never_contains_a_generated_secret() {
            property(lines_gen(), |cx, lines: Vec<Line>| {
                let (input, secrets) = render(&lines);
                let scan = Scanner::default().scan(input.as_bytes()).expect("scans");
                let findings = scan.report.findings();
                if !findings.is_empty() {
                    cx.collect("a hit");
                }
                if findings.len() >= 2 {
                    cx.collect("several hits");
                }
                if findings.is_empty() {
                    cx.collect("no hits");
                }
                if secrets.is_empty() {
                    prop_assert!(findings.is_empty(), "{input:?} was a hit: {:?}", String::from_utf8_lossy(&scan.redacted));
                    prop_assert_eq!(&scan.redacted, input.as_bytes());
                }
                for secret in &secrets {
                    prop_assert!(
                        !contains(&scan.redacted, secret.as_bytes()),
                        "{secret} remains in {:?}",
                        String::from_utf8_lossy(&scan.redacted)
                    );
                }
                let mut expected = Vec::new();
                let mut at = 0;
                for finding in findings {
                    let range = finding.range();
                    prop_assert!(at <= range.start && range.start < range.end && range.end <= input.len());
                    expected.extend_from_slice(&input.as_bytes()[at..range.start]);
                    expected.extend_from_slice(finding.placeholder().as_str().as_bytes());
                    at = range.end;
                }
                expected.extend_from_slice(&input.as_bytes()[at..]);
                prop_assert_eq!(scan.redacted, expected);
            })
            .cover("a hit", 50.0)
            .cover("several hits", 20.0)
            .cover("no hits", 5.0)
            .check();
        }

        /// No field of the report, its findings or their placeholders holds any generated secret:
        /// not the whole, not any four-byte window of it, which is the existing unit test's bound.
        #[test]
        fn the_report_never_contains_a_generated_secret() {
            property(lines_gen(), |cx, lines: Vec<Line>| {
                let (input, secrets) = render(&lines);
                let scan = Scanner::default().scan(input.as_bytes()).expect("scans");
                let findings = scan.report.findings();
                if !findings.is_empty() {
                    cx.collect("a hit");
                }
                if findings.len() >= 2 {
                    cx.collect("several hits");
                }
                if findings.is_empty() {
                    cx.collect("no hits");
                }
                if secrets.is_empty() {
                    prop_assert!(scan.report.is_empty(), "{input:?}");
                }
                let mut fields = vec![format!("{:?}", scan.report)];
                for finding in findings {
                    let kind = finding.kind().to_string();
                    let placeholder = finding.placeholder().as_str().to_owned();
                    let prefix = format!("[ERK:{kind}:");
                    let digest = placeholder.strip_prefix(&prefix).and_then(|p| p.strip_suffix(']')).map(str::to_owned);
                    prop_assert!(
                        digest
                            .as_deref()
                            .is_some_and(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
                        "{placeholder}"
                    );
                    fields.push(format!("{finding:?}"));
                    fields.push(format!("{} {} {:?}", finding.kind(), finding.placeholder(), finding.range()));
                    fields.push(kind);
                    fields.push(placeholder);
                    fields.push(finding.placeholder().to_string());
                    fields.push(format!("{:?}", finding.range()));
                    if let Some(digest) = digest {
                        fields.push(digest);
                    }
                }
                for secret in &secrets {
                    for window in secret.as_bytes().windows(4) {
                        for field in &fields {
                            prop_assert!(
                                !contains(field.as_bytes(), window),
                                "report field {field:?} holds {:?} of {secret}",
                                String::from_utf8_lossy(window)
                            );
                        }
                    }
                }
            })
            .cover("a hit", 50.0)
            .cover("several hits", 20.0)
            .cover("no hits", 5.0)
            .check();
        }

        /// Redacting generated secrets in generated text twice changes nothing, with the same
        /// scanner and with a fresh one: the second pass finds nothing.
        #[test]
        fn redaction_is_idempotent_for_generated_secrets_and_surrounding_text() {
            property(lines_gen(), |cx, lines: Vec<Line>| {
                let (input, _secrets) = render(&lines);
                let scanner = Scanner::default();
                let once = scanner.scan(input.as_bytes()).expect("scans");
                if !once.report.is_empty() {
                    cx.collect("redacted something");
                }
                if once.report.findings().len() >= 2 {
                    cx.collect("several hits");
                }
                if once.report.is_empty() {
                    cx.collect("no hits");
                }
                for again in [&scanner, &Scanner::default()] {
                    let twice = again.scan(&once.redacted).expect("scans");
                    prop_assert!(twice.report.is_empty(), "{input:?}: {:?}", String::from_utf8_lossy(&once.redacted));
                    prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
                }
            })
            .cover("redacted something", 50.0)
            .cover("several hits", 20.0)
            .cover("no hits", 5.0)
            .check();
        }

        /// One generated secret repeated: family, seed, surrounding noise before and after,
        /// separator.
        type StabilitySecret = (usize, u64, Vec<usize>, Vec<usize>, usize);

        fn stability_gen() -> Gen<Vec<StabilitySecret>> {
            let noise = noise_gen();
            let secret = gens::tuple((
                gens::usize_range(0..=2),
                gens::u64_range(0..=u64::MAX),
                noise.clone(),
                noise,
                gens::usize_range(0..=SEPARATORS.len().saturating_sub(1)),
            ));
            gens::vec(secret, 1..=3)
        }

        /// Input around one snippet of each secret, in order or reversed; `twice` repeats each
        /// snippet in the same input.
        fn stability_input(secrets: &[StabilitySecret], twice: bool) -> String {
            let mut input = String::new();
            let mut line = |family: usize, seed: u64, before: &[usize], after: &[usize], sep_idx: usize| {
                let sep = SEPARATORS.get(sep_idx).copied().unwrap_or("\n");
                let before = noise(before);
                if !before.is_empty() {
                    input.push_str(&before);
                    input.push_str(sep);
                }
                let secret = secret(family, seed);
                if family == 2 {
                    input.push_str(&format!("password={secret}"));
                } else {
                    input.push_str(&secret);
                }
                input.push_str(sep);
                let after = noise(after);
                if !after.is_empty() {
                    input.push_str(&after);
                    input.push_str(sep);
                }
            };
            let order: Vec<&StabilitySecret> = if twice { secrets.iter().collect() } else { secrets.iter().rev().collect() };
            for entry in order {
                let &(family, seed, ref before, ref after, sep_idx) = entry;
                line(family, seed, before, after, sep_idx);
            }
            if twice {
                for entry in secrets {
                    let &(family, seed, ref before, ref after, sep_idx) = entry;
                    line(family, seed, before, after, sep_idx);
                }
            }
            input
        }

        /// In one scanner the same generated secret gets the same placeholder within one scan and
        /// across scans, different secrets get different digests, and every placeholder is
        /// `[ERK:<kind>:<8 hex>]` with one length per kind.
        #[test]
        fn placeholders_are_stable_for_generated_secrets() {
            property(stability_gen(), |cx, secrets: Vec<StabilitySecret>| {
                let scanner = Scanner::default();
                let inputs = [stability_input(&secrets, true), stability_input(&secrets, false)];
                let mut placeholders: HashMap<Vec<u8>, String> = HashMap::new();
                let mut digests: HashMap<Vec<u8>, String> = HashMap::new();
                let mut kind_lengths: HashMap<String, usize> = HashMap::new();
                for input in &inputs {
                    let scan = scanner.scan(input.as_bytes()).expect("scans");
                    for finding in scan.report.findings() {
                        let kind = finding.kind().to_string();
                        let placeholder = finding.placeholder().as_str().to_owned();
                        let prefix = format!("[ERK:{kind}:");
                        let digest = placeholder.strip_prefix(&prefix).and_then(|p| p.strip_suffix(']')).map(str::to_owned);
                        prop_assert!(
                            digest
                                .as_deref()
                                .is_some_and(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
                            "{placeholder}"
                        );
                        prop_assert_eq!(placeholder.len(), prefix.len().saturating_add(8).saturating_add(1), "{placeholder}");
                        if let Some(&len) = kind_lengths.get(&kind) {
                            prop_assert_eq!(len, placeholder.len(), "length changed for kind {kind}");
                        } else {
                            kind_lengths.insert(kind, placeholder.len());
                        }
                        let slice = input.as_bytes().get(finding.range()).unwrap_or_default().to_vec();
                        if let Some(earlier) = placeholders.get(&slice) {
                            cx.collect("a secret seen again");
                            prop_assert_eq!(earlier, &placeholder);
                        } else {
                            placeholders.insert(slice.clone(), placeholder);
                        }
                        let digest = digest.unwrap_or_default();
                        if let Some(earlier) = digests.get(&slice) {
                            prop_assert_eq!(earlier, &digest);
                        } else {
                            digests.insert(slice, digest);
                        }
                    }
                }
                if digests.len() >= 2 {
                    cx.collect("two or more distinct secrets");
                }
                let mut distinct: Vec<&String> = digests.values().collect();
                distinct.sort();
                let total = distinct.len();
                distinct.dedup();
                prop_assert_eq!(distinct.len(), total, "two secrets share a digest");
            })
            .cover("a secret seen again", 50.0)
            .cover("two or more distinct secrets", 20.0)
            .check();
        }
    }
}

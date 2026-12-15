//! The entry point: run the detectors, merge their hits, redact, report.

use std::ops::Range;

use crate::detect::{Detector, Hits, builtin};
use crate::error::{Limits, ScanError};
use crate::report::{Finding, Kind, Report};

/// A detector's range with the detector's kind.
struct Hit {
    kind: Kind,
    range: Range<usize>,
}

/// What one scan produced: the redacted input and the report of what was redacted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// The input with each finding's range replaced by its placeholder.
    pub redacted: Vec<u8>,
    pub report: Report,
}

/// A set of detectors and the limits they run under. Build one and reuse it; scanning takes `&self`.
pub struct Scanner {
    detectors: Vec<Box<dyn Detector>>,
    limits: Limits,
}

impl Default for Scanner {
    /// The [`builtin`] detectors under the default [`Limits`].
    fn default() -> Self {
        Self::new(builtin())
    }
}

impl Scanner {
    pub fn new(detectors: Vec<Box<dyn Detector>>) -> Self {
        Self { detectors, limits: Limits::default() }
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
    pub fn scan(&self, input: &[u8]) -> Result<Scan, ScanError> {
        if input.len() > self.limits.max_input_bytes {
            return Err(ScanError::InputTooLarge { len: input.len(), limit: self.limits.max_input_bytes });
        }
        let mut hits: Vec<Hit> = Vec::new();
        // The outermost hits so far: a later hit inside one of them takes no slot of the limit.
        let mut covered: Vec<Range<usize>> = Vec::new();
        for detector in &self.detectors {
            // A fresh, capped, append-only sink per detector: it cannot touch earlier hits.
            let mut sink = Hits::after(self.limits.max_hits.saturating_sub(hits.len()), self.limits.max_hits, std::mem::take(&mut covered));
            detector.detect(input, &mut sink);
            if sink.overflowed() {
                return Err(ScanError::TooManyHits { limit: self.limits.max_hits });
            }
            let kind = detector.kind();
            let (ranges, earlier) = sink.into_parts();
            covered = earlier;
            let added = !ranges.is_empty();
            for range in ranges {
                if range.start >= range.end || range.end > input.len() {
                    return Err(ScanError::InvalidHit { kind, range, input_len: input.len() });
                }
                let range = widen_to_chars(input, range);
                covered.push(range.clone());
                hits.push(Hit { kind, range });
            }
            if added {
                covered = outermost(covered);
            }
        }
        let findings = merge(hits);
        Ok(Scan { redacted: redact(input, &findings), report: Report::new(findings) })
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

/// Sorts hits by start (longest first on a tie) and folds each overlapping run into one finding
/// with the first hit's kind. Touching hits (`a.end == b.start`) stay separate.
fn merge(mut hits: Vec<Hit>) -> Vec<Finding> {
    hits.sort_by(|a, b| a.range.start.cmp(&b.range.start).then(b.range.end.cmp(&a.range.end)));
    let mut merged: Vec<Hit> = Vec::with_capacity(hits.len());
    for hit in hits {
        match merged.last_mut() {
            Some(last) if hit.range.start < last.range.end => last.range.end = last.range.end.max(hit.range.end),
            _ => merged.push(hit),
        }
    }
    merged.into_iter().map(|hit| Finding::new(hit.kind, hit.range)).collect()
}

/// The input with each finding's range replaced by its placeholder. `findings` are sorted, disjoint
/// and inside `input`.
fn redact(input: &[u8], findings: &[Finding]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut at = 0;
    for finding in findings {
        let range = finding.range();
        out.extend_from_slice(input.get(at..range.start).unwrap_or_default());
        out.extend_from_slice(finding.placeholder().as_str().as_bytes());
        at = range.end;
    }
    out.extend_from_slice(input.get(at..).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::KindName;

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

    /// Returns the ranges it was given, whatever the input.
    struct Fixed(Kind, Vec<Range<usize>>);

    impl Detector for Fixed {
        fn kind(&self) -> Kind {
            self.0
        }

        fn detect(&self, _input: &[u8], hits: &mut Hits) {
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

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    const SECRET: &[u8] = b"hunter2-Zq9xV7pL3mK8wR";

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
        assert_eq!(scan.redacted, b"password=[ERK:test-secret]; user=me");
        let finding = &scan.report.findings()[0];
        assert_eq!(finding.kind(), TEST_SECRET);
        assert_eq!(finding.range(), 9..9 + SECRET.len());
        assert_eq!(finding.placeholder().as_str(), "[ERK:test-secret]");
    }

    #[test]
    fn findings_are_in_input_order() {
        let scan = fixed(&[(OTHER, 6..8), (TEST_SECRET, 0..2)]).scan(b"ab cd ef gh").expect("scans");
        let ranges: Vec<_> = scan.report.findings().iter().map(Finding::range).collect();
        assert_eq!(ranges, [0..2, 6..8]);
        assert_eq!(scan.redacted, b"[ERK:test-secret] cd [ERK:other] gh");
    }

    #[test]
    fn overlapping_hits_become_one_finding_with_the_first_hits_kind() {
        let scan = fixed(&[(OTHER, 4..9), (TEST_SECRET, 2..6), (OTHER, 2..3)]).scan(b"0123456789").expect("scans");
        assert_eq!(scan.report.findings(), [Finding::new(TEST_SECRET, 2..9)]);
        assert_eq!(scan.redacted, b"01[ERK:test-secret]9");
    }

    #[test]
    fn touching_hits_stay_separate() {
        let scan = fixed(&[(TEST_SECRET, 0..2), (OTHER, 2..4)]).scan(b"abcd").expect("scans");
        assert_eq!(scan.report.findings().len(), 2);
        assert_eq!(scan.redacted, b"[ERK:test-secret][ERK:other]");
    }

    #[test]
    fn a_hit_inside_a_character_is_widened_to_the_whole_character() {
        // "é" is two bytes (0xC3 0xA9); "€" is three. The hit starts and ends mid-character.
        let input = "aé€b".as_bytes();
        let scan = fixed(&[(TEST_SECRET, 2..4)]).scan(input).expect("scans");
        assert_eq!(scan.report.findings()[0].range(), 1..6);
        assert_eq!(String::from_utf8(scan.redacted).expect("still UTF-8"), "a[ERK:test-secret]b");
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
        assert_eq!(first_kind.redacted, b"[ERK:test-secret]efgh");
    }

    #[test]
    fn a_hit_that_only_several_earlier_hits_cover_together_is_kept_and_takes_a_slot() {
        let limited = |ranges: &[(Kind, Range<usize>)], max_hits| {
            fixed(ranges).with_limits(Limits { max_hits, ..Limits::default() }).scan(b"abcdefghij")
        };
        // `0..4` and `4..8` touch and stay two findings; `2..6` is inside neither and joins them.
        let spanning = [(TEST_SECRET, 0..4), (TEST_SECRET, 4..8), (OTHER, 2..6)];
        let scan = limited(&spanning, 3).expect("scans");
        assert_eq!(scan.report.findings(), [Finding::new(TEST_SECRET, 0..8)]);
        assert_eq!(scan.redacted, b"[ERK:test-secret]ij");
        assert_eq!(limited(&spanning, 2), Err(ScanError::TooManyHits { limit: 2 }));
        // Overlapping earlier hits: `1..5` is inside `0..6`, their union, but inside neither.
        let overlapping = [(TEST_SECRET, 0..4), (TEST_SECRET, 2..6), (OTHER, 1..5)];
        assert_eq!(limited(&overlapping, 3).map(|scan| scan.report.findings().to_vec()), Ok(vec![Finding::new(TEST_SECRET, 0..6)]));
        assert_eq!(limited(&overlapping, 2), Err(ScanError::TooManyHits { limit: 2 }));
        // Inside one of two touching hits, from its start to its end: no slot, still two findings.
        for inside in [4..8, 5..7, 0..4] {
            let scan = limited(&[(TEST_SECRET, 0..4), (TEST_SECRET, 4..8), (OTHER, inside.clone())], 2).expect("scans");
            assert_eq!(scan.redacted, b"[ERK:test-secret][ERK:test-secret]ij", "{inside:?}");
        }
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

    mod props {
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

        /// The report depends only on where the hits are, never on the bytes inside them: changing
        /// every byte of the input leaves it the same.
        #[test]
        fn the_report_does_not_depend_on_the_secret_bytes() {
            property((gens::bytes_len(0..=64), hits_gen()), |_cx, (input, hits): (Vec<u8>, Vec<(usize, usize, bool)>)| {
                let scanner = scanner(&hits);
                let flipped: Vec<u8> = input.iter().map(|b| !b).collect();
                let (a, b) = (scanner.scan(&input), scanner.scan(&flipped));
                if let (Ok(a), Ok(b)) = (&a, &b) {
                    // Widening to character boundaries depends on the bytes; compare where both
                    // inputs keep the hits as given.
                    let same_ranges = a.report.findings().iter().map(Finding::range).eq(b.report.findings().iter().map(Finding::range));
                    if same_ranges {
                        prop_assert_eq!(&a.report, &b.report);
                    }
                } else {
                    prop_assert_eq!(a.is_ok(), b.is_ok());
                }
            })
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
                let Ok(scan) = fixed(&hits).scan(&input) else { return };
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
                        hits.iter().filter(move |(k, _)| *k == kind).map(|(kind, range)| Hit { kind: *kind, range: range.clone() })
                    })
                    .collect();
                let findings = merge(every);
                prop_assert_eq!(scan.report.findings(), findings.as_slice());
                prop_assert_eq!(scan.redacted, redact(&input, &findings));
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
    }
}

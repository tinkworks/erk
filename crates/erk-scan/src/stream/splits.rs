//! Exhaustive per-detector chunk-split tests for [`StreamScanner`](crate::StreamScanner).
//!
//! Every built-in detector kind gets a realistic sample input that a whole-input scan finds. For
//! each sample this module checks every two-chunk split point, every single-byte chunking, small
//! multi-chunk patterns crossing the secret boundaries with empty chunks interleaved, and equality
//! with the whole-input redaction. The known-secret matcher gets the same coverage for several
//! secret lengths, a shared-middle-window pair, and a representative split set at the maximum
//! secret length. Carry-boundary tests pad inputs past [`STREAM_CARRY_BYTES`] and place several
//! copies of a representative secret around the buffer-full, commit and drain boundaries, feeding
//! the region byte by byte so every copy is split at every byte while the carry window flushes.

use super::{STREAM_CARRY_BYTES, WINDOW_LEAD_BYTES, WINDOW_TRAIL_BYTES};
use crate::detect::Detector;
use crate::formats::Class;
use crate::known::{KEY_LEN, Key, Matcher, enroll};
use crate::report::without_digests;
use crate::scan::Scanner;
use crate::{Entry, MAX_SECRET_LEN, MIN_SECRET_LEN};

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const FILLER: &[u8] = b"plain log line with words and no values\n";

struct Sample {
    kind: &'static str,
    input: Vec<u8>,
    needle: Vec<u8>,
    label: Option<&'static str>,
}

impl Sample {
    fn new(kind: &'static str, input: String, needle: String) -> Self {
        Self { kind, input: input.into_bytes(), needle: needle.into_bytes(), label: None }
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn body(class: Class, len: usize) -> String {
    let alphabet = class.alphabet();
    (0..len)
        .map(|i| {
            let at = i.saturating_mul(7).saturating_add(3).checked_rem(alphabet.len()).unwrap_or(0);
            let byte = alphabet.get(at).copied().unwrap_or(b'a');
            char::from(if (i == 0 || i.saturating_add(1) == len) && !is_word(byte) { b'x' } else { byte })
        })
        .collect()
}

fn quiet_body(class: Class, len: usize) -> String {
    class.alphabet().iter().take(4).cycle().take(len).map(|&b| char::from(b)).collect()
}

fn jwt() -> String {
    format!("eyJ{}.eyJ{}.{}", body(Class::UrlSafe, 20), body(Class::UrlSafe, 40), body(Class::UrlSafe, 43))
}

fn pem_block() -> String {
    let line = body(Class::Alnum, 64);
    format!("-----BEGIN PRIVATE KEY-----\n{line}\n{line}\n-----END PRIVATE KEY-----\n")
}

fn format_samples() -> Vec<Sample> {
    let mut samples: Vec<Sample> = crate::formats::formats()
        .into_iter()
        .map(|format| {
            let prefix = format.prefixes.first().copied().unwrap_or_default();
            let secret = format!("{}{}", String::from_utf8_lossy(prefix), body(format.class, format.body.start));
            Sample::new(format.kind.name(), format!("before {secret} after\n"), secret)
        })
        .collect();
    let token = jwt();
    samples.push(Sample::new("jwt", format!("before {token} after\n"), token));
    let pem = pem_block();
    samples.push(Sample::new("private-key-block", format!("before\n{pem}after\n"), pem));
    // Something stands before each line, with letters in it, so the line before the header counts too.
    let logged = pem_block().trim_end().replace('\n', "\n10:00:01 INFO ");
    samples.push(Sample::new("private-key-block", format!("before\n10:00:01 INFO {logged}\nafter\n"), logged));
    let classic = format!("glpat-{}", quiet_body(Class::UrlSafe, 20));
    samples.push(Sample::new("gitlab-pat", format!("before {classic} after\n"), classic));
    let routable = format!("glpat-{}.01.ab1234567", quiet_body(Class::UrlSafe, 27));
    samples.push(Sample::new("gitlab-pat", format!("before {routable} after\n"), routable));
    samples
}

fn context_samples() -> Vec<Sample> {
    vec![
        Sample::new("secret-assignment", "run --password=hunter2x --verbose".to_owned(), "hunter2x".to_owned()),
        Sample::new("env-secret", "DB_PASSWORD=hunter2x\nDB_HOST=db\n".to_owned(), "hunter2x".to_owned()),
        Sample::new("json-secret", "{\"user\": \"bob\", \"password\": \"hunter2x\"}".to_owned(), "hunter2x".to_owned()),
        Sample::new("yaml-secret", "db:\n  password: hunter2x\n  host: db\n".to_owned(), "hunter2x".to_owned()),
        Sample::new("connection-string-password", "postgres://app:hunter2x@db/app".to_owned(), "hunter2x".to_owned()),
        Sample::new("url-password", "see https://bob:hunter2x@example.com/a?b=c".to_owned(), "hunter2x".to_owned()),
        Sample::new("authorization-header", "Authorization: Bearer hunter2x\n".to_owned(), "hunter2x".to_owned()),
        Sample::new("api-key-header", "X-Api-Key: hunter2x\n".to_owned(), "hunter2x".to_owned()),
        Sample::new("session-cookie", "Cookie: theme=dark; sessionid=hunter2x; lang=en\n".to_owned(), "hunter2x".to_owned()),
    ]
}

/// A small deterministic generator (xorshift64), so tests are repeatable and hold no literal
/// random-looking secret.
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
        alphabet.get(at).copied().unwrap_or(b'a')
    }
}

fn mixed(token: &str) -> bool {
    token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_lowercase())
        && token.bytes().any(|b| b.is_ascii_uppercase())
}

fn entropy_token(seed: u64) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
    loop {
        let token: String = (0..32usize).map(|_| char::from(rng.byte(ALNUM))).collect();
        if mixed(&token) {
            return token;
        }
    }
}

fn entropy_samples() -> Vec<Sample> {
    let token = entropy_token(31);
    vec![Sample::new("high-entropy", format!("deploy with {token} today\n"), token)]
}

fn known_secret(len: usize) -> Vec<u8> {
    b"known-secret-for-test-".iter().copied().cycle().take(len).collect()
}

fn scanner_with_matcher(entries: &[Entry], builtin: bool) -> Scanner {
    let key = Key::from_bytes([7u8; KEY_LEN]);
    let matcher = Matcher::new(&key, entries).expect("matcher");
    let mut detectors: Vec<Box<dyn Detector>> = if builtin { crate::builtin() } else { Vec::new() };
    detectors.push(Box::new(matcher));
    Scanner::new(detectors)
}

fn single_known_scanner(secret: &[u8], label: &str, builtin: bool) -> Scanner {
    let key = Key::from_bytes([7u8; KEY_LEN]);
    let entry = enroll(&key, label, secret).expect("enroll");
    scanner_with_matcher(&[entry], builtin)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

#[track_caller]
fn stream_sizes(scanner: &Scanner, input: &[u8], sizes: &[usize]) -> Vec<u8> {
    let mut stream = scanner.stream();
    let mut out = Vec::new();
    let mut at = 0usize;
    for &size in sizes {
        let end = at.saturating_add(size).min(input.len());
        let slice = input.get(at..end).unwrap_or_default();
        out.extend_from_slice(&stream.feed(slice).expect("feed succeeds"));
        let buffered = stream.buffered_bytes();
        assert!(buffered <= STREAM_CARRY_BYTES, "buffered {buffered} exceeds carry {STREAM_CARRY_BYTES}");
        at = end;
    }
    assert_eq!(at, input.len(), "chunk sizes {sizes:?} do not cover {} input bytes", input.len());
    out.extend_from_slice(&stream.finish().expect("finish succeeds"));
    out
}

fn small_chunks(len: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut left = len;
    let mut step = 0usize;
    while left > 0 {
        let take = step.checked_rem(5).unwrap_or(0).saturating_add(1).min(left);
        sizes.push(take);
        if step.checked_rem(4) == Some(0) {
            sizes.push(0);
        }
        left = left.saturating_sub(take);
        step = step.saturating_add(1);
    }
    sizes
}

fn fixed_chunks(len: usize, size: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut left = len;
    while left > 0 {
        let take = size.min(left);
        sizes.push(take);
        left = left.saturating_sub(take);
    }
    sizes
}

#[track_caller]
fn check_sample(scanner: &Scanner, sample: &Sample) {
    let whole = scanner.scan(&sample.input).expect("whole scan succeeds");
    let findings = whole.report.findings();
    let kinds: Vec<&str> = findings.iter().map(|finding| finding.kind().name()).collect();
    assert_eq!(findings.len(), 1, "{}: expected one finding, got {kinds:?}", sample.kind);
    let finding = &findings[0];
    assert_eq!(finding.kind().name(), sample.kind, "sample kind mismatch");
    match sample.label {
        Some(want) => assert_eq!(finding.label(), Some(want), "{}: known label", sample.kind),
        None => assert_eq!(finding.label(), None, "{}: unexpected known label", sample.kind),
    }
    let expected = &whole.redacted;
    let range = finding.range();
    let secret = sample.input.get(range.clone()).unwrap_or_default();
    assert!(!secret.is_empty(), "{}: empty finding range", sample.kind);
    assert!(contains(&sample.input, &sample.needle), "{}: needle not in sample input", sample.kind);
    assert!(!contains(expected, &sample.needle), "{}: secret survived whole scan", sample.kind);
    assert!(!contains(expected, secret), "{}: finding bytes survived whole scan", sample.kind);
    let plain = without_digests(expected);
    let placeholder = format!("[ERK:{}]", sample.kind);
    assert!(plain.contains(&placeholder), "{}: missing {placeholder} in {plain:?}", sample.kind);
    assert!(
        String::from_utf8_lossy(expected).contains(&format!("[ERK:{}:", sample.kind)),
        "{}: placeholder lacks digest: {plain:?}",
        sample.kind
    );

    let len = sample.input.len();
    for cut in 0..=len {
        let sizes = [cut, len.saturating_sub(cut)];
        let got = stream_sizes(scanner, &sample.input, &sizes);
        assert_eq!(got, *expected, "{}: two-chunk cut {cut} sizes {sizes:?}", sample.kind);
    }
    let single: Vec<usize> = std::iter::repeat_n(1usize, len).collect();
    assert_eq!(stream_sizes(scanner, &sample.input, &single), *expected, "{}: single-byte chunks", sample.kind);
    let small = small_chunks(len);
    assert_eq!(stream_sizes(scanner, &sample.input, &small), *expected, "{}: small chunks {small:?}", sample.kind);
    assert_eq!(stream_sizes(scanner, &sample.input, &[0, len, 0]), *expected, "{}: empty ends", sample.kind);

    let start = range.start;
    let end = range.end;
    let mid = start.saturating_add(end.saturating_sub(start).checked_div(2).unwrap_or(0));
    for (a, b) in [(start, mid), (mid, end), (start, end)] {
        let sizes = [a, b.saturating_sub(a), len.saturating_sub(b)];
        assert_eq!(stream_sizes(scanner, &sample.input, &sizes), *expected, "{}: three chunks {sizes:?}", sample.kind);
        let with_empty = [0, a, 0, b.saturating_sub(a), 0, len.saturating_sub(b), 0];
        assert_eq!(
            stream_sizes(scanner, &sample.input, &with_empty),
            *expected,
            "{}: three chunks with empty interleaved {with_empty:?}",
            sample.kind
        );
    }
}

#[test]
fn every_builtin_kind_has_a_split_sample() {
    let mut sampled: Vec<&'static str> =
        format_samples().into_iter().chain(context_samples()).chain(entropy_samples()).map(|sample| sample.kind).collect();
    sampled.sort_unstable();
    sampled.dedup();
    let mut builtin: Vec<&'static str> = crate::builtin().iter().map(|detector| detector.kind().name()).collect();
    builtin.sort_unstable();
    builtin.dedup();
    assert_eq!(sampled, builtin, "every built-in detector kind needs a split sample");
    assert!(format_samples().len() >= 45, "each fixed format plus jwt, private key and both gitlab shapes");
    assert_eq!(context_samples().len(), 9);
    assert_eq!(entropy_samples().len(), 1);
}

#[test]
fn every_provider_format_kind_streams_like_a_whole_scan_at_every_split() {
    let scanner = Scanner::default();
    for sample in format_samples() {
        check_sample(&scanner, &sample);
    }
}

#[test]
fn every_context_kind_streams_like_a_whole_scan_at_every_split() {
    let scanner = Scanner::default();
    for sample in context_samples() {
        check_sample(&scanner, &sample);
    }
}

#[test]
fn entropy_streams_like_a_whole_scan_at_every_split() {
    let scanner = Scanner::default();
    for sample in entropy_samples() {
        check_sample(&scanner, &sample);
    }
}

/// Whether a public block is skipped depends on its first line and its last one.
#[test]
fn certificates_with_something_around_their_lines_stream_like_a_whole_scan() {
    let scanner = Scanner::default();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut line = || (0..64usize).map(|_| char::from(rng.byte(ALNUM))).collect::<String>();
    let body: Vec<String> = (0..4).map(|_| line()).collect();
    for (before, last) in [("+", "+"), ("+", " "), ("-  ", "-  "), ("# ", "# "), ("10:00:01 INFO ", "10:00:01 INFO ")] {
        let mut text = format!("x\n{before}-----BEGIN CERTIFICATE-----\n");
        for line in &body {
            text.push_str(&format!("{before}{line}\n"));
        }
        text.push_str(&format!("{last}-----END CERTIFICATE-----\ny\n"));
        let whole = scanner.scan(text.as_bytes()).expect("scans").redacted;
        assert_eq!(whole == text.as_bytes(), before == last, "{before:?} {last:?}");
        for split in 0..=text.len() {
            assert_eq!(stream_sizes(&scanner, text.as_bytes(), &[split, text.len() - split]), whole, "{before:?} {last:?} at {split}");
        }
        assert_eq!(stream_sizes(&scanner, text.as_bytes(), &small_chunks(text.len())), whole, "{before:?} {last:?}");
    }
}

#[test]
fn known_matcher_streams_like_a_whole_scan_at_every_split() {
    for len in [MIN_SECRET_LEN, 19, 24] {
        let secret = known_secret(len);
        let scanner = single_known_scanner(&secret, "test", true);
        let mut input = b"before ".to_vec();
        input.extend_from_slice(&secret);
        input.extend_from_slice(b" after\n");
        let sample = Sample { kind: "known", input, needle: secret, label: Some("test") };
        check_sample(&scanner, &sample);
    }
}

#[test]
fn known_secrets_sharing_a_middle_window_stream_like_a_whole_scan() {
    let key = Key::from_bytes([7u8; KEY_LEN]);
    let window: &[u8] = b"shared-window-16";
    assert_eq!(window.len(), 16);
    let mut first = window.to_vec();
    first.push(b'A');
    let mut second = window.to_vec();
    second.push(b'B');
    let entries = vec![enroll(&key, "a", &first).expect("enroll a"), enroll(&key, "b", &second).expect("enroll b")];
    let matcher = Matcher::new(&key, &entries).expect("matcher");
    let mut detectors = crate::builtin();
    detectors.push(Box::new(matcher));
    let scanner = Scanner::new(detectors);

    let mut input = b"lead ".to_vec();
    let first_start = input.len();
    input.extend_from_slice(&first);
    let first_end = input.len();
    input.extend_from_slice(b" gap ");
    let second_start = input.len();
    input.extend_from_slice(&second);
    let second_end = input.len();
    input.extend_from_slice(b" tail\n");

    let whole = scanner.scan(&input).expect("whole scan succeeds");
    let findings = whole.report.findings();
    assert_eq!(findings.len(), 2, "two shared-window secrets");
    assert_eq!(findings[0].kind().name(), "known");
    assert_eq!(findings[0].label(), Some("a"));
    assert_eq!(findings[0].range(), first_start..first_end);
    assert_eq!(findings[1].kind().name(), "known");
    assert_eq!(findings[1].label(), Some("b"));
    assert_eq!(findings[1].range(), second_start..second_end);
    let expected = &whole.redacted;
    assert!(!contains(expected, &first), "first secret survived");
    assert!(!contains(expected, &second), "second secret survived");
    assert_eq!(without_digests(expected).matches("[ERK:known]").count(), 2);
    assert_eq!(String::from_utf8_lossy(expected).matches("[ERK:known:").count(), 2);

    let len = input.len();
    for cut in 0..=len {
        let sizes = [cut, len.saturating_sub(cut)];
        assert_eq!(stream_sizes(&scanner, &input, &sizes), *expected, "shared window cut {cut}");
    }
    let single: Vec<usize> = std::iter::repeat_n(1usize, len).collect();
    assert_eq!(stream_sizes(&scanner, &input, &single), *expected, "shared window single byte");
    let first_mid = first_start.saturating_add(first_end.saturating_sub(first_start).checked_div(2).unwrap_or(0));
    let second_mid = second_start.saturating_add(second_end.saturating_sub(second_start).checked_div(2).unwrap_or(0));
    let mut cuts = vec![0usize, first_start, first_mid, first_end, second_start, second_mid, second_end, len];
    cuts.sort_unstable();
    cuts.dedup();
    for (i, &a) in cuts.iter().enumerate() {
        for &b in cuts.iter().skip(i) {
            let sizes = [a, b.saturating_sub(a), len.saturating_sub(b)];
            assert_eq!(stream_sizes(&scanner, &input, &sizes), *expected, "shared window three chunks {sizes:?}");
            let with_empty = [0, a, 0, b.saturating_sub(a), 0, len.saturating_sub(b), 0];
            assert_eq!(stream_sizes(&scanner, &input, &with_empty), *expected, "shared window three chunks with empty {with_empty:?}");
        }
    }
}

#[test]
fn max_length_known_secret_streams_like_a_whole_scan_across_representative_splits() {
    let secret = known_secret(MAX_SECRET_LEN);
    assert_eq!(secret.len(), MAX_SECRET_LEN);
    let scanner = single_known_scanner(&secret, "long", false);
    let mut input = b"before ".to_vec();
    let start = input.len();
    input.extend_from_slice(&secret);
    let end = input.len();
    input.extend_from_slice(b" after\n");
    let whole = scanner.scan(&input).expect("whole scan succeeds");
    let findings = whole.report.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind().name(), "known");
    assert_eq!(findings[0].label(), Some("long"));
    assert_eq!(findings[0].range(), start..end);
    let expected = &whole.redacted;
    assert!(!contains(expected, &secret), "max-length secret survived");

    let len = input.len();
    let mid = start.saturating_add(end.saturating_sub(start).checked_div(2).unwrap_or(0));
    let mut cuts = vec![
        0usize,
        1,
        start.saturating_sub(1),
        start,
        start.saturating_add(1),
        start.saturating_add(secret.len().checked_div(4).unwrap_or(0)),
        mid,
        start.saturating_add(secret.len().saturating_mul(3).checked_div(4).unwrap_or(0)),
        end.saturating_sub(1),
        end,
        end.saturating_add(1),
        len.saturating_sub(1),
        len,
    ];
    cuts.sort_unstable();
    cuts.dedup();
    for cut in cuts {
        let sizes = [cut, len.saturating_sub(cut)];
        assert_eq!(stream_sizes(&scanner, &input, &sizes), *expected, "max secret cut {cut}");
        let with_empty = [0, cut, 0, len.saturating_sub(cut), 0];
        assert_eq!(stream_sizes(&scanner, &input, &with_empty), *expected, "max secret cut {cut} with empty");
    }
    let chunks = fixed_chunks(len, 512);
    assert_eq!(stream_sizes(&scanner, &input, &chunks), *expected, "max secret 512-byte chunks");
    let three = [start, mid.saturating_sub(start), end.saturating_sub(mid), len.saturating_sub(end)];
    assert_eq!(stream_sizes(&scanner, &input, &three), *expected, "max secret around its boundaries");
}

fn scanner_for_kind(detectors: Vec<Box<dyn Detector>>, kind: &str) -> Scanner {
    let selected: Vec<Box<dyn Detector>> = detectors.into_iter().filter(|detector| detector.kind().name() == kind).collect();
    assert_eq!(selected.len(), 1, "expected one detector for kind {kind}");
    Scanner::new(selected)
}

fn filler(total: usize) -> Vec<u8> {
    let mut input = Vec::with_capacity(total);
    while input.len() < total {
        input.extend_from_slice(FILLER);
    }
    input.truncate(total);
    input
}

#[track_caller]
fn probe_finding_center(scanner: &Scanner, sample: &Sample) -> usize {
    let probe = scanner.scan(&sample.input).expect("probe scan succeeds");
    let probe_findings = probe.report.findings();
    assert_eq!(probe_findings.len(), 1, "{}: probe sample must have one finding", sample.kind);
    assert_eq!(probe_findings[0].kind().name(), sample.kind);
    let range = probe_findings[0].range();
    range.start.saturating_add(range.end.saturating_sub(range.start).checked_div(2).unwrap_or(0))
}

#[track_caller]
fn carry_input(sample: &Sample, probe_center: usize, total: usize) -> (Vec<u8>, Vec<(usize, usize)>) {
    let sample_len = sample.input.len();
    let spacing = sample_len.saturating_add(1);
    let mut input = filler(total);
    let boundaries = [
        STREAM_CARRY_BYTES.saturating_sub(WINDOW_TRAIL_BYTES).saturating_sub(WINDOW_LEAD_BYTES),
        STREAM_CARRY_BYTES.saturating_sub(WINDOW_TRAIL_BYTES),
        STREAM_CARRY_BYTES,
    ];
    let mut placements: Vec<(usize, usize)> = Vec::new();
    for boundary in boundaries {
        let anchor = boundary.saturating_sub(probe_center);
        for step in -2isize..=2isize {
            let offset = isize::try_from(spacing).unwrap_or(0).checked_mul(step).unwrap_or(0);
            let start = usize::try_from(isize::try_from(anchor).unwrap_or(0).checked_add(offset).unwrap_or(0)).unwrap_or(0);
            let end = start.saturating_add(sample_len);
            assert!(start >= 1 && end < total, "{}: placement {start}..{end} out of bounds", sample.kind);
            placements.push((start, end));
        }
    }
    placements.sort_unstable();
    for pair in placements.windows(2) {
        assert!(pair[0].1.saturating_add(1) <= pair[1].0, "{}: overlapping placements {pair:?}", sample.kind);
    }
    for &(start, end) in &placements {
        input[start.saturating_sub(1)] = b'\n';
        input[start..end].copy_from_slice(&sample.input);
        input[end] = b'\n';
    }
    (input, placements)
}

#[track_caller]
fn carry_expected(scanner: &Scanner, input: &[u8], sample: &Sample, copies: usize) -> Vec<u8> {
    let whole = scanner.scan(input).expect("carry whole scan succeeds");
    let findings = whole.report.findings();
    let kinds: Vec<&str> = findings.iter().map(|finding| finding.kind().name()).collect();
    assert_eq!(findings.len(), copies, "{}: carry findings {kinds:?}", sample.kind);
    for finding in findings {
        assert_eq!(finding.kind().name(), sample.kind);
        match sample.label {
            Some(want) => assert_eq!(finding.label(), Some(want)),
            None => assert_eq!(finding.label(), None),
        }
    }
    let expected = whole.redacted;
    assert!(!contains(&expected, &sample.needle), "{}: carry secret survived whole scan", sample.kind);
    let plain = without_digests(&expected);
    assert_eq!(plain.matches(&format!("[ERK:{}]", sample.kind)).count(), copies);
    assert_eq!(String::from_utf8_lossy(&expected).matches(&format!("[ERK:{}:", sample.kind)).count(), copies);
    expected
}

fn carry_windows(placements: &[(usize, usize)], total: usize) -> Vec<(usize, usize)> {
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for &(start, end) in placements {
        let a = start.saturating_sub(1);
        let b = end.saturating_add(1).min(total);
        if let Some(last) = windows.last_mut()
            && a <= last.1
        {
            last.1 = last.1.max(b);
            continue;
        }
        windows.push((a, b));
    }
    windows
}

#[track_caller]
fn carry_round(scanner: &Scanner, sample: &Sample) {
    let probe_center = probe_finding_center(scanner, sample);
    let total = STREAM_CARRY_BYTES.saturating_add(65_536);
    let (input, placements) = carry_input(sample, probe_center, total);
    let expected = carry_expected(scanner, &input, sample, placements.len());
    let windows = carry_windows(&placements, total);

    let mut stream = scanner.stream();
    let mut out = Vec::new();
    let mut emitted_during_feed = false;
    let mut max_buffered = 0usize;
    let mut cursor = 0usize;
    for (a, b) in windows {
        if cursor < a {
            let slice = input.get(cursor..a).unwrap_or_default();
            let emitted = stream.feed(slice).expect("carry prefix feed succeeds");
            emitted_during_feed |= !emitted.is_empty();
            out.extend_from_slice(&emitted);
            max_buffered = max_buffered.max(stream.buffered_bytes());
            assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
        }
        let mut at = a;
        while at < b {
            let end = at.saturating_add(1);
            let slice = input.get(at..end).unwrap_or_default();
            let emitted = stream.feed(slice).expect("carry byte feed succeeds");
            emitted_during_feed |= !emitted.is_empty();
            out.extend_from_slice(&emitted);
            let buffered = stream.buffered_bytes();
            max_buffered = max_buffered.max(buffered);
            assert!(buffered <= STREAM_CARRY_BYTES, "{}: buffered {buffered}", sample.kind);
            at = end;
        }
        cursor = b;
    }
    if cursor < total {
        let slice = input.get(cursor..total).unwrap_or_default();
        let emitted = stream.feed(slice).expect("carry suffix feed succeeds");
        emitted_during_feed |= !emitted.is_empty();
        out.extend_from_slice(&emitted);
        max_buffered = max_buffered.max(stream.buffered_bytes());
        assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
    }
    out.extend_from_slice(&stream.finish().expect("carry finish succeeds"));
    assert_eq!(out, expected, "{}: carry stream output differs from whole scan", sample.kind);
    assert!(!contains(&out, &sample.needle), "{}: carry secret survived stream", sample.kind);
    assert!(emitted_during_feed, "{}: carry stream emitted nothing before finish", sample.kind);
    assert!(max_buffered > 0 && max_buffered <= STREAM_CARRY_BYTES, "{}: max buffered {max_buffered}", sample.kind);
}

#[test]
fn carry_boundary_catches_provider_format() {
    let samples = format_samples();
    let sample = samples.iter().find(|sample| sample.kind == "github-pat").expect("github-pat sample");
    let scanner = scanner_for_kind(crate::formats::detectors(), "github-pat");
    carry_round(&scanner, sample);
}

#[test]
fn carry_boundary_catches_context_kind() {
    let samples = context_samples();
    let sample = samples.iter().find(|sample| sample.kind == "secret-assignment").expect("secret-assignment sample");
    let scanner = scanner_for_kind(crate::context::detectors(), "secret-assignment");
    carry_round(&scanner, sample);
}

#[test]
fn carry_boundary_catches_entropy() {
    let samples = entropy_samples();
    let sample = samples.first().expect("high-entropy sample");
    let scanner = scanner_for_kind(crate::entropy::detectors(), "high-entropy");
    carry_round(&scanner, sample);
}

/// A line of wrapped base64 and its last one, which is a secret only after the other: at every split, and
/// around the boundaries of the carry.
#[test]
fn the_last_line_of_wrapped_base64_streams_like_a_whole_scan() {
    let scanner = Scanner::default();
    // Random characters, then a group that ends like base64 does.
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut line = |len: usize| (0..len).map(|_| char::from(rng.byte(ALNUM))).collect::<String>();
    let unit = format!("words\n{}\n{}A==\n", line(64), line(9));
    let len = unit.len();
    let whole = scanner.scan(unit.as_bytes()).expect("scans").redacted;
    assert_eq!(without_digests(&whole), "words\n[ERK:high-entropy]\n[ERK:high-entropy]\n");
    for cut in 0..=len {
        assert_eq!(stream_sizes(&scanner, unit.as_bytes(), &[cut, len.saturating_sub(cut)]), whole, "cut {cut}");
    }
    assert_eq!(stream_sizes(&scanner, unit.as_bytes(), &fixed_chunks(len, 1)), whole);

    let total = STREAM_CARRY_BYTES.saturating_add(65_536);
    let emitted = STREAM_CARRY_BYTES.saturating_sub(WINDOW_TRAIL_BYTES);
    for shift in [0, 7, 40, 70, 71, 76, 82] {
        let mut input = filler(total);
        for boundary in [emitted.saturating_sub(WINDOW_LEAD_BYTES), emitted, STREAM_CARRY_BYTES] {
            let start = boundary.saturating_sub(len.saturating_mul(2)).saturating_sub(shift);
            let copies = unit.repeat(4);
            input[start.saturating_sub(1)] = b'\n';
            input[start..start.saturating_add(copies.len())].copy_from_slice(copies.as_bytes());
        }
        let whole = scanner.scan(&input).expect("scans");
        assert_eq!(whole.report.findings().len(), 24, "shift {shift}");
        assert!(stream_sizes(&scanner, &input, &[total]) == whole.redacted, "shift {shift}");
        assert!(stream_sizes(&scanner, &input, &fixed_chunks(total, 4093)) == whole.redacted, "shift {shift}, in chunks");
    }
}

#[test]
fn carry_boundary_catches_known_matcher() {
    let secret = known_secret(24);
    let scanner = single_known_scanner(&secret, "carry", false);
    let mut input = b"before ".to_vec();
    input.extend_from_slice(&secret);
    input.extend_from_slice(b" after\n");
    let sample = Sample { kind: "known", input, needle: secret, label: Some("carry") };
    carry_round(&scanner, &sample);
}

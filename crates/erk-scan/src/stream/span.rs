//! Proof tests for the streaming carry span bound.
//!
//! Every built-in detector (and the known-secret matcher) reports a single-pass hit no wider than
//! [`MAX_DETECTOR_SPAN`]. Fixed-point redaction can merge overlapping hits and map a later-pass hit
//! back over earlier placeholders, so [`MAX_MATCH_SPAN`] bounds a merged finding: two maximum
//! single-pass spans bridged by a known-secret hit, and `Scanner::scan` fails closed with
//! `MergedFindingTooLarge` if a merge or fixed-point widening would exceed it. `MAX_MATCH_SPAN`
//! fits inside [`WINDOW_TRAIL_BYTES`] and [`STREAM_CARRY_BYTES`]. These tests check the constant
//! relations, give every built-in detector kind a maximum-length fixture, and construct nested
//! overlaps across fixed-point passes: within the merged bound they scan and stream like a whole
//! scan, and past it they fail closed with no output (the stream with `StreamCarryExceeded`). The
//! fixtures are built at run time, so no literal key is committed. A custom detector is bounded by
//! contract and fails closed when it is not (tested in `stream::tests`).

use super::{MAX_DETECTOR_SPAN, MAX_MATCH_SPAN, STREAM_CARRY_BYTES, WINDOW_LEAD_BYTES, WINDOW_TRAIL_BYTES};
use crate::MAX_PASSES;
use crate::context::MAX_QUOTED;
use crate::entropy::MAX_TOKEN;
use crate::error::ScanError;
use crate::formats::{Class, formats};
use crate::known::{KEY_LEN, Key, MAX_SECRET_LEN, MIN_SECRET_LEN, Matcher, enroll};
use crate::scan::Scanner;

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Mirrors `formats::JWT_PART_LIMIT` (private to `formats.rs`).
const JWT_PART_MAX: usize = 4096;
/// Mirrors `formats::KEY_BODY_LIMIT` (private to `formats.rs`).
const KEY_BODY_MAX: usize = 64 * 1024;
/// Mirrors `formats::KEY_LABEL_LIMIT` (private to `formats.rs`).
const KEY_LABEL_MAX: usize = 40;
/// Mirrors `entropy::BASE64_PEM_SCAN` (private to `entropy.rs`).
const BASE64_PEM_MAX: usize = 64 * 1024;

struct Fixture {
    name: String,
    kind: &'static str,
    input: Vec<u8>,
    needles: Vec<String>,
    expect_len: Option<usize>,
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self, alphabet: &[u8]) -> u8 {
        let len = u64::try_from(alphabet.len()).unwrap_or(1).max(1);
        let at = usize::try_from(self.next().checked_rem(len).unwrap_or(0)).unwrap_or(0);
        alphabet.get(at).copied().unwrap_or(b'a')
    }
}

fn mixed(token: &str) -> bool {
    token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_lowercase())
        && token.bytes().any(|b| b.is_ascii_uppercase())
}

fn entropy_token(seed: u64, len: usize) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
    loop {
        let token: String = (0..len).map(|_| char::from(rng.byte(ALNUM))).collect();
        if mixed(&token) {
            return token;
        }
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn format_body(class: Class, len: usize) -> String {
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

/// A low-entropy value that is not a placeholder or code, to sit at a context cap.
fn quiet(len: usize) -> String {
    "a".repeat(len)
}

fn jwt_max() -> String {
    let part = JWT_PART_MAX.saturating_sub(3);
    format!(
        "eyJ{}.eyJ{}.{}",
        format_body(Class::UrlSafe, part),
        format_body(Class::UrlSafe, part),
        format_body(Class::UrlSafe, JWT_PART_MAX)
    )
}

fn private_key_max() -> String {
    let suffix = "PRIVATE KEY";
    let label = format!("{}{suffix}", "A".repeat(KEY_LABEL_MAX.saturating_sub(suffix.len())));
    assert_eq!(label.len(), KEY_LABEL_MAX);
    let header = format!("-----BEGIN {label}-----");
    let footer = format!("-----END {label}-----");
    let mut body = String::new();
    // The newline after the header is the first byte of the PEM body run.
    body.push('\n');
    let line = format!("{}\n", "A".repeat(63));
    while body.len().saturating_add(line.len()) <= KEY_BODY_MAX {
        body.push_str(&line);
    }
    while body.len() < KEY_BODY_MAX {
        body.push('A');
    }
    assert_eq!(body.len(), KEY_BODY_MAX);
    format!("{header}{body}{footer}")
}

fn private_key_fixture() -> Fixture {
    let block = private_key_max();
    let len = block.len();
    Fixture {
        name: "private-key-block max 64 KiB body, max label".to_owned(),
        kind: "private-key-block",
        input: format!("before\n{block}\nafter\n").into_bytes(),
        needles: vec![block],
        expect_len: Some(len),
    }
}

fn format_fixtures() -> Vec<Fixture> {
    let mut fixtures = Vec::new();
    for format in formats() {
        let max_body = format.body.end.saturating_sub(1);
        for (index, prefix) in format.prefixes.iter().enumerate() {
            let key = format!("{}{}", String::from_utf8_lossy(prefix), format_body(format.class, max_body));
            let len = key.len();
            fixtures.push(Fixture {
                name: format!("{} prefix {index}", format.kind.name()),
                kind: format.kind.name(),
                input: format!("before {key} after\n").into_bytes(),
                needles: vec![key],
                expect_len: Some(len),
            });
        }
    }

    let token = jwt_max();
    let jwt_len = token.len();
    fixtures.push(Fixture {
        name: "jwt max three 4096-byte parts".to_owned(),
        kind: "jwt",
        input: format!("before {token} after\n").into_bytes(),
        needles: vec![token],
        expect_len: Some(jwt_len),
    });

    fixtures.push(private_key_fixture());

    let classic = format!("glpat-{}", quiet_body(Class::UrlSafe, 20));
    let classic_len = classic.len();
    fixtures.push(Fixture {
        name: "gitlab-pat classic".to_owned(),
        kind: "gitlab-pat",
        input: format!("before {classic} after\n").into_bytes(),
        needles: vec![classic],
        expect_len: Some(classic_len),
    });
    let routable = format!("glpat-{}.01.ab1234567", quiet_body(Class::UrlSafe, 300));
    let routable_len = routable.len();
    fixtures.push(Fixture {
        name: "gitlab-pat routable max 300-byte payload".to_owned(),
        kind: "gitlab-pat",
        input: format!("before {routable} after\n").into_bytes(),
        needles: vec![routable],
        expect_len: Some(routable_len),
    });
    fixtures
}

fn context_fixtures() -> Vec<Fixture> {
    let q = MAX_QUOTED;
    let near = q.saturating_sub(1);
    let near_value = quiet(near);
    let block_value = quiet(q.saturating_sub(5));
    let block_len = q.saturating_sub(5);
    let cookie_value = quiet(q.saturating_sub(5));
    let cookie_len = q.saturating_sub(5);
    let bearer_value = quiet(q.saturating_sub(8));
    let bearer_len = q.saturating_sub(8);

    let mut fixtures = vec![
        Fixture {
            name: "secret-assignment unquoted at MAX_QUOTED-1".to_owned(),
            kind: "secret-assignment",
            input: format!("run --password={near_value} --verbose\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "env-secret unquoted at MAX_QUOTED-1".to_owned(),
            kind: "env-secret",
            input: format!("DB_PASSWORD={near_value}\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "json-secret quoted at MAX_QUOTED-1".to_owned(),
            kind: "json-secret",
            input: format!("{{\"password\": \"{near_value}\"}}\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "yaml-secret plain at MAX_QUOTED-1".to_owned(),
            kind: "yaml-secret",
            input: format!("password: {near_value}\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "yaml-secret block scalar near cap".to_owned(),
            kind: "yaml-secret",
            input: format!("token: |\n  {block_value}\n").into_bytes(),
            needles: vec![block_value],
            expect_len: Some(block_len),
        },
        Fixture {
            name: "connection-string-password key=value at MAX_QUOTED-1".to_owned(),
            kind: "connection-string-password",
            input: format!("host=db password={near_value}\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "connection-string-password postgres URL at MAX_QUOTED-1".to_owned(),
            kind: "connection-string-password",
            input: format!("postgres://app:{near_value}@db/app\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "url-password at MAX_QUOTED-1".to_owned(),
            kind: "url-password",
            input: format!("https://bob:{near_value}@example.com/a?b=c\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "authorization-header single-word value at MAX_QUOTED-1".to_owned(),
            kind: "authorization-header",
            input: format!("Authorization: {near_value}\n").into_bytes(),
            needles: vec![near_value.clone()],
            expect_len: Some(near),
        },
        Fixture {
            name: "authorization-header Bearer value near cap".to_owned(),
            kind: "authorization-header",
            input: format!("Authorization: Bearer {bearer_value}\n").into_bytes(),
            needles: vec![bearer_value],
            expect_len: Some(bearer_len),
        },
        Fixture {
            name: "api-key-header value at MAX_QUOTED-1".to_owned(),
            kind: "api-key-header",
            input: format!("X-Api-Key: {near_value}\n").into_bytes(),
            needles: vec![near_value],
            expect_len: Some(near),
        },
        Fixture {
            name: "session-cookie value near cap".to_owned(),
            kind: "session-cookie",
            input: format!("Cookie: sid={cookie_value}\n").into_bytes(),
            needles: vec![cookie_value],
            expect_len: Some(cookie_len),
        },
    ];
    fixtures.sort_by(|left, right| left.name.cmp(&right.name));
    fixtures
}

fn base64_of(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = b0.checked_shl(16).unwrap_or(0) | b1.checked_shl(8).unwrap_or(0) | b2;
        for i in 0..4usize {
            let shift = 18u32.saturating_sub(u32::try_from(i.saturating_mul(6)).unwrap_or(0));
            let index = (n.checked_shr(shift).unwrap_or(0) & 63) as usize;
            if i & 3 < chunk.len() || chunk.len() == 3 {
                out.push(char::from(TABLE.get(index).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_pem_near_cap(padded: bool) -> String {
    let plain_len = BASE64_PEM_MAX.saturating_div(4).saturating_mul(3);
    let mut plain = b"-----BEGIN PRIVATE KEY-----\n".to_vec();
    while plain.len() < plain_len {
        plain.push(b'A');
    }
    plain.truncate(plain_len);
    let encoded = base64_of(&plain);
    assert_eq!(encoded.len(), BASE64_PEM_MAX);
    if padded { format!("{encoded}==") } else { encoded }
}

fn entropy_fixtures() -> Vec<Fixture> {
    let token = entropy_token(0x51ee_d00d, MAX_TOKEN);
    let token_len = token.len();
    let pem = base64_pem_near_cap(true);
    let pem_len = pem.len();
    vec![
        Fixture {
            name: "high-entropy max token 512".to_owned(),
            kind: "high-entropy",
            input: format!("deploy with {token} today\n").into_bytes(),
            needles: vec![token],
            expect_len: Some(token_len),
        },
        Fixture {
            name: "high-entropy base64 PEM near 64 KiB".to_owned(),
            kind: "high-entropy",
            input: pem.into_bytes(),
            needles: vec![],
            expect_len: Some(pem_len),
        },
    ]
}

fn check_fixture(scanner: &Scanner, fixture: &Fixture) -> usize {
    let scan = scanner.scan(&fixture.input).expect("fixture scan succeeds");
    let findings = scan.report.findings();
    let mut matching = findings.iter().filter(|finding| finding.kind().name() == fixture.kind);
    let Some(finding) = matching.next() else {
        let kinds: Vec<&str> = findings.iter().map(|finding| finding.kind().name()).collect();
        panic!("{}: expected a {} finding, got {kinds:?}", fixture.name, fixture.kind);
    };
    if let Some(want) = fixture.expect_len {
        assert_eq!(finding.range().len(), want, "{}: fixture span", fixture.name);
        assert!(
            fixture.needles.iter().all(|part| fixture.input.windows(part.len()).any(|window| window == part.as_bytes())),
            "{}: expected fixture bytes missing",
            fixture.name
        );
    }
    let redacted = &scan.redacted;
    assert!(
        fixture.needles.iter().all(|part| !redacted.windows(part.len()).any(|window| window == part.as_bytes())),
        "{}: fixture secret survived redaction",
        fixture.name
    );
    let mut max = 0usize;
    for finding in findings {
        let len = finding.range().len();
        assert_ne!(len, 0, "{}: empty finding", fixture.name);
        assert!(len <= MAX_MATCH_SPAN, "{}: {} finding span {len} exceeds MAX_MATCH_SPAN {MAX_MATCH_SPAN}", fixture.name, finding.kind());
        assert!(
            len <= STREAM_CARRY_BYTES,
            "{}: {} finding span {len} exceeds STREAM_CARRY_BYTES {STREAM_CARRY_BYTES}",
            fixture.name,
            finding.kind()
        );
        max = max.max(len);
    }
    max
}

#[test]
fn carry_constants_cover_every_builtin_span_with_headroom() {
    const {
        assert!(crate::MAX_SECRET_LEN <= MAX_MATCH_SPAN);
        assert!(MAX_QUOTED < MAX_DETECTOR_SPAN);
        assert!(MAX_DETECTOR_SPAN <= MAX_MATCH_SPAN);
        assert!(MAX_TOKEN <= MAX_MATCH_SPAN);
        assert!(MAX_MATCH_SPAN == MAX_DETECTOR_SPAN.saturating_mul(2).saturating_add(crate::MAX_SECRET_LEN));
        assert!(MAX_MATCH_SPAN <= WINDOW_TRAIL_BYTES);
        assert!(WINDOW_TRAIL_BYTES <= STREAM_CARRY_BYTES);
    }
    let lead_plus_trail = WINDOW_LEAD_BYTES.saturating_add(WINDOW_TRAIL_BYTES);
    assert!(lead_plus_trail <= STREAM_CARRY_BYTES);
    assert!(lead_plus_trail < STREAM_CARRY_BYTES);
    // About 435 KiB remains to emit after keeping the lead and trail margin.
    let emit_room = STREAM_CARRY_BYTES.saturating_sub(lead_plus_trail);
    assert!(emit_room > MAX_MATCH_SPAN, "emit room {emit_room} should exceed one max span");
    assert!(emit_room >= 128 * 1024, "emit room {emit_room} should keep a useful batch");
}

#[test]
fn every_builtin_max_length_fixture_stays_within_match_span() {
    let scanner = Scanner::default();
    let mut fixtures = format_fixtures();
    fixtures.extend(context_fixtures());
    fixtures.extend(entropy_fixtures());
    let mut max = 0usize;
    for fixture in &fixtures {
        max = max.max(check_fixture(&scanner, fixture));
    }
    assert!(max <= MAX_DETECTOR_SPAN);
    assert!(max <= MAX_MATCH_SPAN);
    assert!(max <= STREAM_CARRY_BYTES);
    assert!(max >= MAX_QUOTED, "the fixtures should exercise a span at least MAX_QUOTED, got {max}");
    assert_eq!(max, 65_646, "the private key block fixture is the longest single-pass built-in span");
}

#[test]
fn known_matcher_max_and_min_secrets_stay_within_match_span() {
    let key = Key::from_bytes([7u8; KEY_LEN]);
    for (label, len) in [("min", MIN_SECRET_LEN), ("max", MAX_SECRET_LEN)] {
        let secret: Vec<u8> = b"known-secret-for-test-".iter().copied().cycle().take(len).collect();
        assert_eq!(secret.len(), len);
        let entry = enroll(&key, label, &secret).expect("enroll");
        let matcher = Matcher::new(&key, &[entry]).expect("matcher");
        let mut detectors = crate::builtin();
        detectors.push(Box::new(matcher));
        let scanner = Scanner::new(detectors);
        let mut input = b"before ".to_vec();
        let start = input.len();
        input.extend_from_slice(&secret);
        let end = input.len();
        input.extend_from_slice(b" after\n");
        let scan = scanner.scan(&input).expect("known scan succeeds");
        let findings = scan.report.findings();
        let known: Vec<_> = findings.iter().filter(|finding| finding.kind().name() == "known").collect();
        assert_eq!(known.len(), 1, "{label}: expected one known finding, got {findings:?}");
        let finding = known[0];
        assert_eq!(finding.label(), Some(label));
        assert_eq!(finding.range(), start..end);
        assert_eq!(finding.range().len(), len);
        assert!(finding.placeholder().as_str().starts_with("[ERK:known:"), "{}", finding.placeholder());
        assert!(len <= MAX_MATCH_SPAN);
        assert!(len <= STREAM_CARRY_BYTES);
        for finding in findings {
            assert!(finding.range().len() <= MAX_MATCH_SPAN, "{label}: finding span {}", finding.range().len());
            assert!(finding.range().len() <= STREAM_CARRY_BYTES, "{label}: finding span {}", finding.range().len());
        }
        assert!(!scan.redacted.windows(secret.len()).any(|window| window == secret.as_slice()), "{label}: known secret survived");
    }
}

#[test]
fn over_cap_context_inputs_have_no_unbounded_finding() {
    // Regression for truncating caps: a value over MAX_QUOTED was cut by the parser without
    // rejecting it (block scalars, headers, quoted and properties values), so a later fixed-point
    // pass could widen the finding past MAX_MATCH_SPAN. Over both MAX_QUOTED and MAX_MATCH_SPAN,
    // every value must now be no hit rather than a truncated one.
    let long = quiet(MAX_MATCH_SPAN.saturating_add(1024));
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("secret-assignment", format!("run --password={long} --verbose\n").into_bytes()),
        ("env-secret", format!("DB_PASSWORD={long}\n").into_bytes()),
        ("json-secret", format!("{{\"password\": \"{long}\"}}\n").into_bytes()),
        ("yaml-secret plain", format!("password: {long}\n").into_bytes()),
        ("yaml-secret block", format!("token: |\n  {long}\n").into_bytes()),
        ("connection-string-password key=value", format!("host=db password={long}\n").into_bytes()),
        ("connection-string-password url", format!("postgres://app:{long}@db/app\n").into_bytes()),
        ("url-password", format!("https://bob:{long}@example.com/a\n").into_bytes()),
        ("authorization-header", format!("Authorization: {long}\n").into_bytes()),
        ("authorization-header Bearer", format!("Authorization: Bearer {long}\n").into_bytes()),
        ("authorization-header quoted Bearer", format!("Authorization: \"Bearer {long}\"\n").into_bytes()),
        ("api-key-header", format!("X-Api-Key: {long}\n").into_bytes()),
        ("session-cookie", format!("Cookie: sid={long}\n").into_bytes()),
    ];
    let scanner = Scanner::default();
    for (name, input) in inputs {
        let scan = scanner.scan(&input).unwrap_or_else(|err| panic!("{name}: {err}"));
        for finding in scan.report.findings() {
            let len = finding.range().len();
            assert!(
                len <= MAX_MATCH_SPAN,
                "{name}: over-cap {} finding span {len} exceeds MAX_MATCH_SPAN {MAX_MATCH_SPAN}",
                finding.kind()
            );
            assert!(
                len <= STREAM_CARRY_BYTES,
                "{name}: over-cap {} finding span {len} exceeds STREAM_CARRY_BYTES {STREAM_CARRY_BYTES}",
                finding.kind()
            );
        }
        assert!(scan.report.is_empty(), "{name}: over-cap input was a hit: {:?}", scan.report);
    }
}

#[test]
fn over_cap_entropy_inputs_have_no_unbounded_finding() {
    let scanner = Scanner::new(crate::entropy::detectors());
    let long_token = entropy_token(0x0bad_cafe, MAX_TOKEN.saturating_add(1));
    let mut long_pem = base64_pem_near_cap(false);
    long_pem.push_str("AAAA");
    assert!(long_pem.len() > BASE64_PEM_MAX);
    for (name, input) in [
        ("high-entropy over MAX_TOKEN", format!("deploy with {long_token} today\n").into_bytes()),
        ("base64 PEM over 64 KiB", long_pem.into_bytes()),
    ] {
        let scan = scanner.scan(&input).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert!(scan.report.is_empty(), "{name}: over-cap input produced a finding: {:?}", scan.report);
    }
}

fn nested_block(secrets: usize, value_len: usize) -> String {
    let mut text = String::from("token: |\n");
    for _ in 0..secrets {
        text.push_str("  password=");
        text.push_str(&quiet(value_len));
        text.push('\n');
    }
    text
}

/// The fixed-point outer block finding span for [`nested_block`] after every inner assignment is
/// redacted in pass 1 and the block scalar is found in pass 2.
fn nested_block_span(secrets: usize, value_len: usize) -> usize {
    let line_len = value_len.saturating_add(12);
    secrets.saturating_mul(line_len).saturating_sub(3)
}

fn run_stream(scanner: &Scanner, input: &[u8], chunk_size: usize) -> Result<Vec<u8>, ScanError> {
    let mut stream = scanner.stream();
    let mut out = Vec::new();
    for chunk in input.chunks(chunk_size) {
        out.extend_from_slice(&stream.feed(chunk)?);
        assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
    }
    out.extend_from_slice(&stream.finish()?);
    Ok(out)
}

fn run_stream_until_error(scanner: &Scanner, input: &[u8], chunk_size: usize) -> (Vec<u8>, Option<ScanError>) {
    let mut stream = scanner.stream();
    let mut emitted = Vec::new();
    for chunk in input.chunks(chunk_size) {
        match stream.feed(chunk) {
            Ok(bytes) => {
                emitted.extend_from_slice(&bytes);
                assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
            }
            Err(err) => return (emitted, Some(err)),
        }
    }
    match stream.finish() {
        Ok(bytes) => {
            emitted.extend_from_slice(&bytes);
            (emitted, None)
        }
        Err(err) => (emitted, Some(err)),
    }
}

#[test]
fn fixed_point_nested_overlaps_respect_merged_bound_or_fail_closed() {
    let scanner = Scanner::default();
    // Two maximum-length sibling secrets merge to just under the bound; three, or MAX_PASSES
    // smaller siblings, would widen the outer block finding past it and must fail closed.
    for (secrets, value_len) in [(2usize, 65_000usize), (3, 65_000), (MAX_PASSES, 17_000)] {
        let text = nested_block(secrets, value_len);
        let expected_span = nested_block_span(secrets, value_len);
        assert_eq!(text.len(), 9usize.saturating_add(secrets.saturating_mul(value_len.saturating_add(12))));
        match scanner.scan(text.as_bytes()) {
            Ok(scan) => {
                let findings = scan.report.findings();
                assert_eq!(findings.len(), 1, "{secrets} secrets: findings {findings:?}");
                assert_eq!(findings[0].kind().name(), "yaml-secret");
                assert_eq!(findings[0].range().len(), expected_span);
                assert!(expected_span <= MAX_MATCH_SPAN, "span {expected_span} exceeds {MAX_MATCH_SPAN}");
                assert!(findings[0].range().len() <= MAX_MATCH_SPAN);
            }
            Err(err) => {
                assert_eq!(err, ScanError::MergedFindingTooLarge { span: expected_span, limit: MAX_MATCH_SPAN });
                assert!(expected_span > MAX_MATCH_SPAN, "span {expected_span} should exceed {MAX_MATCH_SPAN}");
                assert!(expected_span <= text.len());
                assert!(!err.to_string().contains("aaaa"), "error leaked input: {err}");
            }
        }
    }
    let fits = nested_block(2, 65_000);
    let fits_scan = scanner.scan(fits.as_bytes()).expect("two-secret merge fits");
    assert!(fits_scan.report.findings()[0].range().len() > MAX_DETECTOR_SPAN, "the merge should exceed one detector span");
}

#[test]
fn fixed_point_merged_finding_below_bound_streams_across_carry_and_chunks() {
    let scanner = Scanner::default();
    let block = nested_block(2, 65_000);
    let mut input = block.into_bytes();
    input.extend_from_slice(quiet(STREAM_CARRY_BYTES).as_bytes());
    assert!(input.len() > STREAM_CARRY_BYTES);
    let expected = scanner.scan(&input).expect("whole scan succeeds");
    let span = expected.report.findings()[0].range().len();
    assert_eq!(span, nested_block_span(2, 65_000));
    assert!(span > MAX_DETECTOR_SPAN && span <= MAX_MATCH_SPAN);
    for chunk_size in [4096usize, STREAM_CARRY_BYTES.saturating_add(64)] {
        let got = run_stream(&scanner, &input, chunk_size).expect("stream succeeds");
        assert_eq!(got, expected.redacted, "chunk size {chunk_size}");
    }
}

#[test]
fn fixed_point_overflow_stream_fails_closed_without_emitting() {
    let scanner = Scanner::default();
    let block = nested_block(3, 65_000);
    assert!(matches!(
        scanner.scan(block.as_bytes()),
        Err(ScanError::MergedFindingTooLarge { span, limit }) if span > MAX_MATCH_SPAN && limit == MAX_MATCH_SPAN
    ));
    // The block alone errors on finish; padded past the carry it errors on the first window scan.
    let finish_err = run_stream(&scanner, block.as_bytes(), 4096).expect_err("small stream must fail closed");
    assert_eq!(finish_err, ScanError::StreamCarryExceeded { limit: STREAM_CARRY_BYTES });

    let mut padded = block.into_bytes();
    padded.extend_from_slice(quiet(STREAM_CARRY_BYTES).as_bytes());
    assert!(padded.len() > STREAM_CARRY_BYTES);
    for chunk_size in [4096usize, STREAM_CARRY_BYTES.saturating_add(64)] {
        let (emitted, error) = run_stream_until_error(&scanner, &padded, chunk_size);
        assert_eq!(error, Some(ScanError::StreamCarryExceeded { limit: STREAM_CARRY_BYTES }), "chunk size {chunk_size}");
        assert!(emitted.is_empty(), "chunk size {chunk_size}: stream emitted {} bytes before failing closed", emitted.len());
    }
}

#[test]
fn known_secret_bridge_merges_two_max_context_values_within_bound() {
    let near = MAX_QUOTED.saturating_sub(1);
    let gap = "\npassword=";
    let bridge_len = MAX_SECRET_LEN.saturating_sub(1).saturating_sub(gap.len());
    let secret = format!("a{gap}{}", "b".repeat(bridge_len));
    assert_eq!(secret.len(), MAX_SECRET_LEN);
    let input = format!("password={}{gap}{}", quiet(near), "b".repeat(near));
    let key = Key::from_bytes([7u8; KEY_LEN]);
    let entry = enroll(&key, "bridge", secret.as_bytes()).expect("enroll");
    let matcher = Matcher::new(&key, &[entry]).expect("matcher");
    let mut detectors = crate::builtin();
    detectors.push(Box::new(matcher));
    let scanner = Scanner::new(detectors);
    let scan = scanner.scan(input.as_bytes()).expect("bridged merge succeeds");
    let findings = scan.report.findings();
    assert_eq!(findings.len(), 1, "findings {findings:?}");
    assert_eq!(findings[0].kind().name(), "env-secret");
    let span = findings[0].range().len();
    let expected = near.saturating_mul(2).saturating_add(gap.len());
    assert_eq!(span, expected);
    assert!(span > MAX_DETECTOR_SPAN && span <= MAX_MATCH_SPAN, "span {span} vs bound {MAX_MATCH_SPAN}");
    let streamed = run_stream(&scanner, input.as_bytes(), 4096).expect("bridged merge streams");
    assert_eq!(streamed, scan.redacted);
}

#[test]
fn fixture_table_covers_every_builtin_kind() {
    let mut fixture_kinds: Vec<&'static str> =
        format_fixtures().iter().chain(context_fixtures().iter()).chain(entropy_fixtures().iter()).map(|fixture| fixture.kind).collect();
    fixture_kinds.push("known");
    fixture_kinds.sort_unstable();
    fixture_kinds.dedup();

    let mut builtin: Vec<&'static str> = crate::builtin().iter().map(|detector| detector.kind().name()).collect();
    builtin.sort_unstable();
    builtin.dedup();
    let mut expected = builtin.clone();
    expected.push("known");
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(fixture_kinds, expected, "every built-in detector kind needs a max-length span fixture");

    let formats_with_fixture: Vec<&'static str> = format_fixtures()
        .into_iter()
        .filter(|fixture| formats().iter().any(|format| format.kind.name() == fixture.kind))
        .map(|fixture| fixture.kind)
        .collect();
    for format in formats() {
        assert!(formats_with_fixture.contains(&format.kind.name()), "format {} has no max-length fixture", format.kind);
    }
    assert!(format_fixtures().len() >= 45, "each fixed format plus jwt, private key and both gitlab shapes");
    let context_fixture_kinds: Vec<&'static str> = context_fixtures().iter().map(|fixture| fixture.kind).collect();
    for kind in [
        "secret-assignment",
        "env-secret",
        "json-secret",
        "yaml-secret",
        "connection-string-password",
        "url-password",
        "authorization-header",
        "api-key-header",
        "session-cookie",
    ] {
        assert!(context_fixture_kinds.contains(&kind), "context kind {kind} has no span fixture");
    }
    assert_eq!(entropy_fixtures().len(), 2);
}

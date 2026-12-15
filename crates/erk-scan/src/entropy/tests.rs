use super::*;
use crate::scan::Scanner;
use crate::{Limits, ScanError};

const R: &str = "[ERK:high-entropy]";

const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &[u8] = b"0123456789abcdef";
const SYMBOL_SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*?@^~+-_";

/// A small deterministic generator (xorshift64), so tests are repeatable and the source holds no
/// random-looking literal for secret scanners to flag.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn token(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| char::from(alphabet[usize::try_from(self.next().checked_rem(alphabet.len() as u64).unwrap_or(0)).unwrap_or(0)]))
            .collect()
    }
}

/// A random token of `alphabet` that has a digit, a lower and an upper case letter (or a digit and
/// a letter, for hex) and, for symbols, one of `!#$%&*?@^~`: the shape every real one of 20 bytes or
/// more has but for a few in a hundred.
fn token(seed: u64, alphabet: &[u8], len: usize) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
    loop {
        let t = rng.token(alphabet, len);
        let charset = if alphabet == HEX { Charset::Hex } else { Charset::Base64 };
        let symbols = alphabet != SYMBOL_SET || t.bytes().any(|b| SYMBOLS.contains(&b));
        if mixed(t.as_bytes(), charset) && symbols {
            return t;
        }
    }
}

fn entropy_only() -> Scanner {
    Scanner::new(detectors())
}

fn scan_with(scanner: &Scanner, text: &str) -> (String, Vec<&'static str>) {
    let scan = scanner.scan(text.as_bytes()).expect("scans");
    let kinds = scan.report.findings().iter().map(|f| f.kind().name()).collect();
    (String::from_utf8(scan.redacted).expect("utf-8"), kinds)
}

/// With every detector: `text` redacts to `want`, with findings of `kinds`, and redacting the result
/// changes nothing.
#[track_caller]
fn check(text: &str, want: &str, kinds: &[&str]) {
    let (redacted, found) = scan_with(&Scanner::default(), text);
    assert_eq!(redacted, want, "{text:?}");
    assert_eq!(found, kinds, "{text:?}");
    let (again, _) = scan_with(&Scanner::default(), &redacted);
    assert_eq!(again, redacted, "redacting {text:?} twice changed it");
}

/// The entropy detector finds nothing in `text`.
#[track_caller]
fn clean(text: &str) {
    let (redacted, kinds) = scan_with(&entropy_only(), text);
    assert!(kinds.is_empty(), "{text:?} was a hit: {redacted:?}");
    assert_eq!(redacted, text);
}

// --- hits ----------------------------------------------------------------------------------------

#[test]
fn a_random_token_of_each_charset_is_redacted() {
    for (seed, alphabet, len) in [
        (1, BASE64, 40),
        (2, BASE64URL, 43),
        (3, ALNUM, 20),
        (4, ALNUM, 32),
        (5, ALNUM, 64),
        (6, HEX, 48),
        (7, HEX, 33),
        (8, SYMBOL_SET, 16),
        (9, SYMBOL_SET, 24),
    ] {
        let t = token(seed, alphabet, len);
        check(&format!("deploy with {t} today\n"), &format!("deploy with {R} today\n"), &["high-entropy"]);
    }
}

#[test]
fn a_token_is_redacted_where_it_sits_and_its_neighbors_are_kept() {
    let t = token(11, ALNUM, 32);
    for (before, after) in [
        ("\"", "\""),
        ("'", "',"),
        ("`", "`"),
        ("(", ")"),
        ("[", "]"),
        ("{\"value\": \"", "\"}"),
        ("X=", ""),
        ("id:", ";"),
        ("user@", ""),
        ("p@ss!", "#"),
        ("a.", ".b"),
        ("\t", "\r\n"),
        ("é", "é"),
    ] {
        check(&format!("{before}{t}{after}"), &format!("{before}{R}{after}"), &["high-entropy"]);
    }
}

#[test]
fn a_password_with_symbols_is_redacted_whole() {
    let t = token(17, SYMBOL_SET, 20);
    check(&format!("pw {t}\n"), &format!("pw {R}\n"), &["high-entropy"]);
    // Its letters and digits alone are too short for a token; the word as a whole is random.
    check("pw xK9#mQ2$vL7!pR4@wZ\n", &format!("pw {R}\n"), &["high-entropy"]);
}

#[test]
fn base64_padding_is_redacted_with_the_token_and_an_assignment_is_not_padding() {
    let t = token(12, BASE64, 30);
    check(&format!("{t}==\n"), &format!("{R}\n"), &["high-entropy"]);
    check(&format!("{t}= next"), &format!("{R} next"), &["high-entropy"]);
    check(&format!("{t}=x"), &format!("{R}=x"), &["high-entropy"]);
    check(&format!("x={t}"), &format!("x={R}"), &["high-entropy"]);
}

#[test]
fn two_tokens_are_two_findings_with_the_same_placeholder() {
    let (a, b) = (token(13, ALNUM, 24), token(14, BASE64URL, 36));
    check(&format!("{a} {b}"), &format!("{R} {R}"), &["high-entropy", "high-entropy"]);
}

#[test]
fn a_key_with_a_body_one_byte_off_its_format_is_still_caught_here() {
    // `ghp_` takes 36 bytes; 35 is no `github-pat`, but it is random.
    let t = format!("ghp_{}", token(15, ALNUM, 35));
    check(&format!("token {t}\n"), &format!("token {R}\n"), &["high-entropy"]);
}

#[test]
fn a_finding_another_detector_also_makes_keeps_that_detectors_kind() {
    let t = token(16, ALNUM, 32);
    check(&format!("run --password={t}\n"), "run --password=[ERK:secret-assignment]\n", &["secret-assignment"]);
    check(&format!("Authorization: Bearer {t}\n"), "Authorization: Bearer [ERK:authorization-header]\n", &["authorization-header"]);
}

// --- no hits -----------------------------------------------------------------------------------

#[test]
fn ordinary_text_and_code_are_no_hit() {
    for text in [
        "",
        "the quick brown fox jumps over the lazy dog",
        "fn main() { let x = vec![1, 2, 3]; println!(\"{x:?}\"); }",
        "2026-12-14T09:30:00Z INFO request_id=42 status=200 elapsed_ms=13",
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor",
        "café naïve résumé",
    ] {
        clean(text);
    }
}

#[test]
fn hashes_in_lockfiles_are_no_hit() {
    let sha256 = token(20, HEX, 64);
    let sha512 = token(21, BASE64, 86);
    let sha1 = token(22, BASE64, 27);
    let h1 = token(23, BASE64, 43);
    for text in [
        format!("[[package]]\nname = \"serde\"\nchecksum = \"{sha256}\"\n"),
        format!("      \"integrity\": \"sha512-{sha512}==\",\n"),
        format!("      \"integrity\": \"sha1-{sha1}=\",\n"),
        format!("  integrity sha512-{sha512}==\n"),
        format!("    resolution: {{integrity: sha512-{sha512}==}}\n"),
        format!("golang.org/x/text v0.3.0 h1:{h1}=\n"),
        format!("    {{file = \"x.whl\", hash = \"sha256:{sha256}\"}},\n"),
        format!("FROM rust@sha256:{sha256}\n"),
        format!("sha512={sha512}==\n"),
    ] {
        clean(&text);
    }
}

#[test]
fn hex_digests_and_git_shas_are_no_hit() {
    for len in HASH_HEX_LENGTHS {
        let h = token(30, HEX, *len);
        clean(&format!("{h}\n"));
        clean(&format!("{}\n", h.to_uppercase()));
    }
    let sha = token(31, HEX, 40);
    clean(&format!("commit {sha}\nMerge: {} {}\n", &sha[..7], &sha[7..14]));
    clean(&format!("      - uses: actions/checkout@{sha} # v4\n"));
    clean(&format!("git cherry-pick {}\n", &sha[..12]));
}

#[test]
fn uuids_are_no_hit() {
    let h = token(40, HEX, 32);
    let uuid = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    clean(&format!("request {uuid} failed\n"));
    clean(&format!("\"id\": \"{}\"\n", uuid.to_uppercase()));
    clean(&format!("{h}\n"));
}

#[test]
fn base64_images_and_data_uris_are_no_hit() {
    let body = token(50, BASE64, 300);
    for text in [
        format!("<img src=\"data:image/png;base64,{body}==\">"),
        format!("url(data:font/woff2;base64,{body})"),
        format!("\"icon\": \"data:image/svg+xml;base64,{body}\""),
        format!("\"png\": \"iVBORw0KGgo{body}\""),
        format!("\"jpeg\": \"/9j/4AAQ{body}\""),
        format!("\"gif\": \"R0lGODlh{body}\""),
        format!("\"zip\": \"UEsDBBQA{body}\""),
        format!("\"gzip\": \"H4sIAAAA{body}\""),
        format!("blob {}", token(51, BASE64, MAX_TOKEN + 1)),
    ] {
        clean(&text);
    }
}

#[test]
fn urls_are_no_hit_whatever_their_path_or_query() {
    let id = token(60, BASE64URL, 44);
    for text in [
        format!("https://docs.example.com/document/d/{id}/edit"),
        format!("see <https://example.com/x?id={id}&v=2>"),
        format!("git+ssh://git@example.com/org/{id}.git"),
        format!("s3://bucket/{id}/object"),
    ] {
        clean(&text);
    }
}

#[test]
fn identifiers_and_paths_are_no_hit() {
    for text in [
        "protoViewerArtifactSha256 screenCaptureSha256Field ed25519PublicKeyFromPem",
        "a11yScreenReaderEnabled ios26TrayOverSettings verifyEnvelope2Signature",
        "v0-rust-test-Linux-x64-0a1b2c3d-9e8f7a6b deps-Linux-X64-test-stable-1a2b3c",
        "AR_x86_64_pc_windows_msvc CC_aarch64_unknown_linux_gnu MAX_RETRY_COUNT_V2",
        "/api/v1/repos/OWNER/NAME crates/erk-scan/src/entropy/tests.rs",
        "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-11-inch-3rd-generation",
        "getUserAccountSettingsHandler SomeVeryLongTypeNameWithoutDigits",
        "$EnumSwitchMapping$0 test000GoldenCorpusCheck",
    ] {
        clean(text);
    }
}

#[test]
fn alphabets_and_runs_of_consecutive_characters_are_no_hit() {
    clean("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    clean("const HEX: &str = \"0123456789abcdef0123456789abcdefABCDEF\";");
    clean("abcdefghijklmnopqrstuvwxyz0123456789-_");
}

#[test]
fn github_node_ids_and_bare_provider_prefixes_are_no_hit() {
    let rest = token(70, BASE64URL, 20);
    for kind in ["PR", "PRRT", "I", "IC", "PRR"] {
        clean(&format!("\"id\": \"{kind}_kwDO{rest}\""));
    }
    clean(&format!("R_kgDO{rest}"));
    clean("| `pypi-token` | PyPI API | `pypi-AgEIcHlwaS5vcmc` |");
}

#[test]
fn a_token_too_short_or_not_mixed_is_no_hit() {
    clean(&token(80, ALNUM, 19));
    clean(&token(81, SYMBOL_SET, 15));
    clean(&token(82, HEX, 31));
    // No digit, no upper case, no lower case.
    clean("QwErTyUiOpAsDfGhJkLzXcVbNm");
    clean("qwe9rty8uio7pas6dfg5hjk4lzx3cvb");
    clean("QWE9RTY8UIO7PAS6DFG5HJK4LZX3CVB");
    // Low entropy for its length.
    clean("bdbdbdbdbdbdbdbdbdbdbdbdbdBD12");
}

// --- thresholds ----------------------------------------------------------------------------------

#[test]
fn the_thresholds_are_tunable() {
    let t = token(90, ALNUM, 24);
    let text = format!("x {t} y");
    let with = |base64: Threshold| Scanner::new(vec![Box::new(Entropy::new(Thresholds { base64, ..Thresholds::DEFAULT }))]);
    let (redacted, _) = scan_with(&with(Thresholds::DEFAULT.base64), &text);
    assert_eq!(redacted, format!("x {R} y"));
    let (redacted, _) = scan_with(&with(Threshold { min_len: 25, ..Thresholds::DEFAULT.base64 }), &text);
    assert_eq!(redacted, text);
    let (redacted, _) = scan_with(&with(Threshold { min_share: 1.0, ..Thresholds::DEFAULT.base64 }), &text);
    assert_eq!(redacted, text);
    let low = "bdbdbdbdbdbdbdbdbdbdbdbdbdBD12";
    let (redacted, _) = scan_with(&with(Threshold { min_share: 0.0, ..Thresholds::DEFAULT.base64 }), low);
    assert_eq!(redacted, R);
}

/// For each charset and length, how many of 1000 random tokens the defaults flag at least. The
/// README quotes this table (a test checks it).
const FLOORS: &[(&str, &[u8], usize, usize)] = &[
    ("base64 (alphanumeric)", ALNUM, 20, 900),
    ("base64 (alphanumeric)", ALNUM, 32, 970),
    ("base64", BASE64, 20, 900),
    ("base64", BASE64, 40, 970),
    ("hex", HEX, 48, 970),
    ("symbols", SYMBOL_SET, 16, 900),
    ("symbols", SYMBOL_SET, 32, 970),
];

#[test]
fn the_defaults_flag_most_random_tokens() {
    let scanner = entropy_only();
    for &(name, alphabet, len, floor) in FLOORS {
        let flagged =
            (0..1000u64).filter(|&seed| !scan_with(&scanner, &token(seed.wrapping_add(1000), alphabet, len)).1.is_empty()).count();
        assert!(flagged >= floor, "{name}, {len} bytes: {flagged} of 1000");
    }
}

#[test]
fn the_readme_quotes_the_thresholds_and_the_floors() {
    let readme = include_str!("../../README.md");
    let section = readme.split("## Entropy").nth(1).expect("an Entropy section");
    let rows: Vec<Vec<&str>> = section
        .lines()
        .take_while(|l| !l.starts_with("## "))
        .filter(|l| l.starts_with("| ") && !l.starts_with("| ---"))
        .map(|l| l.trim_matches('|').split(" | ").map(str::trim).collect())
        .collect();
    let d = Thresholds::DEFAULT;
    for (name, t) in [("hex", d.hex), ("base64", d.base64), ("symbols", d.symbols)] {
        let row = rows.iter().find(|r| r.first() == Some(&name) && r.len() == 5).unwrap_or_else(|| panic!("README has no row for {name}"));
        assert_eq!((row[3], row[4]), (t.min_len.to_string().as_str(), t.min_share.to_string().as_str()), "{name}");
    }
    let floors: Vec<_> =
        rows.iter().filter(|r| r.len() == 3 && r[0] != "Charset").map(|r| (r[0], r[1].to_owned(), r[2].to_owned())).collect();
    let want: Vec<_> = FLOORS.iter().map(|&(name, _, len, floor)| (name, len.to_string(), floor.to_string())).collect();
    assert_eq!(floors, want);
}

// --- limits and linear time ------------------------------------------------------------------------

#[test]
fn the_detector_stops_only_after_the_hit_limit_is_exceeded() {
    let text: String = (0..5).map(|i| token(100 + i, ALNUM, 24) + " ").collect();
    let at = |max_hits| entropy_only().with_limits(Limits { max_hits, ..Limits::default() }).scan(text.as_bytes());
    assert_eq!(at(4).map(|s| s.redacted), Err(ScanError::TooManyHits { limit: 4 }));
    assert_eq!(at(5).map(|s| s.report.findings().len()), Ok(5));
}

/// Scans `unit` repeated to 1, 2 and 4 MiB. A linear scan of 4 MiB takes well under a second
/// optimized and a few seconds unoptimized; a quadratic one does some 10^13 steps, hours. Only an
/// absolute cap is asserted: a ratio of wall times swings with the load on the host. The times are
/// in the message.
#[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic scan takes hours here, a linear one seconds")]
fn scales_linearly(unit: &str) {
    let scanner = entropy_only();
    let mut took = Vec::new();
    for mib in [1usize, 2, 4] {
        let text = unit.repeat((mib << 20).checked_div(unit.len()).unwrap_or(0));
        let started = std::time::Instant::now();
        let scan = scanner.scan(text.as_bytes());
        took.push(started.elapsed());
        assert!(scan.is_ok() || scan == Err(ScanError::TooManyHits { limit: Limits::DEFAULT_MAX_HITS }), "{unit:?}");
    }
    let total: std::time::Duration = took.iter().sum();
    assert!(total < std::time::Duration::from_secs(60), "{unit:?} at 1, 2 and 4 MiB: {took:?}");
}

// One test per input, so each stays well inside the per-test time limit in an unoptimized build.

#[test]
fn random_tokens_scan_in_linear_time() {
    scales_linearly(&(token(110, BASE64, 40) + " "));
}

#[test]
fn one_long_run_scans_in_linear_time() {
    scales_linearly("aB3+");
}

#[test]
fn a_long_word_of_short_pieces_scans_in_linear_time() {
    scales_linearly("aB3:");
}

#[test]
fn a_long_word_of_symbols_scans_in_linear_time() {
    scales_linearly("a!B3");
}

#[test]
fn a_long_url_scans_in_linear_time() {
    scales_linearly("x://");
}

#[test]
fn low_entropy_words_scan_in_linear_time() {
    scales_linearly("bdbdbdbdbdbdbdbdbdbdbdbdbdBD12 ");
}

mod props {
    use super::*;
    use tear_pbt::prelude::*;
    use tear_pbt::property;

    /// Any bytes: no panic, every hit a valid range.
    #[test]
    fn hits_are_valid_ranges_on_any_bytes() {
        property(gens::bytes_len(0..=200), |_cx, input: Vec<u8>| {
            let mut hits = Hits::new(usize::MAX);
            Entropy::default().detect(&input, &mut hits);
            for range in hits.into_ranges() {
                prop_assert!(range.start < range.end && range.end <= input.len());
            }
        })
        .check();
    }

    const PIECES: &[&str] = &["aB3", "xY7q", "Zk9", "+", "/", "=", "==", "-", "_", ":", ".", "!", "@", "#", " ", "\"", "\n", "://", "é"];

    /// Any mix of token bytes and separators: redacting the output again changes nothing.
    #[test]
    fn redaction_is_idempotent() {
        property(gens::vec(gens::usize_range(0..=PIECES.len().saturating_sub(1)), 0..=60), |_cx, pieces: Vec<usize>| {
            let input: String = pieces.iter().map(|&i| PIECES.get(i).copied().unwrap_or_default()).collect();
            let once = entropy_only().scan(input.as_bytes()).expect("scans");
            let twice = entropy_only().scan(&once.redacted).expect("scans");
            prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
        })
        .check();
    }
}

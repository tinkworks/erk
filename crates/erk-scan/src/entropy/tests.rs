use std::sync::{Arc, Mutex};

use super::*;
use crate::classifier::{CONTEXT_BYTES, Classifier, ClassifyError, Context, Decision, DecisionPolicy, FeatureContribution};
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
    (crate::report::without_digests(&scan.redacted), kinds)
}

/// With every detector: `text` redacts to `want`, with findings of `kinds`, and redacting the result
/// changes nothing.
#[track_caller]
fn check(text: &str, want: &str, kinds: &[&str]) {
    let (redacted, found) = scan_with(&Scanner::default(), text);
    assert_eq!(redacted, want, "{text:?}");
    assert_eq!(found, kinds, "{text:?}");
    let once = Scanner::default().scan(text.as_bytes()).expect("scans").redacted;
    let twice = Scanner::default().scan(&once).expect("scans").redacted;
    assert_eq!(String::from_utf8_lossy(&twice), String::from_utf8_lossy(&once), "redacting {text:?} twice changed it");
}

/// The entropy detector finds nothing in `text`.
#[track_caller]
fn clean(text: &str) {
    let (redacted, kinds) = scan_with(&entropy_only(), text);
    assert!(kinds.is_empty(), "{text:?} was a hit: {redacted:?}");
    assert_eq!(redacted, text);
}

/// Standard base64 of `bytes`, padded.
fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let at = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = at(0).wrapping_shl(16) | at(1).wrapping_shl(8) | at(2);
        for i in 0..4u32 {
            let six = usize::try_from(n.wrapping_shr(18u32.wrapping_sub(i.wrapping_mul(6))) & 63).unwrap_or(0);
            let used = usize::try_from(i).unwrap_or(0) <= chunk.len();
            out.push(if used { char::from(BASE64[six]) } else { '=' });
        }
    }
    out
}

/// `len` random bytes.
fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
    (0..len).map(|_| rng.next().to_le_bytes()[0]).collect()
}

/// A PEM block of `label` with a random body of `lines` 64-column lines.
fn pem_block(seed: u64, label: &str, lines: usize) -> String {
    let body = base64(&random_bytes(seed, lines.saturating_mul(48)));
    let wrapped: Vec<&str> = body.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap_or_default()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", wrapped.join("\n"))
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
fn a_password_with_any_symbol_a_word_can_hold_is_redacted_whole() {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_=+.:?/~";
    for seed in 0..20 {
        let t = loop_token(seed, SET, 24, |t| t.bytes().any(|b| b"=.:/".contains(&b)));
        check(&format!("pw {t}\n"), &format!("pw {R}\n"), &["high-entropy"]);
    }
    // After a name and `=` or `:`, only the value.
    let t = loop_token(40, SET, 20, |t| !t.contains('='));
    check(&format!("level={t}\n"), &format!("level={R}\n"), &["high-entropy"]);
}

#[test]
fn a_password_that_brackets_quotes_or_commas_cut_into_words_is_redacted_whole() {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*?@^~(),[]{}<>;|";
    // The run must hold two of `!#$%&*?@^~`, which code seldom does.
    let t = loop_token(41, SET, 24, |t| {
        t.bytes().filter(|b| b"(),[]{}<>;|".contains(b)).count() >= 2 && t.bytes().filter(|b| RARE.contains(b)).count() >= 2
    });
    check(&format!("pw {t}\n"), &format!("pw {R}\n"), &["high-entropy"]);
}

/// A token of `alphabet` from [`token`] that also meets `ok`.
fn loop_token(seed: u64, alphabet: &[u8], len: usize, ok: impl Fn(&str) -> bool) -> String {
    (0..10_000u64).map(|i| token(seed.wrapping_mul(1000).wrapping_add(i), alphabet, len)).find(|t| ok(t)).unwrap_or_default()
}

#[test]
fn a_token_after_an_escape_is_redacted_and_the_escape_kept_so_json_stays_valid() {
    let t = token(42, ALNUM, 32);
    for escape in ["\\n", "\\t", "\\\\", "\\\"", "\\/", "\\u003d", "\\u00e9"] {
        let json = format!("{{\"log\": \"line one{escape}{t} done\"}}");
        let (redacted, kinds) = scan_with(&Scanner::default(), &json);
        assert_eq!(redacted, format!("{{\"log\": \"line one{escape}{R} done\"}}"), "{escape}");
        assert_eq!(kinds, ["high-entropy"]);
        let value: serde_json::Value = serde_json::from_str(&redacted).unwrap_or_else(|e| panic!("{redacted:?}: {e}"));
        assert!(value.get("log").is_some_and(serde_json::Value::is_string));
    }
    // A token cut off by the end of the input after `\u`, `\x` or `\` does not panic.
    for end in ["\\", "\\u0", "\\x", "\\U0001"] {
        assert_eq!(scan_with(&entropy_only(), &format!("{t}{end}")).0, format!("{R}{end}"));
        clean(&format!("x{end}"));
    }
}

#[test]
fn a_secret_in_a_url_query_or_a_telegram_bot_path_is_redacted_whole() {
    // Azure SAS: base64 of a 32-byte signature, percent-escaped.
    let sig = (0..1000)
        .map(|seed| base64(&random_bytes(seed, 32)).replace('+', "%2B").replace('/', "%2F").replace('=', "%3D"))
        .find(|s| s.contains("%2B") || s.contains("%2F"))
        .unwrap_or_default();
    let sas =
        "https://account.blob.core.windows.net/container/file.txt?sv=2022-11-02&ss=b&srt=co&sp=r&se=2026-12-31T00:00:00Z&spr=https&sig=";
    check(&format!("{sas}{sig}\n"), &format!("{sas}{R}\n"), &["high-entropy"]);
    let key = token(43, BASE64URL, 39);
    let maps = "https://maps.example.com/maps/api/js?key=";
    check(&format!("<script src=\"{maps}{key}&callback=init\">"), &format!("<script src=\"{maps}{R}&callback=init\">"), &["high-entropy"]);
    let bot = format!("{}:{}", 100_000_000u64.wrapping_add(seed_digits(44)), token(44, BASE64URL, 35));
    let api = "https://api.telegram.org/bot";
    check(&format!("curl {api}{bot}/sendMessage?chat_id=42\n"), &format!("curl {api}{R}/sendMessage?chat_id=42\n"), &["high-entropy"]);
    // Text glued to a URL, before or after it, is read too.
    let t = token(45, ALNUM, 32);
    check(&format!("callback?sig={t}&next=https://example.com"), &format!("callback?sig={R}&next=https://example.com"), &["high-entropy"]);
    check(&format!("X={t}#https://x"), &format!("X={R}#https://x"), &["high-entropy"]);
    check(&format!("{t}://"), &format!("{R}://"), &["high-entropy"]);
    check(&format!("https://x.example.com/?x={t}&y=1"), &format!("https://x.example.com/?x={R}&y=1"), &["high-entropy"]);
}

/// Nine digits for a bot ID.
fn seed_digits(seed: u64) -> u64 {
    Rng(seed.max(1)).next().checked_rem(800_000_000).unwrap_or(0)
}

#[test]
fn base64_of_a_pem_private_key_is_redacted_whatever_its_length() {
    let key = base64(pem_block(46, "PRIVATE KEY", 25).as_bytes());
    assert!(key.starts_with("LS0tLS1CRUdJTi") && key.len() > MAX_TOKEN);
    for (before, after) in [("    client-key-data: ", "\n"), ("  tls.key: ", "\n"), ("\"tls.key\": \"", "\"")] {
        let (redacted, kinds) = scan_with(&Scanner::default(), &format!("{before}{key}{after}"));
        assert_eq!(redacted, format!("{before}{R}{after}"), "{before}");
        assert_eq!(kinds, ["high-entropy"]);
    }
    let rsa = base64(pem_block(47, "RSA PRIVATE KEY", 25).as_bytes());
    check(&format!("key {rsa}\n"), &format!("key {R}\n"), &["high-entropy"]);
}

#[test]
fn a_private_key_is_still_caught_whatever_its_wrapping() {
    // One finding, from its own detector: the entropy detector skips a block that detector finds.
    let key = pem_block(48, "PRIVATE KEY", 4);
    check(&format!("x\n{key}y\n"), "x\n[ERK:private-key-block]\ny\n", &["private-key-block"]);
    let escaped = pem_block(50, "PRIVATE KEY", 4).replace('\n', "\\n");
    check(&format!("\"k\": \"{escaped}\""), "\"k\": \"[ERK:private-key-block]\\n\"", &["private-key-block"]);
    // A PGP private key is no `private-key-block`; the entropy detector reads its body.
    let text = pem_block(49, "PGP PRIVATE KEY BLOCK", 4);
    let (redacted, kinds) = scan_with(&entropy_only(), &text);
    assert!(!kinds.is_empty(), "{text:?}");
    assert!(text.lines().filter(|l| l.len() >= 64 && !l.contains("--")).all(|l| !redacted.contains(l)), "{redacted:?}");
}

#[test]
fn base64_of_a_pem_bundle_is_redacted_when_a_private_key_is_anywhere_in_it() {
    let ec = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
    let bag = "Bag Attributes\n    localKeyID: 01 02 03 04 \nKey Attributes: <No Attributes>\n";
    for text in [
        // A certificate, then its key (a Kubernetes `tls.pem`).
        format!("{}{}", pem_block(126, "CERTIFICATE", 20), pem_block(127, "PRIVATE KEY", 25)),
        // `openssl ecparam -genkey`.
        format!("{ec}{}", pem_block(128, "EC PRIVATE KEY", 3)),
        // `openssl pkcs12 -nodes`.
        format!("{bag}{}", pem_block(129, "PRIVATE KEY", 25)),
        format!("\n{}", pem_block(130, "RSA PRIVATE KEY", 25)),
    ] {
        let encoded = base64(text.as_bytes());
        check(&format!("  tls.key: {encoded}\n"), &format!("  tls.key: {R}\n"), &["high-entropy"]);
    }
    // Certificates only, whatever comes first, are no hit.
    let certs = format!("{bag}{}{}", pem_block(131, "CERTIFICATE", 20), pem_block(132, "CERTIFICATE", 20));
    for text in [certs.clone(), format!("\n{certs}"), format!("{ec}{}", pem_block(133, "CERTIFICATE", 20))] {
        let (redacted, kinds) = scan_with(&Scanner::default(), &format!("  tls.crt: {}\n", base64(text.as_bytes())));
        assert!(kinds.is_empty(), "{redacted:?}");
    }
}

#[test]
fn base64_of_a_pem_block_neither_public_nor_private_is_read_decoded() {
    // Under 512 bytes and over it, bare and after a certificate: redacted whole, as the block is
    // caught in plain text.
    for (seed, label, lines) in [
        (160, "API KEY", 4),
        (161, "API KEY", 20),
        (162, "SECRET KEY", 4),
        (163, "OPENSSH KEY", 4),
        (164, "ENCRYPTED", 4),
        (165, "PGP MESSAGE", 4),
        (166, "OPENVPN STATIC KEY V1", 4),
    ] {
        let block = pem_block(seed, label, lines);
        for text in [block.clone(), format!("{}{block}", pem_block(seed.wrapping_add(100), "CERTIFICATE", 20))] {
            let encoded = base64(text.as_bytes());
            check(&format!("  key: {encoded}\n"), &format!("  key: {R}\n"), &["high-entropy"]);
            check(&format!("{{\"key\": \"{encoded}\"}}"), &format!("{{\"key\": \"{R}\"}}"), &["high-entropy"]);
        }
    }
    // Decoded text with nothing random in it is no hit, and neither is base64 that stops decoding to
    // text part way (here at `AAAA`, a NUL byte): only text decoded whole is read.
    let words = "-----BEGIN API KEY-----\nthis holds no secret at all\n-----END API KEY-----\n";
    clean(&format!("  key: {}\n", base64(words.as_bytes())));
    let mut cut = base64(pem_block(167, "API KEY", 4).as_bytes()).into_bytes();
    cut.truncate(200);
    cut.extend_from_slice(b"AAAA");
    let cut = String::from_utf8(cut).unwrap_or_default();
    clean(&format!("  key: {cut}\n"));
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
fn two_tokens_are_two_findings_of_one_kind() {
    let (a, b) = (token(13, ALNUM, 24), token(14, BASE64URL, 36));
    check(&format!("{a} {b}"), &format!("{R} {R}"), &["high-entropy", "high-entropy"]);
}

/// A placeholder erk could not have written (no kind of the scanner's) is read like any other text
/// (#112): a password run that holds one is still a password. (Its kind holds only lowercase letters,
/// digits and `-`, which alone the detector never reads as a token.)
#[test]
fn issue_112_a_password_run_with_a_placeholder_erk_could_not_have_written_is_redacted() {
    let password = "x7(Kq!2@pL,9vZm4";
    for text in [format!("x {password}[ERK:hunter2] y"), format!("x [ERK:hunter2:0123abcd]{password} y")] {
        let scan = entropy_only().scan(text.as_bytes()).expect("scans");
        assert!(!scan.report.is_empty(), "{text:?}");
        assert!(!contains(&scan.redacted, password.as_bytes()), "{text:?}: {:?}", String::from_utf8_lossy(&scan.redacted));
        let twice = entropy_only().scan(&scan.redacted).expect("scans");
        assert!(twice.report.is_empty(), "{:?}", String::from_utf8_lossy(&scan.redacted));
        assert_eq!(twice.redacted, scan.redacted);
    }
    // A placeholder of one of the scanner's own kinds is still part of the word around it.
    clean("x [ERK:high-entropy] y");
    assert!(entropy_only().scan(b"x [ERK:high-entropy:0123abcd] y").expect("scans").report.is_empty());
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
fn the_host_and_path_of_a_url_are_no_hit() {
    let id = token(60, BASE64URL, 44);
    for text in [
        format!("https://docs.example.com/document/d/{id}/edit"),
        format!("see <https://example.com/x/{id}?v=2>"),
        format!("git+ssh://git@example.com/org/{id}.git"),
        format!("s3://bucket/{id}/object"),
        format!("https://example.com/{id}#section-two"),
        "https://example.com/search?q=release+notes&page=2&lang=en-US".to_owned(),
    ] {
        clean(&text);
    }
}

#[test]
fn certificates_and_public_keys_are_no_hit() {
    let ssh = |seed, kind: &str, len| {
        let mut blob = vec![0, 0, 0, u8::try_from(kind.len()).unwrap_or(0)];
        blob.extend_from_slice(kind.as_bytes());
        blob.extend_from_slice(&random_bytes(seed, len));
        format!("{kind} {} user@example.com\n", base64(&blob))
    };
    let mut texts: Vec<String> = ["CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY", "CERTIFICATE REQUEST", "X509 CRL", "PGP PUBLIC KEY BLOCK"]
        .iter()
        .zip(61..)
        .map(|(label, seed)| pem_block(seed, label, 12))
        .collect();
    texts.push(pem_block(70, "PGP PUBLIC KEY BLOCK", 6).replacen(
        "-----\n",
        "-----\nVersion: GnuPG v2\nComment: see https://example.com\n\n",
        1,
    ));
    texts.push(format!("{{\"ca\": \"{}\"}}", pem_block(71, "CERTIFICATE", 6).replace('\n', "\\n")));
    // Indented, as in a YAML block or a Kotlin raw string.
    texts.push(pem_block(69, "CERTIFICATE", 6).lines().map(|l| format!("      {l}\n")).collect());
    texts.push(ssh(72, "ssh-ed25519", 36));
    texts.push(ssh(73, "ssh-rsa", 270));
    texts.push(ssh(74, "ecdsa-sha2-nistp256", 80));
    let cert = base64(pem_block(75, "CERTIFICATE", 20).as_bytes());
    texts.push(format!("    client-certificate-data: {cert}\n"));
    texts.push(format!("  tls.crt: {}\n", base64(pem_block(76, "PUBLIC KEY", 3).as_bytes())));
    // Public Diffie-Hellman and DSA parameters, bare and base64 as in an ingress `dhparam.pem` Secret.
    for (label, seed) in ["DH PARAMETERS", "X9.42 DH PARAMETERS", "DSA PARAMETERS"].iter().zip(77..) {
        texts.push(pem_block(seed, label, 8));
        texts.push(format!("  dhparam.pem: {}\n", base64(pem_block(seed + 10, label, 8).as_bytes())));
    }
    for text in texts {
        let (redacted, kinds) = scan_with(&Scanner::default(), &text);
        assert!(kinds.is_empty(), "{text:?}: {redacted:?}");
    }
    // A bundle of them, as `/etc/ssl/cert.pem` is: nothing.
    let bundle: String =
        (0..20u64).map(|seed| format!("# CA {seed}\n{}\n", pem_block(seed.wrapping_add(100), "CERTIFICATE", 20))).collect();
    let (redacted, _) = scan_with(&Scanner::default(), &bundle);
    assert_eq!(redacted, bundle);
    // Prose after a header is read as usual.
    let t = token(77, ALNUM, 32);
    check(
        &format!("-----BEGIN CERTIFICATE----- goes first, then {t}\n"),
        &format!("-----BEGIN CERTIFICATE----- goes first, then {R}\n"),
        &["high-entropy"],
    );
}

/// The lines of a certificate, each with `before` and `after` around it.
fn certificate(seed: u64, before: &str, after: &str) -> String {
    pem_block(seed, "CERTIFICATE", 6).lines().map(|line| format!("{before}{line}{after}")).collect()
}

#[test]
fn a_certificate_is_no_hit_whatever_stands_around_its_lines() {
    for seed in 150..170 {
        for (before, after) in [
            ("+", "\n"),
            ("-", "\n"),
            (" ", "\n"),
            ("+    ", "\n"),
            ("-\t", "\r\n"),
            ("# ", "\n"),
            ("> ", "\n"),
            ("  \"", "\\n\"\n"),
            ("  '", "\\n' +\n"),
            ("    \"", "\",\n"),
            ("2026-12-26T10:00:00Z INFO ", "\n"),
            ("", "  \n"),
        ] {
            clean(&format!("start\n{}end\n", certificate(seed, before, after)));
        }
        // Both sides of one that was replaced, between the lines they share.
        let (old, new) = (certificate(seed, "-", "\n"), certificate(seed + 100, "+", "\n"));
        let body = |text: &str| text.lines().filter(|line| !line.contains("-----")).map(|line| format!("{line}\n")).collect::<String>();
        clean(&format!(" -----BEGIN CERTIFICATE-----\n{}{} -----END CERTIFICATE-----\n", body(&old), body(&new)));
    }
    let pgp = pem_block(171, "PGP PUBLIC KEY BLOCK", 6)
        .replacen("-----\n", "-----\nVersion: GnuPG v2\n\n", 1)
        .replace("\n-----END", "\n=aB3x\n-----END");
    clean(&pgp.lines().map(|line| format!("+{line}\n")).collect::<String>());
}

/// What only looks like a part of a certificate is read.
#[test]
fn a_line_that_may_not_be_a_certificates_is_read() {
    let t = token(172, BASE64, 64);
    let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
    let line = token(173, BASE64, 64);
    for text in [
        // In a diff, the line is on a side where the certificate has no BEGIN or no END line.
        format!(" {begin}\n+{t}\n-{end}\n"),
        format!("-{begin}\n {line}\n+{t}\n {end}\n"),
        format!("+{begin}\n+{line}\n {t}\n+{end}\n"),
        format!("+{begin}\n+{line}\n-{t}\n+{end}\n"),
        format!("-{begin}\n+{t}\n-{end}\n"),
        // Something may be named before it, or stand after it.
        format!("# {begin}\n# KEY={t}\n# {end}\n"),
        format!("# {begin}\n# {line}\n# KEY: {t}\n# {end}\n"),
        format!("# {begin}\n# {line} {t} x\n# {end}\n"),
        // The END line is missing, is another block's, or follows another BEGIN line.
        format!("# {begin}\n# {t}\n"),
        format!("# {begin}\n# {t}\n# -----END PUBLIC KEY-----\n"),
        format!("# {begin}\n# {t}\n# -----BEGIN API KEY-----\n# {line}\n# {end}\n"),
        format!("# -----BEGIN API KEY-----\n# {t}\n# {end}\n"),
    ] {
        let (redacted, _) = scan_with(&entropy_only(), &text);
        assert!(!redacted.contains(&t), "{text:?}: {redacted:?}");
    }
    // The start of a log's line may hold a token.
    let id = token(174, ALNUM, 32);
    let (redacted, _) = scan_with(&entropy_only(), &certificate(175, &format!("{id} "), "\n"));
    assert!(!redacted.contains(&id), "{redacted:?}");
}

#[test]
fn a_pem_block_of_any_label_but_a_public_one_is_read() {
    for (seed, label) in [(134, "EC PARAMETERS"), (135, "ENCRYPTED"), (136, "OPENSSH KEY"), (137, "PGP SECRET KEY BLOCK"), (138, "API KEY")]
    {
        let block = pem_block(seed, label, 4);
        let (redacted, kinds) = scan_with(&Scanner::default(), &block);
        assert!(!kinds.is_empty(), "{label}");
        assert!(block.lines().filter(|l| !l.starts_with("-----")).all(|l| !redacted.contains(l)), "{label}: {redacted:?}");
    }
}

#[test]
fn a_public_pem_header_hides_nothing_without_its_end_line() {
    let t = token(139, BASE64, 40);
    let p = token(140, SYMBOL_SET, 20);
    for (text, secret) in [
        (format!("-----BEGIN CERTIFICATE-----\n{t}\n"), &t),
        (format!("-----BEGIN CERTIFICATE-----\nUPSTREAM={t}\nmore text\n"), &t),
        (format!("-----BEGIN CERTIFICATE-----\nComment: {p}\n"), &p),
        // An END line of another label, or a line that is no base64 before the END line.
        (format!("-----BEGIN CERTIFICATE-----\n{t}\n-----END PUBLIC KEY-----\n"), &t),
        (format!("-----BEGIN CERTIFICATE-----\n{t}\nnot base64 here\n-----END CERTIFICATE-----\n"), &t),
        (format!("{{\"ca\": \"-----BEGIN CERTIFICATE-----\\n{t}\\n\"}}"), &t),
    ] {
        let (redacted, _) = scan_with(&Scanner::default(), &text);
        assert!(!redacted.contains(secret.as_str()), "{text:?}: {redacted:?}");
    }
}

#[test]
fn a_word_that_only_starts_like_a_swift_symbol_is_read() {
    let t = token(141, BASE64, 40);
    for prefix in ["$STORE=", "$Session/", "$sKey:", "_T0x=", "_TtC7Foo."] {
        let text = format!("x {prefix}{t} y");
        let (redacted, kinds) = scan_with(&Scanner::default(), &text);
        assert!(!redacted.contains(&t) && !kinds.is_empty(), "{text:?}: {redacted:?}");
    }
}

#[test]
fn a_placeholder_in_a_url_does_not_change_how_the_rest_is_read() {
    // The first value is a hit, the second is too short for one; redacting twice keeps the second.
    let (t, u) = (token(142, ALNUM, 26), token(143, SYMBOL_SET, 15));
    check(&format!("https://h/p?k={t}#f={u}&x"), &format!("https://h/p?k={R}#f={u}&x"), &["high-entropy"]);
    for seed in 0..50u64 {
        let (code, state) = (token(seed.wrapping_add(144), BASE64URL, 30), token(seed.wrapping_add(244), SYMBOL_SET, 18));
        let text = format!("https://example.com/cb?code={code}&state={state}");
        let (once, _) = scan_with(&Scanner::default(), &text);
        assert!(!once.contains(&code), "{text:?}");
        assert_eq!(scan_with(&Scanner::default(), &once).0, once, "{text:?}");
        assert_eq!(scan_with(&entropy_only(), &scan_with(&entropy_only(), &text).0).0, scan_with(&entropy_only(), &text).0, "{text:?}");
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
        "iPad-Pro-11-inch-M4-8GB iPad-Pro-13-inch-M5-16GB iPhone-16-Pro-Max-256GB",
        "lmkPressureX8664Sha256 h264SpsProfileLevelId",
        "png.writeUInt32BE okhttp3.OkHttp.VERSION com.example.app.MainActivity$onCreate$1",
        "mSdrScreenBrightness=0.39763778 nowELAPSED=144942 --log-level=Debug2Verbose",
        "src/main/kotlin/dev/example/Foo2Bar.kt v1.2.3-RC1+Build.20261214 User.Name42@example.com",
        "<path d=\"M6m8-9.31V4h-4.69L12 15.31V20h4.69L12\"/>",
        "expect(run![1]!.x).toBe(0) z.string().regex(/^#[0-9a-fA-F]{6}$/) http://127.0.0.1:${port}${PATH}",
    ] {
        clean(text);
    }
}

#[test]
fn android_app_directories_mktemp_names_and_swift_symbols_are_no_hit() {
    let (a, b) = (token(78, BASE64URL, 22), token(79, BASE64URL, 22));
    clean(&format!("baseDir=/data/app/~~{a}==/com.example.app-{b}==/base.apk\n"));
    clean(&format!("codePath=/data/app/~~{a}==/com.example.app-{b}==\n"));
    clean(&format!("/tmp/tmp.{}\n", token(80, ALNUM, 10)));
    clean("$s10Foundation13URLComponentsV6stringACSgSSh_tcfC");
    clean("_$s21AutoMobileProtoViewer15PrototypeServerC13listenerQueue33_94476DBC0C32C376E943232FE36DD16ELLSo17OS_dispatch_queueCvpfi");
    clean("_TtCGC7SwiftUI32NavigationStackHostingControllerVS_7AnyView_P10$1d374148c11HostingView");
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

// --- found only on a second pass (#53) -----------------------------------------------------------------
// Each input redacted to text that a second scan redacted further. `check` scans twice.

#[test]
fn a_json_pair_that_reads_as_one_only_once_a_token_is_redacted_is_found_in_the_same_scan() {
    let t = format!("ghp_{}", token(53, ALNUM, 36));
    check(
        &format!("\"{t}password=\"token\": \"hunter2x"),
        &format!("\"{R}\"token\": \"[ERK:json-secret]"),
        &["high-entropy", "json-secret"],
    );
}

#[test]
fn a_url_token_that_ends_only_once_a_password_is_redacted_is_found_in_the_same_scan() {
    // The minimal case `redacting_a_url_twice_changes_nothing` found: the password made
    // `<token>://bot123456:=<password>` one word, too structured for a token, until it was redacted.
    let t = token(150, BASE64URL, 30);
    let symbols = token(151, SYMBOL_SET, 18);
    check(
        &format!("https://h/p?{t}://bot123456:={symbols}"),
        &format!("https://h/p?{R}://bot123456:[ERK:url-password]"),
        &["high-entropy", "url-password"],
    );
}

#[test]
fn a_token_after_a_placeholder_shaped_literal_is_found_in_the_same_scan() {
    // The URL password's redaction cut the word before the literal, so the token after it was read.
    let key = format!("ghp_{}", token(56, ALNUM, 36));
    let t = token(57, ALNUM, 20);
    check(
        &format!("{key}postgres://a:https://u:deadbeef@h/[ERK:x:00000000]{t} "),
        &format!("{R}://a:[ERK:url-password]@h/[ERK:x]{R} "),
        &["high-entropy", "url-password", "high-entropy"],
    );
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

/// The name and camel case rules drop a random token only rarely: the README quotes these bounds.
#[test]
fn the_name_rules_rarely_drop_a_random_token() {
    let entropy = Entropy::default();
    for (alphabet, len, most) in [(ALNUM, 20, 20), (BASE64URL, 20, 30), (ALNUM, 32, 10), (BASE64URL, 32, 10)] {
        let mut rng = Rng(7_000_u64.wrapping_add(len as u64));
        let dropped = (0..10_000)
            .map(|_| rng.token(alphabet, len))
            .filter(|t| {
                entropy.random(t.as_bytes(), Charset::Base64) && (camel(t.as_bytes()) || is_name(t.as_bytes())) && !wordy(t.as_bytes())
            })
            .count();
        assert!(dropped <= most, "{len} bytes: {dropped} of 10 000 dropped");
    }
}

#[test]
fn the_symbols_charset_size_is_every_byte_a_word_can_hold() {
    assert_eq!((0..=255u8).filter(|&b| is_word_byte(b)).count(), Charset::Symbols.size());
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
    assert!(total < crate::test_time::cap(60), "{unit:?} at 1, 2 and 4 MiB: {took:?}");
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
fn escapes_scan_in_linear_time() {
    scales_linearly("\\u00");
}

#[test]
fn url_queries_scan_in_linear_time() {
    scales_linearly("x://a?k=");
}

#[test]
fn certificate_headers_scan_in_linear_time() {
    scales_linearly("-----BEGIN CERTIFICATE-----\n");
}

#[test]
fn certificate_headers_on_one_line_scan_in_linear_time() {
    scales_linearly("-----BEGIN CERTIFICATE----- ");
}

#[test]
fn certificate_headers_in_armor_headers_scan_in_linear_time() {
    scales_linearly("A: -----BEGIN CERTIFICATE-----\n");
}

#[test]
fn wrapped_base64_scans_in_linear_time() {
    let full = full_line(111, 64);
    scales_linearly(&format!("{full}\n"));
    scales_linearly(&format!("{full}\nabcdEFG=\n"));
}

#[test]
fn placeholders_scan_in_linear_time() {
    scales_linearly("[ERK:high-entropy]");
    scales_linearly("x://a?k=[ERK:x]&");
}

#[test]
fn base64_of_pem_text_scans_in_linear_time() {
    let certs = base64(format!("Bag Attributes\n{}", pem_block(82, "CERTIFICATE", 12)).as_bytes());
    scales_linearly(&(certs.clone() + " "));
    scales_linearly(&certs);
}

#[test]
fn base64_of_pem_text_read_decoded_scans_in_linear_time() {
    scales_linearly(&(base64(pem_block(83, "API KEY", 4).as_bytes()) + " "));
}

#[test]
fn base64_of_pem_text_with_a_hit_in_it_scans_in_linear_time() {
    scales_linearly(&(base64(format!("-----BEGIN API KEY-----\n{}\n", token(85, ALNUM, 40)).as_bytes()) + " "));
}

#[test]
fn base64_pem_headers_scan_in_linear_time() {
    scales_linearly("LS0tLS1CRUdJTi");
    scales_linearly(&(base64(pem_block(81, "PRIVATE KEY", 12).as_bytes()) + " "));
}

#[test]
fn words_cut_by_brackets_scan_in_linear_time() {
    scales_linearly("a!(B3");
}

#[test]
fn low_entropy_words_scan_in_linear_time() {
    scales_linearly("bdbdbdbdbdbdbdbdbdbdbdbdbdBD12 ");
}

// --- wrapped base64 --------------------------------------------------------------------------------

/// True if `line` is a hit on its own: about one random line of 64 characters in a hundred is not.
fn is_hit(line: &str) -> bool {
    Entropy::default().random(line.as_bytes(), Charset::Base64) && !excluded_body(line.as_bytes(), Charset::Base64)
}

/// Base64 of `len` random bytes in lines of `width` characters, each but the last a hit on its own.
fn wrapped(seed: u64, len: usize, width: usize) -> Vec<String> {
    (0..1000u64)
        .map(|i| base64(&random_bytes(seed.wrapping_mul(1000).wrapping_add(i), len)))
        .map(|text| text.as_bytes().chunks(width).map(|l| String::from_utf8_lossy(l).into_owned()).collect::<Vec<_>>())
        .find(|lines| lines.iter().rev().skip(1).all(|line| is_hit(line)))
        .expect("lines that are hits")
}

/// A random line of `len` characters of base64 that is a hit on its own.
fn full_line(seed: u64, len: usize) -> String {
    loop_token(seed, BASE64, len, is_hit)
}

/// `lines` with `before` in front of each and `end` between them, and what is left once each is redacted.
fn joined(lines: &[String], before: &str, end: &str) -> (String, String) {
    let all = |line: &dyn Fn(&String) -> String| lines.iter().map(|l| format!("{before}{}", line(l))).collect::<Vec<_>>().join(end);
    (all(&String::clone), all(&|_| R.to_owned()))
}

#[test]
fn the_last_line_of_wrapped_base64_is_redacted_with_the_others() {
    // One line of 64 characters, then `==` after 10 characters; and the same for 70 and 76.
    for (len, width) in [(55, 64), (151, 64), (55, 70), (58, 76), (172, 76)] {
        for seed in 1000..1040 {
            let lines = wrapped(seed, len, width);
            assert!(lines.last().is_some_and(|last| last.len() < 20), "{lines:?}");
            let kinds = vec!["high-entropy"; lines.len()];
            for end in ["\n", "\r\n", "\r", "\\n", "\\r\\n"] {
                let (text, want) = joined(&lines, "", end);
                for (before, after) in [("", ""), ("note:", "more"), ("two words", "")] {
                    check(&format!("{before}{end}{text}{end}{after}"), &format!("{before}{end}{want}{end}{after}"), &kinds);
                }
                check(&text, &want, &kinds);
                check(&format!("{{\"log\": \"{text}\"}}"), &format!("{{\"log\": \"{want}\"}}"), &kinds);
            }
        }
    }
}

#[test]
fn the_last_line_is_found_behind_what_the_line_before_it_has() {
    for seed in 1100..1110 {
        let lines = wrapped(seed, 103, 64);
        for before in ["  ", "\t", "# ", "// ", "> ", " * ", "+    ", "-  "] {
            let (text, want) = joined(&lines, before, "\n");
            check(&format!("x\n{text}\ny\n"), &format!("x\n{want}\ny\n"), &["high-entropy"; 3]);
        }
        // Other text before the first line: the next one has the indent of that.
        let [first, .., last] = lines.as_slice() else { panic!("{lines:?}") };
        check(&format!("  got {first}\n  {last}\n"), &format!("  got {R}\n  {R}\n"), &["high-entropy"; 2]);
        // The marker of a diff is part of the token, and so of its last line.
        let (text, _) = joined(&lines, "+", "\n");
        check(&format!("x\n{text}\n"), &format!("x\n{R}\n{R}\n{R}\n"), &["high-entropy"; 3]);
    }
}

/// How many of 1000 random values lose their last line, by its length and padding.
#[test]
fn most_last_lines_are_taken_and_the_shortest_with_no_padding_are_not() {
    for (len, tail, floor) in
        [(49, 4, 1000), (50, 4, 400), (51, 4, 0), (53, 8, 820), (54, 8, 610), (56, 12, 920), (57, 12, 720), (60, 16, 760), (63, 20, 850)]
    {
        let scanner = entropy_only();
        let taken = (0..1000u64)
            .filter(|&seed| {
                let lines = wrapped(seed.wrapping_add(2000), len, 64);
                assert_eq!(lines.last().map(String::len), Some(tail));
                scan_with(&scanner, &lines.join("\n")).0 == format!("{R}\n{R}")
            })
            .count();
        assert!(taken >= floor && (floor > 0 || taken == 0), "{len} bytes: {taken} of 1000");
    }
}

/// `text` with the line of `full` in it loses only that.
#[track_caller]
fn only_the_full_line(full: &str, text: &str) {
    check(text, &text.replace(full, R), &["high-entropy"]);
}

#[test]
fn a_word_after_a_line_of_base64_is_kept() {
    let words = "done Done DONE OK ok end EOF END y N 42 2027 done1 README Makefile README.md main.rs src/main.rs src/Main2 \
        foo= Foo= FOO= fooBar= apiKey8= MY_VAR2= x86_64 utf8 UTF8 sha256 SHA256 iOS17 iPhone15 v2Rc1 macOS15 OAuth2 Build42B \
        getUserById2 HttpClient2 Ed25519Key 20270101T120000Z a1b2c3d 0a1b2c3d4e5f PR123 ABC-1234 -- - == = --- -----END \
        ABCDabcd1234 name=value Done. Done! done, deployed";
    for seed in 1200..1205 {
        for width in [64, 70, 76] {
            let full = full_line(seed, width);
            for word in words.split_whitespace() {
                for end in ["\n", "\r\n", "\\n"] {
                    only_the_full_line(&full, &format!("{full}{end}{word}{end}"));
                    only_the_full_line(&full, &format!("  {full}{end}  {word}"));
                }
            }
        }
    }
}

#[test]
fn a_line_that_is_not_the_end_of_the_one_before_it_is_kept() {
    for seed in 1300..1320 {
        let lines = wrapped(seed, 55, 64);
        let [full, last] = lines.as_slice() else { panic!("{lines:?}") };
        // Not the next line, not the same indent, or not alone on its line.
        for text in [
            format!("{full}\n\n{last}\n"),
            format!("{full} {last}\n"),
            format!("{full} \n{last}\n"),
            format!("{full}\n  {last}\n"),
            format!("  {full}\n{last}\n"),
            format!("# {full}\n{last} # x\n"),
            format!("{full}\n{last} and more\n"),
            format!("{full}\n{last}.\n"),
            format!("{full}\nx {last}\n"),
            format!("\"{full}\",\n\"{last}\"\n"),
            format!("{full}\\\\n{last}\n"),
            format!("{} {full}\n{last}\n", "a b".repeat(50)),
        ] {
            only_the_full_line(full, &text);
        }
        // Base64 that is whole, or too short a line to be a wrapped one.
        let whole = (0..100u64).map(|i| base64(&random_bytes(seed.wrapping_mul(100).wrapping_add(i), 52)));
        let whole = whole.into_iter().find(|whole| is_hit(whole.trim_end_matches('='))).expect("a hit");
        only_the_full_line(&whole, &format!("{whole}\n{last}\n"));
        let short = full_line(seed, 60);
        only_the_full_line(&short, &format!("{short}\n{last}\n"));
        // A last line that can't be: no whole group, or bits set that hold no data.
        let body = last.trim_end_matches('=');
        for end in [format!("{body}="), body.to_owned(), format!("{}B==", &body[..9])] {
            only_the_full_line(full, &format!("{full}\n{end}\n"));
        }
    }
}

#[test]
fn hex_in_lines_is_read_as_before() {
    for seed in 1400..1410 {
        let digest = token(seed, HEX, 64);
        clean(&format!("{digest}\n{}\n", token(seed, HEX, 12)));
        let other = loop_token(seed, HEX, 70, |t| Entropy::default().random(t.as_bytes(), Charset::Hex));
        only_the_full_line(&other, &format!("{other}\n{}\n", token(seed, HEX, 12)));
        // Nor does it end base64.
        let full = full_line(seed, 64);
        only_the_full_line(&full, &format!("{full}\n{}\n", token(seed, HEX, 12)));
    }
}

#[test]
fn the_last_line_goes_with_the_line_before_it() {
    use crate::known::{KEY_LEN, Key, enroll};
    let key = Key::from_bytes([7; KEY_LEN]);
    let marking = |text: &str| {
        let harmless = Harmless::new(&key, &[enroll(&key, "x", text.as_bytes()).expect("enrolls")]);
        Scanner::new(detectors_with_harmless(harmless, None))
    };
    // 16 characters in the last line, so that can be marked too.
    let lines = (1500..1600).map(|seed| wrapped(seed, 58, 64)).find(|l| scan_with(&entropy_only(), &l.join("\n")).1.len() == 2);
    let lines = lines.expect("a last line that is taken");
    let [full, last] = lines.as_slice() else { panic!("{lines:?}") };
    let text = format!("{full}\n{last}\n");
    assert_eq!(scan_with(&marking(full), &text).0, text);
    assert_eq!(scan_with(&marking(last), &text).0, format!("{R}\n{last}\n"));
    assert_eq!(scan_with(&marking("a string of its own"), &text).0, format!("{R}\n{R}\n"));
    // The classifier is asked about the full line, and its answer is for both.
    for (score, want) in [(0.99, format!("{R}\n{R}\n")), (0.01, text.clone())] {
        let (scanner, calls) = classified_scanner(Outcome::Decision(decision(score, 0.99)), DecisionPolicy::default());
        assert_eq!(scan_with(&scanner, &text).0, want);
        assert!(calls.snapshot().iter().all(|call| call.candidate == full.as_bytes()));
    }
}

#[test]
fn the_marker_of_a_diff_is_no_part_of_the_base64() {
    for seed in 1600..1610 {
        for width in [64, 70, 76] {
            let lines = wrapped(seed, 55 + (width - 64) / 2, width);
            let [full, last] = lines.as_slice() else { panic!("{lines:?}") };
            for marker in ["+", "-"] {
                let line = loop_token(seed, BASE64, width, |t| is_hit(&format!("{marker}{t}")));
                let text = |next: &str| format!("x\n{marker}{line}\n{next}\n");
                let (kept, taken) = (format!("x\n{R}\n"), format!("x\n{R}\n{R}\n"));
                check(&text(&format!("{marker}{last}")), &taken, &["high-entropy"; 2]);
                // Two of these would be a group with the marker counted, and two would be without.
                for word in ["vU256Mod9", "kCGL6Bi", "toUInt3", "0xD800ULx", "Ab=", "aB3dE6g=="] {
                    check(&text(&format!("{marker}{word}")), &format!("{kept}{marker}{word}\n"), &["high-entropy"]);
                }
                // A line with no marker, or the other one, is of another side.
                let other = if marker == "+" { "-" } else { "+" };
                for next in [last.clone(), format!("{other}{last}")] {
                    check(&text(&next), &format!("{kept}{next}\n"), &["high-entropy"]);
                }
                // A line of the width itself that starts with the character is all data.
                let data = loop_token(seed, BASE64, width - 1, |t| is_hit(&format!("{marker}{t}")));
                check(&format!("{marker}{data}\n{last}\n"), &format!("{R}\n{R}\n"), &["high-entropy"; 2]);
                only_the_full_line(&format!("{marker}{data}"), &format!("{marker}{data}\n{marker}{last}\n"));
            }
            check(&format!("{full}\n{last}\n"), &format!("{R}\n{R}\n"), &["high-entropy"; 2]);
        }
    }
}

#[test]
fn a_line_of_70_characters_leaves_no_group_or_half_of_one_open() {
    for seed in 1700..1710 {
        let full = full_line(seed, 70);
        for len in [9, 11, 13, 15] {
            let word = loop_token(seed, ALNUM, len, |t| ends_base64(t.as_bytes(), 0, &[b'a'; 65]));
            only_the_full_line(&full, &format!("{full}\n{word}\n"));
        }
        for len in [10, 12] {
            let last = loop_token(seed, ALNUM, len, |t| ends_base64(t.as_bytes(), 0, &[b'a'; 65]));
            check(&format!("{full}\n{last}\n"), &format!("{R}\n{R}\n"), &["high-entropy"; 2]);
        }
    }
}

#[test]
fn hex_has_no_last_line_of_base64() {
    for seed in 1750..1760 {
        let full = loop_token(seed, HEX, 72, |t| Entropy::default().random(t.as_bytes(), Charset::Hex));
        let lines = wrapped(seed, 55, 64);
        only_the_full_line(&full, &format!("{full}\n{}\n", lines[1]));
    }
}

#[test]
fn the_last_line_after_base64_of_a_pem_private_key_is_redacted() {
    for seed in 1800..1810 {
        let key = format!("-----BEGIN PRIVATE KEY-----\n{}", token(seed, BASE64, 64));
        // Cut so that one line holds the header and the next is short.
        for (len, width) in [(55, 64), (64, 76), (91, 112)] {
            let text = base64(&key.as_bytes()[..len]);
            let (full, last) = text.split_at(width);
            assert!(full.starts_with("LS0tLS1CRUdJTi") && (1..20).contains(&last.len()), "{text}");
            check(&format!("x\n{full}\n{last}\n"), &format!("x\n{R}\n{R}\n"), &["high-entropy"; 2]);
        }
    }
}

/// Keeps one candidate and drops every other.
struct KeepsOnly {
    id: &'static str,
    version: &'static str,
    kept: String,
}

impl Classifier for KeepsOnly {
    fn model_id(&self) -> &str {
        self.id
    }

    fn model_version(&self) -> &str {
        self.version
    }

    fn classify(&self, candidate: &[u8], _context: &Context<'_>) -> Result<Decision, ClassifyError> {
        Ok(decision(if candidate == self.kept.as_bytes() { 0.99 } else { 0.01 }, 0.99))
    }
}

#[test]
fn a_last_line_that_is_a_token_is_judged_as_one() {
    for seed in 1850..1860 {
        let full = full_line(seed, 64);
        let last = loop_token(seed, ALNUM, 24, |t| is_hit(t) && ends_base64(t.as_bytes(), 0, full.as_bytes()));
        let text = format!("{full}\n{last}\n");
        check(&text, &format!("{R}\n{R}\n"), &["high-entropy"; 2]);
        let classifier = Box::new(KeepsOnly { id: "keeps-only", version: "test", kept: full.clone() });
        let scanner = Scanner::new(detectors_with_classifier(classifier, DecisionPolicy::DEFAULT));
        assert_eq!(scan_with(&scanner, &text).0, format!("{R}\n{last}\n"));
    }
}

// --- tot classifier seam ---------------------------------------------------------------------------

/// One call a fake classifier saw: the candidate and the context it was given.
#[derive(Clone, Debug)]
struct ClassifyCall {
    candidate: Vec<u8>,
    before: Vec<u8>,
    after: Vec<u8>,
    kind: &'static str,
    truncated_before: bool,
    truncated_after: bool,
}

#[derive(Clone, Default)]
struct Recorded(Arc<Mutex<Vec<ClassifyCall>>>);

impl Recorded {
    fn snapshot(&self) -> Vec<ClassifyCall> {
        self.0.lock().expect("fake classifier mutex").clone()
    }

    fn len(&self) -> usize {
        self.0.lock().expect("fake classifier mutex").len()
    }
}

#[derive(Clone)]
enum Outcome {
    Decision(Decision),
    Error(ClassifyError),
    Panic,
}

struct FakeClassifier {
    id: &'static str,
    version: &'static str,
    outcome: Outcome,
    calls: Recorded,
}

impl FakeClassifier {
    fn boxed(outcome: Outcome) -> (Box<dyn Classifier>, Recorded) {
        let calls = Recorded::default();
        (Box::new(Self { id: "fake-model", version: "test", outcome, calls: calls.clone() }), calls)
    }
}

impl Classifier for FakeClassifier {
    fn model_id(&self) -> &str {
        self.id
    }

    fn model_version(&self) -> &str {
        self.version
    }

    fn classify(&self, candidate: &[u8], context: &Context<'_>) -> Result<Decision, ClassifyError> {
        self.calls.0.lock().expect("fake classifier mutex").push(ClassifyCall {
            candidate: candidate.to_vec(),
            before: context.before.to_vec(),
            after: context.after.to_vec(),
            kind: context.kind,
            truncated_before: context.truncated_before,
            truncated_after: context.truncated_after,
        });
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

fn classified_scanner(outcome: Outcome, policy: DecisionPolicy) -> (Scanner, Recorded) {
    let (classifier, calls) = FakeClassifier::boxed(outcome);
    (Scanner::new(vec![Box::new(Entropy::default().with_classifier(classifier, policy))]), calls)
}

#[test]
fn a_fake_classifier_sees_the_token_and_its_bounded_context() {
    let t = token(301, ALNUM, 32);
    let prefix = "a".repeat(300);
    let suffix = "b".repeat(300);
    let text = format!("{prefix} {t} {suffix}");
    let (scanner, calls) = classified_scanner(Outcome::Decision(decision(0.99, 0.99)), DecisionPolicy::default());
    let (redacted, kinds) = scan_with(&scanner, &text);
    assert_eq!(redacted, format!("{prefix} {R} {suffix}"));
    assert_eq!(kinds, ["high-entropy"]);
    let calls = calls.snapshot();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.candidate, t.as_bytes());
    assert_eq!(call.kind, "high-entropy");
    assert!(call.truncated_before && call.truncated_after);
    assert_eq!(call.before.len(), CONTEXT_BYTES);
    assert_eq!(call.after.len(), CONTEXT_BYTES);
    let start = prefix.len().saturating_add(1);
    let end = start.saturating_add(t.len());
    assert_eq!(call.before, text.as_bytes()[start.saturating_sub(CONTEXT_BYTES)..start]);
    assert_eq!(call.after, text.as_bytes()[end..end.saturating_add(CONTEXT_BYTES)]);
}

#[test]
fn a_short_context_has_exact_slices_and_no_truncation() {
    let t = token(302, ALNUM, 32);
    let text = format!("xx {t} yy");
    let (scanner, calls) = classified_scanner(Outcome::Decision(decision(0.99, 0.99)), DecisionPolicy::default());
    let (redacted, kinds) = scan_with(&scanner, &text);
    assert_eq!(redacted, format!("xx {R} yy"));
    assert_eq!(kinds, ["high-entropy"]);
    let calls = calls.snapshot();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].before, b"xx ");
    assert_eq!(calls[0].after, b" yy");
    assert!(!calls[0].truncated_before && !calls[0].truncated_after);
}

#[test]
fn a_high_score_keeps_the_hit_and_a_confident_low_score_suppresses_it() {
    let t = token(303, ALNUM, 32);
    let text = format!("deploy with {t} today\n");
    let (kept, kept_calls) = classified_scanner(Outcome::Decision(decision(0.99, 0.99)), DecisionPolicy::default());
    assert_eq!(scan_with(&kept, &text), (format!("deploy with {R} today\n"), vec!["high-entropy"]));
    assert_eq!(kept_calls.len(), 1);
    let (suppressed, suppressed_calls) = classified_scanner(Outcome::Decision(decision(0.01, 0.99)), DecisionPolicy::default());
    let scan = suppressed.scan(text.as_bytes()).expect("scans");
    assert!(scan.report.is_empty());
    assert_eq!(scan.redacted, text.as_bytes());
    assert_eq!(suppressed_calls.len(), 1);
}

#[test]
fn an_uncertain_classifier_error_or_invalid_decision_keeps_the_hit() {
    let t = token(304, ALNUM, 32);
    let text = format!("deploy with {t} today\n");
    let outcomes = [
        Outcome::Decision(decision(0.01, 0.25)),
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
    ];
    for outcome in outcomes {
        let (scanner, calls) = classified_scanner(outcome, DecisionPolicy::default());
        assert_eq!(scan_with(&scanner, &text), (format!("deploy with {R} today\n"), vec!["high-entropy"]));
        assert_eq!(calls.len(), 1);
    }
}

#[test]
fn a_panicking_classifier_keeps_the_hit() {
    let t = token(305, ALNUM, 32);
    let text = format!("deploy with {t} today\n");
    let (scanner, calls) = classified_scanner(Outcome::Panic, DecisionPolicy::default());
    assert_eq!(scan_with(&scanner, &text), (format!("deploy with {R} today\n"), vec!["high-entropy"]));
    assert_eq!(calls.len(), 1);
}

#[test]
fn the_decision_policy_is_configurable() {
    let t = token(306, ALNUM, 32);
    let text = format!("deploy with {t} today\n");
    let outcome = || Outcome::Decision(decision(0.30, 0.99));
    let (default, _) = classified_scanner(outcome(), DecisionPolicy::DEFAULT);
    assert_eq!(scan_with(&default, &text), (format!("deploy with {R} today\n"), vec!["high-entropy"]));
    let strict = DecisionPolicy::new(0.50, 0.75);
    let (suppressed, _) = classified_scanner(outcome(), strict);
    let scan = suppressed.scan(text.as_bytes()).expect("scans");
    assert!(scan.report.is_empty());
    assert_eq!(scan.redacted, text.as_bytes());
}

#[test]
fn the_classifier_never_gates_a_format_detector() {
    let key = format!("ghp_{}", token(307, ALNUM, 36));
    let (classifier, _calls) = FakeClassifier::boxed(Outcome::Decision(decision(0.01, 0.99)));
    let mut detectors = crate::formats::detectors();
    detectors.push(Box::new(Entropy::default().with_classifier(classifier, DecisionPolicy::default())));
    let scan = Scanner::new(detectors).scan(format!("token: {key}\n").as_bytes()).expect("scans");
    let kinds: Vec<&str> = scan.report.findings().iter().map(|f| f.kind().name()).collect();
    assert_eq!(kinds, ["github-pat"]);
}

#[test]
fn no_classifier_means_no_calls_and_the_same_output() {
    let clean = "ordinary prose without a candidate";
    let (scanner, calls) = classified_scanner(Outcome::Decision(decision(0.01, 0.99)), DecisionPolicy::default());
    let with = scanner.scan(clean.as_bytes()).expect("scans");
    let without = entropy_only().scan(clean.as_bytes()).expect("scans");
    assert!(calls.snapshot().is_empty());
    assert_eq!(with, without);
    let t = token(308, ALNUM, 32);
    let text = format!("deploy with {t} today\n");
    let (kept, calls) = classified_scanner(Outcome::Decision(decision(0.99, 0.99)), DecisionPolicy::default());
    assert_eq!(scan_with(&kept, &text), scan_with(&entropy_only(), &text));
    assert_eq!(calls.len(), 1);
}

struct AlwaysSuppress {
    id: &'static str,
    version: &'static str,
}

impl Classifier for AlwaysSuppress {
    fn model_id(&self) -> &str {
        self.id
    }

    fn model_version(&self) -> &str {
        self.version
    }

    fn classify(&self, _candidate: &[u8], _context: &Context<'_>) -> Result<Decision, ClassifyError> {
        Ok(decision(0.0, 1.0))
    }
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

    /// Any bytes with a classifier attached: no panic, every hit a valid range.
    #[test]
    fn classified_hits_are_valid_ranges_on_any_bytes() {
        property(gens::bytes_len(0..=120), |_cx, input: Vec<u8>| {
            let mut hits = Hits::new(usize::MAX);
            let classifier = AlwaysSuppress { id: "always-suppress", version: "test" };
            Entropy::default().with_classifier(Box::new(classifier), DecisionPolicy::DEFAULT).detect(&input, &mut hits);
            for range in hits.into_ranges() {
                prop_assert!(range.start < range.end && range.end <= input.len());
            }
        })
        .check();
    }

    const PIECES: &[&str] = &[
        "aB3",
        "xY7q",
        "Zk9",
        "+",
        "/",
        "=",
        "==",
        "-",
        "_",
        ":",
        ".",
        "!",
        "@",
        "#",
        " ",
        "\"",
        "\n",
        "://",
        "é",
        "\\",
        "\\u00",
        "?",
        "&",
        "%2B",
        "(",
        "]",
        ",",
        "~~",
        "$s1",
        "/bot12345:",
        "-----BEGIN CERTIFICATE-----\n",
        "-----END CERTIFICATE-----",
        "LS0tLS1CRUdJTi",
        "AAAA",
        "[ERK:high-entropy]",
        "[ERK:high-entropy:0a1b2c3d]",
        "$STORE=",
        "-----BEGIN EC PARAMETERS-----\n",
    ];

    /// URLs whose query and fragment hold tokens, passwords and short values: redacting twice, with the
    /// entropy detector or with every detector, changes nothing.
    #[test]
    fn redacting_a_url_twice_changes_nothing() {
        let tokens = [
            token(150, BASE64URL, 30),
            token(151, SYMBOL_SET, 18),
            token(152, ALNUM, 26),
            token(153, SYMBOL_SET, 12),
            token(154, BASE64, 40),
        ];
        let mut parts: Vec<&str> =
            vec!["https://example.com/p", "?", "&", "#", "=", "code=", "state=", "f=", "%2B", ":", "^", "/", "!", "/bot123456:", " "];
        parts.extend(tokens.iter().map(String::as_str));
        property(gens::vec(gens::usize_range(0..=parts.len().saturating_sub(1)), 0..=24), |_cx, picks: Vec<usize>| {
            let input: String =
                std::iter::once("https://h/p?").chain(picks.iter().map(|&i| parts.get(i).copied().unwrap_or_default())).collect();
            for scanner in [entropy_only(), Scanner::default()] {
                let once = scanner.scan(input.as_bytes()).expect("scans");
                let twice = scanner.scan(&once.redacted).expect("scans");
                prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
            }
        })
        .check();
    }

    /// Base64 of any mix of token bytes, separators and PEM lines after a PEM header, read decoded:
    /// no panic, every hit a valid range, and redacting the output again changes nothing.
    #[test]
    fn base64_of_pem_text_scans_without_panicking_and_redacts_once() {
        property(gens::vec(gens::usize_range(0..=PIECES.len().saturating_sub(1)), 0..=60), |_cx, pieces: Vec<usize>| {
            let text: String = std::iter::once("-----BEGIN API KEY-----\n")
                .chain(pieces.iter().map(|&i| PIECES.get(i).copied().unwrap_or_default()))
                .collect();
            let input = format!("k: {} {}", base64(text.as_bytes()), base64(text.as_bytes()).trim_end_matches('='));
            let mut hits = Hits::new(usize::MAX);
            Entropy::default().detect(input.as_bytes(), &mut hits);
            for range in hits.into_ranges() {
                prop_assert!(range.start < range.end && range.end <= input.len());
            }
            let once = entropy_only().scan(input.as_bytes()).expect("scans");
            let twice = entropy_only().scan(&once.redacted).expect("scans");
            prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
        })
        .check();
    }

    /// Lines of wrapped base64, words and what may stand around them, in any order: redacting the output
    /// again changes nothing, and a stream gives the same bytes wherever its chunks end.
    #[test]
    fn wrapped_base64_redacts_once_and_streams_like_a_whole_scan() {
        let mut parts: Vec<String> =
            ["\n", "\n", "\n", "\r\n", "\\n", "\\r\\n", "  ", "+", "# ", "\"", "'", ",", "=", "done", "secret=", "é"]
                .iter()
                .map(|&part| part.to_owned())
                .collect();
        for (seed, len, width) in [(160, 55, 64), (161, 56, 64), (162, 57, 64), (163, 55, 70), (164, 124, 76), (165, 49, 64)] {
            let lines = wrapped(seed, len, width);
            parts.push(lines.join("\n"));
            parts.push(format!("\n+{}\n", lines.join("\n+")));
            parts.extend(lines);
        }
        parts.push("[ERK:high-entropy:0a1b2c3d]".to_owned());
        let picks = gens::vec(gens::usize_range(0..=parts.len().saturating_sub(1)), 0..=24);
        property((picks, gens::usize_range(1..=90)), |cx, (picks, chunk): (Vec<usize>, usize)| {
            let input: String = picks.iter().filter_map(|&i| parts.get(i)).map(String::as_str).collect();
            for scanner in [entropy_only(), Scanner::default()] {
                let once = scanner.scan(input.as_bytes()).expect("scans");
                if once.report.findings().iter().any(|f| f.range().len() < 16) {
                    cx.collect("a last line");
                }
                let twice = scanner.scan(&once.redacted).expect("scans");
                prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
                let mut stream = scanner.stream();
                let mut out = Vec::new();
                for piece in input.as_bytes().chunks(chunk) {
                    out.extend(stream.feed(piece).expect("feeds"));
                }
                out.extend(stream.finish().expect("finishes"));
                prop_assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&once.redacted));
            }
        })
        .cover("a last line", 5.0)
        .check();
    }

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

/// Short words are skipped 16 bytes at a time: what follows them is read the same wherever it falls.
#[test]
fn issue_122_what_follows_short_words_is_read_wherever_it_starts() {
    let secret = "q7Rk2Zx9Lm4Tb8Wc1Vn6Yd3Hs5Jf0Gp";
    let scanner = Scanner::default();
    let redacted = |text: &str| crate::report::without_digests(&scanner.scan(text.as_bytes()).expect("scans").redacted);
    // As long as a public block's body is skipped through its end, its base64 is no hit.
    let block = format!("-----BEGIN CERTIFICATE-----\n{secret}\n-----END CERTIFICATE-----");
    for words in 0..40 {
        for lead in ["a ".repeat(words), " ".repeat(words), "ab\n".repeat(words), "\u{e9}".repeat(words), "a\\ b ".repeat(words)] {
            for tail in ["", " a b c d e f g h i j k"] {
                assert_eq!(redacted(&format!("{lead} {secret}{tail}")), format!("{lead} [ERK:high-entropy]{tail}"));
                let text = format!("{lead} {block}{tail}");
                assert_eq!(redacted(&text), text);
                assert_eq!(redacted(&format!("{text} {secret}")), format!("{text} [ERK:high-entropy]"));
            }
        }
    }
}

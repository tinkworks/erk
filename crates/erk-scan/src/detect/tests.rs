//! [`Detector::shortest_text`] of every detector: nothing shorter has a hit, and something of that
//! length has. And what [`Hits`] keeps of a second reading.

use super::*;
use crate::known::{Key, MAX_SECRET_LEN, MIN_SECRET_LEN, Matcher, enroll};
use crate::{Limits, Scanner};

/// The built-in detectors and a matcher of known secrets of `lens`, each `known(len)`.
fn detectors(lens: &[usize]) -> Vec<Box<dyn Detector>> {
    let key = Key::from_bytes([7; 32]);
    let entries: Vec<_> = lens.iter().map(|&len| enroll(&key, &len.to_string(), known(len).as_bytes()).expect("enroll")).collect();
    let mut all = builtin();
    all.push(Box::new(Matcher::new(&key, &entries).expect("matcher")));
    all
}

/// Words that no built-in detector finds.
fn known(len: usize) -> String {
    "some plain words ".chars().cycle().take(len).collect()
}

fn finds(detector: &dyn Detector, text: &[u8]) -> bool {
    let mut hits = Hits::new(100);
    detector.detect(text, &mut hits);
    hits.len() > 0
}

/// `count` bytes of `alphabet`, each at another place of it than the one before.
fn mixed(alphabet: &[u8], count: usize) -> String {
    alphabet.iter().cycle().skip(3).step_by(7).take(count).copied().map(char::from).collect()
}

/// For each detector, a text of its shortest length that it finds something in: the bound is no
/// lower than it has to be, and a detector without a text here fails.
fn shortest_texts() -> Vec<(&'static str, String)> {
    let mut texts: Vec<(&str, String)> = [
        ("api-key-header", "api-key:y"),
        ("authorization-header", "authorization:y"),
        ("connection-string-password", "pwd=uid="),
        ("env-secret", "aPwd=y"),
        ("json-secret", "\"aPwd\":y"),
        ("secret-assignment", "1Pwd=y"),
        ("session-cookie", "cookie:sid=y"),
        ("url-password", "a://:y@"),
        ("yaml-secret", "aPwd: y"),
    ]
    .map(|(kind, text)| (kind, text.to_owned()))
    .to_vec();
    for format in crate::formats::formats() {
        let prefix = format.prefixes.iter().min_by_key(|prefix| prefix.len()).expect("a prefix");
        texts.push((
            format.kind.name(),
            String::from_utf8_lossy(prefix).into_owned() + &mixed(&format.class.alphabet()[..10], format.body.start),
        ));
    }
    let base64 = b"ABCDEFGHIJabcdefghij0123456789";
    texts.push(("gitlab-pat", format!("glpat-{}", mixed(base64, 20))));
    texts.push(("high-entropy", format!("{}!{}", mixed(base64, 8), mixed(b"KLMNO56789pqrst", 7))));
    texts.push(("jwt", format!("eyJ{}.eyJ{}.{}", mixed(base64, 5), mixed(base64, 5), mixed(base64, 10))));
    texts.push(("known", known(MIN_SECRET_LEN)));
    texts.push(("private-key-block", format!("-----BEGIN {} KEY-----\n{}", "PRIVATE", mixed(base64, 16))));
    texts
}

#[test]
fn each_detector_finds_something_in_a_text_of_its_shortest_length() {
    let texts = shortest_texts();
    for detector in detectors(&[MIN_SECRET_LEN, 40]) {
        let kind = detector.kind().name();
        let of_kind: Vec<_> = texts.iter().filter(|(name, _)| *name == kind).collect();
        assert!(!of_kind.is_empty(), "no text for {kind}");
        for (_, text) in of_kind {
            assert_eq!(text.len(), detector.shortest_text(), "{kind}: {text}");
            assert!(finds(detector.as_ref(), text.as_bytes()), "{kind}: nothing in {text}");
        }
    }
}

/// What the texts below are made of: every way into a value, and values of one byte and more.
const PIECES: &[&str] = &[
    "aPwd",
    "1Pwd",
    "pwd",
    "a_pass",
    "passwd",
    "password",
    "token",
    "secret",
    "apiKey",
    "a.pwd",
    "-aPwd",
    "pgtoken",
    "PassWord",
    "2",
    "\"",
    "'",
    "`",
    "\\\"",
    "\\n",
    "\\",
    "=",
    ":=",
    "=>",
    ":",
    ": ",
    " ",
    "\t",
    "\n",
    "\r\n",
    "- ",
    "export ",
    "|",
    ">",
    "!x ",
    "&",
    "*",
    "{{y}}",
    "<%=y%>",
    "{",
    "}",
    "y",
    "yz",
    "7",
    "\u{e9}",
    "#",
    ",",
    ";",
    "uid=",
    "host=",
    "port:=",
    "a://",
    "nats://",
    "redis+x://",
    ":y@",
    "@",
    "/",
    "cookie:",
    "set-cookie:",
    "sid=",
    "sess=",
    "api-key:",
    "x-api-key",
    "authorization:",
    "basic ",
    "[ERK:known:00000000]",
];

/// Random texts of [`PIECES`] and of the texts above, cut down byte by byte for as long as the detector
/// still finds something: what is left is never shorter than the detector says.
#[test]
fn no_detector_finds_anything_in_a_shorter_text_than_it_says() {
    let detectors = detectors(&[MIN_SECRET_LEN, 40]);
    let shortest_texts = shortest_texts();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state >> 33).expect("31 bits") % n
    };
    let mut found = std::collections::BTreeSet::new();
    for round in 0..20_000 {
        let mut text = String::new();
        for _ in 0..=below(5) {
            text.push_str(PIECES[below(PIECES.len())]);
        }
        if round % 10 == 0 {
            text.push_str(&shortest_texts[below(shortest_texts.len())].1);
            text.push_str(PIECES[below(PIECES.len())]);
        }
        for detector in &detectors {
            if !finds(detector.as_ref(), text.as_bytes()) {
                continue;
            }
            let mut left = text.clone().into_bytes();
            let mut at = 0;
            while at < left.len() {
                let mut shorter = left.clone();
                shorter.remove(at);
                if finds(detector.as_ref(), &shorter) {
                    (left, at) = (shorter, 0);
                } else {
                    at += 1;
                }
            }
            let (kind, shortest) = (detector.kind().name(), detector.shortest_text());
            assert!(left.len() >= shortest, "{kind} finds something in {:?}, under {shortest} bytes", String::from_utf8_lossy(&left));
            found.insert(kind);
        }
    }
    assert_eq!(found.len(), detectors.len(), "a detector found nothing: {found:?}");
}

/// Whole scans of a short text on its own: found as it is in a long one.
#[test]
fn short_secrets_are_found_by_a_whole_scan() {
    let lens = [MIN_SECRET_LEN, MIN_SECRET_LEN + 1, 100, MAX_SECRET_LEN];
    let scanner = Scanner::new(detectors(&lens));
    let mut texts: Vec<String> = shortest_texts().into_iter().map(|(_, text)| text).collect();
    texts.extend(lens.map(known));
    texts.push("password=y".to_owned());
    for text in texts {
        let scan = scanner.scan(text.as_bytes()).expect("scans");
        assert_eq!(scan.report.findings().len(), 1, "{text}");
        assert_ne!(scan.redacted, text.as_bytes());
    }
}

/// Finds every byte, as a detector from outside may, and says nothing of a shortest text.
struct Every;

impl crate::KindName for Every {
    const NAME: &'static str = "every";
}

impl Detector for Every {
    fn kind(&self) -> Kind {
        Kind::of::<Self>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        crate::work::add(1);
        if input == b"!" {
            hits.push(0..1);
        }
    }
}

#[test]
fn a_detector_that_says_nothing_of_a_shortest_text_runs_on_every_text() {
    let mut all = builtin();
    all.push(Box::new(Every));
    let scanner = Scanner::new(all);
    assert_eq!(scanner.scan(b"!").expect("scans").report.findings().len(), 1);
    assert!(crate::work::of(|| assert!(scanner.scan(b"").expect("scans").report.is_empty())) > 0);
}

#[test]
fn a_text_too_short_for_every_detector_is_not_read_and_still_meets_the_limit() {
    let scanner = Scanner::default();
    for text in ["", "x", "name", "aPwd="] {
        assert_eq!(crate::work::of(|| assert_eq!(scanner.scan(text.as_bytes()).expect("scans").redacted, text.as_bytes())), 0, "{text}");
    }
    assert!(crate::work::of(|| drop(scanner.scan(b"aPwd=y"))) > 0);
    let limited = Scanner::default().with_limits(Limits { max_input_bytes: 0, ..Limits::default() });
    assert!(limited.scan(b"x").is_err());
}

/// Finds nothing, and counts how often it is asked for its kind.
struct AskedKind(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Detector for AskedKind {
    fn kind(&self) -> Kind {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Kind::of::<Every>()
    }

    fn detect(&self, _: &[u8], _: &mut Hits) {}
}

/// A transcript is scanned string by string, so what a scan does before it reads the text counts.
#[test]
fn issue_142_a_scan_of_clean_text_does_not_ask_for_the_kinds_again() {
    let asked = std::sync::Arc::default();
    let scanner = Scanner::new(vec![Box::new(AskedKind(std::sync::Arc::clone(&asked)))]);
    for _ in 0..10 {
        assert!(scanner.scan(b"clean [ERK:every:0123abcd]").expect("scans").report.is_empty());
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// Only what lies wholly inside a hit of the first reading is a repeat: a hit that runs on past one is
/// kept, or the end of a secret would stay in the output.
#[test]
fn a_hit_that_runs_on_past_one_of_the_first_reading_is_kept() {
    let mut hits = Hits::new(10);
    hits.push(0..4);
    hits.push(10..14);
    hits.read_again();
    for range in [1..3, 10..14, 2..8, 8..12] {
        hits.push(range);
    }
    assert_eq!(hits.into_ranges(), [0..4, 10..14, 2..8, 8..12]);
}

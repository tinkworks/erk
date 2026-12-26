use super::*;
use crate::Entry;
use crate::known::{KEY_LEN, Key, Matcher, enroll};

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

    fn below(&mut self, n: usize) -> usize {
        usize::try_from((self.next() >> 20) % u64::try_from(n).expect("small")).expect("small")
    }

    fn text(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len).map(|_| char::from(alphabet[self.below(alphabet.len())])).collect()
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const SYMBOLS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789$#!%^&*";

fn certificate(rng: &mut Rng) -> Vec<String> {
    let mut lines = vec!["-----BEGIN CERTIFICATE-----".to_owned()];
    for _ in 0..=rng.below(5) {
        lines.push(rng.text(BASE64, 64));
    }
    let last = 4 + 4 * rng.below(14);
    lines.push(rng.text(BASE64, last));
    lines.push("-----END CERTIFICATE-----".to_owned());
    lines
}

/// `lines` scanned one by one, each with its blocks: as `--log` (`marker` 0) and `--diff` (1) do it.
fn by_line(scanner: &Scanner, text: &str, marker: usize) -> String {
    let blocks = scanner.blocks_of(text.as_bytes(), marker);
    let mut at = 0;
    let lines = text.split('\n').map(|line| {
        let from = marker.min(line.len());
        let scan = scanner.scan_part(Field::NONE, &line.as_bytes()[from..], &blocks.within(at + from..at + line.len())).expect("scans");
        at += line.len() + 1;
        format!("{}{}", &line[..from], String::from_utf8(scan.redacted).expect("UTF-8"))
    });
    lines.collect::<Vec<_>>().join("\n")
}

fn as_list(scanner: &Scanner, text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let blocks = scanner.blocks_of_list(&lines.iter().copied().map(Some).collect::<Vec<_>>(), Field::NONE);
    let none = Blocks::default();
    let redacted = lines.iter().enumerate().map(|(i, line)| {
        let scan = scanner.scan_part(Field::NONE, line.as_bytes(), blocks.get(i).unwrap_or(&none)).expect("scans");
        String::from_utf8(scan.redacted).expect("UTF-8")
    });
    redacted.collect::<Vec<_>>().join("\n")
}

fn whole(scanner: &Scanner, text: &str) -> String {
    String::from_utf8(scanner.scan(text.as_bytes()).expect("scans").redacted).expect("UTF-8")
}

/// The builtin detectors and one that knows `secret`.
fn knowing(secret: &str) -> Scanner {
    let key = Key::from_bytes([7u8; KEY_LEN]);
    let entry: Entry = enroll(&key, "test", secret.as_bytes()).expect("enroll");
    let mut detectors = crate::builtin();
    detectors.push(Box::new(Matcher::new(&key, &[entry]).expect("matcher")));
    Scanner::new(detectors)
}

#[test]
fn a_token_right_before_a_certificate_is_read() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let scanner = Scanner::default();
    for _ in 0..50 {
        let token = rng.text(&BASE64[..62], 32);
        let certificate = certificate(&mut rng).join("\n");
        for before in ["", "x\n", "password "] {
            let text = format!("{before}{token}{certificate}\n");
            if by_line(&scanner, &token, 0) == token {
                continue;
            }
            for out in [by_line(&scanner, &text, 0), as_list(&scanner, &text), whole(&scanner, &text)] {
                assert!(!out.contains(&token), "{text}\n{out}");
            }
        }
    }
}

/// Random texts of certificates with something before each line, tokens and a known secret: a token that
/// is a hit when its line is scanned alone is one here too, and redacting again changes nothing.
#[test]
fn what_stands_around_a_certificate_is_read_and_redacting_twice_changes_nothing() {
    let mut rng = Rng(0x0BAD_5EED_0BAD_5EED);
    let mut skipped = 0;
    for round in 0..400 {
        let mut certificate = certificate(&mut rng);
        let known = {
            let line = &certificate[1 + rng.below(certificate.len() - 2)];
            let len = line.len().min(24);
            let from = rng.below(line.len() - len + 1);
            line[from..from + len].to_owned()
        };
        let scanner = if known.len() == 24 && rng.below(3) == 0 { knowing(&known) } else { Scanner::default() };
        let plain = Scanner::default();
        let mut tokens = Vec::new();
        let layout = rng.below(6);
        for line in &mut certificate {
            let before = match layout {
                0 => String::new(),
                1 => "+".to_owned(),
                2 => "10:00:01 INFO ".to_owned(),
                // A session's id, another one on each line.
                3 | 4 => {
                    let (alphabet, len) = if layout == 3 { (BASE64URL, 22) } else { (SYMBOLS, 18) };
                    tokens.push(rng.text(alphabet, len));
                    format!("{} ", tokens.last().expect("just pushed"))
                }
                _ => rng.one(&["+", "-", " "]).to_owned(),
            };
            *line = format!("{before}{line}");
        }
        if rng.below(4) == 0 {
            // With 40 it could be the new last line of the body.
            tokens.push(rng.text(&BASE64[..62], 41));
            let at = rng.below(certificate.len() + 1);
            certificate.insert(at, format!("+{}", tokens.last().expect("just pushed")));
        }
        let text = format!("start\n{}\nend\n", certificate.join("\n"));
        for (name, redact) in [
            ("log", &(|text: &str| by_line(&scanner, text, 0)) as &dyn Fn(&str) -> String),
            ("diff", &|text| by_line(&scanner, text, 1)),
            ("list", &|text| as_list(&scanner, text)),
            ("whole", &|text| whole(&scanner, text)),
        ] {
            // The layouts with markers are a diff as they are.
            let marked = name == "diff" && !matches!(layout, 1 | 5);
            let text = if marked { text.replace('\n', "\n+") } else { text.clone() };
            let out = redact(&text);
            assert_eq!(redact(&out), out, "{round} {name}: redacting twice\n{text}");
            skipped += usize::from(out == text);
            for token in &tokens {
                let line = text.lines().find(|line| line.contains(token.as_str())).expect("a line has it");
                // Alone it may be no hit: some random tokens are too regular.
                if name != "whole" && !whole(&plain, &line[usize::from(name == "diff")..]).contains(token.as_str()) {
                    assert!(!out.contains(token.as_str()), "{round} {name}: {token}\n{text}\n{out}");
                }
            }
        }
    }
    assert!(skipped > 300, "certificates with nothing else on their lines are no hits: {skipped}");
}

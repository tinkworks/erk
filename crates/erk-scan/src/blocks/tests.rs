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
        if rng.below(4) == 0 {
            // Armor headers, with a token as wide as the body or not.
            let label = "PGP PUBLIC KEY BLOCK";
            certificate = certificate.iter().map(|line| line.replace("CERTIFICATE", label)).collect();
            for _ in 0..=rng.below(2) {
                let len = 32 + 4 * rng.below(9);
                tokens.push(rng.text(BASE64, len));
                let name = rng.one(&["Comment: ", "Version: ", "a: ", "X-Id: ", "12: "]);
                let more = rng.one(&["", "my key ", "----- ", "-----", "-----END ", "-----END X----- ", "b: ", "12: ", "key : ", "app: "]);
                certificate.insert(1, format!("{name}{more}{}", tokens.last().expect("just pushed")));
            }
            if rng.below(2) == 0 {
                certificate.insert(tokens.len() + 1, String::new());
            }
        }
        let layout = rng.below(9);
        let mut replaced = false;
        if layout == 5 && certificate.len() > 5 && tokens.is_empty() {
            // A line of the body on the old side, and a token in its place on the new one. The token is not as
            // wide as a line, and a full line follows, or it could be one.
            replaced = true;
            let at = 1 + rng.below(certificate.len() - 4);
            let len = rng.one(&[20, 24, 32, 36, 40, 44, 60, 68, 96]);
            tokens.push(rng.text(BASE64, len));
            let new = format!("+{}", tokens.last().expect("just pushed"));
            certificate[at].insert(0, '-');
            certificate.insert(at + usize::from(rng.below(3) > 0), new);
        }
        for line in &mut certificate {
            if replaced {
                if !line.starts_with(['+', '-']) || line.starts_with("-----") {
                    line.insert(0, ' ');
                }
                continue;
            }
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
                5 => rng.one(&["+", "-", " "]).to_owned(),
                // A name before each line, and one that holds dashes.
                6 => "10:00:01 host app[12]: ".to_owned(),
                7 => "10: ".to_owned(),
                _ => {
                    tokens.push(rng.text(BASE64URL, 24));
                    format!("-----END {}: ", tokens.last().expect("just pushed"))
                }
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
    assert!(skipped > 200, "certificates with nothing else on their lines are no hits: {skipped}");
}

/// A block with blanks for its line breaks, as in an environment variable, is read like one with lines.
#[test]
fn a_token_in_a_block_on_one_line_is_read() {
    let mut rng = Rng(0x0F1A_7000_0F1A_7000);
    let scanner = Scanner::default();
    let (mut public, mut read) = (0, 0);
    for _ in 0..40 {
        let mut words = certificate(&mut rng);
        let line = |words: &[String]| format!("CERT=\"{}\"\n", words.join(" "));
        for out in [by_line(&scanner, &line(&words), 0), whole(&scanner, &line(&words))] {
            public += usize::from(out == line(&words));
        }
        let token = rng.text(BASE64, 44);
        let at = 2 + rng.below(words.len() - 3);
        words.insert(at, token.clone());
        if words.len() > 5 && !whole(&scanner, &token).contains(&token) {
            read += 1;
            assert!(!by_line(&scanner, &line(&words), 0).contains(&token), "{words:?}");
            assert!(!whole(&scanner, &line(&words)).contains(&token), "{words:?}");
        }
    }
    assert!(public > 70 && read > 10, "{public} {read}");
}

/// An armor header is no line of the body, even with a value as wide as one: a token in it is read.
#[test]
fn a_token_in_an_armor_header_is_read() {
    let mut rng = Rng(0x0DDB_A115_0DDB_A115);
    let scanner = Scanner::default();
    let mut read = 0;
    for _ in 0..50 {
        let token = rng.text(BASE64, 64);
        let body = [rng.text(BASE64, 64), rng.text(BASE64, 64)];
        for header in [
            "Comment: ",
            "Comment: my key ",
            "Comment: ----- ",
            "Comment: -----END ",
            "Comment: a-----",
            "Comment: -----END X----- ",
            // The last name has no letters, or is the one that the log writes.
            "Comment: 12: ",
            "Comment: key : ",
            "Comment: app: ",
            "12: ",
        ] {
            if by_line(&scanner, &format!("{header}{token}"), 0).contains(&token) {
                continue;
            }
            read += 1;
            let [first, second] = &body;
            let block = |before: &str| {
                let lines = ["-----BEGIN PGP PUBLIC KEY BLOCK-----", &format!("{header}{token}"), "", first, second];
                lines.iter().chain(&["-----END PGP PUBLIC KEY BLOCK-----"]).map(|line| format!("{before}{line}\n")).collect::<String>()
            };
            for before in ["", " ", "+", "10: ", "10:00:01 ", "10:00:01 host app[12]: ", "----- a: ", "-----END a "] {
                let text = block(before);
                for out in [by_line(&scanner, &text, 0), by_line(&scanner, &text, 1), as_list(&scanner, &text)] {
                    assert!(!out.contains(&token), "{text}\n{out}");
                }
            }
            // The header is on the new side only, below the old body.
            let text = format!(
                " -----BEGIN PGP PUBLIC KEY BLOCK-----\n-{first}\n+{header}{token}\n+{second}\n -----END PGP PUBLIC KEY BLOCK-----\n"
            );
            assert!(!by_line(&scanner, &text, 1).contains(&token), "{text}");
        }
    }
    assert!(read > 50, "most random tokens are hits: {read}");
}

/// A name that a log writes before every line, with a number that may change, is no armor header.
#[test]
fn a_certificate_after_a_name_on_each_line_is_public() {
    let mut rng = Rng(0x5EED_0BAD_5EED_0BAD);
    let scanner = Scanner::default();
    for _ in 0..50 {
        let certificate = certificate(&mut rng);
        for name in ["Dec 26 10:00:01 host app[12]: ", "ca.pem:N: ", "N: "] {
            let text: String = (10..).zip(&certificate).map(|(n, line)| format!("{}{line}\n", name.replace('N', &n.to_string()))).collect();
            assert_eq!(by_line(&scanner, &text, 0), text);
            assert_eq!(as_list(&scanner, &text), text);
        }
    }
}

/// A part that the scan was told is public is not redacted as the last line of wrapped base64, though the line
/// before it, after an escaped break, is a hit. It is the short first line of a wrapped certificate. A line of 66
/// characters leaves two open in a group of four, so 18 characters can end its base64.
#[test]
fn pr_225_the_first_line_of_a_public_block_is_no_last_line_of_base64() {
    let mut rng = Rng(0x0225_0BAD_5EED_0225);
    let scanner = Scanner::default();
    let all = crate::formats::blob::tests::blocks();
    let (mut reached, mut redacted) = (0, 0);
    for block in all.iter().cycle().take(200) {
        for cut in 16..20 {
            let letters = rng.text(&BASE64[..62], 66);
            let text = format!("  {letters}\\n  {}", &block[..cut]);
            let blocks = Blocks { keys: Vec::new(), public: std::iter::once(text.len() - cut..text.len()).collect() };
            let scan = |blocks| {
                let scan = scanner.scan_part(Field::NONE, text.as_bytes(), blocks).expect("scans");
                String::from_utf8(scan.redacted).expect("UTF-8")
            };
            let out = scan(&blocks);
            assert!(out.ends_with(&block[..cut]), "{text}\n{out}");
            reached += usize::from(!out.contains(&letters));
            redacted += usize::from(!scan(&Blocks::default()).ends_with(&block[..cut]));
        }
    }
    assert!(reached > 700 && redacted > 20, "{reached} {redacted} of 800");
}

/// The same for wrapped images and certificates with no BEGIN line: a token that is a hit when its line is
/// scanned alone is one here too, and redacting again changes nothing.
#[test]
fn what_stands_around_a_wrapped_image_is_read_and_redacting_twice_changes_nothing() {
    let mut rng = Rng(0x1A6E_0BAD_5EED_0001);
    let scanner = Scanner::default();
    let all = crate::formats::blob::tests::blocks();
    let (mut skipped, mut read) = (0, 0);
    for round in 0..400 {
        let block = &all[rng.below(all.len())];
        let width = rng.one(&[60, 64, 70, 76, 100]);
        // The first line is shorter when a URI is wrapped as a whole.
        let first = if rng.below(3) == 0 { 20 + rng.below(40) } else { width };
        let mut lines: Vec<String> = vec![block[..first].to_owned()];
        lines.extend(block.as_bytes()[first..].chunks(width).map(|line| String::from_utf8_lossy(line).into_owned()));
        let mut tokens = Vec::new();
        let len = rng.one(&[24, 32, 40, 44, 56, 61, 68, 88, 120]);
        let token = rng.text(BASE64, len);
        let marker = rng.one(&["", "+", "-", " ", "  \"", "# "]);
        for line in &mut lines {
            line.insert_str(0, marker);
        }
        let at = rng.below(lines.len());
        match rng.below(7) {
            // As its own line, with the same marker or another.
            0 | 1 => lines.insert(at + rng.below(2), format!("{}{token}", rng.one(&[marker, "+", "-", ""]))),
            // In place of a line.
            // One as long as the last line could be it.
            2 if lines[at].len() != marker.len() + token.len() => lines[at] = format!("{marker}{token}"),
            // Before or after what a line holds.
            3 => lines[at].insert_str(0, &format!("{token} ")),
            4 => lines[at].push_str(&format!(" {token}")),
            // Right before the block, as a name or a value.
            5 => lines[0].insert_str(0, &format!("{token}{}", rng.one(&[":", ",", "=", "\"", "."]))),
            _ => {}
        }
        if lines.iter().any(|line| line.contains(&token)) {
            tokens.push(token);
        }
        let text = format!("start\n{}\nend\n", lines.join("\n"));
        for (name, redact) in [
            ("log", &(|text: &str| by_line(&scanner, text, 0)) as &dyn Fn(&str) -> String),
            ("diff", &|text| by_line(&scanner, text, 1)),
            ("list", &|text| as_list(&scanner, text)),
            ("whole", &|text| whole(&scanner, text)),
        ] {
            let marked = name == "diff" && !matches!(marker, "+" | "-" | " ");
            let text = if marked { text.replace('\n', "\n+") } else { text.clone() };
            let out = redact(&text);
            assert_eq!(redact(&out), out, "{round} {name}: redacting twice\n{text}");
            skipped += usize::from(out == text);
            for token in &tokens {
                let line = text.lines().find(|line| line.contains(token.as_str())).expect("a line has it");
                if name == "diff" && !line.starts_with(['+', '-', ' ']) {
                    // No line of a diff: its first letter would be taken for the marker.
                    continue;
                }
                if !whole(&scanner, &line[usize::from(name == "diff")..]).contains(token.as_str()) {
                    read += 1;
                    assert!(!out.contains(token.as_str()), "{round} {name}: {token}\n{text}\n{out}");
                }
            }
        }
    }
    assert!(skipped > 100 && read > 500, "{skipped} {read}");
}

/// A public block as lines: one with a BEGIN line, or an image or certificate with none.
fn public_block(rng: &mut Rng, wrapped: &[String]) -> Vec<String> {
    if rng.below(2) == 0 {
        let label = rng.one(&["CERTIFICATE", "PKCS7", "PUBLIC KEY", "PGP SIGNATURE"]);
        return certificate(rng).iter().map(|line| line.replace("CERTIFICATE", label)).collect();
    }
    let block = &wrapped[rng.below(wrapped.len())];
    let width = rng.one(&[60, 64, 76]);
    let first = if rng.below(3) == 0 {
        18
    } else if rng.below(2) == 0 {
        16 + rng.below(40)
    } else {
        width
    };
    let rest = block.as_bytes()[first..].chunks(width).map(|line| String::from_utf8_lossy(line).into_owned());
    std::iter::once(block[..first].to_owned()).chain(rest).collect()
}

/// Public blocks that each start on the line that the one before ends on, most with a hit on a line, and often on the first.
fn neighbours(rng: &mut Rng, wrapped: &[String]) -> String {
    let mut lines = vec![String::new()];
    for _ in 0..2 + rng.below(3) {
        let between = rng.one(&["", "", "", "", "", "_", ":", "-", "=", "+", "", " ", "\\n", "\\n  ", "\"", ",", " x "]);
        let mut block = public_block(rng, wrapped).into_iter();
        let last = lines.last_mut().expect("never empty");
        last.push_str(between);
        last.push_str(&block.next().expect("a block has lines"));
        lines.extend(block);
    }
    for _ in 0..rng.below(3) {
        let at = if rng.below(2) == 0 { 0 } else { rng.below(lines.len()) };
        let len = 20 + rng.below(90);
        let alphabet = rng.one(&[BASE64, &BASE64[..52], SYMBOLS]);
        let token = rng.text(alphabet, len);
        match rng.below(7) {
            4 => lines[at].insert_str(0, &token),
            5 => lines[at].push_str(&token),
            6 => lines[at].push_str(&format!("{token}_\\n  ")),
            0 => lines[at].insert_str(0, "password=hunter2x "),
            1 => lines[at].push_str(" password=hunter2x"),
            2 => lines[at].push_str(&format!(" {token}")),
            _ => lines[at].insert_str(0, &format!("{token} ")),
        }
    }
    lines.join("\n")
}

/// A hit in one public block makes its lines read, which can make a hit on the line that it shares with the next
/// block or the one before, and so on.
#[test]
fn issue_226_redacting_twice_changes_nothing_for_public_blocks_that_share_a_line() {
    let mut rng = Rng(0x0226_0BAD_5EED_0226);
    let scanner = Scanner::default();
    let wrapped = crate::formats::blob::tests::blocks();
    for round in 0..1000 {
        let text = neighbours(&mut rng, &wrapped);
        for (name, redact) in [
            ("log", &(|text: &str| by_line(&scanner, text, 0)) as &dyn Fn(&str) -> String),
            ("diff", &|text| by_line(&scanner, text, 1)),
            ("list", &|text| as_list(&scanner, text)),
            ("whole", &|text| whole(&scanner, text)),
        ] {
            let text = if name == "diff" { format!("+{}", text.replace('\n', "\n+")) } else { text.clone() };
            let out = redact(&text);
            assert_eq!(redact(&out), out, "{round} {name}: redacting twice\n{text}");
        }
    }
}

/// The text of the issue: the password makes the first block read, so its body is a hit on the line where the
/// second one starts.
#[test]
fn issue_226_a_block_after_one_with_a_password_is_read_at_once() {
    let mut rng = Rng(0x0226_5EED_0BAD_0226);
    let scanner = Scanner::default();
    let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
    for _ in 0..100 {
        let [a, b, c] = [(); 3].map(|()| rng.text(&BASE64[..62], 64));
        for shared in [format!("{a}{end}{begin}{b}"), format!("{a}\\n{end}\\n{begin}\\n{b}")] {
            let text = format!("password=hunter2x {begin}\n{shared}\n{c}{end}\n");
            for redact in [(|scanner, text| by_line(scanner, text, 0)) as fn(&Scanner, &str) -> String, as_list] {
                let out = redact(&scanner, &text);
                assert_eq!(redact(&scanner, &out), out, "{text}");
            }
        }
    }
}

/// Whether an image with no BEGIN line starts a block depends on the text alone, and not on whether the block
/// before it is a whole one.
#[test]
fn issue_226_a_wrapped_image_starts_a_block_whatever_ends_before_it() {
    let all = crate::formats::blob::tests::blocks();
    for block in &all {
        let image = block.as_bytes().chunks(64).map(String::from_utf8_lossy).collect::<Vec<_>>().join("\n");
        for (before, public) in [("-----END PKCS7-----", true), ("k18=-", false), ("k18-", false)] {
            let text = format!("{before}{image}\n");
            let at = before.len();
            assert_eq!(blob::find(text.as_bytes(), 0) == Some(at), public, "{text}");
            assert_eq!(blob::find(text.as_bytes(), at) == Some(at), public, "{text}");
        }
    }
}

/// Each block makes the next one, or the one before, be judged again: still no line is scanned more than a few times.
#[test]
fn issue_226_a_chain_of_blocks_is_judged_in_linear_time() {
    let scanner = Scanner::default();
    let chain = |blocks: usize, last: bool| {
        // The same lines in each, or a random one that is no hit would end the chain.
        let mut rng = Rng(0x0226_0226_0BAD_5EED);
        let [a, b] = [(); 2].map(|()| rng.text(&BASE64[..62], 64));
        let body = format!("-----BEGIN CERTIFICATE-----{a}\n{b}-----END CERTIFICATE-----").repeat(blocks);
        if last { format!("{body} password=hunter2x") } else { format!("password=hunter2x {body}") }
    };
    for last in [false, true] {
        let work = |blocks: usize| {
            let text = chain(blocks, last);
            crate::work::of(|| assert_eq!(scanner.blocks_of(text.as_bytes(), 0), Blocks::default(), "a hit in each block"))
        };
        let (small, large) = (work(100), work(800));
        assert!(large < small * 9, "{small} {large}");
    }
}

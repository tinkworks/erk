//! Private keys whose lines have something around them: an indent (YAML), quotes and `\n` (JSON, a C
//! or JavaScript string), a comment mark, a diff's marker, a time stamp or line number, or blanks in
//! place of the line breaks (an environment variable). [`super::PrivateKeyBlock`] reads the bare form
//! itself and asks [`end`] when that finds no END line.
//!
//! After the BEGIN line a line of the body is: what stands before it, a run of base64 that ends the
//! line, and [`trimmed`] marks. One run at least must be [`FULL`], so prose and code after a header
//! that is only named are no key. What stands before a run holds no letter, or is as long as what
//! stands before BEGIN on its line. Without an END line the block ends with the last such line.

use super::{BEGIN, DASHES, END, KEY_LABEL_LIMIT, find};

/// The least characters of a full line of a body. Every writer breaks lines at 64, 70 or 76, and the
/// one line of an Ed25519 key in PKCS#8 has 64.
const FULL: usize = 40;
/// The most bytes before a line's base64 that are looked at.
const BEFORE: usize = 128;
/// The characters of the checksum line of PGP armor: `=` and four of base64.
const CHECKSUM: usize = 5;
/// How much the length of what stands before two lines may differ when it holds letters: a line number
/// that gets a digit more.
const DRIFT: usize = 2;

/// Where a block ends, and the label of its END line if it has one.
pub(crate) struct End<'a> {
    pub(crate) at: usize,
    pub(crate) label: Option<&'a [u8]>,
}

/// Where the block ends whose header line ends at `body`, if it has a body: its BEGIN is at `begin`, and
/// at most `limit` bytes are read. Linear over all headers of a text: no walk passes a `-----BEGIN `.
pub(crate) fn end(input: &[u8], begin: usize, body: usize, limit: usize) -> Option<End<'_>> {
    let stop = body.saturating_add(limit).min(input.len());
    let blanks = is_flat(input.get(body..stop)?);
    let mut at = if blanks { body } else { after_header(input, body, stop)? };
    let own = before_header(input, begin);
    // The end of the last line of the body, and what stood before it.
    let mut last: Option<(usize, usize)> = None;
    let mut short = false;
    let mut marker = None;
    while at < stop {
        let (line_end, next) = match line(input, at, stop, blanks) {
            Line::Text { end, next } => (end, next),
            Line::Footer(footer) => {
                let glued = trailing_base64(input.get(at..footer)?) >= FULL;
                let label = footer.saturating_add(END.len());
                let after = input.get(label..)?;
                let close = find(after.get(..after.len().min(KEY_LABEL_LIMIT.saturating_add(DASHES.len())))?, DASHES);
                if let Some(close) = close
                    && (glued || last.is_some())
                {
                    let at = label.saturating_add(close).saturating_add(DASHES.len());
                    return Some(End { at, label: after.get(..close) });
                }
                break;
            }
            Line::Header => break,
        };
        let text = trimmed(input.get(at..line_end)?);
        let run = trailing_base64(text);
        let before = text.len().saturating_sub(run);
        let start = std::mem::replace(&mut at, next);
        if text.is_empty() || (last.is_none() && run < FULL && find(text, b": ").is_some()) {
            // A blank line, one with marks only, or `Proc-Type: 4,ENCRYPTED` above the body.
            continue;
        }
        if short && is_checksum(text.get(before..)?) {
            // The checksum of PGP armor.
            continue;
        }
        // In a diff the new body follows the old one, between the same BEGIN and END lines.
        let changed = std::mem::replace(&mut marker, text.first().copied().filter(|b| b"+-".contains(b))) != marker;
        if changed && run >= FULL {
            short = false;
        }
        if run == 0 || short || !stands_before(text.get(..before)?, own) {
            // The string the key is in may end before its line does: `...", "b": 1`.
            let string = text.iter().position(|b| b"\"'`".contains(b)).and_then(|quote| text.get(..quote));
            if !short
                && let Some(string) = string
                && let run = trailing_base64(string)
                && run == string.len()
                && (run >= FULL || (run > 0 && last.is_some_and(|(_, before)| before == 0)))
            {
                last = Some((start.saturating_add(run), 0));
            }
            break;
        }
        let text_end = start.saturating_add(text.len());
        if run >= FULL {
            last = Some((text_end, before));
        } else {
            // Only the last line of a body is short. Without an END line it has to look like the others.
            let (_, same) = last?;
            short = true;
            if same == before && !blanks {
                last = Some((text_end, before));
            }
        }
    }
    last.map(|(at, _)| End { at, label: None })
}

/// Whether `block`, a block of `input` from its BEGIN to its END line, is one on each side of a diff that
/// shows it: a line with a marker is on one side only, so either both ends have none, or every line has
/// the same. Else a line between may belong to something else, on the side where the block has no
/// BEGIN or END. Text that is no diff has no such markers and passes, but for a list in YAML or Markdown.
pub(crate) fn is_on_each_side(input: &[u8], block: &std::ops::Range<usize>) -> bool {
    let text = input.get(block.clone()).unwrap_or_default();
    // A block on one line, as in a JSON string, is on the side of that line.
    let Some(last) = text.iter().rposition(|&b| b == b'\n') else { return true };
    let marker = |line: &[u8]| {
        // `-----END` with no marker, not `------END`.
        let bare = line.starts_with(DASHES) && line.get(DASHES.len()) != Some(&b'-');
        line.first().copied().filter(|b| b"+-".contains(b) && !bare)
    };
    let from = block.start.saturating_sub(BEFORE);
    let before = input.get(from..block.start).unwrap_or_default();
    let first = match before.iter().rposition(|&b| b == b'\n') {
        Some(at) => marker(input.get(from.saturating_add(at).saturating_add(1)..block.end).unwrap_or_default()),
        None if from == 0 => marker(input),
        // The line is longer than any that a marker and an indent start.
        None => return false,
    };
    let footer = marker(text.get(last.saturating_add(1)..).unwrap_or_default());
    if first.is_none() && footer.is_none() {
        return true;
    }
    first.is_some() && text.split(|&b| b == b'\n').skip(1).all(|line| line.first().copied() == first)
}

/// Whether the lines of `block`, a block of `input` with its END line, are those of one body: base64 and
/// not `NAME=` and a value, all of one width but for the last, and complete. In a diff each side has its own body. Text
/// after the base64 already ends the walk of [`end`].
pub(crate) fn is_one_body(input: &[u8], block: &std::ops::Range<usize>) -> bool {
    let bytes = input.get(block.clone()).unwrap_or_default();
    let diff = first_of_line(input, block.start).is_some_and(|b| b" +-".contains(&b));
    let own = names_before_header(input, block.start);
    let (mut old, mut new) = (Body::default(), Body::default());
    let mut at = 0;
    while at < bytes.len() {
        let (end, next) = line_of(bytes, at);
        let mut text = bytes.get(at..end).unwrap_or_default();
        let starts = at.checked_sub(1).and_then(|before| bytes.get(before)) == Some(&b'\n');
        let marker = text.first().copied().filter(|_| diff && starts);
        if marker.is_some() {
            text = text.get(1..).unwrap_or_default();
        }
        let text = trimmed(text);
        let text = text.get(..end_line_at(text, next >= bytes.len())).unwrap_or_default();
        let (before, run) = text.split_at(text.len().saturating_sub(trailing_base64(text)));
        let header = is_armor_header(before, &own);
        if (marker != Some(b'+') && !old.takes(run, header)) || (marker != Some(b'-') && !new.takes(run, header)) {
            return false;
        }
        at = next;
    }
    // Four characters hold three bytes, and `=` fills the last four.
    old.characters.is_multiple_of(4) && new.characters.is_multiple_of(4)
}

/// The lines of a body so far.
#[derive(Default)]
struct Body {
    /// The characters of a full line.
    width: Option<usize>,
    /// Whether a shorter line ended it.
    ended: bool,
    /// The characters of all lines.
    characters: usize,
}

impl Body {
    /// Whether a line with `run` at its end may come next. A `header` may only stand above the body.
    fn takes(&mut self, run: &[u8], header: bool) -> bool {
        if header {
            return self.width.is_none();
        }
        if run.is_empty() || is_checksum(run) || (self.width.is_none() && run.len() < FULL) {
            // An empty line, the checksum or a short line above the body.
            return true;
        }
        let digits = run.strip_suffix(b"==").or_else(|| run.strip_suffix(b"=")).unwrap_or(run);
        let len = characters(run);
        let width = *self.width.get_or_insert(len);
        if self.ended || len > width || digits.contains(&b'=') {
            return false;
        }
        self.ended = len < width;
        self.characters = self.characters.saturating_add(len);
        true
    }
}

/// The first byte of the line that `at` is on, if that is near and before `at`.
fn first_of_line(input: &[u8], at: usize) -> Option<u8> {
    let from = at.saturating_sub(BEFORE);
    let before = input.get(from..at)?;
    match before.iter().rposition(|&b| b == b'\n') {
        Some(newline) => before.get(newline.saturating_add(1)).copied(),
        None => before.first().copied().filter(|_| from == 0),
    }
}

/// How many characters of base64 `run` holds, with `\/` and `\u002b` as one.
fn characters(run: &[u8]) -> usize {
    let escapes = run.split(|&b| b == b'\\').count().saturating_sub(1);
    let long = run.windows(2).filter(|two| two == b"\\u").count();
    run.len().saturating_sub(escapes).saturating_sub(long.saturating_mul(4))
}

/// The BEGIN line, the base64 of each line and the END line of `block`, a public block of `input`. What
/// else is on a line, such as a time stamp or an armor header, may hold a secret.
pub(crate) fn public_parts(input: &[u8], block: std::ops::Range<usize>) -> Vec<std::ops::Range<usize>> {
    let bytes = input.get(block.clone()).unwrap_or_default();
    let own = names_before_header(input, block.start);
    let mut parts = Vec::new();
    let (mut at, mut body) = (0, false);
    while at < bytes.len() {
        let (end, next) = line_of(bytes, at);
        let text = trimmed(bytes.get(at..end).unwrap_or_default());
        let dashes = if at == 0 { 0 } else { end_line_at(text, next >= bytes.len()) };
        let line = text.get(..dashes).unwrap_or_default();
        let run = trailing_base64(line);
        // The value of a header is read, however much it looks like a line of the body.
        let run = if is_armor_header(line.get(..line.len().saturating_sub(run)).unwrap_or_default(), &own) { 0 } else { run };
        // Before the first full line there are only headers.
        body |= run >= FULL;
        let from = line.len().saturating_sub(if body { run } else { 0 });
        if from < text.len() && (body || dashes < text.len()) {
            let start = block.start.saturating_add(at);
            parts.push(start.saturating_add(from)..start.saturating_add(text.len()));
        }
        at = next;
    }
    parts
}

/// Where the END line starts in `text`, a line of a block, or else its length. Only the `last` line of a block
/// holds it: dashes in a header or in what a log writes before a line are read like the rest of it.
fn end_line_at(text: &[u8], last: bool) -> usize {
    let at = if last { text.windows(END.len()).rposition(|part| part == END) } else { None };
    at.unwrap_or(text.len())
}

/// Whether a line with `before` before its base64 is a header of the armor, `Name: value`, and not a line of the
/// body. A log may write a name before every line (`host app[12]: `): `own` are the ones before BEGIN.
fn is_armor_header(before: &[u8], own: &Names) -> bool {
    let names = names(before);
    names.count > 0 && names != *own
}

/// The names with a `: ` after them that stand before something on a line.
#[derive(Default, PartialEq, Eq)]
struct Names {
    /// How many there are: a header after a log's own name has one more, whatever its letters.
    count: usize,
    /// The letters of the last one, maybe none. Its digits may count the lines, and a diff's marker may stand
    /// before it.
    last: Vec<u8>,
}

/// The [`Names`] in `before`.
fn names(before: &[u8]) -> Names {
    let is_end = |two: &[u8]| two == b": ";
    let Some(colon) = before.windows(2).rposition(is_end) else { return Names::default() };
    let name = before.get(..colon).unwrap_or_default().rsplit(|&b| b == b' ' || b == b'\t').next().unwrap_or_default();
    Names {
        count: before.windows(2).filter(|two| is_end(two)).count(),
        last: name.iter().copied().filter(u8::is_ascii_alphabetic).collect(),
    }
}

/// The [`Names`] that stand before the BEGIN at `begin` on its line.
fn names_before_header(input: &[u8], begin: usize) -> Names {
    let Some(own) = before_header(input, begin) else { return Names::default() };
    let before = input.get(begin.saturating_sub(own)..begin).unwrap_or_default();
    // A line break may be an escaped one.
    let start = (0..before.len()).rev().find_map(|at| line_break(before, at).map(|len| at.saturating_add(len))).unwrap_or(0);
    names(before.get(start..).unwrap_or_default())
}

/// Whether `run` is the checksum line of PGP armor, after the marker of an added line if it is one.
fn is_checksum(run: &[u8]) -> bool {
    let run = run.strip_prefix(b"+").unwrap_or(run);
    run.len() == CHECKSUM && run.first() == Some(&b'=')
}

/// Where the line of `block` that starts at `at` ends and the next one starts, whatever is on it.
fn line_of(block: &[u8], at: usize) -> (usize, usize) {
    let mut end = at;
    while end < block.len() {
        if let Some(len) = line_break(block, end) {
            return (end, end.saturating_add(len));
        }
        end = end.saturating_add(1);
    }
    (end, end)
}

/// The part of each line of `block`, a range of `input`, that belongs to the key: without the blanks and
/// marks around it, and from the first full run of base64 when it has one.
pub(crate) fn parts(input: &[u8], block: std::ops::Range<usize>) -> impl Iterator<Item = std::ops::Range<usize>> {
    let mut next = block.start;
    input.get(block).unwrap_or_default().split_inclusive(|&b| b == b'\n').filter_map(move |line| {
        let start = next;
        next = start.saturating_add(line.len());
        let text = trimmed(line.trim_ascii_end());
        let mut run = 0usize;
        let full = text.iter().enumerate().position(|(i, &b)| {
            // With `/` as `\/` and `+` as `\u002b`, as [`trailing_base64`] reads them.
            let escape = b == b'\\' && matches!(text.get(i.saturating_add(1)), Some(b'/' | b'u'));
            run = if is_base64(b) || escape { run.saturating_add(1) } else { 0 };
            run == FULL
        });
        let full = full.map(|at| at.saturating_add(1).saturating_sub(FULL));
        let from = match (find(text, BEGIN), find(text, END), full) {
            (Some(at), ..) | (None, None, Some(at)) => at,
            (None, Some(footer), full) => full.unwrap_or(footer).min(before_footer(text, footer)),
            (None, None, None) => text.iter().take_while(|b| b.is_ascii_whitespace()).count(),
        };
        (from < text.len()).then(|| start.saturating_add(from)..start.saturating_add(text.len()))
    })
}

/// Where the key starts on a line of code that holds the `-----END ` at `footer`: before it when an
/// escaped line break or base64 stands right there, so the end of the body is on the line too.
fn before_footer(text: &[u8], footer: usize) -> usize {
    let start = text.iter().take_while(|&&b| is_mark(b) || b == b'+' || b == b'-').count();
    let body = text.get(start..footer).unwrap_or_default();
    let broken = body.iter().rposition(|&b| b == b'\\').is_some_and(|at| line_break(body, at) == Some(body.len().saturating_sub(at)));
    if broken || body.last().is_some_and(|&b| is_base64(b)) { start } else { footer }
}

/// Whether the body follows its header on the same line, after blanks or nothing.
fn is_flat(rest: &[u8]) -> bool {
    let blanks = rest.iter().take_while(|&&b| b == b' ').count();
    rest.get(blanks..).is_some_and(|rest| rest.iter().take(FULL).take_while(|&&b| is_base64(b)).count() >= FULL)
}

/// Where the line after the header's starts, if only marks end the header's.
fn after_header(input: &[u8], mut at: usize, stop: usize) -> Option<usize> {
    while at < stop {
        if let Some(len) = line_break(input, at) {
            return Some(at.saturating_add(len));
        }
        let &byte = input.get(at)?;
        if !is_mark(byte) && byte != b'+' {
            return None;
        }
        at = at.saturating_add(1);
    }
    None
}

/// How many bytes stand before the header at `begin` on its line, if at most [`BEFORE`].
fn before_header(input: &[u8], begin: usize) -> Option<usize> {
    let from = begin.saturating_sub(BEFORE.saturating_add(1));
    let bytes = input.get(from..begin)?;
    match bytes.iter().rposition(|&b| b == b'\n' || b == b'\r') {
        Some(at) => Some(bytes.len().saturating_sub(at.saturating_add(1))),
        None => (from == 0).then_some(bytes.len()),
    }
}

/// Whether `before` may stand before a line of the body, `own` bytes standing before the header.
fn stands_before(before: &[u8], own: Option<usize>) -> bool {
    before.len() <= BEFORE && (!before.iter().any(u8::is_ascii_alphabetic) || own.is_some_and(|own| own.abs_diff(before.len()) <= DRIFT))
}

enum Line {
    /// Text up to `end`, and where the next line starts.
    Text { end: usize, next: usize },
    /// An `-----END ` is on the line, here.
    Footer(usize),
    /// Another `-----BEGIN ` is on the line.
    Header,
}

/// The line that starts at `at`; a blank ends one too when `blanks`.
fn line(input: &[u8], at: usize, stop: usize, blanks: bool) -> Line {
    let mut end = at;
    while end < stop {
        let len = if blanks && input.get(end) == Some(&b' ') { Some(1) } else { line_break(input, end) };
        if let Some(len) = len {
            return Line::Text { end, next: end.saturating_add(len) };
        }
        let rest = input.get(end..).unwrap_or_default();
        if rest.starts_with(END) {
            return Line::Footer(end);
        }
        if rest.starts_with(BEGIN) {
            return Line::Header;
        }
        end = end.saturating_add(1);
    }
    Line::Text { end: stop, next: stop }
}

/// The length of the line break at `at`: a real one, or `\n` or `\r` escaped, however often.
fn line_break(input: &[u8], at: usize) -> Option<usize> {
    match input.get(at)? {
        b'\n' | b'\r' => Some(1),
        b'\\' => {
            // Text escaped more often than this holds twice as many each time.
            let slashes = input.get(at..)?.iter().take(BEFORE).take_while(|&&b| b == b'\\').count();
            matches!(input.get(at.saturating_add(slashes))?, b'n' | b'r').then(|| slashes.saturating_add(1))
        }
        _ => None,
    }
}

/// A byte that may stand after a line's base64: a blank, a quote, or what ends a string in code or a
/// cell of a table.
fn is_mark(b: u8) -> bool {
    b" \t\"'`,;\\)|".contains(&b)
}

/// `line` without the marks at its end, and without a `+` that joins strings.
fn trimmed(line: &[u8]) -> &[u8] {
    let mut rest = line;
    while let Some((&last, before)) = rest.split_last() {
        let joins = last == b'+' && before.last().is_none_or(|&b| is_mark(b));
        if !is_mark(last) && !joins {
            break;
        }
        rest = before;
    }
    rest
}

/// How many bytes of base64 end `line`, with `/` as `\/` and a character as `\u002b` too, as some
/// writers of JSON have them.
fn trailing_base64(line: &[u8]) -> usize {
    let mut after = 0;
    line.iter()
        .rev()
        .take_while(|&&b| {
            let ok = is_base64(b) || (b == b'\\' && matches!(after, b'/' | b'u'));
            after = b;
            ok
        })
        .count()
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

#[cfg(test)]
mod tests {
    use crate::{Blocks, Scanner};

    /// The lines of a made-up P-256 key in PKCS#8. The first is mostly the same in every such key, so the
    /// entropy detector alone lets it pass, though its end is a part of the secret number.
    fn key(seed: u64) -> Vec<String> {
        let mut state = seed;
        let mut random = |len: usize| -> String {
            (0..len)
                .map(|_| {
                    state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                    char::from(alphabet[usize::try_from(state >> 58).expect("six bits")])
                })
                .collect()
        };
        vec![
            "-----BEGIN PRIVATE KEY-----".to_owned(),
            format!("MIG{}{}", "HAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg", random(16)),
            random(64),
            random(56),
            "-----END PRIVATE KEY-----".to_owned(),
        ]
    }

    fn scan(text: &str) -> (String, Vec<&'static str>) {
        let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
        let kinds = scan.report.findings().iter().map(|finding| finding.kind().name()).collect();
        (crate::report::without_digests(&scan.redacted), kinds)
    }

    fn each(lines: &[String], line: impl Fn(&str) -> String) -> String {
        lines.iter().map(|text| line(text)).collect()
    }

    /// Each layout of a key, and what is left of it once its block is redacted.
    fn layouts(k: &[String]) -> Vec<(&'static str, String, &'static str)> {
        vec![
            ("indented", format!("tls: |\n{}", each(k, |l| format!("    {l}\n"))), "tls: |\n    [ERK:private-key-block]\n"),
            ("blanks after", each(k, |l| format!("{l}  \r\n")), "[ERK:private-key-block]  \r\n"),
            ("JSON", format!("{{\"k\":\"{}\"}}", each(k, |l| format!("{l}\\n"))), "{\"k\":\"[ERK:private-key-block]\\n\"}"),
            ("JSON in JSON", format!("\\\"{}\\\"", each(k, |l| format!("{l}\\\\n"))), "\\\"[ERK:private-key-block]\\\\n\\\""),
            ("C string", each(k, |l| format!("  \"{l}\\n\"\n")), "  \"[ERK:private-key-block]\\n\"\n"),
            ("joined strings", format!("'{}'", k.join("\\n' +\n  '")), "'[ERK:private-key-block]'"),
            ("comment", each(k, |l| format!("# {l}\n")), "# [ERK:private-key-block]\n"),
            ("quote", each(k, |l| format!("> {l}\n")), "> [ERK:private-key-block]\n"),
            ("time stamps", each(k, |l| format!("2026-12-26T10:00:00Z INFO {l}\n")), "2026-12-26T10:00:00Z INFO [ERK:private-key-block]\n"),
            ("line numbers", (8..).zip(k).map(|(n, l)| format!("k.pem:{n}:{l}\n")).collect(), "k.pem:8:[ERK:private-key-block]\n"),
            ("context of a diff", each(k, |l| format!(" {l}\n")), " [ERK:private-key-block]\n"),
            ("blanks for breaks", format!("K=\"{}\"\n", k.join(" ")), "K=\"[ERK:private-key-block]\"\n"),
            ("no breaks", format!("K=\"{}\"\n", k.concat()), "K=\"[ERK:private-key-block]\"\n"),
        ]
    }

    #[test]
    fn a_key_is_redacted_whole_whatever_stands_around_its_lines() {
        for seed in 1..=20 {
            for (name, text, expected) in layouts(&key(seed)) {
                assert_eq!(scan(&text), (expected.to_owned(), vec!["private-key-block"]), "{name}");
            }
        }
    }

    #[test]
    fn a_slash_or_a_character_escaped_in_json_does_not_end_a_line() {
        let k = key(3);
        for (plain, escaped) in [("/", "\\/"), ("+", "\\u002b")] {
            let text = format!("\"{}\"", each(&k, |l| format!("{}\\n", l.replace(plain, escaped))));
            assert_eq!(scan(&text).0, "\"[ERK:private-key-block]\\n\"", "{escaped}");
            // One string for each line: the start of each is in its line's range too.
            let list = each(&k, |l| format!("    \"{}\",\n", l.replace(plain, escaped)));
            for (range, line) in Scanner::default().blocks_of(list.as_bytes(), 0).keys.into_iter().zip(&k) {
                let found = list[range].trim_start_matches([' ', '"']);
                assert_eq!(found, line.replace(plain, escaped), "{escaped}");
            }
        }
    }

    #[test]
    fn a_key_without_its_end_line_is_redacted_to_its_last_line() {
        let k = key(4);
        let cut = &k[..4];
        for (name, text, expected) in [
            ("indented", format!("{}other: value\n", each(cut, |l| format!("  {l}\n"))), "  [ERK:private-key-block]\nother: value\n"),
            ("prose", format!("{}see the docs\n", each(cut, |l| format!("> {l}\n"))), "> [ERK:private-key-block]\nsee the docs\n"),
            ("JSON", format!("\"{}\", \"b\": 1", cut.join("\\n")), "\"[ERK:private-key-block]\", \"b\": 1"),
        ] {
            assert_eq!(scan(&text).0, expected, "{name}");
        }
    }

    #[test]
    fn headers_above_the_body_belong_to_the_block() {
        let mut k = key(5);
        k.splice(1..1, ["Proc-Type: 4,ENCRYPTED".to_owned(), "DEK-Info: AES-128-CBC,00".to_owned(), String::new()]);
        assert_eq!(scan(&each(&k, |l| format!("  {l}\n"))).0, "  [ERK:private-key-block]\n");
    }

    #[test]
    fn a_header_that_is_only_named_is_no_key() {
        let digest = "0123456789abcdef".repeat(4);
        for text in [
            "const A: &str = \"-----BEGIN PRIVATE KEY-----\";\nconst B: &str = \"-----END PRIVATE KEY-----\";\n".to_owned(),
            format!("let a = \"-----BEGIN PRIVATE KEY-----\";\nlet the_digest_of_it = \"{digest}\";\n"),
            "  -----BEGIN PRIVATE KEY-----\n  your key here\n  -----END PRIVATE KEY-----\n".to_owned(),
            "# -----BEGIN PRIVATE KEY-----\n# ...\n# -----END PRIVATE KEY-----\n".to_owned(),
            "`-----BEGIN PRIVATE KEY-----` and `-----END PRIVATE KEY-----` stand around it\n".to_owned(),
        ] {
            assert_eq!(scan(&text), (text.clone(), vec![]));
            assert!(Scanner::default().blocks_of(text.as_bytes(), 0).keys.is_empty(), "{text}");
        }
    }

    #[test]
    fn a_public_block_after_a_header_is_not_taken_in() {
        let body = key(6)[2].clone();
        let text = format!("  -----BEGIN PRIVATE KEY-----\n  -----BEGIN CERTIFICATE-----\n  {body}\n  -----END CERTIFICATE-----\n");
        assert_eq!(scan(&text), (text.clone(), vec![]));
    }

    /// What `private_key_lines` gives covers every line of a key and nothing before or after its block.
    #[test]
    fn the_lines_of_a_key_are_found_one_by_one() {
        let k = key(7);
        let text = format!("first line\n{}last line\n", each(&k, |l| format!("+  {l}\n")));
        let lines: Vec<&str> = Scanner::default().blocks_of(text.as_bytes(), 0).keys.into_iter().map(|range| &text[range]).collect();
        assert_eq!(lines, k);
    }

    /// A key replaced by another: the old body and the new one stand between the same two lines, and the
    /// last line of each is short, as in most keys.
    #[test]
    fn both_bodies_of_a_replaced_key_are_redacted() {
        for short in [4, 24, 36, 56] {
            let [old, new] = [key(9), key(10)].map(|mut k| {
                k[3].truncate(short);
                k
            });
            for indent in ["", "  ", "\t"] {
                let mut lines = vec![format!(" {indent}{}", old[0])];
                lines.extend(old[1..4].iter().map(|line| format!("-{indent}{line}")));
                lines.extend(new[1..4].iter().map(|line| format!("+{indent}{line}")));
                lines.push(format!(" {indent}{}", old[4]));
                let text = lines.join("\n");
                assert_eq!(scan(&text), (format!(" {indent}[ERK:private-key-block]"), vec!["private-key-block"]), "{short} {indent:?}");
                let found = Scanner::default().blocks_of(text.as_bytes(), 0).keys;
                assert_eq!(found.len(), lines.len(), "{short} {indent:?}");
                for (range, line) in found.into_iter().zip(&lines) {
                    let rest = text[range].trim_start_matches(['+', '-', ' ', '\t']);
                    assert_eq!(rest, line.trim_start_matches(['+', '-', ' ', '\t']), "{short} {indent:?}");
                }
            }
        }
    }

    /// Several lines of a key in one line of code: no part of the body is outside the ranges.
    #[test]
    fn a_line_of_code_with_several_lines_of_a_key_is_covered_from_the_first() {
        for short in [4, 24, 56] {
            let mut k = key(11);
            k[3].truncate(short);
            for text in [
                format!("\"{}\\n\" +\n  \"{}\\n\"\n", k[0], k[1..].join("\\n")),
                format!("\"{}\\n{}\\n{}\\n\" +\n  \"{}\\n{}\\n\"\n", k[0], k[1], k[2], k[3], k[4]),
                format!("k = \"{}\\n{}\\n\" \\\n    \"{}\\n{}{}\"\n", k[0], k[1], k[2], k[3], k[4]),
            ] {
                let mut left = text.clone().into_bytes();
                for range in Scanner::default().blocks_of(text.as_bytes(), 0).keys {
                    left[range].fill(b'*');
                }
                let left = String::from_utf8(left).expect("UTF-8");
                assert!(k.iter().all(|line| !left.contains(line.as_str())), "{left}");
            }
        }
    }

    #[test]
    fn the_lines_of_a_key_in_a_list_are_found_item_by_item() {
        let k = key(8);
        let marked: Vec<String> = k.iter().map(|line| format!("+{line}")).collect();
        let list: Vec<Option<&str>> = std::iter::once(Some(" key: |")).chain(marked.iter().map(|line| Some(line.as_str()))).collect();
        let found = Scanner::default().blocks_of_list(&list, crate::Field::NONE);
        assert_eq!(found[0], Blocks::default());
        for (line, blocks) in marked.iter().zip(&found[1..]) {
            assert_eq!(blocks.keys.iter().map(|range| line[range.clone()].trim_start_matches('+')).collect::<Vec<_>>(), [&line[1..]]);
        }
        // An item that is no text ends the block, and a list with no header is not read at all.
        let cut = [list[1], None, list[2]];
        assert_eq!(Scanner::default().blocks_of_list(&cut, crate::Field::NONE), vec![Blocks::default(); 3]);
        assert_eq!(Scanner::default().blocks_of_list(&list[2..4], crate::Field::NONE), Vec::<Blocks>::new());
    }

    #[test]
    fn a_scan_with_keys_redacts_them_and_checks_them() {
        let keys = |keys: &[std::ops::Range<usize>]| Blocks { keys: keys.to_vec(), ..Blocks::default() };
        let scanner = Scanner::default();
        let scan = scanner.scan_part(crate::Field::NONE, b"  AAAA x", &keys(std::slice::from_ref(&(2..6)))).expect("scans");
        assert_eq!(crate::report::without_digests(&scan.redacted), "  [ERK:private-key-block] x");
        assert_eq!(scan.report.findings().len(), 1);
        for bad in [2..2, 2..9] {
            assert!(matches!(scanner.scan_part(crate::Field::NONE, b"  AAAA x", &keys(&[bad])), Err(crate::ScanError::InvalidHit { .. })));
        }
        let one = Scanner::default().with_limits(crate::Limits { max_hits: 1, ..crate::Limits::default() });
        assert!(matches!(
            one.scan_part(crate::Field::NONE, b"  AAAA x", &keys(&[2..3, 4..5])),
            Err(crate::ScanError::TooManyHits { limit: 1 })
        ));
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic walk takes minutes here, a linear one milliseconds")]
    fn many_headers_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        let body = "A".repeat(64);
        for piece in
            ["-----BEGIN PRIVATE KEY-----\"", "-----BEGIN PRIVATE KEY-----\n ", &format!("-----BEGIN PRIVATE KEY-----\n {body}\n ")]
        {
            let text = piece.repeat((1 << 20) / piece.len());
            let _ = Scanner::default().blocks_of(text.as_bytes(), 0).keys;
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }
}

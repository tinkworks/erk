//! Base64 of an image or a certificate that is wrapped into lines, as in an SVG, a mail or a diff.
//!
//! Its first line starts like one, but the lines after it look like secrets one by one. A block is only
//! taken when it is whole: a PNG, a JPEG and a certificate each say where they end, and the base64 has to
//! end right there, with no other line of base64 after it. So a block that was cut off hides nothing after
//! it. All its lines but the first and the last are equally wide, so one put between them is seen, unless it
//! is as wide: a JPEG's data can be any bytes.

use super::key_lines::{is_base64, is_mark, line_break, trailing_base64};

/// How many bytes [`find`] tests at once.
const PIECE: usize = 64;
/// The shortest line of a block but for its last. So no walk goes over the start of another, as
/// [`goes_on`] rejects a start after a line of this length.
const MIN_LINE: usize = 16;
/// The longest run of marks, indents and line breaks between two lines.
const MAX_GAP: usize = 128;
/// How far back the marker of the first line of a diff is looked for.
const BEFORE: usize = 128;

/// Where the first block of `text` at or after `from` may start: at base64 that starts like one. What stands
/// before `from` counts too, so the answer for a place does not depend on where the search starts.
pub(crate) fn find(text: &[u8], from: usize) -> Option<usize> {
    // The first two characters of each format, tested for a whole piece at once.
    // Zero for such a pair. No branch, so many are tested at once.
    let pair = |(&a, &b): (&u8, &u8)| ((a ^ b'i') | (b ^ b'V')).min((a ^ b'/') | (b ^ b'9')).min((a ^ b'M') | (b ^ b'I'));
    let mut at = from;
    while let Some(rest) = text.get(at..).filter(|rest| rest.len() > 1) {
        let piece = rest.get(..PIECE).unwrap_or(rest);
        let pairs = || piece.iter().zip(rest.get(1..).unwrap_or_default());
        if pairs().fold(1, |least, two| pair(two).min(least)) == 0 {
            let starts = |i: &usize| starts(text, at.saturating_add(*i));
            if let Some(i) = pairs().enumerate().filter(|&(_, two)| pair(two) == 0).map(|(i, _)| i).find(starts) {
                return Some(at.saturating_add(i));
            }
        }
        at = at.saturating_add(PIECE);
    }
    None
}

/// Whether the base64 at `at` starts like a block, and nothing before it on its line belongs to it but the
/// marker of a diff. The dashes of an END line may stand right before it.
fn starts(input: &[u8], at: usize) -> bool {
    let alone = match at.checked_sub(1).and_then(|before| input.get(before)) {
        None => true,
        Some(b'+' | b'-') => {
            at < 2 || input.get(at.saturating_sub(2)) == Some(&b'\n') || input.get(..at).is_some_and(|before| before.ends_with(b"-----"))
        }
        Some(&b) => !is_base64(b),
    };
    alone && input.get(at..).is_some_and(|text| Format::of(text).is_some())
}

/// Where the block ends whose base64 starts at `at`, if it is a whole one of at most `limit` bytes.
///
/// Linear in what it reads, which is at most `limit` bytes.
pub(crate) fn end(input: &[u8], at: usize, limit: usize) -> Option<usize> {
    let mut format = Format::of(input.get(at..)?)?;
    if goes_on(input, at) {
        return None;
    }
    let marker = marker(input, at);
    let input = input.get(..at.saturating_add(limit).min(input.len()))?;
    let (mut group, mut bits, mut chars) = (0u32, 0u32, 0usize);
    let mut widths = Widths::default();
    let mut pos = at;
    loop {
        let Some(value) = input.get(pos).copied().and_then(value) else {
            if input.get(pos..)?.starts_with(b"\\/") {
                pos = pos.saturating_add(1);
                continue;
            }
            if !widths.breaks(chars) {
                return None;
            }
            pos = next_line(input, pos, marker)?;
            continue;
        };
        pos = pos.saturating_add(1);
        chars = chars.wrapping_add(1);
        group = (group << 6) | value;
        bits = bits.saturating_add(6);
        if bits < 8 {
            continue;
        }
        bits = bits.saturating_sub(8);
        let byte = u8::try_from((group >> bits) & 0xff).ok()?;
        group &= (1u32 << bits).saturating_sub(1);
        match format.read(byte)? {
            Next::More => {}
            Next::End => break,
        }
    }
    if !widths.ends(chars) {
        return None;
    }
    // The base64 ends with the last byte: the rest of its group is empty.
    let padding = chars.wrapping_neg() % 4;
    let padded = input.get(pos..)?.iter().take(padding).take_while(|&&b| b == b'=').count();
    let end = pos.saturating_add(padded);
    // More base64 after it, on the line or the next one, may be the real end, and this something else in its place.
    let after = input.get(end..)?;
    let blanks = after.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    let after = after.get(blanks..)?;
    let open = after.first().is_some_and(|&b| is_base64(b)) && !after.starts_with(b"+ ");
    let open = open || next_line(input, end, marker).is_some_and(|next| is_line_of_none(input.get(next..).unwrap_or_default()));
    (group == 0 && (padded == padding || padded == 0) && !open).then_some(end)
}

/// Whether `text` starts with a line of base64 that is not the first of another block.
fn is_line_of_none(text: &[u8]) -> bool {
    text.iter().take(MIN_LINE).take_while(|&&b| is_base64(b)).count() == MIN_LINE && Format::of(text).is_none()
}

/// How wide the lines of a block are, in characters of base64. The first may be shorter than the others, as in
/// a URI that is wrapped as a whole, and so may the last.
#[derive(Default)]
struct Widths {
    /// The characters before this line.
    before: usize,
    first: Option<usize>,
    others: Option<usize>,
}

impl Widths {
    /// Whether a line may break after `chars` characters of the block.
    fn breaks(&mut self, chars: usize) -> bool {
        let width = chars.saturating_sub(self.before);
        self.before = chars;
        let Some(first) = self.first else {
            self.first = Some(width);
            return width >= MIN_LINE;
        };
        width >= MIN_LINE && width >= first && *self.others.get_or_insert(width) == width
    }

    /// Whether the block may end after `chars` characters.
    fn ends(&self, chars: usize) -> bool {
        self.others.or(self.first).is_none_or(|width| chars.saturating_sub(self.before) <= width)
    }
}

/// Whether the line before the one that starts at `at` ends with base64, so `at` is inside a block. It has to
/// go back over all that [`next_line`] goes on over: else each line of a block starts a walk of its own.
fn goes_on(input: &[u8], at: usize) -> bool {
    let from = at.saturating_sub(MAX_GAP.saturating_add(MIN_LINE));
    let mut before = input.get(from..at).unwrap_or_default();
    let mut newlines = 0usize;
    let mut broken = false;
    while let Some((&last, rest)) = before.split_last() {
        let escaped = matches!(last, b'n' | b'r') && rest.last() == Some(&b'\\');
        let entity = before.len().checked_sub(5).filter(|&at| last == b';' && entity(before, at).is_some());
        if last == b'\n' {
            newlines = newlines.saturating_add(1);
            if newlines > 1 {
                return false;
            }
        }
        // The marker of a diff's line, or a `+` that joins two strings.
        let marker = matches!(last, b'+' | b'-') && (!broken || rest.last() == Some(&b'\n'));
        let after = input.get(from.saturating_add(before.len()));
        let joins =
            last == b'+' && rest.last().is_some_and(|&b| is_mark(b)) && after.is_some_and(|&b| is_mark(b) || b == b'\n' || b == b'\r');
        broken |= escaped || entity.is_some() || matches!(last, b'\n' | b'\r');
        before = match entity {
            Some(at) => before.get(..at).unwrap_or_default(),
            None if escaped => rest.get(..rest.len().saturating_sub(1)).unwrap_or_default(),
            None if is_mark(last) || matches!(last, b'\n' | b'\r') || marker || joins => rest,
            None => break,
        };
    }
    broken && trailing_base64(before) >= MIN_LINE
}

/// The marker of the diff's line that `at` is on, if it is one.
fn marker(input: &[u8], at: usize) -> Option<u8> {
    let from = at.saturating_sub(BEFORE);
    let before = input.get(from..at)?;
    let line = match before.iter().rposition(|&b| b == b'\n') {
        Some(newline) => from.saturating_add(newline).saturating_add(1),
        None if from == 0 => 0,
        None => return None,
    };
    input.get(line..at)?.first().copied().filter(|b| b"+-".contains(b))
}

/// Where the base64 goes on after the line that ends at `at`, if only a line break, an indent, quotes and
/// the `marker` of a diff stand between.
fn next_line(input: &[u8], at: usize, marker: Option<u8>) -> Option<usize> {
    let mut pos = at;
    let (mut breaks, mut newlines) = (0usize, 0usize);
    // Whether a `+` here joins two strings.
    let mut joins = false;
    while pos.saturating_sub(at) <= MAX_GAP {
        let &b = input.get(pos)?;
        if let Some(len) = line_break(input, pos).or_else(|| entity(input, pos)) {
            breaks = breaks.saturating_add(1);
            newlines = newlines.saturating_add(usize::from(b == b'\n'));
            pos = pos.saturating_add(len);
            if b == b'\n'
                && let Some(marker) = marker
            {
                if input.get(pos) != Some(&marker) {
                    return None;
                }
                pos = pos.saturating_add(1);
            }
            joins = false;
        } else if is_mark(b) {
            joins = true;
            pos = pos.saturating_add(1);
        } else if b == b'+' && joins && input.get(pos.saturating_add(1)).is_some_and(|&b| is_mark(b) || b == b'\n' || b == b'\r') {
            pos = pos.saturating_add(1);
        } else {
            // An empty line ends a block. Escaped and real breaks may stand together, as in a string of
            // code on each line.
            return (breaks > 0 && newlines < 2 && value(b).is_some()).then_some(pos);
        }
    }
    None
}

/// The length of the line break of XML at `at`: `&#10;`, `&#xA;`, `&#13;` or `&#xD;`.
fn entity(input: &[u8], at: usize) -> Option<usize> {
    let rest = input.get(at..)?;
    [b"&#10;".as_slice(), b"&#xA;", b"&#xa;", b"&#13;", b"&#xD;", b"&#xd;"]
        .iter()
        .find(|entity| rest.starts_with(entity))
        .map(|entity| entity.len())
}

fn value(b: u8) -> Option<u32> {
    let from = |first: u8, base: u8| Some(u32::from(b.wrapping_sub(first).wrapping_add(base)));
    match b {
        b'A'..=b'Z' => from(b'A', 0),
        b'a'..=b'z' => from(b'a', 26),
        b'0'..=b'9' => from(b'0', 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

enum Next {
    More,
    End,
}

/// What of a block was read, for each format. [`Format::read`] takes its next byte, and is none once the
/// bytes are not of that format.
enum Format {
    Png(Png),
    Jpeg(Jpeg),
    Certificate(Certificate),
}

impl Format {
    /// The format whose base64 `text` starts like.
    fn of(text: &[u8]) -> Option<Self> {
        if text.starts_with(b"iVBORw0KGgo") {
            Some(Self::Png(Png { skip: 8, head: [0; 8], filled: 0, last: false }))
        } else if text.starts_with(b"/9j/") {
            Some(Self::Jpeg(Jpeg::Start(0)))
        } else if text.starts_with(b"MI") && matches!(text.get(2), Some(b'G'..=b'I')) {
            Some(Self::Certificate(Certificate::default()))
        } else {
            None
        }
    }

    fn read(&mut self, byte: u8) -> Option<Next> {
        match self {
            Self::Png(png) => png.read(byte),
            Self::Jpeg(jpeg) => jpeg.read(byte),
            Self::Certificate(certificate) => certificate.read(byte),
        }
    }
}

/// A PNG: its signature, then chunks of a length, a name of four letters, the data and a checksum, until
/// the one named `IEND`.
struct Png {
    skip: u32,
    head: [u8; 8],
    filled: usize,
    last: bool,
}

impl Png {
    fn read(&mut self, byte: u8) -> Option<Next> {
        if self.skip > 0 {
            self.skip = self.skip.saturating_sub(1);
            return Some(if self.skip == 0 && self.last { Next::End } else { Next::More });
        }
        *self.head.get_mut(self.filled)? = byte;
        self.filled = self.filled.saturating_add(1);
        if self.filled == self.head.len() {
            let [a, b, c, d, name @ ..] = self.head;
            if !name.iter().all(u8::is_ascii_alphabetic) {
                return None;
            }
            self.last = &name == b"IEND";
            self.skip = u32::from_be_bytes([a, b, c, d]).checked_add(4)?;
            self.filled = 0;
        }
        Some(Next::More)
    }
}

/// A JPEG: `FF D8`, then segments of a marker and a length. After a scan's segment comes its data, where
/// `FF 00` is a byte `FF`, until the next marker. `FF D9` ends it.
enum Jpeg {
    /// The bytes of `FF D8` read.
    Start(u8),
    /// Before a marker's `FF`.
    Segment,
    /// After a marker's `FF`: in the data of a scan, or not.
    Marker {
        data: bool,
    },
    Length {
        scan: bool,
        high: Option<u8>,
    },
    Skip {
        scan: bool,
        left: u16,
    },
    Data,
}

impl Jpeg {
    fn read(&mut self, byte: u8) -> Option<Next> {
        *self = match *self {
            Self::Start(0) if byte == 0xff => Self::Start(1),
            Self::Start(1) if byte == 0xd8 => Self::Segment,
            Self::Segment if byte == 0xff => Self::Marker { data: false },
            Self::Data if byte == 0xff => Self::Marker { data: true },
            Self::Data => Self::Data,
            Self::Marker { data } => match byte {
                0xd9 => return Some(Next::End),
                0xff => Self::Marker { data },
                0x00 | 0xd0..=0xd7 if data => Self::Data,
                0xc0..=0xcf | 0xda..=0xfe => Self::Length { scan: byte == 0xda, high: None },
                _ => return None,
            },
            Self::Length { scan, high: None } => Self::Length { scan, high: Some(byte) },
            Self::Length { scan, high: Some(high) } => match u16::from_be_bytes([high, byte]).checked_sub(2)? {
                0 => Self::after(scan),
                left => Self::Skip { scan, left },
            },
            Self::Skip { scan, left: 1 } => Self::after(scan),
            Self::Skip { scan, left } => Self::Skip { scan, left: left.saturating_sub(1) },
            Self::Start(_) | Self::Segment => return None,
        };
        Some(Next::More)
    }

    fn after(scan: bool) -> Self {
        if scan { Self::Data } else { Self::Segment }
    }
}

/// A certificate, a request for one or a list of revoked ones, in DER: a sequence of what is signed, the
/// algorithm and the signature. What is signed starts with a version and then a number or a sequence, as
/// no private key does: those start with a number, or with the algorithm that encrypts them.
#[derive(Default)]
struct Certificate {
    head: [u8; 16],
    read: usize,
    /// Where the whole ends, and where the algorithm starts.
    ends: Option<(usize, usize)>,
}

impl Certificate {
    fn read(&mut self, byte: u8) -> Option<Next> {
        let at = self.read;
        self.read = at.saturating_add(1);
        if let Some(slot) = self.head.get_mut(at) {
            *slot = byte;
            if self.read == self.head.len() {
                self.ends = Some(self.layout()?);
            }
            return Some(Next::More);
        }
        let (end, algorithm) = self.ends?;
        // The algorithm is a sequence that starts with an object id.
        if (at == algorithm && byte != 0x30) || (at == algorithm.saturating_add(2) && byte != 0x06) {
            return None;
        }
        Some(if self.read == end { Next::End } else { Next::More })
    }

    fn layout(&self) -> Option<(usize, usize)> {
        let (inner, end) = sequence(&self.head, 0)?;
        let (signed, algorithm) = sequence(&self.head, inner)?;
        let version = self.head.get(signed..)?;
        let known = version.starts_with(&[0xa0, 0x03, 0x02, 0x01])
            || version.starts_with(&[0x02, 0x01, 0x00, 0x30])
            || version.starts_with(&[0x02, 0x01, 0x01, 0x30]);
        (known && algorithm > self.head.len() && algorithm.saturating_add(2) < end).then_some((end, algorithm))
    }
}

/// Where the content of the DER sequence at `at` starts and ends, if its length takes one or two bytes
/// more than the shortest form.
fn sequence(der: &[u8], at: usize) -> Option<(usize, usize)> {
    let (start, len) = match der.get(at..)? {
        [0x30, 0x81, len, ..] => (3, usize::from(*len)),
        [0x30, 0x82, high, low, ..] => (4, usize::from(u16::from_be_bytes([*high, *low]))),
        _ => return None,
    };
    let start = at.saturating_add(start);
    Some((start, start.saturating_add(len)))
}

#[cfg(test)]
#[expect(clippy::arithmetic_side_effects, reason = "small numbers, and a panic fails the test")]
pub(crate) mod tests {
    use super::*;
    use crate::{Blocks, Field, Scanner};

    /// Bytes that look random, always the same for a `seed`.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[3]
            })
            .collect()
    }

    fn base64(bytes: &[u8]) -> String {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let group = chunk.iter().fold(0u32, |group, &b| (group << 8) | u32::from(b)) << (8 * (3 - chunk.len()));
            for i in 0..4 {
                let six = usize::try_from((group >> (18 - 6 * i)) & 63).expect("six bits");
                out.push(if i <= chunk.len() { char::from(alphabet[six]) } else { '=' });
            }
        }
        out
    }

    fn png(seed: u64, len: usize) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        for (name, data) in [(b"IHDR", noise(seed, 13)), (b"IDAT", noise(seed + 1, len)), (b"IEND", Vec::new())] {
            out.extend(u32::try_from(data.len()).expect("short").to_be_bytes());
            out.extend(name);
            out.extend(data);
            out.extend(noise(seed + 2, 4));
        }
        out
    }

    fn jpeg(seed: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8, 0xff, 0xe0, 0, 16];
        out.extend(noise(seed, 14));
        for part in 0..2 {
            out.extend([0xff, 0xda, 0, 8]);
            out.extend(noise(seed + 1 + part, 6));
            for byte in noise(seed + 3 + part, len / 2) {
                out.push(byte);
                if byte == 0xff {
                    out.push(0);
                }
            }
            out.extend([0xff, 0xd0]);
        }
        out.extend([0xff, 0xd9]);
        out
    }

    fn sequence_of(content: &[u8]) -> Vec<u8> {
        let len = u16::try_from(content.len()).expect("short").to_be_bytes();
        let mut out = if len[0] == 0 { vec![0x30, 0x81, len[1]] } else { vec![0x30, 0x82, len[0], len[1]] };
        out.extend(content);
        out
    }

    /// What `version` starts, signed: a certificate, a request or a list, or something that is none.
    fn signed(seed: u64, version: &[u8], len: usize) -> Vec<u8> {
        let mut content = sequence_of(&[version, &noise(seed, len)].concat());
        content.extend([0x30, 0x0a, 0x06, 0x08]);
        content.extend(noise(seed + 1, 8));
        content.extend([0x03, 0x42, 0x00]);
        content.extend(noise(seed + 2, 65));
        sequence_of(&content)
    }

    const VERSIONS: [&[u8]; 3] = [&[0xa0, 0x03, 0x02, 0x01, 0x02], &[0x02, 0x01, 0x00, 0x30], &[0x02, 0x01, 0x01, 0x30]];

    /// A block of each format, in three lengths each so that its base64 ends with no, one and two `=`.
    pub(crate) fn blocks() -> Vec<String> {
        let mut blocks = Vec::new();
        for len in 400..403 {
            blocks.extend([png(5, len), jpeg(20, len)]);
            blocks.extend(VERSIONS.map(|version| signed(40, version, len)));
            blocks.push(signed(50, VERSIONS[0], len - 250));
        }
        blocks.iter().map(|block| base64(block)).collect()
    }

    fn lines(text: &str, width: usize) -> Vec<String> {
        text.as_bytes().chunks(width).map(|line| String::from_utf8(line.to_vec()).expect("ASCII")).collect()
    }

    fn hits(text: &str) -> usize {
        Scanner::default().scan(text.as_bytes()).expect("scans").report.findings().len()
    }

    #[test]
    fn a_wrapped_block_is_no_hit_whatever_stands_around_its_lines() {
        let mut read = 0;
        for (i, block) in blocks().into_iter().enumerate() {
            for width in [64, 76] {
                let l = lines(&block, width);
                for (name, text) in [
                    ("lines", format!("a\n{}\nb\n", l.join("\n"))),
                    ("lines after an empty one", format!("Content-Transfer-Encoding: base64\r\n\r\n{}\r\n\r\n--b", l.join("\r\n"))),
                    ("added", format!(" a\n{}", l.iter().map(|line| format!("+{line}\n")).collect::<String>())),
                    ("removed and indented", l.iter().map(|line| format!("-    {line}\n")).collect()),
                    ("URI in a diff", format!("+  <image href=\"data:image/png;base64,{}\"/>\n", l.join("\n+"))),
                    ("URI in XML", format!("<image xlink:href=\"data:image/png;base64,{}&#10;\"/>\n", l.join("&#10;"))),
                    ("URI in XML, both", format!("<image xlink:href=\"data:image/png;base64,{}\"/>\n", l.join("&#xD;&#xA;\n"))),
                    ("JSON", format!("{{\"a\": \"{}\\n\"}}", l.join("\\n"))),
                    ("strings", format!("  \"{}\";", l.join("\\n\" +\n  \""))),
                    ("escaped slashes", format!("\"{}\"", l.join("\\n").replace('/', "\\/"))),
                ] {
                    // `/9j/` with its slashes escaped is not looked for.
                    if name == "escaped slashes" && block.starts_with('/') {
                        continue;
                    }
                    assert_eq!(hits(&text), 0, "{i} {width} {name}: {text}");
                    read += hits(&text.replacen("iVBORw0", "iVBORw1", 1).replacen("/9j/", "/9k/", 1).replacen("MI", "MJ", 1));
                }
            }
        }
        assert!(read > 1000, "the same lines are hits when the block does not start like one: {read}");
    }

    /// A block that is cut off, or a line right after a whole one, hides nothing.
    #[test]
    fn a_secret_next_to_a_block_is_redacted() {
        let secret = base64(&noise(99, 48));
        for block in blocks() {
            let l = lines(&block, 64);
            for text in [
                format!("{}\n{secret}\n", l.join("\n")),
                format!("{secret}\n{}\n", l.join("\n")),
                format!("{}\n{secret}\n", l[..5].join("\n")),
                format!("{}\n{}", l[..5].join("\n"), format!("{secret}\n").repeat(30)),
                format!("+{}\n {secret}\n", l.join("\n+")),
                format!("+{}\n {secret}\n+{}\n", l[..4].join("\n+"), l[4..].join("\n+")),
                format!("{{\"image\": \"{}\", \"b\": \"{secret}\"}}", l.join("\\n")),
            ] {
                let out = Scanner::default().scan(text.as_bytes()).expect("scans").redacted;
                assert!(!String::from_utf8_lossy(&out).contains(&secret), "{text}");
            }
            // Between two lines of a block. The data of a JPEG can be any bytes, so there one that is as wide
            // as the lines is not seen.
            for (secret, at) in [(&secret[..], 4), (&secret[..40], 1), (&secret[..40], 4), (&secret[..40], l.len() - 1)] {
                let text = format!("{}\n{secret}\n{}\n", l[..at].join("\n"), l[at..].join("\n"));
                let out = Scanner::default().scan(text.as_bytes()).expect("scans").redacted;
                let missed = secret.len() == 64 && block.starts_with("/9j/");
                assert_eq!(String::from_utf8_lossy(&out).contains(secret), missed, "{at}: {text}");
            }
        }
    }

    /// A word goes on over these, so the token is in the word of the block.
    #[test]
    fn a_secret_in_the_word_of_a_block_on_one_line_is_redacted() {
        let secret = base64(&noise(99, 30));
        for block in blocks() {
            for between in [":", "&x=", "&nonce=", ".", "_", "?", "#", "-"] {
                // Base64url goes on over these. After a block with no `=`, both are one long run, which is no token.
                if matches!(between, "_" | "-") && !block.ends_with('=') {
                    continue;
                }
                for before in ["", "+", "data:image/png;base64,"] {
                    for after in ["", "\n", " b\n", "\"\n"] {
                        let text = format!("{before}{block}{between}{secret}{after}");
                        let blocks = Scanner::default().blocks_of(text.as_bytes(), 0);
                        let whole = Scanner::default().scan(text.as_bytes()).expect("scans").redacted;
                        let line = Scanner::default().scan_part(Field::NONE, text.as_bytes(), &blocks).expect("scans").redacted;
                        for out in [whole, line] {
                            assert!(!String::from_utf8_lossy(&out).contains(&secret), "{text}");
                        }
                    }
                }
            }
        }
    }

    /// PKCS#1 and SEC1, PKCS#8, an encrypted key, PKCS#12: what they start with is not a certificate's.
    #[test]
    fn a_private_key_is_no_certificate() {
        for (i, start) in (100..).zip([
            [0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01, 0x00].as_slice(),
            &[0x02, 0x01, 0x01, 0x04, 0x20],
            &[0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a],
            &[0x30, 0x40, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d],
            &[0x02, 0x01, 0x03, 0x30, 0x82, 0x03, 0x01],
        ]) {
            for len in [120, 600, 1200] {
                let key = base64(&sequence_of(&[start, &noise(i, len)].concat()));
                assert!(key.starts_with("MI"));
                let text = lines(&key, 64).join("\n");
                assert_eq!(end(text.as_bytes(), 0, 1 << 16), None, "{i} {len}");
            }
        }
    }

    /// Whether a block is skipped depends on its first line and its last one.
    #[test]
    fn a_block_streams_like_a_whole_scan_at_every_split() {
        let scanner = Scanner::default();
        let secret = base64(&noise(99, 48));
        for block in blocks().iter().take(5) {
            let l = lines(block, 64);
            for text in [format!("a\n+{}\n+{secret}\n", l.join("\n+")), format!("a\n{}\n{secret}\n", l[..6].join("\n"))] {
                let whole = scanner.scan(text.as_bytes()).expect("scans").redacted;
                for split in 0..=text.len() {
                    let mut stream = scanner.stream();
                    let mut out = Vec::new();
                    for part in [&text.as_bytes()[..split], &text.as_bytes()[split..]] {
                        out.extend(stream.feed(part).expect("feeds"));
                    }
                    out.extend(stream.finish().expect("finishes"));
                    assert_eq!(out, whole, "at {split}: {text}");
                }
            }
        }
    }

    #[test]
    fn each_line_of_a_list_or_a_log_knows_its_block() {
        for block in blocks() {
            let l = lines(&block, 64);
            let list: Vec<Option<&str>> = std::iter::once("a").chain(l.iter().map(String::as_str)).map(Some).collect();
            let found = Scanner::default().blocks_of_list(&list, Field::NONE);
            assert_eq!(found[0], Blocks::default());
            for (line, blocks) in l.iter().zip(&found[1..]) {
                assert_eq!(blocks.public.first(), Some(&(0..line.len())), "{line}");
            }
        }
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic walk takes minutes here, a linear one milliseconds")]
    fn many_starts_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        let image = base64(&jpeg(7, 60)[..60]);
        for piece in [
            "/9j/\n",
            "/9j/4AAQSkZJRgAB\n",
            "iVBORw0KGgo\n+",
            "MIIE\\n",
            "iVBORw0KGgoAAAANSUhEUgAA&#10;",
            &format!("{image}\n"),
            &format!("{image}\n\n"),
            // A PNG whose first chunk is longer than any block, so a walk ends only at the limit.
            "iVBORw0KGgo/////SUhEUgAA\n",
            "\"iVBORw0KGgo/////SUhEUgAA\"+\n",
            "\"iVBORw0KGgo/////SUhEUgAA\"  +\n",
            "\"iVBORw0KGgo/////SUhEUgAA\\n\"\n + ",
            "\"iVBORw0KGgo/////SUhEUgAA\", + \n",
            "iVBORw0KGgo\\/\\/\\/\\/\\/SUhEUgAA\n",
            "+&#10;iVBORw0KGgo/////SUhEUgAA\n",
        ] {
            let text = piece.repeat((1 << 20) / piece.len());
            let _ = (Scanner::default().blocks_of(text.as_bytes(), 0), hits(&text));
        }
        assert!(started.elapsed() < crate::test_time::cap(20), "{:?}", started.elapsed());
    }
}

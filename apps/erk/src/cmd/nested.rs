//! Text escaped inside a transcript string: JSON held in a string, such as a tool's result (#135).
//!
//! A transcript string is scanned as decoded, but text it holds as JSON is still escaped once more
//! for each level it is nested at: `\n` for a line break, `\"` for a quote, `\u0061` for a letter.
//! A detector reading that text misses what it would find in the decoded form. [`next_level`] makes
//! the next level of a text: every unescaped `"` becomes a line break, so the pieces between the
//! quotes are lines of their own, and every JSON escape is decoded. A clipped piece (cut before its
//! closing quote, or in an escape) is decoded as far as it goes; what is not a whole escape is kept
//! as it is. No JSON parse is needed, so text that is not JSON, or JSON cut short, still decodes.
//!
//! A level is never longer than the text it is made from (a quote becomes one byte, an escape
//! decodes to fewer bytes than it takes). JSON held in JSON doubles its backslashes at every level, so
//! its levels are few; only text made for it (`\u005cu005cu005c...`, 5 bytes a level) goes deeper.
//! [`MAX_DEPTH`] ends that, and [`max_decoded`] bounds the bytes of all levels of a run, so the time
//! grows with the input and not with its square, whatever its bytes.

#![deny(clippy::arithmetic_side_effects)]

/// How many levels below a transcript string are decoded and scanned. A text that still holds an
/// escape at this level is too deep to be judged (see [`next_level`]). A string that holds JSON in
/// JSON does not get there: with each backslash doubled at every level, one that needs a 25th level
/// is over 64 MiB as a line of JSON, the most a scan reads.
pub(crate) const MAX_DEPTH: usize = 24;

/// The bytes any run may decode, however short its input: a few MiB of text at 10 levels and more.
const DECODED_FLOOR: usize = 64 * 1024 * 1024;

/// The bytes a run may decode for each byte of its input: 4 levels of every string, each decoded with
/// and without its quotes, from the string as it came and as redacted.
const DECODED_PER_BYTE: usize = 16;

/// The most bytes the levels of all strings of an input of `input_len` bytes may have together.
pub(crate) fn max_decoded(input_len: usize) -> usize {
    input_len.saturating_mul(DECODED_PER_BYTE).saturating_add(DECODED_FLOOR)
}

/// The next level of `text`, or `None` when it has no JSON escape, so that decoding would only
/// turn quotes into line breaks around pieces the text's own scan has already read.
pub(crate) fn next_level(text: &str) -> Option<String> {
    decode(text, true).filter(|level| level.decoded).map(|level| level.text)
}

/// The next level of `text` with its quotes kept, or `None` when no `\u` escape in it stands for an
/// ASCII character. [`next_level`] puts a name and its value on lines of their own; a name that is
/// readable only once it is decoded (`"pass\u0077ord":"..."`) has to be read next to its value.
pub(crate) fn next_level_quoted(text: &str) -> Option<String> {
    // Most strings with escapes have only `\n` and the like, so they are not decoded for this (#142).
    if !has_unicode_escape(text.as_bytes()) {
        return None;
    }
    decode(text, false).filter(|level| level.ascii).map(|level| level.text)
}

/// Whether `\u` is anywhere in `bytes`, as an escape or not (`\\u`): without it none is an escape. Each
/// byte of a piece is read with the one after it and no early end: that compiles to vector code.
fn has_unicode_escape(bytes: &[u8]) -> bool {
    let after = bytes.get(1..).unwrap_or_default();
    bytes
        .chunks(PAIRS)
        .zip(after.chunks(PAIRS))
        .any(|(piece, after)| piece.iter().zip(after).fold(0, |any, (&a, &b)| any | (u8::from(a == b'\\') & u8::from(b == b'u'))) != 0)
}

/// How many bytes [`has_unicode_escape`] looks at together.
const PAIRS: usize = 256;

/// A decoded text, whether an escape in it was decoded, and whether one was `\u` for ASCII.
struct Level {
    text: String,
    decoded: bool,
    ascii: bool,
}

/// Decodes every escape of `text`, and turns each unescaped quote into a line break when `cut`.
/// `None` when it has no backslash.
fn decode(text: &str, cut: bool) -> Option<Level> {
    let bytes = text.as_bytes();
    if !bytes.contains(&b'\\') {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let (mut decoded, mut ascii) = (false, false);
    let mut at = 0;
    let mut run = 0;
    // `run..at` is text copied as it is; it is flushed before anything decoded is written.
    loop {
        at = next_mark(bytes, at, cut);
        let Some(&byte) = bytes.get(at) else { break };
        let (replacement, taken): (Option<char>, usize) = match byte {
            b'"' if cut => (Some('\n'), 1),
            b'\\' => match escape(bytes, at) {
                Some((ch, taken)) => {
                    decoded = true;
                    ascii |= taken > 2 && ch.is_ascii();
                    (Some(ch), taken)
                }
                None => (None, 1),
            },
            _ => (None, 1),
        };
        if let Some(ch) = replacement {
            out.push_str(&text[run..at]);
            out.push(ch);
            run = at.saturating_add(taken);
        }
        at = at.saturating_add(taken);
    }
    out.push_str(&text[run..]);
    Some(Level { text: out, decoded, ascii })
}

/// How many bytes [`next_mark`] looks at together.
const STEP: usize = 16;

/// Where the first backslash, or quote when `cut`, at or after `at` is; the end of `bytes` for none. It
/// looks at [`STEP`] bytes together, read whole with no early end: that compiles to vector code.
fn next_mark(bytes: &[u8], mut at: usize, cut: bool) -> usize {
    // A backslash twice when quotes are kept, so there is no branch on `cut` for each byte.
    let quote = if cut { b'"' } else { b'\\' };
    // One right after another, as in a run of backslashes.
    if bytes.get(at).is_some_and(|&b| b == b'\\' || b == quote) {
        return at;
    }
    while let Some(step) = bytes.get(at..).and_then(<[u8]>::first_chunk::<STEP>) {
        if step.iter().fold(0, |any, &b| any | u8::from(b == b'\\') | u8::from(b == quote)) != 0 {
            break;
        }
        at = at.saturating_add(STEP);
    }
    let rest = bytes.get(at..).unwrap_or_default();
    at.saturating_add(rest.iter().position(|&b| b == b'\\' || b == quote).unwrap_or(rest.len()))
}

/// The character the JSON escape at `bytes[at]` (a backslash) stands for and how many bytes it
/// takes, or `None` when it is not a whole, valid escape: a stray backslash, an unknown letter, a
/// `\u` cut short or not hex, or half of a surrogate pair.
fn escape(bytes: &[u8], at: usize) -> Option<(char, usize)> {
    let simple = match *bytes.get(at.checked_add(1)?)? {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => return unicode(bytes, at),
        _ => return None,
    };
    Some((simple, 2))
}

/// `\uXXXX`, or a surrogate pair `\uD8XX\uDCXX`, at `bytes[at]`.
fn unicode(bytes: &[u8], at: usize) -> Option<(char, usize)> {
    let unit = hex4(bytes, at.checked_add(2)?)?;
    if let Some(ch) = char::from_u32(unit) {
        return Some((ch, 6));
    }
    // A high surrogate needs a low one right after it.
    if !(0xD800..0xDC00).contains(&unit) || bytes.get(at.checked_add(6)?..at.checked_add(8)?)? != b"\\u" {
        return None;
    }
    let low = hex4(bytes, at.checked_add(8)?)?;
    if !(0xDC00..0xE000).contains(&low) {
        return None;
    }
    let code = 0x10000u32.checked_add((unit.checked_sub(0xD800)? << 10) | low.checked_sub(0xDC00)?)?;
    Some((char::from_u32(code)?, 12))
}

/// The four hex digits at `bytes[at..]` as a number.
fn hex4(bytes: &[u8], at: usize) -> Option<u32> {
    let digits = bytes.get(at..at.checked_add(4)?)?;
    digits.iter().try_fold(0u32, |acc, &digit| Some((acc << 4) | char::from(digit).to_digit(16)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quotes_are_kept_only_for_an_escape_that_hides_an_ascii_character() {
        assert_eq!(next_level_quoted(r#""\u0075ser":"a\nb""#).as_deref(), Some("\"user\":\"a\nb\""));
        for text in [r#""a\nb\t\"c""#, r#""\u00e9 \ud83d\ude00\n""#, r#""a\\u0077b""#] {
            assert!(next_level(text).is_some());
            assert_eq!(next_level_quoted(text), None, "{text}");
        }
    }

    /// Also where the backslash is the last byte of one piece and the `u` the first of the next.
    #[test]
    fn issue_142_a_unicode_escape_is_seen_wherever_it_is() {
        for before in [0, 1, PAIRS - 2, PAIRS - 1, PAIRS, 2 * PAIRS - 1] {
            let a = "a".repeat(before);
            assert_eq!(next_level_quoted(&format!("{a}\\u0041")), Some(format!("{a}A")), "{before} before");
            assert!(!has_unicode_escape(format!("{a}\\nu{a}\\").as_bytes()));
        }
    }

    /// A quote or an escape is found wherever it is in the [`STEP`] bytes read together.
    #[test]
    fn issue_142_an_escape_is_decoded_wherever_it_is() {
        for before in 0..3 * STEP {
            for after in [0, 1, STEP] {
                let (a, b) = ("a".repeat(before), "b".repeat(after));
                let text = format!("{a}\\u0041{b}\"{a}\\n{b}");
                assert_eq!(next_level(&text), Some(format!("{a}A{b}\n{a}\n{b}")));
                assert_eq!(next_level_quoted(&text), Some(format!("{a}A{b}\"{a}\n{b}")));
            }
        }
    }

    #[test]
    fn a_text_without_an_escape_has_no_next_level() {
        assert_eq!(next_level(""), None);
        assert_eq!(next_level("plain text"), None);
        assert_eq!(next_level(r#"{"quotes":"only"}"#), None);
        assert_eq!(next_level(r"C:\Users\x and a stray \ at the end \"), None);
        assert_eq!(next_level(r"\u12 \uzzzz \ud800 alone, \udc00 too, \ud800\uzz"), None);
    }

    #[test]
    fn quotes_cut_the_pieces_and_escapes_are_decoded() {
        assert_eq!(next_level(r#"{"out":"a\nb"}"#).as_deref(), Some("{\nout\n:\na\nb\n}"));
        assert_eq!(next_level(r#"x=\"y\" \\ \/ \b\f\r\t"#).as_deref(), Some("x=\"y\" \\ / \u{8}\u{c}\r\t"));
        assert_eq!(next_level(r"\u0061\u00e9\u20ac \ud83d\ude00").as_deref(), Some("aé€ 😀"));
        assert_eq!(next_level(r"é\n€").as_deref(), Some("é\n€"), "text around an escape is copied whole");
    }

    /// A piece cut short keeps what it can decode; a cut escape stays as it is.
    #[test]
    fn a_clipped_text_decodes_as_far_as_it_goes() {
        assert_eq!(next_level(r#"{"out":"line\nnext\u00"#).as_deref(), Some("{\nout\n:\nline\nnext\\u00"));
        assert_eq!(next_level(r"a\nb\").as_deref(), Some("a\nb\\"));
        assert_eq!(next_level(r"a\nb\ud83d").as_deref(), Some("a\nb\\ud83d"));
    }

    /// Each level is at most as long as its text, and a run of backslashes halves at every level.
    #[test]
    fn a_hostile_text_shrinks_at_every_level() {
        let backslashes = "\\".repeat(1 << 20);
        let one = next_level(&backslashes).expect("decodes");
        assert_eq!(one.len(), 1 << 19);
        assert_eq!(next_level(&"\\\"".repeat(1 << 19)).map(|level| level.len()), Some(1 << 19));
        assert_eq!(next_level(&"\"".repeat(1 << 20)), None);
        assert_eq!(next_level(&"\\u0041".repeat(1 << 17)).map(|level| level.len()), Some(1 << 17));
    }

    mod props {
        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        /// Text made mostly of what the decoder reads: quotes, backslashes, escape letters, hex digits.
        fn text_gen() -> Gen<String> {
            let piece = gens::constant_from(["\"", "\\", "u", "n", "d83d", "de00", "0041", "é", "x"]);
            gens::vec(piece, 0..=40).map(|pieces: Vec<&str>| pieces.concat())
        }

        /// Any text: no panic, and a level only when an escape was decoded, which makes it shorter
        /// than its text.
        #[test]
        fn a_level_is_never_longer_than_its_text() {
            property(text_gen(), |cx, text: String| {
                let level = next_level(&text);
                if let Some(level) = &level {
                    cx.collect("decoded");
                    prop_assert!(level.len() < text.len());
                }
            })
            .cover("decoded", 10.0)
            .check();
        }

        /// A string JSON-encoded and decoded again is itself, with no quote in it: the decoder
        /// agrees with `serde_json` on every escape it writes, with `\u` forced.
        #[test]
        fn a_json_string_decodes_to_itself() {
            property(text_gen(), |_cx, text: String| {
                let encoded = serde_json::to_string(&text).expect("encode");
                let inner = &encoded[1..encoded.len() - 1];
                let ascii: String =
                    inner.chars().map(|ch| if ch.is_ascii() { ch.to_string() } else { format!("\\u{:04x}", u32::from(ch)) }).collect();
                for form in [inner, &ascii] {
                    let decoded = next_level(form).unwrap_or_else(|| form.to_owned());
                    prop_assert_eq!(&decoded, &text);
                }
            })
            .check();
        }
    }
}

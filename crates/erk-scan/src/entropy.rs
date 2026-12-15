//! The entropy detector: a token that looks random, with no known format and no telling key, is
//! flagged as `high-entropy`. It catches what the format and context detectors miss, at the price of
//! false positives, so it has its own thresholds ([`Thresholds`]) and its own exclusions.
//!
//! The input is cut into words at blanks, quotes, brackets, `,`, `;`, `|`, `\` and any byte that is
//! not printable ASCII. A word is then read two ways:
//!
//! - **as a whole**, over the [`Charset::Symbols`] charset (`A-Za-z0-9` and `!#$%&*?@^~+-_`), for
//!   passwords such as `x7$Kq!2@pL#9vZm4`; the word must hold one of `!#$%&*?@^~`;
//! - **in pieces**: each run of base64 bytes (`A-Za-z0-9+/_-`, with up to two `=` of padding) is a
//!   token over [`Charset::Hex`] when it is all hex digits of one case, else over
//!   [`Charset::Base64`].
//!
//! A token is a hit when it is at least as long as its charset's minimum, has every kind of
//! character its charset needs (a digit and a letter for hex; a digit, a lower and an upper case
//! letter for the others), and its Shannon entropy is at least its charset's share of the most a
//! token of its length can have over that charset. Then [`is_excluded`] drops shapes that are random
//! but no secret: hex of a digest's length, digests after a hash label (`sha256:`, `sha512-`,
//! `h1:`), UUIDs, base64 images and data URIs, alphabets and other runs of consecutive characters,
//! names (words joined by `-`, `_`, `/`, or mostly words in camel case), GitHub node IDs and a
//! provider key prefix on its own. A word with `://` in it is a URL and is skipped whole.
//!
//! Issue #28 lowers false positives further with tot's classifier: [`judge`] is where it plugs in,
//! for the tokens the rules here call secret.
//!
//! Scanning is linear: every byte is in one word, a word shorter than the smallest minimum is
//! skipped, a longer one is read once in pieces and at most once as a whole, and each test of a
//! token is one pass over it. Tokens longer than [`MAX_TOKEN`] are skipped before any test.

use std::ops::Range;

use crate::detect::{Detector, Hits};
use crate::report::{Kind, KindName};

pub(crate) struct HighEntropy;

impl KindName for HighEntropy {
    const NAME: &'static str = "high-entropy";
}

/// The longest token the detector reads. Longer runs are blobs (images, encoded files, minified
/// data), not credentials, and are skipped.
pub(crate) const MAX_TOKEN: usize = 512;

/// The characters a token is made of, which bound how much entropy it can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Charset {
    /// `0-9a-f` or `0-9A-F`.
    Hex,
    /// `A-Za-z0-9+/_-`: standard and url-safe base64, and alphanumeric tokens.
    Base64,
    /// `A-Za-z0-9` and `!#$%&*?@^~+-_`, with at least one of `!#$%&*?@^~`.
    Symbols,
}

impl Charset {
    /// How many distinct characters the charset has.
    const fn size(self) -> usize {
        match self {
            Self::Hex => 16,
            Self::Base64 => 64,
            Self::Symbols => 77,
        }
    }
}

/// When a token of one charset is a hit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Threshold {
    /// The shortest token considered, in bytes (padding excluded).
    pub(crate) min_len: usize,
    /// The share, from 0 to 1, of the most entropy a token of its length can have over the charset
    /// (`log2(min(length, charset size))` bits per character) that a hit must reach.
    pub(crate) min_share: f64,
}

/// One [`Threshold`] per [`Charset`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Thresholds {
    pub(crate) hex: Threshold,
    pub(crate) base64: Threshold,
    pub(crate) symbols: Threshold,
}

impl Thresholds {
    /// The defaults. `the_defaults_flag_most_random_tokens` shows how many random tokens they flag,
    /// and the other tests what they let through.
    pub(crate) const DEFAULT: Self = Self {
        hex: Threshold { min_len: 32, min_share: 0.75 },
        base64: Threshold { min_len: 20, min_share: 0.82 },
        symbols: Threshold { min_len: 16, min_share: 0.82 },
    };

    fn of(&self, charset: Charset) -> Threshold {
        match charset {
            Charset::Hex => self.hex,
            Charset::Base64 => self.base64,
            Charset::Symbols => self.symbols,
        }
    }
}

/// The entropy detector, under its [`Thresholds`].
pub(crate) struct Entropy {
    thresholds: Thresholds,
}

impl Entropy {
    pub(crate) const fn new(thresholds: Thresholds) -> Self {
        Self { thresholds }
    }
}

impl Default for Entropy {
    fn default() -> Self {
        Self::new(Thresholds::DEFAULT)
    }
}

/// A token the rules call random: where it is and what it is made of.
pub(crate) struct Candidate<'a> {
    /// The whole input, for context around the token.
    pub(crate) input: &'a [u8],
    /// The token's range in the input, padding included.
    pub(crate) range: Range<usize>,
    pub(crate) charset: Charset,
}

/// The last word on a [`Candidate`]: true to report it. Every candidate is reported today; issue #28
/// asks tot's classifier here, so a candidate it calls no secret is dropped.
fn judge(_candidate: &Candidate<'_>) -> bool {
    true
}

/// The entropy detector.
pub(crate) fn detectors() -> Vec<Box<dyn Detector>> {
    vec![Box::new(Entropy::default())]
}

impl Detector for Entropy {
    fn kind(&self) -> Kind {
        Kind::of::<HighEntropy>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        // No token is shorter than the smallest minimum, so a shorter word is skipped unread.
        let shortest = self.thresholds.hex.min_len.min(self.thresholds.base64.min_len).min(self.thresholds.symbols.min_len);
        let mut start = 0;
        let mut in_word = false;
        // Stops only once a hit was refused: the scan then fails, so no secret is left unredacted.
        for (at, &b) in input.iter().enumerate() {
            match (in_word, is_word_byte(b)) {
                (false, true) => (start, in_word) = (at, true),
                (true, false) => {
                    in_word = false;
                    if at.saturating_sub(start) >= shortest {
                        self.word(input, start..at, hits);
                        if hits.overflowed() {
                            return;
                        }
                    }
                }
                _ => {}
            }
        }
        if in_word && input.len().saturating_sub(start) >= shortest {
            self.word(input, start..input.len(), hits);
        }
    }
}

impl Entropy {
    fn word(&self, input: &[u8], word: Range<usize>, hits: &mut Hits) {
        let bytes = input.get(word.clone()).unwrap_or_default();
        if contains(bytes, b"://") {
            // A URL: its path and query are full of IDs. A secret in it sits in the user info or a
            // keyed parameter, which the context detectors read.
            return;
        }
        let mut found = false;
        let mut at = word.start;
        while at < word.end && !hits.overflowed() {
            let run = input.get(at..word.end).unwrap_or_default().iter().take_while(|&&b| is_base64(b)).count();
            if run == 0 {
                at = at.saturating_add(1);
                continue;
            }
            let body_end = at.saturating_add(run);
            let pad = input.get(body_end..word.end).unwrap_or_default().iter().take(2).take_while(|&&b| b == b'=').count();
            let padded = body_end.saturating_add(pad);
            // `=` followed by more of the word is an assignment, not padding.
            let end = if input.get(padded).is_some_and(|&b| is_base64(b) || b == b'=') { body_end } else { padded };
            found |= self.token(input, at..body_end, end, hits);
            at = body_end.max(end);
        }
        if !found {
            self.symbols_word(input, word, hits);
        }
    }

    /// Reads the whole word as a password over [`Charset::Symbols`], when none of its pieces was a
    /// hit.
    fn symbols_word(&self, input: &[u8], word: Range<usize>, hits: &mut Hits) {
        let bytes = input.get(word.clone()).unwrap_or_default();
        if !bytes.iter().all(|&b| is_symbols(b)) || !bytes.iter().any(|&b| SYMBOLS.contains(&b)) || !self.random(bytes, Charset::Symbols) {
            return;
        }
        let candidate = Candidate { input, range: word, charset: Charset::Symbols };
        if !is_excluded(&candidate) && judge(&candidate) {
            hits.push(candidate.range);
        }
    }

    /// Reads one base64 run, `body`, whose padding (if any) ends at `end`; true if it was a hit.
    fn token(&self, input: &[u8], body: Range<usize>, end: usize, hits: &mut Hits) -> bool {
        let bytes = input.get(body.clone()).unwrap_or_default();
        let charset = if is_hex(bytes) { Charset::Hex } else { Charset::Base64 };
        if !self.random(bytes, charset) {
            return false;
        }
        let candidate = Candidate { input, range: body.start..end, charset };
        let hit = !is_excluded(&candidate) && judge(&candidate);
        if hit {
            hits.push(candidate.range);
        }
        hit
    }

    /// True if `bytes` is long enough, mixed enough and of high enough entropy for `charset`.
    fn random(&self, bytes: &[u8], charset: Charset) -> bool {
        let threshold = self.thresholds.of(charset);
        if bytes.len() < threshold.min_len || bytes.len() > MAX_TOKEN || !mixed(bytes, charset) {
            return false;
        }
        let most = (bytes.len().min(charset.size()) as f64).log2();
        shannon(bytes) >= threshold.min_share * most
    }
}

/// Bytes that end a word: blanks, quotes, brackets, `,`, `;`, `|`, `\`, and anything that is not
/// printable ASCII.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(b, b'"' | b'\'' | b'`' | b',' | b';' | b'|' | b'\\' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'<' | b'>')
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

/// The symbols that make a word a [`Charset::Symbols`] candidate.
const SYMBOLS: &[u8] = b"!#$%&*?@^~";

fn is_symbols(b: u8) -> bool {
    b.is_ascii_alphanumeric() || SYMBOLS.contains(&b) || matches!(b, b'+' | b'-' | b'_')
}

/// All hex digits, with letters of one case only.
fn is_hex(bytes: &[u8]) -> bool {
    let lower = bytes.iter().all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let upper = bytes.iter().all(|&b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    lower || upper
}

/// Has every kind of character a random token of `charset` would have: a digit and a letter for
/// hex; a digit, a lower and an upper case letter for the others. Names (`getUserSettings`,
/// `MAX_RETRY_COUNT`, `src/main/java`) lack one.
fn mixed(bytes: &[u8], charset: Charset) -> bool {
    let digit = bytes.iter().any(u8::is_ascii_digit);
    let lower = bytes.iter().any(u8::is_ascii_lowercase);
    let upper = bytes.iter().any(u8::is_ascii_uppercase);
    match charset {
        Charset::Hex => digit && (lower || upper),
        Charset::Base64 | Charset::Symbols => digit && lower && upper,
    }
}

/// Shannon entropy of `bytes`, in bits per byte.
fn shannon(bytes: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &b in bytes {
        let slot = &mut counts[usize::from(b)];
        *slot = slot.saturating_add(1);
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / len;
            -p * p.log2()
        })
        .sum()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Hash names that label a digest: `sha256:…`, `h1:…` (go.sum), `sha512-…` (subresource integrity,
/// npm, yarn, pnpm, Nix).
const HASH_LABELS: &[&[u8]] = &[b"md5", b"sha1", b"sha224", b"sha256", b"sha384", b"sha512", b"blake2b", b"blake3", b"h1"];

/// Hex lengths of common digests: MD5, SHA-1 (git), SHA-224, SHA-256, SHA-384, SHA-512.
const HASH_HEX_LENGTHS: &[usize] = &[32, 40, 56, 64, 96, 128];

/// How base64 of common binary files starts: PNG, JPEG, GIF, WebP, PDF, SVG, XML, ICO, WOFF, WOFF2,
/// gzip, zip.
const BLOB_PREFIXES: &[&[u8]] =
    &[b"iVBORw0KGgo", b"/9j/", b"R0lGOD", b"UklGR", b"JVBERi0", b"PHN2Zy", b"PD94bWwg", b"AAABAA", b"d09GRg", b"d09GMg", b"H4sI", b"UEsDB"];

/// True for a random token of a shape that is no secret.
fn is_excluded(candidate: &Candidate<'_>) -> bool {
    let input = candidate.input;
    let range = candidate.range.clone();
    let bytes = input.get(range.clone()).unwrap_or_default();
    let body: &[u8] = bytes.strip_suffix(b"==").or_else(|| bytes.strip_suffix(b"=")).unwrap_or(bytes);
    (candidate.charset == Charset::Hex && HASH_HEX_LENGTHS.contains(&body.len()))
        || hash_labeled(input, range.start, body)
        || is_uuid(body)
        || BLOB_PREFIXES.iter().any(|p| body.starts_with(p))
        || input.get(..range.start).is_some_and(|before| before.ends_with(b";base64,"))
        || consecutive(body)
        || is_name(body)
        || wordy(body)
        || is_github_node_id(body)
        || is_bare_prefix(body)
}

/// Words joined by `-`, `_` or `/`, each in one case or capitalized: `v0-rust-Linux-x64-0a1b2c3d`,
/// `AR_x86_64_pc_windows_msvc`, `/api/v1/repos/OWNER/NAME`. A random token with a separator has
/// a part that mixes cases.
fn is_name(body: &[u8]) -> bool {
    let one_case = |part: &[u8]| {
        let rest = part.get(1..).unwrap_or_default();
        !rest.iter().any(u8::is_ascii_uppercase) || !part.iter().any(u8::is_ascii_lowercase)
    };
    body.iter().any(|&b| matches!(b, b'-' | b'_' | b'/')) && body.split(|&b| matches!(b, b'-' | b'_' | b'/')).all(one_case)
}

/// True when at least 60% of the token's letters and digits are in words of three letters or
/// more: an optional capital, then lower case letters, with a vowel (`a`, `e`, `i`, `o`, `u`, `y`).
/// Names with digits (`protoViewerSha256Field`, `ed25519PublicKeyFromPem`) pass the other rules;
/// few random tokens are this wordy, fewer the longer they are.
fn wordy(body: &[u8]) -> bool {
    let mut in_words = 0usize;
    let mut at = 0;
    while at < body.len() {
        let cap = usize::from(body.get(at).is_some_and(u8::is_ascii_uppercase));
        let from = at.saturating_add(cap);
        let lower = body.get(from..).unwrap_or_default().iter().take_while(|b| b.is_ascii_lowercase()).count();
        let word = body.get(at..from.saturating_add(lower)).unwrap_or_default();
        if lower >= 2 && word.len() >= 3 && word.iter().any(|b| b"aeiouyAEIOUY".contains(b)) {
            in_words = in_words.saturating_add(word.len());
        }
        at = at.saturating_add(word.len().max(1));
    }
    let alnum = body.iter().filter(|b| b.is_ascii_alphanumeric()).count();
    in_words.saturating_mul(10) >= alnum.saturating_mul(6)
}

/// A GitHub GraphQL node ID (`PR_kwDO…`, `PRRT_kwDO…`, `I_kwDO…`, `R_kgDO…`), as `gh` prints them:
/// an ID, not a credential.
fn is_github_node_id(body: &[u8]) -> bool {
    let kind = body.iter().take(6).take_while(|b| b.is_ascii_uppercase()).count();
    (1..=5).contains(&kind) && body.get(kind..).is_some_and(|rest| rest.starts_with(b"_kwD") || rest.starts_with(b"_kgD"))
}

/// A provider key prefix on its own (`pypi-AgEIcHlwaS5vcmc`), as in docs: a prefix with no body is
/// no key.
fn is_bare_prefix(body: &[u8]) -> bool {
    crate::formats::formats().iter().any(|format| format.prefixes.contains(&body))
}

/// A digest after a hash name and `:` or `=` (`sha256:…`, `h1:…`), or with one as its prefix and
/// `-` (`sha512-…`).
fn hash_labeled(input: &[u8], start: usize, body: &[u8]) -> bool {
    let after_label = |rest: &[u8]| {
        HASH_LABELS.iter().any(|label| {
            rest.len() >= label.len() && rest[..label.len()].eq_ignore_ascii_case(label) && rest.get(label.len()) == Some(&b'-')
        })
    };
    if after_label(body) {
        return true;
    }
    let Some(sep) = start.checked_sub(1) else { return false };
    if !matches!(input.get(sep), Some(b':' | b'=')) {
        return false;
    }
    let before = input.get(..sep).unwrap_or_default();
    let name_len = before.iter().rev().take(8).take_while(|b| b.is_ascii_alphanumeric()).count();
    let name = before.get(before.len().saturating_sub(name_len)..).unwrap_or_default();
    HASH_LABELS.iter().any(|label| name.eq_ignore_ascii_case(label))
}

/// `8-4-4-4-12` hex digits.
fn is_uuid(body: &[u8]) -> bool {
    body.len() == 36 && body.iter().enumerate().all(|(i, &b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

/// True when at least a quarter of the neighboring pairs are consecutive characters (`abcd`,
/// `0123`, `ABC…XYZabc…xyz0123…`): alphabets and counters, which have high entropy but are no
/// secret. A random token has about one such pair in 64.
fn consecutive(body: &[u8]) -> bool {
    let pairs = body.windows(2).filter(|w| w[1] == w[0].wrapping_add(1)).count();
    pairs.saturating_mul(4) >= body.len()
}

#[cfg(test)]
mod tests;
